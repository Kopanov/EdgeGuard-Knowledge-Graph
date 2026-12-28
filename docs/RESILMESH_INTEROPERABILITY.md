# EdgeGuard ↔ ResilMesh Interoperability Guide

**Document type:** Integration contract — shared reference between EdgeGuard (IICT-BAS + Ratio1) and ResilMesh  
**Purpose:** Defines exactly what EdgeGuard produces, what it relies on ResilMesh to provide, and what neither system covers today.

---

## 1. Role Division

EdgeGuard and ResilMesh are **complementary, not overlapping**. Each system owns a distinct layer:

| Layer | Owner | What it contains |
|-------|-------|-----------------|
| **Network Topology** | ResilMesh | Hosts, Devices, IPs, Subnets, Network Services, Connections |
| **Identity & Access** | ResilMesh | Users, Roles, Organizational Units |
| **Mission Model** | ResilMesh | Missions, Components, MissionDependencies, Applications |
| **Incident Management** | ResilMesh | SecurityEvents, Incidents, DetectionSystems, Responses |
| **Threat Intelligence** | EdgeGuard | CVEs (+ CVSS), Indicators, Malware, ThreatActors, Techniques, Tactics, Tools, Campaigns |
| **Sector Enrichment** | EdgeGuard | Zone classification, TLP tagging, sector-specific threat feeds |
| **Graph Enrichment** | EdgeGuard | Links between the threat intelligence nodes, and on ResilMesh's vulnerability findings (`REFERS_TO`, `AFFECTS`, `EXPLOITS`) |

The integration point is the **shared Neo4j database**: ResilMesh writes the infrastructure graph; EdgeGuard writes the threat intelligence graph beside it and links the two at ResilMesh's vulnerability findings: each to the CVE it names (`REFERS_TO`), to the sectors of that CVE (`AFFECTS`), and from an indicator tagged with the CVE (`EXPLOITS`); see section 3.2.

---

## 2. Data Flow

```
External Threat Sources (OTX, NVD, CISA, MITRE, VirusTotal, Feodo, URLhaus...)
        │
        ▼
EdgeGuard Collectors  →  MISP (single source of truth)  →  Neo4j (graph)
                          (Airflow sync: MISP attributes → parse → merge;
                           not a STIX bundle on that path — see ARCHITECTURE.md)
                                                               │
                          ResilMesh (Wazuh, Suricata, Nmap)  ─┤
                                (writes topology layer)        │
                                                               ▼
                                                    Shared Neo4j Database
                                                  ┌─────────────────────┐
                                                  │  ResilMesh Layer     │
                                                  │  Host, IP, Device..  │
                                                  ├─────────────────────┤
                                                  │  Bridge Rels         │
                                                  │  REFERS_TO           │
                                                  ├─────────────────────┤
                                                  │  EdgeGuard Layer     │
                                                  │  CVE, Indicator,     │
                                                  │  Malware, Actor...   │
                                                  └─────────────────────┘
                                                          │
                                                          ▼
                                             Alert Enrichment via NATS
                                          (ResilMesh alert + EdgeGuard context)
```

---

## 3. What EdgeGuard Provides to ResilMesh

### 3.1 Node Types Produced by EdgeGuard

All EdgeGuard nodes are **ResilMesh-schema compatible** where they overlap.

#### Threat Intelligence Layer (EdgeGuard-native)

| Node Label | Key Properties | Source |
|------------|---------------|--------|
| `Indicator` | `value`, `indicator_type`, `zone[]`, `confidence_score`, `first_imported_at` (DB-local; the source's own claim lives on `SOURCED_FROM.source_reported_first_at`), `last_updated`, `misp_event_ids[]`, `misp_attribute_ids[]`, `attack_ids[]` (pulse-level; the OTX pulses themselves are not on the node but in the `source_refs` of its `alienvault_otx` `SOURCED_FROM` edge, `alienvault_otx:<pulse id>`, and on the `ThreatReport`'s `REPORTS_INDICATOR`), `tlp`, **`uuid`** (deterministic, equal to the UUID portion of the STIX SDO id); the aging (§3.4): `last_reported_at`, `last_reported_source`, `last_reported_ref` (MISP attribute uuid), `last_reported_basis` (`source_date` / `misp_recorded`: the kind of date of the latest report; `aging_basis` is derived from it), `last_recorded_at`, `source_confidence`, `aging_basis`, `aging_tier`, `aging_factor`, `aging_since`, `aging_evaluated_at` (the time at which the aging values were last written: by a write, or by a job run that changed them; a job run that changes nothing leaves it unchanged), `active`, `retired_at`, `retired_by`; the file facts of a hash (MalwareBazaar, VirusTotal): `file_md5`, `file_sha1`, `file_size`, `threat_category`; `url_status` with its date `url_status_as_of` (the newest open URLhaus record's value), … | OTX, ThreatFox, URLhaus, MalwareBazaar (when `EDGEGUARD_ENABLE_MALWAREBAZAAR` is on), AbuseIPDB, VirusTotal, Feodo, SSLBlacklist; ResilMesh alerts (`source = resilmesh`) |
| `Vulnerability` | ResilMesh's: `status[]`, `description`; `cve_id`, the CVE the finding names, which `REFERS_TO` is matched by | **Not written by EdgeGuard.** In CRUSOE's model `Vulnerability` is the scanner's finding, one per host or software version, so several findings share one `cve_id`; ResilMesh sets and declares the key of its findings (§3.4, §6). NVD data lands as `CVE` + `CVSSv*` through the sync's batched CVE writes (`merge_cves_batch`, each CVE as `merge_cve` writes it), and a MISP `vulnerability` attribute is written as a `CVE` like NVD's. EdgeGuard has no writer of findings; the link compiler links each finding to its CVE (`REFERS_TO`, §3.2). |
| `CVE` | `cve_id`, `description` (the text of the highest-ranked source, NVD > CISA KEV > CISA ICS > any other source, named in the EdgeGuard extension `description_source`; neither a MISP metadata block such as `OTX_META:{...}` nor an OTX pulse reference is ever a description), `published`, `last_modified` (from NVD's record; a KEV, CISA ICS or OTX record or a partner write fills them only where the node has none), `cwe[]`, `ref_tags[]`, `cpe_type[]`, `result_impacts[]`; EdgeGuard extensions: `cvss_score` / `severity` / `cvss_version` / `attack_vector` (from the CVE's first CVSS sub-node in the order v3.1 → v3.0 → v2 → v4.0; a CVE without any CVSS has a null score, version and attack vector and severity `UNKNOWN`), `status[]` (NVD's record status), `cisa_exploit_add`, `cisa_action_due`, `cisa_required_action`, `cisa_vulnerability_name` (set by CISA KEV's record, and only filled by NVD's copy or any other record; every KEV run compares the whole catalogue, so CISA's revisions reach the node), `known_ransomware_use` (KEV; no score is derived from it), `epss_score` / `epss_percentile` / `epss_score_date` / `epss_model_version` (FIRST EPSS, written by the post-sync job on the CVE nodes that exist, partner-created ones included, which then carry `edgeguard_enriched`), `ssvc_exploitation` / `ssvc_automatable` / `ssvc_technical_impact` / `ssvc_version` / `ssvc_timestamp` (CISA's SSVC decision points from NVD's record), `nvd_vuln_status`, `exploit_urls` / `patch_urls` / `advisory_urls` with their `_truncated` flags and `reference_urls_truncated`, `cna_vendors` / `cna_products` (NVD's own facts, set from NVD's record and removed when it drops them), `cwe_names` (the names of the node's `cwe` ids), `cvss_scored_by` (who scored the metric that gives `cvss_score`), `cisa_short_description` / `cisa_notes` with their `_truncated` flags, `cisa_cwes` (also EdgeGuard's GraphQL `cisaNotes` / `cisaCwes` on `CVE` and `Vulnerability`, the REST `/vulnerabilities` view and STIX `x_edgeguard_cisa_cwes`), `cisa_forensic_triage`, `cisa_vendor_project` / `cisa_product` (KEV's own facts, set from KEV's record and removed when it drops them), `description_truncated` / `description_length` ([KNOWLEDGE_GRAPH.md](KNOWLEDGE_GRAPH.md#cve-source-facts)) | NVD; CISA KEV, CISA ICS and OTX records merge into the same node; FIRST EPSS |
| `CVSSv31` | `vector_string`, `base_score`, `base_severity`, `attack_vector`, `attack_complexity`, `privileges_required`, `user_interaction`, `scope`, `confidentiality_impact`, `integrity_impact`, `availability_impact`, `impact_score`, `exploitability_score` (none from CISA ICS); EdgeGuard extensions `scored_by` (who scored the metric, as NVD gives it: an e-mail or UUID) and `score_type` (NVD's `Primary` / `Secondary`), beside the payload and NVD's while NVD asserts the sub-node | NVD (via CVE node); CISA ICS where NVD has not asserted the node (NVD's values hold a node both assert) |
| `CVSSv2` | `vector_string`, `base_score`, `base_severity`, `access_vector`, `access_complexity`, `authentication`, `confidentiality_impact`, `integrity_impact`, `availability_impact`, `impact_score`, `exploitability_score`, `obtain_all_privilege`, `obtain_user_privilege`, `ac_insuf_info`; `scored_by`, `score_type` (as on `CVSSv31`) | NVD (via CVE node) |
| `ThreatActor` | `mitre_id` (the ATT&CK group id of an actor ATT&CK describes), `name` (cleaned: no composites, no descriptive phrases, no country or state names or state agencies, a list never split inside parentheses or before a company's legal form (`Integrity Technology Group, Inc.` is one name, `Black Owl (BO Team, Hackers)` the name `Black Owl`), no name that is only a legal form or has unbalanced parentheses; no name the canonical threat-actor reference lists as no actor (`not_actors`); an OTX adversary the same pulse lists as a malware family only when the canonical threat-actor reference knows it, `docs/KNOWLEDGE_GRAPH.md` "Threat-actor names"), `aliases[]`, `description` (the text of the highest-ranked source, MITRE ATT&CK > a curated source > any other source, named in `description_source`, so ATT&CK's text where ATT&CK describes the actor; none on an actor only OTX names, since an OTX pulse's text describes the report; at most 500 characters, markup stripped and cut at a sentence or word end; MISP keeps the text the collector sent), `zone[]`, `uses_techniques[]` (MITRE explicit **`uses`**), `reported_techniques[]` (OTX pulse-level: the technique ids stated by the open OTX reports that name the actor, sorted, without tactic ids; a revoked id as the pulse spelled it, or as its successor's id when no technique node stands for it), `pulse_ids[]` (the ids of the open OTX pulses, white, clear or green, whose report names the actor; a pulse that is not open is never listed, and its association stays on the report's own links; both lists are written by the relationship build from the report links, at most 512 ids, absent when there is none), `merged_from[]` (the names of the actor nodes the alias merge folded into it; STIX `x_edgeguard_merged_from`), `description_truncated` / `description_length` (whether the source text was cut, and its length after markup stripping), `attack_domains[]` (`enterprise`, `ics`, `mobile`), `attack_url` (the group's attack.mitre.org page) and `revoked_ids[]` (the group ids ATT&CK revoked in favour of this one) on an actor ATT&CK describes, set by ATT&CK's record only ([KNOWLEDGE_GRAPH.md](KNOWLEDGE_GRAPH.md#evidence-labels-report-provenance-tlp)), `tlp` | MITRE ATT&CK, OTX (duplicates under an alias of a MITRE actor are merged into the MITRE node post-sync) |
| `Malware` | `mitre_id` (the ATT&CK software id of malware ATT&CK describes), `name` (the family name without an ATT&CK software id suffix: OTX's `"Cobalt Strike - S0154"` is the ATT&CK node `cobalt strike`, the original in `aliases[]`), `malware_types[]`, `aliases[]`, `description` (as on `ThreatActor`), `zone[]`, `uses_techniques[]` (MITRE explicit **`uses`**, optional), `reported_techniques[]` and `pulse_ids[]` (as on `ThreatActor`, for the reports that name the malware), `merged_from[]` (the ATT&CK-id twins folded into the node), description flags (as on `ThreatActor`), `platforms[]` (ATT&CK's platforms in ATT&CK's spelling), `attack_domains[]`, `attack_url` and `revoked_ids[]` on malware ATT&CK describes, set by ATT&CK's record only (an OTX or ThreatFox record of the same malware never sets them), `tlp` | MITRE ATT&CK, OTX, ThreatFox |
| `Technique` | `mitre_id`, `name`, `description` (as on `ThreatActor`, with `description_source`), `tactic_phases[]`, `attack_domain` (`enterprise` \| `ics`), `is_subtechnique` (true for a dotted ATT&CK id), description flags (as on `ThreatActor`), `platforms[]` (ATT&CK's platforms; ATT&CK's `None` is no platform), `attack_url` (`https://attack.mitre.org/techniques/T1059/001`), `revoked_ids[]` (the technique ids ATT&CK revoked in favour of this one, `T1685`: `T1054`, `T1089`, `T1562`, `T1562.001`, `T1562.006`), `zone[]`, `tlp` | MITRE ATT&CK Enterprise; ATT&CK for ICS when `EDGEGUARD_ENABLE_MITRE_ICS` is on |
| `Tactic` | `mitre_id`, `name`, `shortname`, `description` (ATT&CK's text, as on `ThreatActor`, with `description_source` and the description flags), `attack_domain`, `attack_url` | MITRE ATT&CK (Enterprise; ICS when enabled — 9 of 12 ICS short names equal Enterprise ones, so `IN_TACTIC` is matched within the domain) |
| `Source` | `source_id` (the canonical id), `name`, `type`, `reliability` | One per registered source (`src/source_registry.py`); a variant of a source is a lookup key, never a node |
| `Tool` | `mitre_id` (ATT&CK S-id), `name`, `aliases[]` (the tool's ATT&CK aliases; STIX `tool.aliases`), `description` (ATT&CK's text, as on `ThreatActor`, with `description_source` and the description flags), `uses_techniques[]`, `platforms[]`, `attack_domains[]`, `attack_url`, `revoked_ids[]` (as on `Malware`), `zone[]`, `tlp` | MITRE ATT&CK software (tools) |
| `Campaign` | `name`, `actor_name`, `aliases[]`, `tags[]`, `indicator_count`, `malware_count`, `first_seen`, `last_seen`, `active`, `zone[]`, `tlp` (open when a link of its actor to a malware is open, and the campaign then rests on its open links only; otherwise the least restricted level those links have; none when they have none; its counts, dates, zones and members come from records within that level; `aliases` and `tags` are the actor's, and empty for an actor you created with `edgeguard_enriched = false`) | Derived — `enrichment_jobs.build_campaign_nodes`, one per actor with a malware attributed to it (`ATTRIBUTED_TO`) or used by it (`USES_MALWARE`), and an active indicator of such a malware that counts. A malware at least `EDGEGUARD_CAMPAIGN_SHARED_MALWARE_ACTORS` (default 7) actors are linked to is shared: an indicator of it counts only through a link that a record reporting it cites, and a link to it is evidence only while it counts for one of its indicators. A campaign whose actor has no campaign evidence left, or whose actor name does not exist, is deleted with its links, and one whose evidence is less restricted than before is built anew; one with evidence and no active indicator that counts stays, `active = false`, with `indicator_count` 0 and no zone. The `uuid` comes from the actor's name, so a campaign built again keeps it. A `Campaign` you created is left as it is, whatever its name; EdgeGuard links nothing to it and builds no second one of that name. `shared_malware_actors` and `shared_malware` record the rule its last build judged with |
| `Sector` | `name` (`energy`, `finance`, `healthcare`, `global`) | `energy`, `finance` and `healthcare` are created when the sync connects; nothing links to `global` |
| `CVSSv30`, `CVSSv40` | per-version score fields, same pattern as `CVSSv31` | NVD; bidirectional `HAS_CVSS_v30` / `HAS_CVSS_v40` |
| `Alert` | `alert_id`, `source`, `zone[]`, `timestamp`, `severity`, `indicator`, `indicator_type`, `malware`, `cve`, `enriched`, `received_at` | EdgeGuard's alert processor, from inbound NATS alerts only (none on a baseline). Not in CRUSOE's model, which has `SecurityEvent` — label ownership to agree with ResilMesh |
| `ThreatReport` | `record_ref` (`alienvault_otx:<pulse id>`, the key), `record_id`, `uuid` (the record's MISP Event Report uuid), `source[]`, `url`, `title`, `summary` (the description cut to 500 characters), `published`, `last_modified` (DATE_TIME), `revision`, `tlp`, `industries[]`, `stated_zones[]`, `inferred_zones[]`, `zone[]`, `targeted_countries[]`, `targeted_country_codes[]`, `report_tags[]`, `reference_urls[]`, `adversary`, `indicator_count`, `misp_event_ids[]`; an amber or red record keeps its ids, dates and counts only | One per AlienVault OTX pulse record in MISP, written by the MISP → Neo4j sync; carries the sector labels of its `zone` ([KNOWLEDGE_GRAPH.md § Report nodes](KNOWLEDGE_GRAPH.md#report-nodes)) |
| `VulnerabilityAdvisory` | `record_ref` (`cisa_ics:<tracking id>`), `record_id`, `uuid`, `source[]`, `kind` (ICSA, ICSMA), `url`, `csaf_url`, `csaf_version`, `title`, `summary`, `published`, `last_modified`, `revision`, `tlp`, `vendors[]`, `products[]`, `product_count`, `deployment_sectors[]` (CISA's sector names), `deployment_zones[]`, `deployment_countries[]`, `deployment_country_codes[]`, `vendor_headquarters`, `vendor_headquarters_codes[]`, `cve_count`, `misp_event_ids[]`; never `zone` or a sector label (a deployment sector says where a product is used, not who is targeted) | One per CISA ICS advisory record in MISP, written by the MISP → Neo4j sync |

**Secondary sector labels:** nodes classified into a sector also carry `:Energy` / `:Finance` / `:Healthcare` as additional labels (applied by the sync after each run, to campaigns by the enrichment job that builds them, and to a `ThreatReport` by its own write, which also removes a label its `zone` no longer gives). They are a convenience for label-based filtering — the authoritative sector relation is `TARGETS` / `AFFECTS` → `Sector`.

#### ResilMesh Topology Layer (schema-compatible helpers)

EdgeGuard has schema-compatible `merge_*` helpers for these labels, but **no pipeline path writes them today** — nothing calls `merge_ip` / `merge_host`; the alert processor writes `Alert`, the `Indicator` and `INVOLVES`. An indicator known only from an alert keeps its sector in `zone[]`; it gets a `TARGETS` link only once a source record gives the sector. When a path does write them, §3.4 applies: a node EdgeGuard creates gets `edgeguard_managed`, a partner-created one `edgeguard_enriched`.

| Node Label | When created | Properties aligned to ResilMesh |
|------------|-------------|----------------------------------|
| `IP` | helper only (`merge_ip`) | `address`, `version`, `tag[]`, `status` |
| `Host` | helper only (`merge_host`) | `hostname` |
| `SoftwareVersion` | helper only (`merge_softwareversion`); see §4.4 | `version`, `cve_timestamp` |

### 3.2 Relationships Produced by EdgeGuard

#### Internal threat intel relationships

| Relationship | From → To | Description |
|---|---|---|
| `SOURCED_FROM` | Any node → `Source` | **Per-source provenance** — one edge per (entity, source) pair. A `ThreatReport` or `VulnerabilityAdvisory` edge names its record alone (`source`, `source_refs = [record_ref]`, `misp_event_ids` (the node's), `imported_at`, `updated_at`, `src_uuid`, `trg_uuid`, `edgeguard_managed`), with its lists set, not accumulated, and holds none of the other properties below: no `raw_data` (a report's text stays off the edge), no `zones`, `stated_zones` or `stated_refs` ([KNOWLEDGE_GRAPH.md § Report nodes](KNOWLEDGE_GRAPH.md#report-nodes)). Every other edge carries `raw_data` (the record that created the edge; on a `CVE` the MISP → Neo4j sync writes, the source's latest record, replaced on every write, without the source facts the sync puts on the node and without NVD's version ranges, which MISP keeps; on an Indicator's edge, `pulse_name` only from OTX (the pulse name, else a plain comment): a list source's family is on the edge itself (`malware_family`), and in a kept graph an edge written before this rule keeps its earlier copy until a rebuild), `imported_at` (immutable), `updated_at`, `confidence`, plus per-source claim properties **`source_reported_first_at`** (MIN-guarded) and **`source_reported_last_at`** (MAX-guarded) — what the source itself says about when it first/last recorded the entity. The edge also holds, for its source, the MISP events that carried the entity (`misp_event_ids[]`) and the source's own record ids (`source_refs[]`): on an edge with record entries, the unions over them (a record that drops a ref drops it here), else accumulated. STIX export aggregates `MIN(r.source_reported_first_at)` across all edges to populate `Indicator.valid_from`. On an Indicator's edge, the source's latest report, forward only: `last_reported_at`, `last_reported_ref`, `last_reported_source`, `last_recorded_at`; and the list source's own facts (`src/feed_facts.py`): `threat_type`, `threat_types[]`, `malware_family`, `malware_families[]`, `malware_malpedia`, `reference`, `reporter`, `ports[]`, `feed_tags[]`, `confidence_level` (ThreatFox's 0-100), `listing_reason`, `listing_family`, `ip_country_code`, `file_type`, and the time-variant `url_status`, `c2_status`, `abuse_confidence_score` (AbuseIPDB's 0-100), `detection_malicious`, `detection_total`, dated by `values_as_of` (the first report's values; a newer dated copy replaces the group). ThreatFox's `source_refs[]` name every record of a merged value. On every such edge, the zones this source's records gave the entity (`zones[]`, `global` dropped once a sector is present, sorted), the part of them the source stated itself (`stated_zones[]`: CISA ICS, and OTX for the sectors a pulse's own industries name; written when not empty) and which of the source's records stated which sector (`stated_refs[]`, `"<zone>\|<source ref>"`, e.g. `healthcare\|cisa_ics:ICSMA-26-283-01`): a link to a `Sector` names only the feeds that gave its sector and cites only the records that gave it. An item edge also holds `record_tlps[]` (one entry per MISP attribute that gave the node) and an edge may hold `link_facts[]` (the link statements of those attributes' tags and of curated claims): both are internal inputs of the link levels, and no EdgeGuard exit (REST, GraphQL, STIX, the Wazuh export, the Cypher catalog) returns them. A curated claim edge (subject → the `Source` of a curated package's source) holds only `edgeguard_managed`, `source`, `source_refs` and `misp_event_ids` (both empty), `link_facts`, `tlp` (the most restrictive level of its claims), `updated_at`, `src_uuid` and `trg_uuid`: no `raw_data`, no record entry and no text. See [`docs/KNOWLEDGE_GRAPH.md#sourced_from-edge-schema`](KNOWLEDGE_GRAPH.md#sourced_from-edge-schema) for the full property contract. |
| `EMPLOYS_TECHNIQUE` | `ThreatActor` → `Technique` | **Attribution.** Actor employs a MITRE technique. Evidence levels, told apart by `r.match_type` (§3.2.2): `mitre_explicit` (0.95, from MITRE's STIX **`uses`** → `uses_techniques`), `otx_pulse` (0.6, when one OTX report states the actor and the technique through its report links; the link's OTX refs are exactly those reports, and a report that is not open is in `restricted_refs`: a link only such reports state is amber, with empty `sources`, `source_refs` and `misp_event_ids`) and, on a link a curated package's claim creates, the package's curated label (0.85; a claim on an existing link adds only its provenance, §3.2.2). One of the three technique relationship types, §3.2.1. |
| `IMPLEMENTS_TECHNIQUE` | `Malware` / `Tool` → `Technique` | **Capability.** Malware or tool implements a MITRE technique. Same evidence levels as `EMPLOYS_TECHNIQUE`: `mitre_explicit` (0.95), `otx_pulse` (0.6) when one OTX report states the malware and the technique through its report links (same rule as `EMPLOYS_TECHNIQUE`), and, on a link a curated package's claim creates, the package's curated label (0.85). MISP round-trip via the **`MITRE_USES_TECHNIQUES:`** comment (`t` = explicit, `rt` = reported, `pid` = pulse id). One of the three technique relationship types, §3.2.1. |
| `USES_TECHNIQUE` | `Indicator` → `Technique` | **Report.** The OTX report the indicator came from lists the technique: one OTX report that links both (`REPORTS_INDICATOR` and `REPORTS_TECHNIQUE`), or that links the technique while the indicator's own OTX record cites it (`otx_attack_ids`, conf 0.6); `source_refs` names those reports and `misp_event_ids` their MISP events. Written by the link compiler, with a level (`tlp`, `restricted_refs`). It does not say the indicator executed the technique; phrase answers as "the report this indicator came from lists T1059". |
| `ATTRIBUTED_TO` | `Malware` → `ThreatActor` | Malware linked to an actor: a threat-actor tag on the malware's MISP attribute (`match_type = "misp_attribute_tag"`, at the attribute's confidence, written by the MISP→Neo4j sync), or malware and actor named in the **same OTX pulse** (`match_type = "otx_pulse"`, 0.6, the pulse in `r.source_refs[]` as `alienvault_otx:<pulse id>`, written by the MISP→Neo4j sync). Only from a pulse whose actors are one actor: a pulse naming several actors does not say which malware is whose, so it attributes nothing; the aliases of one actor count as one (canonical threat-actor reference), decided by the OTX collector on the pulse's whole adversary list. `build_relationships` step 2d removes an attribution that rests only on such pulses (unless another feed asserts it) and drops such pulses from the provenance of the other attributions. No attribution comes from whole-MISP-event co-occurrence. The label `exact` (1.0, the malware's own `attributed_to` claim matched to an actor's name or alias) is on no link: no writer produces `Malware.attributed_to`, so `build_relationships.py` step 2 runs no query. |
| `EXPLOITS` | `Indicator` → `Vulnerability` / `CVE` | Only from the indicator's own CVE tag (`exploits:CVE-…` on its MISP attribute; `match_type = "cve_tag"`, the attribute's own confidence, at least 0.7), written by the link compiler (the sync's settle and build step 2d). A `Vulnerability` written after the sync gets its link at the next `build_relationships`. Never produced from event co-membership or from a shared report, because an IP or hash listed next to a CVE does not exploit it (an indicator and a CVE named in the same OTX pulse are `INDICATES`, below). No collector writes such a tag. Edge carries `r.misp_event_ids[]`. |
| `EXPLOITS` | `ThreatActor` / `Malware` → `CVE` | A curated package's claim that an actor or malware exploits a CVE (`match_type` = the package's curated label, 0.85; see the evidence table below). Completes the join from ResilMesh's `Host ← ON ← SoftwareVersion ← IN ← Vulnerability → REFERS_TO → CVE` to the threats that exploit the CVE. |
| `INDICATES` | `Indicator` → `Malware` | Two evidence levels (§3.2.2): a source-asserted `malware_family` on the indicator matched to the malware name/alias or, when none matches, to the one malware whose name equals it without whitespace, hyphens, underscores and dots, or of several such malware to the ATT&CK one when every other is known only from OTX (`docs/KNOWLEDGE_GRAPH.md` "Feed family labels"; `match_type = "malware_family"`, 0.8, ThreatFox, MalwareBazaar or Feodo Tracker; `r.sources[]` names OTX on such a link only when a pulse that listed the indicator names the family by the malware's name (or a name folded into it, `merged_from`), since OTX records carry no family label), or indicator and malware listed in the **same OTX pulse** (`match_type = "otx_pulse"`, 0.6, the pulse in `r.source_refs[]`, which names only the pulses that name the malware). Such a link stays when the pulse no longer lists the indicator, as long as the indicator's own OTX record cites the pulse. No link comes from whole-MISP-event co-occurrence. Edge carries `r.misp_event_ids[]`. |
| `INDICATES` | `Indicator` → `CVE` | The indicator and the CVE are named in the **same OTX pulse** (`match_type = "otx_pulse"`, 0.6), written by the link compiler (the sync's settle and build step 2d): `r.sources = ["alienvault_otx"]`, the pulse in `r.source_refs[]` (`alienvault_otx:<pulse id>`), the report's MISP events in `r.misp_event_ids[]`. The link stays when the pulse no longer lists the indicator (in the collected pulses, an IPv4 address after about 30 days), while the indicator's own OTX record cites the pulse. It says "named in the same report", the evidence of the same-pulse `INDICATES` to `Malware`, never that the indicator exploits the CVE (`EXPLOITS`). The `CVE` node is matched by `cve_id`, never created by the link; no cap on the indicators or CVEs of one pulse. It joins ResilMesh's `Host ← ON ← SoftwareVersion ← IN ← Vulnerability → REFERS_TO → CVE` to the indicators a report names with the CVE: `… → CVE ← INDICATES ← Indicator` (§10.3). |
| `TARGETS` | `Indicator` → `Sector`; `ThreatActor` → `Sector`, `Malware` → `Sector` | "Reported in connection with attacks on this sector." Written by the link compiler from the sectors of the node's source records and its sector tags, at the end of the sync and in build step 2d, with a level (`tlp`, `restricted_refs`); a link no record gives any more is deleted, and a sector only the node's `zone[]` holds (an indicator known only from a partner's alert) gives none. `global` is never an edge target, so an actor never "targets global". `r.sources` / `r.source_refs` / `r.misp_event_ids` name only the feeds and records that give the sector, and the label and confidence follow §3.2.2: `match_type='otx_industries'` at 0.6 when an OTX pulse's own `industries` name the sector (the report's author states that its campaign targets it; `r.source_refs` names the pulses whose industries name it), otherwise `match_type='zone_classification'` at 0.5 (an inference, never 1.0; the pulse's keyword hits included); a CISA deployment statement never labels `TARGETS`. A query that filters on `match_type = 'zone_classification'` alone misses OTX's statements. The edge carries `r.misp_event_ids[]`. |
| `AFFECTS` | `Vulnerability` / `CVE` → `Sector` | "The vulnerable product is used in this sector." Written by the link compiler, as `TARGETS`, from the CVE's source records (a `Vulnerability` takes those of its `CVE`); `global` never an edge target. The link names only the feeds and records that give the sector, and its label follows §3.2.2: `advisory_sector` at 0.9 when CISA's ICS advisory states the sector (where the product is deployed; `r.source_refs` names the advisories whose sector note names that sector, `cisa_ics:ICSA-…`, not every advisory of the CVE), otherwise `zone_classification` at 0.5 (also for a CVE an OTX pulse names: a targeted industry says nothing about where a product is deployed). A query that filters on `match_type = 'zone_classification'` alone misses CISA's statements. The edge carries `r.misp_event_ids[]`. |
| `IN_TACTIC` | `Technique` → `Tactic` | MITRE kill-chain phase match, within one `attack_domain`; written by the link compiler (at the end of the sync and in `build_relationships.py` step 2d) from the technique's ATT&CK records |
| `SUBTECHNIQUE_OF` | `Technique` → `Technique` | Sub-technique → parent technique, from MITRE's dotted id (`T1021.006` → `T1021`; the same claim as the STIX `subtechnique-of` relationship). Written by the link compiler, as `IN_TACTIC`; `match_type='mitre_explicit'`, 1.0, same `attack_domain` on both ends. 493 edges on the graph of 2026-09. |
| `USES_MALWARE` | `ThreatActor` → `Malware` | MITRE's explicit STIX `uses` relationship from a group to malware, carried on the actor as `uses_malware[]` and written by the link compiler (`match_type='mitre_explicit'`, 0.95; canonical lower-case **name** match only — never `aliases`, which are rehydrated from untrusted MISP tags). ATT&CK's `uses` from a group to malware becomes this link only, never `ATTRIBUTED_TO`. A curated package's claim (exact canonical malware name) states the link too (the package's curated label, 0.85; ATT&CK's label stays on a link both state). Campaign evidence like `ATTRIBUTED_TO`, except to a malware many actors share (`EDGEGUARD_CAMPAIGN_SHARED_MALWARE_ACTORS`, default 7): a link to it counts only for the indicators reported in a record it cites, so an ATT&CK `uses` or a curated claim of a shared malware gives no campaign and makes no member. |
| `USES_TOOL` | `ThreatActor` → `Tool` | Same source for tools (`uses_tools[]` = ATT&CK S-ids), the same writer; curated-package claims (the tool's ATT&CK id) as for `USES_MALWARE`. |
| `RUNS` | `ThreatActor` → `Campaign` | Actor runs the campaign materialised for it by `enrichment_jobs.build_campaign_nodes` (one `Campaign` per actor with a malware attributed to it or used by it). Removed when it comes from an actor that is not the campaign's or has no campaign evidence left; a campaign whose actor has no campaign evidence left is deleted with its links (a link to a shared malware is evidence only while a record it cites reported one of the malware's indicators). `r.evidence_types` names the types of the links it rests on (`ATTRIBUTED_TO`, `USES_MALWARE`). A partner's own `RUNS` or `PART_OF_CAMPAIGN` link (`edgeguard_managed` not `true`) is never changed or doubled; it goes only with the campaign node, when EdgeGuard deletes a campaign of its own (the log line counts such links). |
| `PART_OF_CAMPAIGN` | `Malware` → `Campaign`; `Indicator` → `Campaign` | Membership of the actor's malware (attributed to it or used by it) and of the indicators that indicate it (the 100 active ones last reported most recently by the sources' own dates, each once); an indicator of a malware at least `EDGEGUARD_CAMPAIGN_SHARED_MALWARE_ACTORS` (default 7) actors are linked to joins only through a link that a record reporting it cites, whichever member it reaches. The indicator edge is pruned when the indicator is retired or no longer counts, and the malware edge when the malware has no link (`ATTRIBUTED_TO`, `USES_MALWARE`) to the campaign's actor that is campaign evidence, a shared malware being a member only while a record its link cites reported one of its indicators. Campaign links (`RUNS`, `PART_OF_CAMPAIGN`) carry the provenance of the links they currently rest on, replaced on every run, and the relationship types of those links in `r.evidence_types` (`INDICATES` too on an indicator's link). |
| `REPORTS_INDICATOR` | `ThreatReport` → `Indicator` | **Report member.** The OTX report record lists the indicator (its `indicators` pairs, keyed as MISP stores the attribute), `match_type = "source_report"`, 1.0; for a capped record (the pulse holds more indicators than the record lists) the indicators beyond its list whose `alienvault_otx` `SOURCED_FROM` cites the pulse, `match_type = "otx_pulse_attribute"`, 0.9 (`SOURCED_FROM.source_refs` names every pulse that ever listed the indicator, not current membership: a revised capped pulse keeps such links to indicators it no longer holds). Written by the MISP→Neo4j sync's link pass after all events, MATCH-only (never creates the indicator), replaced exactly when the record is revised; `r.sources` / `r.source_refs` / `r.misp_event_ids` name the one record (`["alienvault_otx"]`, `["alienvault_otx:<pulse id>"]`, the report node's events), plus `tlp` (the report's), `confidence_score` and `link_version` |
| `REPORTS_CVE` | `ThreatReport` → `CVE` | **Report member.** The record's `cve_ids` (every CVE the pulse names, also beyond a capped list); `source_report`, 1.0; same provenance and replacement as `REPORTS_INDICATOR` |
| `REPORTS_MALWARE` | `ThreatReport` → `Malware` | **Report member.** The record's malware family names, by the rule the pulse's indicators are linked to their family (`build_relationships` step 9b: the lower-case name, and the name without its ATT&CK software id, each folded into the node a twin merge kept; never the nodes' `aliases`); `source_report`, 1.0; `cited_names` holds the spellings the report gave when they differ from the node's name |
| `REPORTS_ACTOR` | `ThreatReport` → `ThreatActor` | **Report member.** The adversary names the OTX collector keeps (no description, no country, no name the reference lists as no actor or the pulse names as its malware), each resolved to the node of its name, else of its canonical actor, else the node an alias merge folded it into; `source_report`, 1.0; `cited_names` as on `REPORTS_MALWARE` |
| `REPORTS_TECHNIQUE` | `ThreatReport` → `Technique` | **Report member.** The record's ATT&CK technique ids, a revoked id translated to its successor (`cited_ids` holds the ids the report gave when one is not the technique's own); tactic ids are kept on the node (`cited_tactic_ids`), not linked; `source_report`, 1.0. The report-level counterpart of `USES_TECHNIQUE` (§3.2.1) |
| `STATES_TARGETED_SECTOR` | `ThreatReport` → `Sector` | **Report statement.** The sectors the pulse's own industries name (`config.OTX_INDUSTRY_ZONE_ALIASES`), never `global`; `cited_industries` holds the industries behind the sector; `source_report`, 1.0. The report's statement, read on the report: the same statement reaches the pulse's indicators as `TARGETS` labelled `otx_industries`, so count one or the other, never both |
| `ADVISES_ON_CVE` | `VulnerabilityAdvisory` → `CVE` | **Advisory member.** One link per CVE of the CISA ICS advisory record's `cve_ids`, with what the advisory says of that CVE: `summary` (at most 500 characters, `summary_truncated`), `remediation_categories[]` (CSAF's: `vendor_fix`, `mitigation`, `workaround`, `no_fix_planned`, `none_available`, ...), `affected_product_names[]` (the advisory's full product names, the first 10), `affected_product_count` and `affected_products_truncated`; `source_report`, 1.0; MATCH-only, replaced on revision, the provenance of the one record (`["cisa_ics"]`, `["cisa_ics:<tracking id>"]`), plus `tlp`, `confidence_score` and `link_version`. An amber or red advisory's links keep the count only |
| `STATES_DEPLOYMENT_SECTOR` | `VulnerabilityAdvisory` → `Sector` | **Advisory statement.** The sectors the advisory's products are deployed in (its CISA sector names, mapped by `src/ics_sectors.py`), never `global`; `cited_sectors[]` holds the CISA names behind the sector (an amber or red advisory's links hold none); `source_report`, 1.0. Deployment, never targeting: the advisory has no `zone` or sector label. The same statement reaches the advisory's CVEs as `AFFECTS` labelled `advisory_sector`, so count one or the other, never both |
| `INVOLVES` | `Alert` → `Indicator` | Written by the alert processor for inbound NATS alerts; carries the ownership marker (`created_at` once, `updated_at` per delivery). |

**STIX 2.1 bundle coverage (`/stix/export/*`):** every SRO uses the `relationship_type` the STIX 2.1 relationship summary table permits for its (source, target) pair. The eight report links (`REPORTS_*`, `STATES_TARGETED_SECTOR`, `ADVISES_ON_CVE`, `STATES_DEPLOYMENT_SECTOR`) are never SROs: a report record is exported as a STIX `report` whose `object_refs` name the targets of its links (read from the graph with fixed caps per report, the record's own indicators first; `/stix/types` lists them as `report_object_refs`), and an advisory's per-CVE facts travel as `x_edgeguard_advises_on_cve` on the `report`, without the advisory's text ([RESILMESH_QUICKSTART_STIX.md § 4](RESILMESH_QUICKSTART_STIX.md#report-records--the-report-sdo)). `INDICATES` (Indicator → Malware) and `USES_TECHNIQUE` (Indicator → Technique) are `indicates`; `EMPLOYS_TECHNIQUE` / `IMPLEMENTS_TECHNIQUE` are `uses`; `ATTRIBUTED_TO` (Malware → ThreatActor) is exported in the direction the table defines, `intrusion-set` **`uses`** `malware` (the MITRE ATT&CK form these edges derive from); `RUNS` (ThreatActor → Campaign) is `campaign` **`attributed-to`** `intrusion-set`; `EXPLOITS` (Indicator → CVE), `INDICATES` (Indicator → CVE, named in the same OTX report), `Indicator → Sector TARGETS` and `CVE → Sector AFFECTS` have no table-defined pair and are `related-to` (both links of one indicator and CVE are one SRO, whose provenance merges them and whose `x_edgeguard_match_type` names the stronger link's label). Sector `identity` objects carry `industry-sector-ov` values (`finance` → `financial-services`; `global` has none). Every SDO carries `object_marking_refs` from `n.tlp` (STIX 2.1 TLP marking definitions; `clear` → WHITE, `amber+strict` → RED, unrecognised → AMBER, absent → the deployment default `EDGEGUARD_DEFAULT_TLP`, except a `report`, which is marked AMBER without a level) and SROs carry the most restrictive marking of their endpoints and of the relationship's own `r.tlp` (the level of the least restricted record that states it; on a campaign and its links the most restrictive level of the links they rest on). Several links that are one STIX relationship give one SRO, built from the open ones when there are any and from a partner's link alone when there is one, and no list of restricted records is exported ([RESILMESH_QUICKSTART_STIX.md § 4](RESILMESH_QUICKSTART_STIX.md)); `created_by_ref` on every object points to the EdgeGuard producer `identity`, which carries the exporter provenance, and the `x_edgeguard_*` properties are declared by an `extension-definition` (`toplevel-property-extension`) so the bundle parses under strict `stix2.parse`. Every `created` / `modified` comes from the graph, never from the clock, so re-exporting the same graph gives a byte-identical bundle ([RESILMESH_QUICKSTART_STIX.md § 8](RESILMESH_QUICKSTART_STIX.md#8-design-decisions)). Each related-node collection is bounded by `?limit=` (default 100, maximum 500). **Every relationship with a STIX form is exported**, curated-package claims included: `USES_MALWARE` / `USES_TOOL` (`intrusion-set` `uses` `malware` / `tool`), `SUBTECHNIQUE_OF` (`subtechnique-of`, MITRE ATT&CK's own type), `EXPLOITS` from `Malware` (`malware` `exploits` `vulnerability`) and from `ThreatActor` (`intrusion-set` `targets` `vulnerability`), `ThreatActor → Sector TARGETS` (`intrusion-set targets identity`), and an indicator's `PART_OF_CAMPAIGN` (`indicator indicates campaign`). `relationship_mappings` also lists `malware targets identity` and `campaign uses malware`, but there is no malware or campaign export, so no bundle carries those links today. **Every SRO carries the provenance of its graph relationship:** `confidence` (0–100 from `confidence_score`), `external_references` built from `source_refs` (a link where the source record has a public page: OTX pulse, ThreatFox IOC, URLhaus entry, ATT&CK object), and the extension properties `x_edgeguard_match_type`, `x_edgeguard_sources`, `x_edgeguard_source_refs`, `x_edgeguard_misp_event_ids` (extension definition 1.1.0); a link only restricted records state has its marking and `confidence` and none of these. Not SROs: `IN_TACTIC` (a kill-chain phase on the `attack-pattern`), `SOURCED_FROM` (node provenance, carried as properties), `REFERS_TO` (a finding and its CVE share one `vulnerability`), `HAS_CVSS_*` (properties of the `vulnerability`) and `INVOLVES`. **A `vulnerability` carries NVD's record status** as `x_edgeguard_status` (`["rejected"]` / `["active"]`, extension definition 1.2.0). **Explainability (extension definition 1.3.0):** a link to a technique that a source cited by an id ATT&CK has since revoked carries `x_edgeguard_cited_ids` (the ids cited), and an `intrusion-set` the actor alias merge folded other actor nodes into carries `x_edgeguard_merged_from` (their names). **A `vulnerability` carries FIRST EPSS and CISA's SSVC decision points** (extension definition 1.4.0): `x_edgeguard_epss_score`, `x_edgeguard_epss_percentile`, `x_edgeguard_epss_score_date`, `x_edgeguard_epss_model_version`, `x_edgeguard_ssvc_exploitation`, `x_edgeguard_ssvc_automatable`, `x_edgeguard_ssvc_technical_impact`, `x_edgeguard_ssvc_version`, `x_edgeguard_ssvc_timestamp`. **The SRO of a campaign link (`RUNS`, `PART_OF_CAMPAIGN`) names the relationship types it rests on** as `x_edgeguard_evidence_types` (extension definition 1.5.0).

#### ResilMesh-compatible relationships

These match the ResilMesh schema exactly and allow cross-layer graph traversal:

| Relationship | From → To | Description |
|---|---|---|
| `HAS_CVSS_v31` | `CVE` ↔ `CVSSv31` | Bidirectional (matches ResilMesh pattern) |
| `HAS_CVSS_v30` | `CVE` ↔ `CVSSv30` | Bidirectional |
| `HAS_CVSS_v40` | `CVE` ↔ `CVSSv40` | Bidirectional |
| `HAS_CVSS_v2` | `CVE` ↔ `CVSSv2` | Bidirectional |
| `REFERS_TO` | `Vulnerability` ↔ `CVE` | ResilMesh's edge in CRUSOE's model (the scanner links its finding to the CVE). EdgeGuard's link compiler writes it in both directions for every `Vulnerability` node carrying `cve_id`, one pair per finding (two findings of one CVE get a pair each), and writes nothing on the finding. A `REFERS_TO` the scanner wrote stays the scanner's, unchanged: EdgeGuard adds only the missing direction. EdgeGuard's own link names EdgeGuard as the source of the match (`sources = ["edgeguard"]`) and is open whatever the level of the CVE's records. A finding written after the sync, or that names another CVE now, is linked by the next build — none exists today: EdgeGuard writes `CVE`, not `Vulnerability` (no `REFERS_TO` on the live graph of 2026-10-11). |
| `IN` | `Vulnerability` → `SoftwareVersion` | Vulnerable software, as ISIM traverses it (`vulnerabilities { software_versions }`) — ResilMesh-defined; the scanner links its finding to the software version, and EdgeGuard writes no `IN` (see §4.4) |
| `ON` | `SoftwareVersion` → `Host` | Software installed on host — ResilMesh-defined; EdgeGuard has helper code but no pipeline path writes it |

#### Cross-layer bridges (threat intel ↔ topology) — gaps

Vulnerability↔CVE bridging is already listed above (**`REFERS_TO`**, the link compiler). ResilMesh docs sometimes call that link **`MAPS_TO`** — **EdgeGuard does not write `MAPS_TO`** today; query **`REFERS_TO`** instead.

| Relationship | From → To | Status |
|---|---|---|
| `TARGETS` | `Malware` → `Host` | Not written |
| `INDICATOR_RESOLVES_TO` | `Indicator` → `IP` | Not written; no helper in `neo4j_client.py` |

Both links are planned work ([ROADMAP.md § ResilMesh integration](ROADMAP.md#resilmesh-integration)).

> **Note on naming:** ISIM uses `(IP)-[:RESOLVES_TO]->(DomainName)` for DNS. The name of an EdgeGuard Indicator→IP link is **`INDICATOR_RESOLVES_TO`**, which avoids colliding with that semantics.

> **Indicator to CVE links:** **`EXPLOITS`** links an indicator to the CVE its own CVE tag names, and **`INDICATES`** links an indicator to a `Malware` (family label or same OTX pulse) or to a `CVE` named in the same OTX pulse (`otx_pulse`); the link compiler writes both.

#### 3.2.1 Specialized technique relationships

Every relationship from a `ThreatActor`, `Malware`, `Tool`, `Indicator` or `ThreatReport` to a `Technique` has one of four specialized types. Each type carries one distinct claim, which keeps Cypher queries clear and LLM/GraphRAG retrieval precise; ResilMesh consumers read these types:

| Rel type | From → To | Semantic |
|---|---|---|
| `EMPLOYS_TECHNIQUE` | `ThreatActor` → `Technique` | **Attribution** — *who* is observed using this TTP |
| `IMPLEMENTS_TECHNIQUE` | `Malware` / `Tool` → `Technique` | **Capability** — *what* the code or tool can do |
| `USES_TECHNIQUE` | `Indicator` → `Technique` | **Report** — the indicator's OTX report lists this TTP (not an observation of the indicator using it) |
| `REPORTS_TECHNIQUE` | `ThreatReport` → `Technique` | **Report** — the OTX report itself lists this TTP (the same `attack_ids`, once on the report instead of on each of its indicators: count one or the other) |

**STIX 2.1 mapping (for partners building STIX retrieval against our Neo4j):** `EMPLOYS_TECHNIQUE` and `IMPLEMENTS_TECHNIQUE` collapse back to the single STIX `relationship_type: "uses"`; STIX tells them apart by the `source_ref` object type, as MITRE's ATT&CK bundles do. `USES_TECHNIQUE` (indicator source) is exported as `indicates`, the only relationship STIX 2.1 defines for `indicator` → `attack-pattern`. No information is lost on export; the graph simply makes the distinction explicit one layer earlier so graph-native consumers and GraphRAG prompts can see it directly.

```text
Graph                                                  → STIX 2.1 SRO
(ThreatActor)-[:EMPLOYS_TECHNIQUE]->(Technique)        → relationship { source_ref: intrusion-set, relationship_type: "uses", target_ref: attack-pattern }
(Malware)    -[:IMPLEMENTS_TECHNIQUE]->(Technique)     → relationship { source_ref: malware,        relationship_type: "uses", target_ref: attack-pattern }
(Tool)       -[:IMPLEMENTS_TECHNIQUE]->(Technique)     → relationship { source_ref: tool,           relationship_type: "uses", target_ref: attack-pattern }
(Indicator)  -[:USES_TECHNIQUE]->(Technique)           → relationship { source_ref: indicator,      relationship_type: "indicates", target_ref: attack-pattern }
```

**No generic `USES`:** no relationship of type `USES` points to a `Technique`. The link compiler has no such kind, and the parser logs a stated link of a kind it does not write as an ERROR (`[REL-UNKNOWN-TYPE]`). Partner code must emit the specialized types; check your call sites. The alert-enrichment query reads `EMPLOYS_TECHNIQUE` only. The baseline writes the specialized types (`EMPLOYS_TECHNIQUE` for an actor, `IMPLEMENTS_TECHNIQUE` for malware and tools).

**Querying:**

```cypher
// Attribution (actor) and capability (malware):
MATCH (a:ThreatActor)-[:EMPLOYS_TECHNIQUE]->(t:Technique) RETURN a, t;
MATCH (m:Malware)-[:IMPLEMENTS_TECHNIQUE]->(t:Technique) RETURN m, t;

// All three specialized types in one query:
MATCH (n)-[r:EMPLOYS_TECHNIQUE|IMPLEMENTS_TECHNIQUE|USES_TECHNIQUE]->(t:Technique)
RETURN n, type(r) AS rel, t
```

### 3.2.2 Evidence labels on relationships

Every relationship that encodes a claim between threat-intelligence entities states what kind of evidence
produced it, in `r.match_type`, with a confidence that follows from the evidence. (Structural edges —
`SOURCED_FROM`, `HAS_CVSS_*`, `REFERS_TO` — carry none; their meaning is fixed. The campaign links carry `campaign_grouping`.) Consumers (and the text-to-Cypher model) can therefore filter
by evidence; the relationship names are the ResilMesh and STIX-derived ones.

| `r.match_type` | Meaning | Confidence | Produced by |
|---|---|---|---|
| `mitre_explicit` | MITRE ATT&CK's own assertion: the STIX `uses` relationship, or the sub-technique hierarchy encoded in MITRE's dotted ids (`T1021.006` → `T1021`, equivalent to its STIX `subtechnique-of`) | 0.95 (`uses`) / 1.0 (`SUBTECHNIQUE_OF`) | the link compiler from `uses_techniques` (MITRE collector only; actor, malware, tool), for `SUBTECHNIQUE_OF`, and for `USES_MALWARE` / `USES_TOOL` from `uses_malware` / `uses_tools` |
| `otx_pulse` | One AlienVault OTX pulse (one report) names both ends | 0.6 (never above the label of a stronger statement of the same pair) | The link compiler, from the links of the pulse's report node: `ATTRIBUTED_TO`, `INDICATES` to `Malware` and to `CVE`, `EMPLOYS_TECHNIQUE`, `IMPLEMENTS_TECHNIQUE`. A link from an indicator is also stated by a report its own OTX record cites that no longer lists it. For a pulse without a report node, the indicator's record states the families (and the `"family::adversary::pulse"` pairs of one pulse, never a cross product of two lists). The refs are the stating reports, open ones in `source_refs`, the others in `restricted_refs`, so a link only restricted reports state has empty open lists and an amber `r.tlp`. `ATTRIBUTED_TO` only from a pulse whose actors are one actor (aliases of one actor count as one) |
| `exact` | The malware's own `attributed_to` claim equals an actor name/alias | 1.0 | Reserved: no collector, sync path or merge writes `Malware.attributed_to`, so `build_relationships.py` step 2 runs no query and no link carries this label |
| `malware_family` | The indicator's source-asserted family equals a malware name/alias or, when none matches, the one malware name that equals it without whitespace, hyphens, underscores and dots, or of several such malware the ATT&CK one when every other is known only from OTX (`docs/KNOWLEDGE_GRAPH.md` "Feed family labels") | 0.8 | The link compiler (`INDICATES` to `Malware`), from the family label of each record |
| `cve_tag` | The indicator's own CVE tag | The attribute's, at least 0.7 | The link compiler (the sync's settle and build step 2d) |
| `otx_attack_ids` | Pulse-level ATT&CK ids, for each indicator the report lists or whose record cites it | 0.6 (the confidence of `otx_pulse`, which the same ids give the pulse's actors and families) | The link compiler (`USES_TECHNIQUE`; pulse-level) |
| `kill_chain_phase` | ATT&CK tactic phase on the technique | 1.0 | The link compiler (`IN_TACTIC`) |
| `campaign_grouping` | EdgeGuard's grouping of one actor's malware (attributed to it, `ATTRIBUTED_TO`, or used by it, `USES_MALWARE`) and those malware's active indicators into a campaign — derived, not a source's claim; `r.evidence_types` names the relationship types it rests on; its `sources` and `source_refs` are those of the links it rests on, sorted, and its `misp_event_ids` the 200 newest of theirs by MISP event id, so they do not depend on the order in which those links were created | the evidence it rests on: `RUNS` the actor's strongest link to a malware; malware `PART_OF_CAMPAIGN` its strongest link to the actor; indicator `PART_OF_CAMPAIGN` its best path, `INDICATES` then `ATTRIBUTED_TO` or `USES_MALWARE`, each path as strong as its weaker link | `enrichment_jobs.build_campaign_nodes` (`RUNS`, `PART_OF_CAMPAIGN`), recomputed on every run |
| `source_report` | The report node's own record states the member: an OTX report record lists the indicator, names the CVE, malware family, adversary or ATT&CK technique, or its industries name the sector; a CISA ICS advisory record names the CVE or its products' deployment sector | 1.0 | MISP→Neo4j sync, link pass (every report link: `REPORTS_INDICATOR`, `REPORTS_CVE`, `REPORTS_MALWARE`, `REPORTS_ACTOR`, `REPORTS_TECHNIQUE`, `STATES_TARGETED_SECTOR`, `ADVISES_ON_CVE`, `STATES_DEPLOYMENT_SECTOR`); never on a link between two items |
| `otx_pulse_attribute` | A member beyond a capped OTX record's list: the indicator's MISP attribute cites the pulse (its `alienvault_otx` `SOURCED_FROM.source_refs`, which never shrinks: a pulse revised since may no longer hold it), the record does not list it | 0.9 | MISP→Neo4j sync, the capped join (`REPORTS_INDICATOR` from a capped report only) |
| `zone_classification` | EdgeGuard's own sector classification of the node (keywords in NVD descriptions and CPE vendors / products, KEV vendor and product, OTX pulse text, a feed's malware family; on `AFFECTS` also the sectors an OTX pulse's industries name for a CVE it lists) and a foreign MISP zone tag — an inference, so it never carries 1.0; `global` ("no sector") is never linked | 0.5 (one table, `src/sector_evidence.py`) | `TARGETS` (Indicator, ThreatActor, Malware → Sector), `AFFECTS` (CVE → Sector); the link names only the feeds that gave the sector |
| `otx_industries` | The OTX pulse classifies itself into industries (its `industries` field): the report's author states that the campaign it describes **targets** the sector. Only the sectors those industries map to (`config.OTX_INDUSTRY_ZONE_ALIASES`) are stated; the sectors keyword detection finds in the pulse text stay `zone_classification`. A targeting statement, never a deployment one; one link per node and sector, so where another record infers the sector the link carries this label and names both feeds, and the statement is on the `alienvault_otx` `SOURCED_FROM` edge (`stated_zones`). Every pulse of the collection run that lists the item counts, whichever listed it first; MISP keeps the attribute written first, so a pulse of a later run that lists the same item adds no statement | 0.6 (the same table; must stay above 0.5) | `TARGETS` (Indicator, ThreatActor, Malware → Sector) only, from `alienvault_otx`; `r.source_refs` `alienvault_otx:<pulse id>` of the pulses whose industries name that sector (`SOURCED_FROM.stated_refs`); a CVE the pulse names keeps `zone_classification` on `AFFECTS` |
| `advisory_sector` | CISA's ICS advisory names the sector in its "Critical infrastructure sectors" note: the affected product is **deployed** in it. A deployment statement, never a targeting claim; one link per CVE and sector, so where NVD or OTX also infers the sector the link carries this label and names both feeds, and who stated it is on the `cisa_ics` `SOURCED_FROM` edge (`stated_zones`) | 0.9 (the same table; must stay above 0.5) | `AFFECTS` (CVE → Sector) only, from `cisa_ics`; `r.source_refs` `cisa_ics:<advisory id>` of the advisories that name that sector only (a CVE named by an ICS advisory for Energy and a medical advisory for Healthcare cites the first on its energy link and the second on its healthcare link; `SOURCED_FROM.stated_refs`), exported to STIX with the cisa.gov page |
| `misp_attribute_tag` | A tag on the MISP attribute itself: an ATT&CK technique tag (`misp-galaxy:mitre-attack-pattern="… - T####"`, `mitre-attack:technique:`), a threat-actor tag (`threat-actor:`, `misp-galaxy:threat-actor="…"`) or a malware tag (`malware-type:`, `misp-galaxy:malware="…"`); an `exploits:` tag gives `EXPLOITS` with `cve_tag` | from the attribute's `confidence:` tag: 0.8 high, 0.5 medium, 0.3 low (0.5 without one) | MISP→Neo4j sync: attribute-embedded `EMPLOYS_TECHNIQUE`, `ATTRIBUTED_TO` and `INDICATES` (indicator → a malware family named in the attribute's tags); embedded `EXPLOITS` keeps `cve_tag` |
| `coreideas_curated` / `curated_other` | A claim of a curated package imported once into MISP (`scripts/import_curated_package.py`): `coreideas_curated` for the registered curated source `coreideas`, `curated_other` for a registered curated source without a label of its own (`misp_galaxy`). A link takes the label of its open assertion with the highest confidence, so ATT&CK's label stays on a link a claim states too. `r.sources` names the source of each claim, a registered curated source only (a claim of any other writes nothing); `r.tlp` carries the package's TLP level | 0.85 | The link compiler, from the claims the sync stores: `EMPLOYS_TECHNIQUE`, `IMPLEMENTS_TECHNIQUE`, `USES_MALWARE`, `USES_TOOL`, `EXPLOITS` (actor / malware → CVE); existing nodes only |

**Precedence:** an edge's label and confidence only ever move towards stronger evidence. On a link to a `Sector` the confidence is the value the label table gives the label (`src/sector_evidence.py`), and the link compiler takes the label of the open assertion with the highest confidence (of every assertion when none is open) and computes it again on each pass; a partner's own link is left alone. The MISP→Neo4j sync keeps the higher `confidence_score` and the label that came with it (a later `otx_pulse` 0.6 row never overwrites an `exact` 1.0 or `mitre_explicit` 0.95 edge); `build_relationships` re-asserts explicit labels on every run and writes report-scoped labels on creation only. On the edges a curated package can state (the technique edges of an actor or a malware, `USES_MALWARE`, `USES_TOOL`, and `EXPLOITS` from an actor or a malware) the open assertion with the highest confidence gives the label, so a claim (0.85) outranks `otx_pulse` (0.6) and not `mitre_explicit` (0.95). To leave the curated layer out of a dataset, filter on `r.sources`, not on `r.match_type` (`docs/KNOWLEDGE_GRAPH.md`, "Curated packages").

Every edge EdgeGuard builds from the sources also says who asserts it: `r.sources[]` (canonical
source ids such as `mitre_attck`, `alienvault_otx`, `threatfox`, `nvd`), `r.source_refs[]` (the sources' own
record ids, e.g. `alienvault_otx:<pulse id>`, `threatfox:<IOC id>`, `mitre_attck:G0016`) and
`r.misp_event_ids[]`, so a consumer can go from the edge to the MISP event and to the report that asserted it
(`docs/KNOWLEDGE_GRAPH.md`, "Relationship provenance"). Items without a report id are never paired. A report
link (`source_report`, `otx_pulse_attribute`) names its one record instead (`r.source_refs = [record_ref]`, SET on every
write), and is replaced when the record is revised. An OTX technique link (`otx_pulse` `EMPLOYS_TECHNIQUE` /
`IMPLEMENTS_TECHNIQUE`) names exactly the reports that state its pair; a record that is not open is in `r.restricted_refs`, never in the
open lists, so an amber link has empty `sources`, `source_refs` and `misp_event_ids` and carries `r.tlp`.

**A partner's own link** (one without `edgeguard_managed`) is left to the partner, whatever its type: no sync, build or
enrichment changes or marks it, and EdgeGuard keeps no link of its own on that pair (its own goes when a partner's
appears). The exception is `SOURCED_FROM`: EdgeGuard's own edge, which holds its records, stands beside the partner's, which is no
record to EdgeGuard, whatever its level: it neither opens a node nor keeps one open. A
partner's link goes only with a node EdgeGuard deletes, such as a campaign without evidence or one it builds anew. When EdgeGuard folds two of
its own nodes, two names of one actor or malware, into one, a partner's link moves to the kept node with every property
as written; Neo4j gives it a new internal id. A link between the two names then joins the kept node to itself. A node
another system created is never folded.

No edge EdgeGuard writes carries the label `misp_cooccurrence`.

### 3.2.x STIX 2.1 timestamp semantics

The full timestamp model is documented in [`docs/TIMESTAMPS.md`](TIMESTAMPS.md). For consumers, the upshot is:

| STIX field | Meaning in EdgeGuard bundles |
|---|---|
| `created` | When the SDO was created in EdgeGuard's graph (our import time, the node's `first_imported_at`), for every SDO type including `vulnerability`. NVD's publication date of a CVE is `x_edgeguard_published`. |
| `modified` | When EdgeGuard last refreshed its record. An indicator's: the latest of `created`, `last_recorded_at` (the latest MISP record of a report) and `aging_since` (when its aging state last changed), never earlier than `created` and unmoved by a re-sync of the same data. A `report`'s: the latest of `created`, the node's `last_updated` and `links_updated_at` (the last change of its links) |
| `published` (`report` only) | The record's own date; without one, its last modification, else `created`, with `x_edgeguard_published_estimated: true` |
| `valid_from` (Indicator only) | The source's first-observation claim if available; falls back to EdgeGuard's import time and sets `x_edgeguard_first_seen_inferred=true` so consumers can filter for source-truthful evidence |
| `x_edgeguard_first_seen_at_source` | Verbatim source claim (concept 1), the earliest of the sources'. Absent if no source provided one (an indicator only OTX reported: its latest report is `x_edgeguard_last_reported_at`). On a `campaign`, the campaign's `first_seen`: the earliest first seen of its indicators (per source the claim, else its latest report; EdgeGuard's first import of an indicator when that is earlier, or when no source dated it) |
| `x_edgeguard_last_seen_at_source` | Verbatim source claim (concept 2), the latest of the sources'. Absent if no source provided one. On a `campaign`, the campaign's `last_seen`: the latest last seen of its indicators (per source the source's own date first: the last-seen claim, else its latest report when the source dated it, else the first-seen claim, else the MISP record time; the last write of an indicator no source dated) |
| `x_edgeguard_first_imported_at` | EdgeGuard's import wall-clock (concept 3) |
| `x_edgeguard_last_updated` | EdgeGuard's last-touch wall-clock (concept 4); not on an indicator, whose `modified` does not follow it |
| `x_edgeguard_first_seen_inferred` | `true` iff `valid_from` came from the fallback chain. Use this to filter for source-truthful indicators only when building correlation pipelines |
| `x_edgeguard_description_source` | The source whose text the SDO's `description` is (`nvd`, `cisa_kev`, `mitre_attck`, …; extension definition 1.6.0). Absent when the SDO has no description |
| `x_edgeguard_last_reported_at`, `x_edgeguard_last_reported_source`, `x_edgeguard_last_reported_ref` | Indicators (extension definition 1.7.0): the latest report of any source — its time (`min(T, coalesce(L, T))`, the source's `last_seen` capped at the MISP timestamp), the source, and the MISP attribute uuid that holds it ([KNOWLEDGE_GRAPH.md](KNOWLEDGE_GRAPH.md#indicator-aging)) |
| `x_edgeguard_source_confidence`, `x_edgeguard_aging_basis`, `x_edgeguard_aging_tier`, `x_edgeguard_active`, `x_edgeguard_retired_by` | Indicators (extension definition 1.7.0): the highest confidence a source gave, what the age counts from (`source_date`, `misp_recorded`, `first_imported`), the tier reached (0 below 90 days, 1 from 90, 2 from 180, 3 from 365), whether it is active, and who retired it (`decay` from 730 days without a report, or a manual decommission) |

The `x_edgeguard_*` properties are top-level extension properties: each object that carries them declares the EdgeGuard `extension-definition` in its `extensions` map (`extension_type: "toplevel-property-extension"`), and the definition object — listing every property name — is included in every bundle. Strict parsers (`stix2.parse` with `allow_custom=False`) accept the bundle without configuration.

**Worked example.** A ThreatFox IP indicator that ThreatFox first reported on 2025-11-03 and last reported on 2026-10-01, first imported by EdgeGuard on 2026-04-21, appears as:

```jsonc
{
  "type": "indicator",
  "valid_from": "2025-11-03T00:00:00Z",          // source-truthful (the earliest first report of its sources)
  "created":    "2026-04-21T08:00:00.000Z",      // EdgeGuard import time
  "modified":   "2026-10-02T06:10:00.000Z",      // latest MISP record of a report or aging change, not the last database write
  "x_edgeguard_first_seen_at_source": "2025-11-03T00:00:00+00:00",
  "x_edgeguard_last_seen_at_source":  "2026-10-01T18:42:00+00:00",
  "x_edgeguard_first_imported_at":    "2026-04-21T08:00:00+00:00",
  "x_edgeguard_last_reported_at":     "2026-10-01T18:42:00+00:00",
  "x_edgeguard_last_reported_source": "threatfox",
  "x_edgeguard_aging_tier": 0,
  "x_edgeguard_active": true
  // x_edgeguard_first_seen_inferred ABSENT — we have a real source claim
}
```

A consumer reading this sees that the source first reported the indicator in 2025 and last reported it on 2026-10-01, and that EdgeGuard first imported it on 2026-04-21.

### 3.3 Sector/zone and TLP

- **`zone`** — `LIST[STRING]` on merged threat-intel nodes (`global`, `healthcare`, `energy`, `finance`, …), populated from classification + MISP→Neo4j resolution (attribute-level `zone:` tags prioritized over event name / legacy event tags). Enables sector-scoped queries. What a sector rests on is on the link to the `Sector` node (§3.2.2): `zone_classification` (EdgeGuard's inference), `otx_industries` (an OTX pulse's own industries, `TARGETS`) or `advisory_sector` (CISA's ICS advisory, `AFFECTS`).
- **TLP** — `MISPWriter` stamps one **`tlp:<level>`** tag on **every attribute** (`_tlp_tag`): the source's own level when it states one (OTX `pulse_tlp`; when several pulses of one collector run list the same entity, the most restrictive of their levels), otherwise `EDGEGUARD_DEFAULT_TLP` (`white` — every current source is an open feed). The MISP→Neo4j sync keeps it per record on the node's `SOURCED_FROM` edges. **`n.tlp`** is the level of the node's **open view**: the least restrictive level of its open records (white, clear or green), whose values alone the node's public fields hold; a node that only restricted records give has the most restrictive of their levels, empty lists and no stated values (`red` > `amber+strict` > `amber` > `green` > `white`/`clear`). So `WHERE n.tlp IN ['white','clear','green']` gives the nodes that may be passed on, with fields that may be passed on; links need their own filter ("Reading open data with Cypher", § 3.4). A report node (`ThreatReport`, `VulnerabilityAdvisory`) is the exception: its `tlp` is the record's current level, the most restrictive of the record's own, the event's and the report's `tlp:` tags, and a record that is not white, clear or green holds no title, summary or other stated text (the filter holds for it too). The report's `tlp` is its current gating level, not the most restrictive level a source ever gave; in STIX a report without a known level is marked TLP:AMBER (not the deployment default), and REST and GraphQL show a restricted report's ids, dates and counts only. After the actor alias merge and the Malware ATT&CK-id twin merge the canonical node's fields and `tlp` are computed from the records of all the nodes folded into it. A link built from records is written again from the records of all of them, and a report or campaign link the merges collapse takes the most restrictive `r.tlp` of the links it replaces. A campaign rests on the least restricted links of its actor only, so one with an open link is open; it and its `RUNS` / `PART_OF_CAMPAIGN` links take the most restrictive `tlp` of the links they rest on (`build_campaign_nodes`, recomputed on every run). These campaign links and a report's own links (the report's TLP) carry `r.tlp`; a link the link compiler writes from feed records carries the least level of its assertions (none when one is white or clear), so it is restricted only when every record that asserts it is. Its kinds are `ATTRIBUTED_TO` from a Malware, `INDICATES`, `IN_TACTIC`, `SUBTECHNIQUE_OF`, `IMPLEMENTS_TECHNIQUE` from a Tool or a Malware, `EMPLOYS_TECHNIQUE` from a ThreatActor, `USES_TECHNIQUE` from an Indicator, `USES_MALWARE`, `USES_TOOL`, `EXPLOITS` from a ThreatActor, a Malware or an Indicator, and the links to a Sector: `TARGETS` from an Indicator, a ThreatActor or a Malware and `AFFECTS` from a CVE or a Vulnerability; `REFERS_TO` between a Vulnerability and its CVE states no record and is always open. How a link keeps the levels of its records apart: `docs/KNOWLEDGE_GRAPH.md`, "Levels of a link". The REST actor summary, `/graph/explore`, `/search/indicator` and the alert enrichment read a link only when it is open (no `tlp`, or white, clear or green) and a campaign only when its own `tlp` is open, so a restricted claim or campaign is neither listed nor counted there; a report's own link stays in `/search/indicator`, shown through the report projection. `/zone/{zone}`, `POST /query` and the GraphQL `campaigns` list read campaign nodes and list and count a campaign only when its own `tlp` is open. GraphQL follows none of these links, and the STIX export marks each relationship with the most restrictive level of its endpoints and `r.tlp`. An attribute that reaches the sync without a `tlp:` tag (for example after an interrupted push) is given `EDGEGUARD_DEFAULT_TLP`, and the sync logs its UUID (`[TLP]` warning), since its source may have stated a stricter level. At event level, events carry only the `EdgeGuard` tag.

**Historical collection window:** the same for every sector. How far back a baseline reaches is set per source: NVD and OTX by `baseline_days` (default 730 days = 24 months; `BASELINE_DAYS` / `--days`) in the request, CISA ICS by `baseline_days` on the advisories it downloads, CISA KEV and the NVD records of KEV CVEs whatever their age, the other sources by what their API offers ([DATA_SOURCES.md](DATA_SOURCES.md)). No collector filters by sector or on `SECTOR_TIME_RANGES`. `SECTOR_TIME_RANGES` in `config.py` (24 months for every sector) only sets the start date of `run_misp_to_neo4j --sector` (the current time minus 24 months); that option does not filter events by sector.

### 3.4 Node Identity Marking (`edgeguard_managed`, `edgeguard_enriched`)

The marker also bounds EdgeGuard's destructive operations: `edgeguard fresh-baseline`, the `baseline_clean` DAG step and `scripts/clear_neo4j.py` delete only `edgeguard_managed` nodes by default (`clear_edgeguard_managed`); deleting every node requires the explicit `--wipe-all` flag / `wipe_scope: "all"` / `--full-wipe` (the script asks for a typed confirmation).

Every node EdgeGuard **creates** carries a constant property:

```
edgeguard_managed = true
```

**Shared-database contract:** the marker is stamped on the MERGE *create* path only. When EdgeGuard writes onto a node another system created first — a CRUSOE scanner's `CVE`, ResilMesh topology such as `Host` / `IP` — the node keeps its owner and receives `edgeguard_enriched` instead, so both sides can see which partner-owned nodes carry EdgeGuard properties: `true`, or `false` on one EdgeGuard does not serve ("A node you created" below). Consequences:

- `edgeguard clear neo4j --edgeguard-only` deletes nodes with `edgeguard_managed = true` and leaves the others in place. One EdgeGuard had records of has its creator's `source`, `tags`, `tag`, `zone` and `tlp` again and `edgeguard_enriched = false`, so no API serves it until a sync reads an open record of it; a description or score of a record can stay on it.
- The REST / GraphQL APIs, the STIX 2.1 exporter, the Wazuh lists and the alert enrichment expose nodes EdgeGuard created **or** enriched, `(n.edgeguard_managed = true OR n.edgeguard_enriched = true)`, whose `tlp` is white, clear or green (a node without `tlp` counts as `EDGEGUARD_DEFAULT_TLP`). A node only restricted records give is neither listed nor counted, and a request for it gets the answer an unknown value gets.
- EdgeGuard declares UNIQUE constraints on its own labels (`Indicator`, `Malware`, `ThreatActor`, `Technique`, `Tactic`, `Tool`, `Campaign`, `Sector`, `Source`, `Alert`, and `record_ref` on the report-record labels `ThreatReport` and `VulnerabilityAdvisory`, one node per OTX pulse or CISA ICS advisory record) and on the shared vulnerability labels: `CVE.cve_id` and `cve_id` on `CVSSv2` / `CVSSv30` / `CVSSv31` / `CVSSv40`. It also constrains `IP.address`, `Host.hostname` and `Subnet.range` (unique in CRUSOE's model too). It does **not** constrain `Device`, `NetworkService`, `SoftwareVersion`, `Application`, `Role`, `User` or `Vulnerability` — DDL on those labels belongs to ResilMesh. `Vulnerability` is the scanner's finding: a scanner reports the same CVE on several hosts or software versions, each as a finding of its own, so several findings share one `cve_id`, and ResilMesh sets and declares the key of its findings. EdgeGuard indexes `Vulnerability.cve_id` (a plain RANGE index, `vulnerability_cve`), by which the link compiler finds the findings of a CVE; an index or constraint of ResilMesh's own on that property alone serves as well, and EdgeGuard then creates no second one; a composite one that starts with `cve_id` does not serve a lookup by `cve_id`, so EdgeGuard creates `vulnerability_cve` beside it. The schema setup drops EdgeGuard's old key `vulnerability_key` only in a shape EdgeGuard declared under that name (UNIQUE on `cve_id`, or on `(cve_id, tag)`): a constraint ResilMesh names `vulnerability_key` in another shape stays, one in exactly that shape is dropped, since it allows one finding per CVE. The acceptance check `vulnerability_schema` fails while the old key is there, while no ONLINE RANGE index on `Vulnerability(cve_id)` alone exists, and on a `Vulnerability` node EdgeGuard created.
- CVSS de-duplication (run with constraint creation) only touches EdgeGuard-created nodes with a non-null `cve_id`.
- `Alert` nodes and `INVOLVES` edges written by EdgeGuard's alert processor carry the marker like everything else; `Alert.zone` is a list.

The marker is also on **every relationship EdgeGuard writes** (`SOURCED_FROM`, every `build_relationships.py` edge, the batched MISP edges, `HAS_CVSS_*`, `REFERS_TO`, `RUNS`, `PART_OF_CAMPAIGN`) and on the `Campaign` and `Source` nodes. `edgeguard clear neo4j --edgeguard-only` deletes the nodes with `edgeguard_managed = true` and every relationship attached to them, including a relationship a partner drew to such a node. Relationships EdgeGuard wrote between two nodes it did not create are kept, for example `REFERS_TO` between a partner's `Vulnerability` and `CVE`, or `HAS_CVSS_*` between a partner's `CVE` and CVSS node. List them with `MATCH (a)-[r]->(b) WHERE r.edgeguard_managed = true AND coalesce(a.edgeguard_managed, false) <> true AND coalesce(b.edgeguard_managed, false) <> true RETURN type(r), count(r)`. Use this mode on a database shared with ResilMesh, after checking that no partner relationship is attached to an EdgeGuard node: `MATCH (n)-[r]-() WHERE n.edgeguard_managed = true AND coalesce(r.edgeguard_managed, false) <> true RETURN type(r), count(DISTINCT r)`. Relationship *names* EdgeGuard shares with ResilMesh (`REFERS_TO`, `HAS_CVSS_*`; campaign membership is `PART_OF_CAMPAIGN`, so `PART_OF` is ResilMesh's alone) must never be selected by type alone on a shared database; scope by the marker and by EdgeGuard labels.

This follows the same principle as Kubernetes' `app.kubernetes.io/managed-by: helm` label — when multiple systems share the same database, each system marks what it owns. Without this, a consumer querying the shared Neo4j has no reliable way to distinguish EdgeGuard-written nodes from ResilMesh-written nodes of the same label (e.g., both may write `CVE` nodes).

**Why this is a best practice in multi-system shared databases:**
- Label-based filtering (`WHERE n:CVE`) is ambiguous if two systems can write the same label
- Property-based ownership marker is explicit and self-documenting
- Allows ResilMesh, PPCTI, and THF to query EdgeGuard data cleanly without hardcoding label lists

**Useful filter queries:**

```cypher
// All EdgeGuard-managed nodes by type
MATCH (n) WHERE n.edgeguard_managed = true
RETURN labels(n)[0] AS type, count(*) AS cnt ORDER BY cnt DESC;

// EdgeGuard nodes in the energy sector, updated in last 7 days
MATCH (n) WHERE n.edgeguard_managed = true
  AND 'energy' IN n.zone
  AND n.last_updated > datetime() - duration('P7D')
RETURN labels(n)[0] AS type, n.zone, count(*) AS cnt;

// Partner-created nodes EdgeGuard has written to (shared database)
MATCH (n) WHERE n.edgeguard_enriched IS NOT NULL
RETURN labels(n)[0] AS type, count(*) AS cnt ORDER BY cnt DESC
```

**Reading open data with Cypher.** Direct reads of the database pass no gate. To read only what may be passed on, filter
both nodes and the link. A link without `tlp` is open, and so is a `Campaign` without one; `Sector` and `Source` nodes
have none, so do not filter them. Where another system creates nodes of these labels too, add
`AND coalesce(i.edgeguard_enriched, true)` for each node: on one with `false`, a value of a restricted or a deleted record can be left. On one with `true` it can be left beside those of the open record ([TLP_LEVELS.md](TLP_LEVELS.md#limits)).

```cypher
MATCH (i:Indicator)-[r:INDICATES]->(m:Malware)
WHERE i.tlp IN ['white', 'clear', 'green'] AND m.tlp IN ['white', 'clear', 'green']
  AND coalesce(r.tlp, 'white') IN ['white', 'clear', 'green']
RETURN i.value, m.name, r.sources, r.source_refs
LIMIT 50
```

A `SOURCED_FROM` edge keeps the records of its source at every level (`source_refs`, `misp_event_ids`, `raw_data`, dates),
also on a node that is open by another source. Its `tlp` is the strictest level of those records and does not know the
level of a report they cite. The open records of a node are in the node's own lists, so take the sources and the event ids
from there:

```cypher
MATCH (i:Indicator)
WHERE i.tlp IN ['white', 'clear', 'green']
RETURN i.value, i.source, i.misp_event_ids
LIMIT 50
```

To pass on something only the edge holds, ask for both: the edge is open, and so is every report it cites:

```cypher
MATCH (i:Indicator)-[f:SOURCED_FROM]->(s:Source)
WHERE i.tlp IN ['white', 'clear', 'green'] AND f.tlp IN ['white', 'clear', 'green']
  AND all(ref IN coalesce(f.source_refs, []) WHERE NOT (ref STARTS WITH 'alienvault_otx:' OR ref STARTS WITH 'cisa_ics:')
    OR EXISTS { MATCH (p:ThreatReport|VulnerabilityAdvisory)
                WHERE p.record_ref = ref AND p.tlp IN ['white', 'clear', 'green'] })
RETURN i.value, s.source_id, f.source_refs
LIMIT 50
```

**A node you created.** When EdgeGuard has a record of it, its `source`, `tags`, `tag`, `zone` and
`tlp` hold your values with EdgeGuard's open ones beside them, and the stricter of the two levels. A node you gave no `tlp`
counts at `EDGEGUARD_DEFAULT_TLP` (`white`), so EdgeGuard's open records decide. (An alert that names such a node gives it the
default, an EPSS score leaves it without a level.) Change these values as you like: one that differs from what the node
shows counts as yours from then on. One that is the same is taken for EdgeGuard's: to restrict a node that is `amber` at
that moment, set `red`, or set the level when you create the node. When EdgeGuard's last record of the node is gone, the node is at
least amber until the sync has removed EdgeGuard's links; then your values stand alone again. Other values that a record gave stay on the node, a description or a score for example, also when the record was restricted or deleted since.
`edgeguard_enriched` says whether EdgeGuard may serve the node. It is `true` while one of EdgeGuard's records of it is open, or when only an alert or an EPSS score
named it; `false` when all its records are restricted or gone, and before a sync has judged the first one. An alert, an EPSS score or a level you set does not change `false`; the next sync that finds an open record does. `partner_values` is where EdgeGuard keeps your values and its own apart. EdgeGuard
never merges your node with another: when the graph holds a second name of the same actor or malware, both nodes stay.

Never pass on `record_tlps`, `link_facts`, `restricted_refs`, `restricted_event_ids`, `claim_tlps`, `partner_values`,
`merged_from_restricted`, `values_stale`, `values_left_out`, a campaign's `shared_malware` or a `Source` node's `settle_due_since` and `settle_refs_due`: they are EdgeGuard's own bookkeeping and can name what only
restricted records give.

The `source` and `tag` properties provide finer-grained **intelligence-source-level** provenance (which external feed provided the data), while `edgeguard_managed` provides **system-level** ownership (EdgeGuard wrote this).

**Identity and lifecycle notes:**

- `uuid` is deterministic from the natural key of a label EdgeGuard writes; the STIX `vulnerability` object of a CVE has the `CVE` node's uuid. EdgeGuard writes no `Vulnerability` and stamps no uuid on a finding. Look-ups by uuid stay label-scoped (`MATCH (n:CVE {uuid: $u})`, never `MATCH (n {uuid: $u})`), since another system's node may carry the same uuid.
- **Aging by kind of fact.** What ages depends on the kind of fact, not on who supplied it or who created the node. Every `Indicator` ages by one rule, whichever source reported it and whether EdgeGuard created it (`edgeguard_managed`) or wrote onto a partner's node (`edgeguard_enriched`; no aging statement reads either marker): from the latest report of any source (the source's own last-report date capped at the MISP record time), the confidence falls to ×0.85 / ×0.70 / ×0.55 of the source's from 90 / 180 / 365 days and the indicator is retired (`active = false`, `retired_by = 'decay'`) from 730 days; a newer report reactivates it, a manual decommission is never overridden. `CVE`, the CVSS nodes, `Vulnerability`, `Malware`, `ThreatActor`, `Technique`, `Tactic`, `Tool`, `Sector`, `Source` and `Alert` never age by time. **Nodes of the labels that do not age keep their own lifecycle:** on those labels EdgeGuard sets `active = true` only when it creates the node, and writes no `active`, `retired_*` or aging property when it matches one. A CASM `CVE` / `CVSSv*` node or an ISIM asset therefore never receives an EdgeGuard lifecycle property. A partner's `Indicator` node that EdgeGuard writes to (a sync record or an alert) is aged like every other indicator (`confidence_score`, `active`, `retired_*`, `aging_*`). EdgeGuard never writes ResilMesh's asset or scan-finding labels (`IP`, `Host`, `SoftwareVersion`, the scanner's `Vulnerability` …), which age on ResilMesh's own clock (rescans moving `start` / `end`, `rediscovered`, finding statuses). See [KNOWLEDGE_GRAPH.md](KNOWLEDGE_GRAPH.md#indicator-aging).
- Constraints: EdgeGuard declares UNIQUE keys for its own labels plus `CVE.cve_id`, `cve_id` on `CVSSv2` / `CVSSv30` / `CVSSv31` / `CVSSv40`, `IP.address`, `Host.hostname`, `Subnet.range` and `Alert.alert_id`, none on `Vulnerability` (ResilMesh's finding, of which several share one `cve_id`; EdgeGuard indexes `cve_id`); the full list is in [TECHNICAL_SPEC.md § Constraints](TECHNICAL_SPEC.md#constraints).

---

## 4. What EdgeGuard Does NOT Provide

These nodes and relationships exist in the ResilMesh data model but are **outside EdgeGuard's scope by design**. EdgeGuard has no collectors for this data and should not attempt to populate it.

### 4.1 Infrastructure Layer — ResilMesh's Responsibility

| Node | Why not EdgeGuard's job |
|------|------------------------|
| `Device` | Physical/logical device inventory — populated by ResilMesh network scanners (Nmap, Zeek) |
| `User` | Identity data — populated by ResilMesh from AD/LDAP or network observation |
| `Role` | Access control model — populated by ResilMesh |
| `Component` | Mission components — populated by ResilMesh asset management |
| `Mission` | Organizational mission model — populated by ResilMesh |
| `OrganizationUnit` | Org structure — populated by ResilMesh |
| `MissionDependency` | Dependency graph — populated by ResilMesh |
| `Application` | Application inventory — populated by ResilMesh |
| `Node` (graph topology) | Network topology node with centrality scores — populated by ResilMesh |
| `Subnet` | Network segmentation — populated by ResilMesh network discovery |

### 4.2 Incident Management Layer — ResilMesh's Responsibility

| Node | Why not EdgeGuard's job |
|------|------------------------|
| `SecurityEvent` | Runtime detection events from Wazuh/Suricata — ResilMesh's domain |
| `Incident` | Incident lifecycle management — ResilMesh's domain |
| `DetectionSystem` | Wazuh, Suricata, Zeek instances — ResilMesh's domain |
| `Response` | Incident response tracking — ResilMesh's domain |
| `Data in Transit / Use / Rest` | Data flow classification — ResilMesh's domain |

A `ThreatReport` (an OTX pulse) or `VulnerabilityAdvisory` (a CISA ICS advisory) is a published threat-intelligence report
that EdgeGuard holds as one record, not ResilMesh's `Incident`: it describes threats and vulnerabilities in general,
never an event observed in a monitored network, and it carries no lifecycle.

### 4.3 Relationships ResilMesh Owns

These relationship types should only be written by ResilMesh's own pipeline:

`IS_A`, `HAS_IDENTITY`, `PART_OF` (IP→Subnet, Subnet→OrgUnit), `FOR` (Mission→OrgUnit), `SUPPORTS` (Mission↔Component), `PROVIDED_BY` (Component→Host), `IS_CONNECTED_TO` (Node↔Node with `{start, end}`), `TO`/`FROM` (MissionDependency), `RAISES` (DetectionSystem→SecurityEvent), `RELATES_TO` (SecurityEvent→Incident).

### 4.4 SoftwareVersion bridge

The ResilMesh schema defines the chain:

```
(CVE)<-[:REFERS_TO]-(Vulnerability)-[:IN]->(SoftwareVersion)-[:ON]->(Host)
```

This chain answers *"Which of our hosts is vulnerable to this CVE?"*, the central query of attack surface management. EdgeGuard writes `CVE` (and `CVSSv*`) nodes only; `Vulnerability`, `SoftwareVersion`, `Host` and the `IN` / `ON` relationships are ResilMesh's scanner data, and EdgeGuard's link compiler writes `REFERS_TO` for every `Vulnerability` that carries a `cve_id`. For each CVE the NVD collector stores up to ten CPE match strings (`affected_products`) and their CPE parts (`cpe_type`) on the node, and up to ten version ranges in MISP only (`NVD_META.version_constraints`, not on the node); no job maps them to `SoftwareVersion` nodes. What the bridge needs is listed in [ROADMAP.md § ResilMesh integration](ROADMAP.md#resilmesh-integration).

With ResilMesh's chain in the shared graph, the attack surface query is:
```cypher
MATCH (cve:CVE {cve_id: 'CVE-2021-44228'})  // Log4Shell
     <-[:REFERS_TO]-(:Vulnerability)-[:IN]->(sv:SoftwareVersion)
     -[:ON]->(host:Host)
     <-[:PROVIDED_BY]-(comp:Component)
     <-[:SUPPORTS]-(mission:Mission)
RETURN host.hostname, comp.name, mission.name, mission.criticality
ORDER BY mission.criticality DESC
```
This answers: *"Log4Shell affects which of our hosts, and what missions depend on those hosts?"* It returns rows once ResilMesh has written the `Vulnerability`, `SoftwareVersion`, `Host`, `Component` and `Mission` nodes and their links.

---

## 5. Property Alignment — ResilMesh Schema vs EdgeGuard Output

### CVE Node

| Property | ResilMesh type | EdgeGuard output | Status |
|----------|---------------|------------------|--------|
| `cve_id` | STRING | ✅ `cve_id` | Aligned |
| `description` | STRING | ✅ `description` (NVD's text when NVD has a record of the CVE; otherwise the next source in the ranking: CISA KEV's text, then CISA ICS's; at most 1,000 characters, markup stripped and cut at a sentence or word end) | Aligned |
| `description_source` | — | ✅ `description_source`, the source of `description` (`nvd`, `cisa_kev`, `cisa_ics`, …) | EdgeGuard extension |
| `published` | STRING | ✅ `published` (ISO 8601), NVD's date when NVD has a record of the CVE | Aligned |
| `last_modified` | STRING | ✅ `last_modified` (ISO 8601), NVD's date when NVD has a record of the CVE | Aligned |
| `cwe` | LIST OF STRING | ✅ `cwe` (e.g. `["CWE-89"]`) | Aligned |
| `ref_tags` | LIST OF STRING | ✅ `ref_tags` (e.g. `["Vendor Advisory"]`) | Aligned |
| `cpe_type` | LIST OF STRING | ✅ `cpe_type` (e.g. `["a", "o"]`) | Aligned |
| `result_impacts` | LIST OF STRING | ✅ `result_impacts` (CIA values) | Aligned |
| `status` | — (on `Vulnerability`: LIST OF STRING) | ✅ `status` (`["active"]` / `["rejected"]`, NVD's record status) | EdgeGuard extension |
| `attack_vector` | — (on `CVSSv31`: `attack_vector`, on `CVSSv2`: `access_vector`) | ✅ `attack_vector` (`NETWORK` / `ADJACENT_NETWORK` / `LOCAL` / `PHYSICAL`, null without CVSS) | EdgeGuard extension |
| `description_truncated`, `description_length` | — | ✅ whether the source text of `description` was cut, and its length after markup stripping; set with `description` | EdgeGuard extension |
| `cwe_names` | — | ✅ `"CWE-89: <name>"` for each id of `cwe` the pinned MITRE CWE list names; none for `NVD-CWE-noinfo` | EdgeGuard extension |
| `cvss_scored_by` | — | ✅ `scored_by` of the CVSS sub-node that gives `cvss_score` | EdgeGuard extension |
| NVD and KEV source facts | — | ✅ `nvd_vuln_status`, `exploit_urls` / `patch_urls` / `advisory_urls`, `cna_vendors` / `cna_products`, `cisa_short_description`, `cisa_notes`, `cisa_cwes`, `cisa_forensic_triage`, `cisa_vendor_project` / `cisa_product`, with their `_truncated` flags ([KNOWLEDGE_GRAPH.md](KNOWLEDGE_GRAPH.md#cve-source-facts)) | EdgeGuard extension |

> **`published`, `last_modified`** are set by NVD's record and only filled, where the node has none, by a record from any other source (CISA KEV, CISA ICS, OTX, `merge_resilmesh_cve`); a write without them leaves them in place. Of the other records only CISA ICS gives dates (the advisory's release dates), from one attribute per CVE in MISP. **`description`** follows a fixed source ranking, NVD > CISA KEV > CISA ICS > any other source (inside "any other source" the higher registry reliability, then the source id; a source the registry does not know (`merge_resilmesh_cve`, named `resilmesh`; a source name an external STIX bundle gives), or `stix_import`, registered without a description rank, below every ranked one), and `description_source` names the source of the text: a record sets it when its source ranks at least as high as the stored text's source, so the same source's revised record replaces its own text and the result does not depend on the order in which the records are merged. Neither a MISP metadata block such as `OTX_META:{...}` nor an OTX pulse reference is ever a description, so a CVE that only OTX and the KEV name shows CISA's KEV text. `merge_resilmesh_cve` keeps `cwe`, `ref_tags`, `cpe_type` and `result_impacts` when a call does not carry them. Every source's own text stays in MISP, reached from the node's `SOURCED_FROM` edges ([RUNBOOK.md § Retrieving raw MISP data from a Neo4j node](RUNBOOK.md#retrieving-raw-misp-data-from-a-neo4j-node)).
>
> **`cwe`, `ref_tags`, `cpe_type` and `result_impacts`** (plus `reference_urls`, `affected_products`) are written on the `CVE` node by the sync (in batches, each CVE as `merge_cve` writes it) whenever NVD provides them, so a ResilMesh consumer reads them as `c.cwe` and so on, not only inside `SOURCED_FROM.raw_data`. NVD's record sets them and a record from any other source (only CISA ICS gives them: the advisory's URL, CISA's CWE) fills them only where the node has none. **`affected_products` holds NVD's CPE strings only** (at most 10, each starting `cpe:`): no other record writes it, so a CVE NVD does not describe has none, and a CISA ICS advisory's product names are on its `ADVISES_ON_CVE` link (`affected_product_names`). `/vulnerabilities`, `/search/indicator` and `/query` return whole `CVE` nodes and the STIX `vulnerability` carries the list as `x_edgeguard_affected_products`, so all of them hold CPE strings only. The exception is `merge_resilmesh_cve`: a call that carries `cwe`, `ref_tags`, `cpe_type` or `result_impacts` overwrites NVD's lists until NVD's next record. Among the feed records, a CVE NVD describes therefore shows NVD's lists whatever their order. NVD's `reference_urls` are ranked by tag (Exploit, Patch, Vendor Advisory, Mitigation, Third Party Advisory, other tagged, untagged, a `Broken Link` last), each URL once, at most 10, none over 500 characters, which is also the order of STIX `x_edgeguard_reference_urls`; `reference_urls_truncated` says whether NVD listed more (absent on an NVD copy written before this property existed that holds 10 URLs, where that is unknown until NVD's record is written again). A CISA ICS record's list, the URLs of the advisories that name the CVE, keeps the same bound. `cwe_names` names the ids of the node's `cwe`, whichever record (NVD, CISA ICS, `merge_resilmesh_cve`) set them.
>
> **CVSS sub-nodes.** NVD and CISA ICS write the same `CVSSv31` / `CVSSv30` node of a CVE. Once NVD has asserted it (`'nvd'` in `sources` of the CVE's `HAS_CVSS_*` edge to it), the node holds NVD's values and a CISA ICS record only fills a property it lacks; the CVE's `cvss_score`, `severity` and `attack_vector` follow. When NVD's record drops that version, a sub-node EdgeGuard created that only NVD asserted is deleted. On a sub-node another feed also asserted, NVD leaves `sources` (and its event's `misp_event_ids`) of both edges, and that feed's next record sets its values again. A partner-created sub-node is never deleted. On a CVE EdgeGuard created whose only source is NVD, NVD's record also replaces `cwe`, `ref_tags`, `cpe_type`, `result_impacts`, `reference_urls` and `affected_products`, and an empty list removes the property. NVD's record sets or removes the SSVC properties on any CVE. A node only CISA ICS asserted holds CISA's values without `impact_score` and `exploitability_score`, which a CSAF advisory does not give (null through GraphQL).
>
> **`attack_vector`** is the attack vector of the CVSS that gives the CVE's score (`cvss_score`, `cvss_version`: the first CVSS in the order v3.1 → v3.0 → v2 → v4.0), in NVD's words, and null without CVSS. `merge_cve` sets it from the CVSS sub-nodes after every merge (`CVSSv31` / `CVSSv30` `attack_vector`, `CVSSv2` `access_vector`, the `AV` metric of a `CVSSv40` `vector_string`), so the order in which records are merged does not decide it. Each NVD record carries every CVSS version NVD supplies, so a CVE can have a `CVSSv31` and a `CVSSv2` sub-node at once.

### CVSSv31 Node

| Property | ResilMesh type | EdgeGuard output | Status |
|----------|---------------|------------------|--------|
| `vector_string` | STRING | ✅ | Aligned |
| `attack_vector` | STRING | ✅ | Aligned |
| `attack_complexity` | STRING | ✅ | Aligned |
| `privileges_required` | STRING | ✅ | Aligned |
| `user_interaction` | STRING | ✅ | Aligned |
| `scope` | STRING | ✅ | Aligned |
| `confidentiality_impact` | STRING | ✅ | Aligned |
| `integrity_impact` | STRING | ✅ | Aligned |
| `availability_impact` | STRING | ✅ | Aligned |
| `base_score` | FLOAT | ✅ | Aligned |
| `base_severity` | STRING | ✅ | Aligned |
| `impact_score` | FLOAT | ✅ | Aligned |
| `exploitability_score` | FLOAT | ✅ | Aligned |
| `scored_by`, `score_type` | — | ✅ who scored the metric and NVD's `Primary` / `Secondary`, beside the payload | EdgeGuard extension |

### CVSSv2 Node

| Property | ResilMesh type | EdgeGuard output | Status |
|----------|---------------|------------------|--------|
| `vector_string` | STRING | ✅ | Aligned |
| `access_vector` | STRING | ✅ | Aligned |
| `access_complexity` | STRING | ✅ | Aligned |
| `authentication` | STRING | ✅ | Aligned |
| `confidentiality_impact` | STRING | ✅ | Aligned |
| `integrity_impact` | STRING | ✅ | Aligned |
| `availability_impact` | STRING | ✅ | Aligned |
| `base_score` | FLOAT | ✅ | Aligned |
| `base_severity` | STRING | ✅ | Aligned |
| `impact_score` | FLOAT | ✅ | Aligned |
| `exploitability_score` | FLOAT | ✅ | Aligned |
| `obtain_all_privilege` | BOOLEAN | ✅ | Aligned |
| `obtain_user_privilege` | BOOLEAN | ✅ | Aligned |
| `obtain_other_privilege` | BOOLEAN | ✅ | Aligned |
| `user_interaction_required` | BOOLEAN | ✅ | Aligned |
| `ac_insuf_info` | BOOLEAN | ✅ | Aligned |
| `scored_by`, `score_type` | — | ✅ as on `CVSSv31` | EdgeGuard extension |

### IP Node (ResilMesh vs EdgeGuard)

| Property | ResilMesh type | EdgeGuard output | Status |
|----------|---------------|------------------|--------|
| `address` | STRING | ✅ | Aligned |
| `version` | INTEGER | ✅ (4 or 6) | Aligned |
| `tag` | LIST OF STRING | ✅ | Aligned |
| `status` | STRING | ⚠️ Written only by the `merge_ip` helper, which no pipeline or alert path calls (§3.1) | Not written |

---

## 6. What ResilMesh Needs to Do for Full Integration

For the complete cross-layer graph traversal to work, ResilMesh must:

1. **Write topology nodes first** — `Host`, `IP`, `Subnet`, `Device`, `Node`, `Component`, `Mission` must exist in the shared Neo4j before EdgeGuard bridge relationships can be created.

2. **Use the keys of the topology nodes** that a link from EdgeGuard's nodes would match on (no such link is written yet, [ROADMAP.md § ResilMesh integration](ROADMAP.md#resilmesh-integration)):
   - `IP.address` for `INDICATOR_RESOLVES_TO`
   - `Host.hostname` for `(Malware)-[:TARGETS]->(Host)`

3. **Use the same Neo4j instance** — EdgeGuard and ResilMesh must point to the same database for the shared graph to work. Connection is configured via `NEO4J_URI` in `.env`.

4. **Shared labels are safe to write** — ResilMesh's scanner may create `CVE` nodes and its findings (`Vulnerability`), as its model does: EdgeGuard MERGEs a `CVE` on `cve_id`, enriches the existing node (`edgeguard_enriched`), writes no finding and never deletes a node it did not create. `Vulnerability`, `REFERS_TO`, `IN` and `ON` are ResilMesh's to write (key `REFERS_TO` on `cve_id`, EdgeGuard's property name; EdgeGuard declares no constraint on `Vulnerability`, so a scanner writes one finding per host or software version, several of one `cve_id`, §3.4). `Indicator`, `Malware`, `ThreatActor`, `Technique`, `Tactic`, `Tool`, `Campaign`, `Sector` and `Source` are EdgeGuard's vocabulary — a partner node under those labels is enriched, not claimed, but its properties are not guaranteed to follow EdgeGuard's conventions. A partner's `Campaign` is not even enriched: EdgeGuard leaves it as it is and does not serve it.

---

## 7. Downstream ResilMesh Services that Consume EdgeGuard Data

The ResilMesh platform exposes several services that directly consume or benefit from EdgeGuard's enriched graph. These are not integration requirements but are useful to understand as the deployment matures.

| Service | Port | How EdgeGuard feeds it |
|---------|------|------------------------|
| **PPCTI Frontend** (Privacy-Preserving CTI) | 3100 | EdgeGuard is the primary intelligence source. The PPCTI UI visualises threat intel from the shared Neo4j. |
| **IOB STIX** (Indicator of Behavior) | 3400 | Processes STIX-format IoB produced inside ResilMesh; it does not ingest bundles from outside producers. EdgeGuard's outward STIX surface is `GET /stix/export/{object_type}/{identifier}` ([RESILMESH_QUICKSTART_STIX.md](RESILMESH_QUICKSTART_STIX.md)), for consumers that pull STIX. |
| **THF** (Threat Hunting Framework) | 8030 / 8501 | Threat hunting assisted by a large language model. EdgeGuard's enriched graph — ThreatActors linked to Techniques, Indicators linked to CVEs — is the ideal context injection for THF queries. |
| **Shuffle** (SOAR) | 3443 | Playbook automation. High-confidence, critical-sector indicators from EdgeGuard can trigger automated response playbooks. |
| **Wazuh SIEM** | 4433 | Two directions: (1) **EdgeGuard exports CTI to Wazuh** — `GET /export/wazuh/cdb` serves sector-specific IOC/CVE intelligence as Wazuh CDB lists (`key:value` lines, active entries only, `list=indicators\|cves`, zone/type/confidence filters) for use in Wazuh rules via `<list lookup="match_key">`; url/ipv6 keys are skipped (CDB keys cannot contain `:`) — match those via the enrichment path instead. A list holds at most 50,000 entries. Indicators with the latest report come first (`coalesce(last_reported_at, first_imported_at)`); CVEs are ordered by their last write (`last_updated`), newest first. `X-EdgeGuard-Truncated: true` says the list was cut. (2) Wazuh detects events; EdgeGuard enriches them with CVE/IoC context via the NATS alert bridge (later phase). |

### Deployment note — Port Allocation & Intentional Separation

EdgeGuard runs on its **own dedicated edge server**, not on the ResilMesh host. The two systems share only the **Neo4j database** (via the Bolt port, 7687) and the **NATS message bus**. All other EdgeGuard services are network-isolated.

Despite running on separate hardware, we intentionally choose ports that do not collide with any known ResilMesh service port. This is a defensive practice: if future deployments co-locate EdgeGuard closer to the ResilMesh stack, or if a developer runs both on the same machine for testing, there are no silent bind conflicts.

| EdgeGuard Service | Our Port | Rationale |
|---|---|---|
| REST Query API | **8000** | Standard FastAPI default; no ResilMesh service uses it |
| GraphQL API | **4001** | Mirrors the ISIM GraphQL port — intentional alignment so ResilMesh can treat EdgeGuard as an additional ISIM-compatible data source. On EdgeGuard's own host; when co-located with iSIM, change `EDGEGUARD_GRAPHQL_PORT` |
| Airflow API server (UI) | **8082** | Default (8080) collides with ResilMesh **Temporal**; explicitly overridden via `AIRFLOW__API__PORT=8082` (with `AIRFLOW__API__BASE_URL=http://localhost:8082`). The legacy `AIRFLOW__WEBSERVER__WEB_SERVER_PORT`, which docker-compose also sets, has no effect on Airflow 3. |
| Airflow metadata DB (PostgreSQL) | *(internal only)* | Docker Compose service **`airflow_postgres`** — not published on the host; backs **`LocalExecutor`** scheduler/UI state. |
| Prometheus metrics | **8001** (loopback only) | No ResilMesh service on this port; bound to `127.0.0.1` by default so it is not reachable from other hosts |
| Neo4j Browser | **7474** | Shared database — same host/port as ResilMesh's Neo4j instance |
| Neo4j Bolt | **7687** | Shared database — same host/port as ResilMesh's Neo4j instance |

**Known ResilMesh ports we intentionally avoid:**

| ResilMesh Service | Port |
|---|---|
| Temporal (workflow orchestration) | 8080 |
| PPCTI Frontend | 3100 |
| IOB STIX | 3400 |
| iSIM GraphQL | 4001 *(we mirror, not collide — separate host)* |
| iSIM REST (Django) | 8000 *(separate host — no collision in practice)* |
| THF API / Streamlit | 8030 / 8501 |
| Shuffle SOAR | 3443 |
| Wazuh SIEM | 4433 |
| MISP | 10443 |

(See `.env.example` for all annotated variables and the `docker-compose.yml` for how each service port is configured.)

---

## 8. Authorization — Who Can Access EdgeGuard Data

Neo4j authenticates every client, and every client uses the same Neo4j user. This section describes the access paths and their protection; role separation and the ISIM schema extension are planned work ([ROADMAP.md § ResilMesh integration](ROADMAP.md#resilmesh-integration)).

### 8.1 Current State

Neo4j is protected by username/password authentication (`NEO4J_USER` / `NEO4J_PASSWORD` from `.env`). Docker Compose publishes the Bolt port (7687) on host loopback (127.0.0.1) only; a client on another host needs a network path that the deployment provides.

However, **there is currently no role separation**. Any service with the Neo4j credentials has full read *and* write access to the shared database. EdgeGuard, on its own edge server (§7), and ResilMesh use the same database user.

### 8.2 Preferred Access Method — iSIM GraphQL

> **ResilMesh recommendation:** use GraphQL (or REST, but REST is limited) instead of direct database access. Direct Bolt connections are not the intended integration path for external consumers.

ResilMesh exposes two query interfaces:
- **GraphQL** — iSIM, port 4001 — **preferred**
- **REST** — iSIM Django API, port 8000 — available but limited

**Why GraphQL is preferred for this use case:**

| Factor | GraphQL | REST |
|---|---|---|
| Data model fit | Native match — maps directly to graph nodes and edges | Impedance mismatch — flat resources don't represent traversals cleanly |
| Query flexibility | Consumer specifies exactly which fields to return | Fixed response shape per endpoint |
| Multi-hop traversals | Single query traverses CVE → CVSS → Vulnerability → SoftwareVersion → Host | Requires multiple sequential API calls |
| Schema documentation | Introspection built-in | Requires separate OpenAPI/Swagger spec |

**ISIM GraphQL is available at:** `http://<host>:4001/graphql`

**EdgeGuard GraphQL** (`src/graphql_api.py`, Strawberry + FastAPI) also listens on **4001** by default (`EDGEGUARD_GRAPHQL_PORT`). **Auth:** when `EDGEGUARD_API_KEY` is set in the environment, requests must include header **`X-Api-Key`**. **GraphiQL** is off unless `EDGEGUARD_GRAPHQL_PLAYGROUND=true`. **Rate limiting:** **120 requests/minute** per client address by default (`slowapi`), set with `EDGEGUARD_RATE_LIMIT_GRAPHQL` (for example `600/minute`); behind a reverse proxy every client shares the proxy's address and so one limit, so raise it before an integration. **Health:** `GET /health` — **HTTP 200** only when Neo4j is healthy (ping + APOC); **503** otherwise. (The REST API on port 8000 answers the same way: **200** while healthy, **503** while degraded, with `status` and `neo4j_connected` in the JSON body — see [TECHNICAL_SPEC.md § API Endpoints](TECHNICAL_SPEC.md#api-endpoints).)

**Shape of EdgeGuard's GraphQL:** field names are camelCase (Strawberry's default — `cveId`, `cvssV31`, `lastUpdated`), the schema is flat apart from a CVE's CVSS sub-objects (`cvssV40`, `cvssV31`, `cvssV30`, `cvssV2`, read through `HAS_CVSS_*`) and an advisory's CVE links (`cves`, `AdvisoryCveLink`, read through `ADVISES_ON_CVE`): node types have scalar and list fields and no other relationship-traversal fields yet, and no SDL file is committed; introspection is disabled in prod. The ISIM examples in this section are snake_case with traversal. "ISIM-compatible" today means the **data model** matches (labels, keys, property names) — not that the two GraphQL schemas are interchangeable. Aligning case and traversal needs ISIM's real SDL ([ROADMAP.md § ResilMesh integration](ROADMAP.md#resilmesh-integration)). `Indicator` carries MISP back-links: `mispEventUrls` (the whole source event) and `mispAttributeUrls` (`<base>/attributes/view/<uuid>`, the one MISP attribute behind the indicator; a client with a MISP key receives it as JSON); the base is `EDGEGUARD_MISP_PUBLIC_URL` when set, else `MISP_URL`. Every node type carries `tlp` (the node's TLP level, §3.3; null when it has none; a report's is its current gating level), and `vulnerabilities` lists the `CVE` nodes EdgeGuard created or enriched.

**SOC-analyst REST endpoints (port 8000):** `GET /actors/{name}/summary` resolves a threat actor by canonical name **or alias** (case-insensitive; `resolved_by` reports which) and returns an aggregated profile — attributed malware, the malware the actor uses (`malware_used`, `USES_MALWARE`; a campaign rests on either link, so a campaign of an actor with only `USES_MALWARE` links names its malware there), employed techniques, campaigns, with counts; a restricted link or campaign is neither listed nor counted (§3.3) — backing analyst "tell me about this actor" queries. Analyst-supplied IOC/CVE/technique inputs at the REST and GraphQL boundaries are refanged + canonicalized to graph form via `src/ioc_normalize.py` (write-side parity), so defanged paste (`1.2.3[.]4`, `hxxp://`), uppercase hashes, and en-dash CVE ids resolve to the stored nodes.

**Real example from ISIM README** — query an IP address and trace to its missions:
```graphql
query IPaddresses {
  ips {
    address
    subnets {
      range
      contacts { name }
    }
    domain_names { domain_name }
    nodes {
      host {
        components {
          missions { name }
        }
      }
    }
  }
}
```

**Vulnerability + CVE query via ISIM GraphQL** (EdgeGuard's `CVE` data is queryable here through the `Vulnerability` nodes ResilMesh writes):
```graphql
query VulnerableHosts {
  vulnerabilities {
    description
    status
    cve {
      cve_id
      description
      cvss_v31 { base_score base_severity attack_vector }
    }
    software_versions {
      version
      hosts { hostname }
    }
  }
}
```

> The ISIM GraphQL schema includes `CVE`, `Vulnerability`, `CVSSv31`, `CVSSv2`, `CVSSv30`, `CVSSv40`, `SoftwareVersion`, `Host`, `IP`, `Subnet` and all topology types. EdgeGuard's `CVE` nodes are written in full compliance with this schema and are queryable via ISIM GraphQL as-is. EdgeGuard writes no `Vulnerability` nodes (§3.1): the `vulnerabilities` query above returns the `Vulnerability` nodes ResilMesh writes (the scanner's findings) with the `CVE` each one refers to (EdgeGuard's node where EdgeGuard holds that CVE id).

### 8.3 ISIM GraphQL Schema Coverage for EdgeGuard Data

| EdgeGuard node type | In ISIM GraphQL schema | Queryable via iSIM? |
|---|---|---|
| `CVE` | ✅ Yes — `type CVE` with full CVSS relationships | ✅ Yes |
| `Vulnerability` | ✅ Yes — `type Vulnerability` with `→CVE`, `→SoftwareVersion` | ✅ Yes, the nodes ResilMesh writes; EdgeGuard writes none (§3.1) |
| `CVSSv31` / `CVSSv30` / `CVSSv2` / `CVSSv40` | ✅ Yes — full property coverage | ✅ Yes (when NVD/MISP→Neo4j supplies metrics) |
| `Indicator` | ❌ Not in ISIM schema | ❌ Not via ISIM GraphQL |
| `ThreatActor` | ❌ Not in ISIM schema | ❌ Not via ISIM GraphQL |
| `Malware` | ❌ Not in ISIM schema | ❌ Not via ISIM GraphQL |
| `Technique` / `Tactic` | ❌ Not in ISIM schema | ❌ Not via ISIM GraphQL |
| `Campaign` | ❌ Not in ISIM schema | ❌ Not via ISIM GraphQL |
| `ThreatReport` / `VulnerabilityAdvisory` | ❌ Not in ISIM schema | ❌ Not via ISIM GraphQL |

**Impact:** EdgeGuard's MITRE ATT&CK and threat actor data cannot currently be queried through ISIM GraphQL. Querying those types requires EdgeGuard's own GraphQL or REST API, direct Neo4j Bolt access, or an extension to the ISIM schema (§ 8.4, § 8.5).

**Report records in EdgeGuard's GraphQL.** `threatReports(filter: ThreatReportFilter)` and `vulnerabilityAdvisories(filter: VulnerabilityAdvisoryFilter)` list the `ThreatReport` (OTX pulse) and `VulnerabilityAdvisory` (CISA ICS advisory) nodes, newest `published` first (a report without a date last); `threatReport(recordRef:)` and `vulnerabilityAdvisory(recordRef:)` return one by its record reference (`alienvault_otx:<pulse id>`, `cisa_ics:<advisory id>`), its uuid or `report--<uuid>`, null when none matches. Each type has the report's API fields (§3.1, the REST view's allowlist), `textWithheld` and `mispReportUrl` (the report's MISP page when `EDGEGUARD_MISP_PUBLIC_URL` is set; `MISP_URL` never gives it). A `ThreatReport` adds `malware`, `actors`, `cves` and `techniques` (the names of the EdgeGuard nodes it links to, sorted, at most 50, CVEs 100) with `malwareTotal`, `actorsTotal`, `cvesTotal` and `techniquesTotal` (each node counted once); a `VulnerabilityAdvisory` adds `cves`: `AdvisoryCveLink` objects, one per CVE (`cveId` and what the advisory states about that CVE, from EdgeGuard's own `ADVISES_ON_CVE` link, null for a CVE only another writer's edge joins: `summary`, `summaryTruncated`, `remediationCategories`, `affectedProductNames`, `affectedProductCount`, `affectedProductsTruncated`), sorted by `cveId`, at most 100, with `cvesTotal`. A report's `tlp` is its current gating level. Below green (amber, amber+strict, red, or a missing or unknown level) its text fields and link lists are null and `textWithheld` is true; its ids, dates and totals stay. The filters: `zone`, `countryCode` (two letters), `publishedSince` / `publishedUntil` (ISO 8601; without a zone UTC), `malware`, `actor` (a name or alias), `cveId` and `linked` on threat reports; `deploymentZone`, `countryCode` with `includeWorldwide`, `vendor`, `cveId`, the two dates and `linked` on advisories. `malware`, `actor`, `cveId`, `zone`, `deploymentZone`, `countryCode` and `vendor` match only white, clear or green reports. `limit` runs from 1 to 100 (a larger value runs as 100), `offset` from 0 to 100,000. A value a filter refuses (a date that is no ISO 8601 date, `publishedSince` not before `publishedUntil`, a country code of other than two letters, a text over its length) is an error with a fixed message.

**Fields EdgeGuard's GraphQL does not have:** `versionConstraints` (on `CVE` and `Vulnerability`), `sandboxVerdicts` and `abuseCategories` (on `Indicator`). No writer fills them (the NVD version ranges stay in MISP). A query that selects one fails validation (`Cannot query field ...`) and returns no data; drop the field from the query.

**Deprecated fields, always null:** `ThreatActor.sophistication`, `primaryMotivation` and `resourceLevel`, `Technique.detection` and `Campaign.description`. No source gives them (ATT&CK publishes no detection text, and a campaign is inferred). A query that selects one still validates and gets null; the next schema release removes them. The REST actor summary's `sophistication` and `motivation` are null for the same reason.

**Node facts in EdgeGuard's GraphQL:** `CVE` serves the NVD facts (`nvdVulnStatus`, `referenceUrls`, `exploitUrls`, `patchUrls`, `advisoryUrls`, each with its `…Truncated` flag, `cnaVendors`, `cnaProducts`), `cweNames`, the CISA KEV facts (`cisaExploitAdd`, `cisaActionDue`, `cisaRequiredAction`, `cisaVulnerabilityName`, `knownRansomwareUse`, `cisaShortDescription` and `cisaShortDescriptionTruncated`, `cisaNotesTruncated`, `cisaForensicTriage`, `cisaVendorProject`, `cisaProduct`), `cvssScoredBy`, FIRST EPSS (`epssScore`, `epssPercentile`, `epssScoreDate`, `epssModelVersion`) and the SSVC decision points (`ssvcExploitation`, `ssvcAutomatable`, `ssvcTechnicalImpact`, `ssvcVersion`, `ssvcTimestamp`); the CVSS types `scoredBy` and `scoreType`. `CVE`, `Vulnerability`, `ThreatActor`, `Malware`, `Technique`, `Tactic` and `Tool` serve `descriptionTruncated` and `descriptionLength`. ATT&CK's facts: `platforms` (`Technique`, `Malware`, `Tool`), `attackDomains` (`ThreatActor`, `Malware`, `Tool`), `url` (the node's `attack_url`, its attack.mitre.org page, on all five ATT&CK types), `revokedIds` (`Technique`, `ThreatActor`, `Malware`, `Tool`) and the tool's `aliases`. A hash `Indicator` serves `fileMd5`, `fileSha1` and `fileSize`. A stored value of another type gives null.

### 8.4 ISIM Schema Extension — EdgeGuard Threat Intelligence Types

> **ResilMesh status:** ISIM currently covers assets and their vulnerabilities. Threat intelligence events, alerts, and ATT&CK data are not yet modelled in ISIM, but the data model is architected for this extension. ResilMesh is open to co-developing this layer.

The path to making EdgeGuard's full threat intelligence graph (ATT&CK techniques, indicators, threat actors, MISP events) queryable via ISIM GraphQL is to **extend the ISIM schema** — a co-development effort between EdgeGuard and ResilMesh.

**Proposed new types for the ISIM GraphQL schema:**

```graphql
type Indicator {
  value: String!
  indicator_type: String!
  zone: [String!]!
  confidence_score: Float
  tlp: String
  first_imported_at: String
  last_updated: String
  edgeguard_managed: Boolean
  cves: [CVE!]! @relationship(type: "EXPLOITS", direction: OUT)
  # CVEs named in the same OTX report as the indicator (INDICATES to a CVE node, match_type otx_pulse)
  same_report_cves: [CVE!]! @relationship(type: "INDICATES", direction: OUT)
  malware: [Malware!]! @relationship(type: "INDICATES", direction: OUT)
}

type ThreatActor {
  name: String!
  aliases: [String]
  zone: [String!]!
  edgeguard_managed: Boolean
  techniques: [Technique!]! @relationship(type: "EMPLOYS_TECHNIQUE", direction: OUT)
  malware: [Malware!]! @relationship(type: "ATTRIBUTED_TO", direction: IN)
}

type Technique {
  mitre_id: String!
  name: String!
  tactic_phases: [String]
  edgeguard_managed: Boolean
  tactic: [Tactic!]! @relationship(type: "IN_TACTIC", direction: OUT)
}
```

The report records need no proposal of their own: EdgeGuard's GraphQL already serves them as `ThreatReport` and `VulnerabilityAdvisory` (§ 8.3), with the TLP rule above, and an ISIM extension can take those types over as they are.

ISIM's schema is `isim_graphql/src/schema.graphql` in [resilmesh2/ISIM](https://github.com/resilmesh2/ISIM). The extension is planned work agreed with ResilMesh ([ROADMAP.md § ResilMesh integration](ROADMAP.md#resilmesh-integration)).

### 8.5 Access paths

| Path | Data | Protection |
|---|---|---|
| ISIM GraphQL | CVE and Vulnerability | No direct database access |
| EdgeGuard GraphQL and REST | Every EdgeGuard type | API key, rate limits |
| Direct Neo4j Bolt | The whole graph | One shared user, read and write |

- **ISIM GraphQL** is ResilMesh's interface and the preferred one for CVE and `Vulnerability` data, whose schema EdgeGuard follows (§ 8.2, § 8.3).
- **EdgeGuard's GraphQL (4001) and REST (8000) APIs** serve the threat-intelligence types in EdgeGuard's own schema, with the `X-API-Key` header; Docker Compose publishes them on host loopback, so access from another host goes through a TLS reverse proxy the deployment provides.
- **Direct Bolt** gives full read and write access with the shared `NEO4J_USER`; the Community edition that `docker-compose.yml` runs has no role-based access control. A Bolt reader, the Ratio1 playground included, sees report nodes as stored: what keeps a restricted report's text out of every path is that the sync never stores it (the acceptance checks of stored report content prove it on every baseline); the projection the REST and GraphQL APIs apply to report nodes is a second line of defence.

### 8.6 Planned work

The ISIM schema extension, Neo4j role separation, the NATS response to an enriched alert and the links to the topology layer are listed in [ROADMAP.md § ResilMesh integration](ROADMAP.md#resilmesh-integration).

---

## 9. CVSS sub-nodes (v4.0 / v3.1 / v3.0 / v2)

EdgeGuard creates `CVSSv40`, `CVSSv31`, `CVSSv30` and `CVSSv2` nodes from NVD metrics when present (`nvd_collector.py`), and `CVSSv31` / `CVSSv30` nodes from CISA ICS advisories (`cisa_ics_collector.py`; where both assert a node, NVD's values hold, §5). It persists them in MISP via `NVD_META` (`misp_writer.py`), and the sync merges them in Neo4j as `Neo4jClient.merge_cve()` → `_merge_cvss_node()` writes them, in batches (`merge_cves_batch`). CVSS v4.0 appears only for a subset of CVEs in NVD. **Node score:** after every merge, `merge_cve` sets the `CVE` node's `cvss_score`, `severity`, `cvss_version` and `attack_vector` from its first CVSS sub-node in the order v3.1 → v3.0 → v2 → v4.0 (`src/cvss_selection.py`), so the result does not depend on which source's record was merged last; a CVE without any CVSS sub-node has a null score and severity `UNKNOWN`. No score is derived from a `cvss:` tag, a 0.0 placeholder, CISA KEV ransomware use or a collector default. Both `HAS_CVSS_*` edges name the source that delivered the score (`r.sources`) and the MISP event (`r.misp_event_ids`).

---

## 10. Example: End-to-End Query Across Both Layers

### 10.1 Via ISIM GraphQL — once ResilMesh has written `Vulnerability` / `SoftwareVersion` (CVE + topology layer)

EdgeGuard supplies the `CVE` + `CVSSv*` half of this query; the `Vulnerability → SoftwareVersion → Host` half is ResilMesh's scanner data (EdgeGuard writes no `Vulnerability` node, so the query returns rows only once ResilMesh's scanner data is in the graph):

```graphql
# Which hosts are running software affected by a high-severity CVE?
query HighSeverityVulnerableHosts {
  vulnerabilities {
    description
    status
    cve {
      cve_id
      cvss_v31 {
        base_score
        base_severity
        attack_vector
      }
    }
    software_versions {
      version
      hosts {
        hostname
        components {
          missions {
            name
            criticality
          }
        }
      }
    }
  }
}
```

This query is supported by the shared model — it traverses `Vulnerability → CVE → CVSSv31` (EdgeGuard data) and `Vulnerability → SoftwareVersion → Host → Component → Mission` (ResilMesh topology data). The SoftwareVersion bridge (section 4.4) must be implemented first for the full chain.

### 10.2 Via Direct Neo4j Bolt — full threat intelligence (pending ISIM schema extension)

Once the ISIM GraphQL schema is extended (or via direct Bolt access), this query links a detected IP through EdgeGuard's full threat intelligence graph:

```cypher
// Starting from a ResilMesh IP under scrutiny → trace to CVE → malware → ATT&CK techniques
MATCH (ip:IP {address: '203.0.113.42'})
OPTIONAL MATCH (ind:Indicator)-[:INDICATOR_RESOLVES_TO]->(ip)   // planned EdgeGuard bridge
OPTIONAL MATCH (ind)-[:EXPLOITS]->(cve:CVE)
OPTIONAL MATCH (ind)-[rc:INDICATES]->(rcve:CVE) WHERE rc.match_type = 'otx_pulse'
OPTIONAL MATCH (ind)-[:INDICATES]->(m:Malware)-[:ATTRIBUTED_TO]->(ta:ThreatActor)
OPTIONAL MATCH (ta)-[:EMPLOYS_TECHNIQUE]->(tech:Technique)-[:IN_TACTIC]->(tactic:Tactic)
OPTIONAL MATCH (ip)<-[:HAS_ASSIGNED]-(n:Node)-[:IS_A]->(h:Host)
RETURN
  ip.address                      AS ip,
  ind.value                       AS indicator,
  cve.cve_id                      AS exploited_cve,
  cve.cvss_score                  AS cvss_score,
  cve.severity                    AS severity,
  collect(DISTINCT rcve.cve_id)   AS cves_named_in_the_same_otx_report,
  m.name                          AS malware,
  ta.name                         AS threat_actor,
  collect(DISTINCT tech.mitre_id) AS techniques,
  h.hostname                      AS targeted_host
```

The EdgeGuard hops follow the relationships the pipeline writes: an indicator `INDICATES` a `CVE` named in the same OTX
report (`match_type` `otx_pulse`; returned in `cves_named_in_the_same_otx_report`, never as exploited) and `INDICATES` a
malware, and the malware is `ATTRIBUTED_TO` an actor. `EXPLOITS` from an indicator comes only from the indicator's own CVE
tag (and reaches the `Vulnerability` of that id, where one exists), which no collector writes, so `exploited_cve` and its
score are null on a graph the collectors built. The score and severity are the `CVE` node's own (§9: from its first CVSS,
null / `UNKNOWN` without one).

> The planned bridge is named `INDICATOR_RESOLVES_TO`, not `RESOLVES_TO`, to avoid a semantic collision with ISIM's `(IP)-[:RESOLVES_TO]->(DomainName)` relationship.

### 10.3 Via Direct Neo4j Bolt — from a host's vulnerable software to the indicators of the CVE's reports

ResilMesh writes `Host ← ON ← SoftwareVersion ← IN ← Vulnerability → REFERS_TO → CVE`; EdgeGuard links the `CVE` to the
indicators an OTX report names with it (`INDICATES`, `otx_pulse`). The query returns, per host and CVE, the active
indicators to look for in the host's traffic and the reports that name them (it returns rows once ResilMesh has written
`Vulnerability` and `SoftwareVersion` nodes):

```cypher
MATCH (h:Host)<-[:ON]-(:SoftwareVersion)<-[:IN]-(:Vulnerability)-[:REFERS_TO]->(c:CVE)
MATCH (c)<-[r:INDICATES]-(ind:Indicator)
WHERE r.match_type = 'otx_pulse' AND ind.active = true
RETURN h.hostname AS host, c.cve_id AS cve,
       collect(DISTINCT ind.value)[..20] AS indicators,
       apoc.coll.toSet(apoc.coll.flatten(collect(r.source_refs))) AS reports
```

`INDICATES` here means only that one report names the indicator and the CVE; an indicator's own claim to exploit the CVE is
`EXPLOITS` (`cve_tag`), which no collector writes today.

### 10.4 Energy: the advisories deployed in the energy sector and the energy reports on the same CVE

The CISA ICS advisories that say a vulnerable product is deployed in the energy sector, with what each says of the CVE,
and the OTX reports that target the energy sector and name the same CVE:

```cypher
MATCH (adv:VulnerabilityAdvisory)-[a:ADVISES_ON_CVE]->(c:CVE)
WHERE 'energy' IN coalesce(adv.deployment_zones, []) AND adv.tlp IN ['white', 'clear', 'green']
OPTIONAL MATCH (rep:ThreatReport)-[:REPORTS_CVE]->(c)
WHERE 'energy' IN coalesce(rep.zone, []) AND rep.tlp IN ['white', 'clear', 'green']
RETURN c.cve_id AS cve, adv.record_ref AS advisory, a.remediation_categories AS remediation,
       a.affected_product_names AS products, collect(DISTINCT rep.record_ref)[..10] AS energy_reports
ORDER BY cve LIMIT 50
```

The same answer through the APIs: `GET /reports?deployment_zone=energy` and `GET /vulnerabilities/{cve_id}/advisories`
(REST), `vulnerabilityAdvisories(filter: {deploymentZone: "energy"})` (EdgeGuard GraphQL), and
`/stix/export/report/cisa_ics:ICSA-26-281-02` for one energy advisory as STIX.

---

## 11. Related Documents

| Document | Content |
|----------|---------|
| [`docs/RESILMESH_INTEGRATION_GUIDE.md`](RESILMESH_INTEGRATION_GUIDE.md) | Full alert enrichment flow, NATS integration, performance SLAs, deployment |
| [`docs/KNOWLEDGE_GRAPH.md`](KNOWLEDGE_GRAPH.md) | Complete EdgeGuard Neo4j schema — all nodes, properties, constraints, indexes |
| [`ARCHITECTURE.md`](ARCHITECTURE.md) | EdgeGuard pipeline overview and data flow |
| [`COLLECTORS.md`](COLLECTORS.md) | Per-collector documentation with MISP output format |
| [`docs/DATA_SOURCES.md`](DATA_SOURCES.md) | All threat intelligence sources and what they provide |
| [`docs/DATA_SOURCES_RATE_LIMITS.md`](DATA_SOURCES_RATE_LIMITS.md) | API rate limits and quotas |
| [`docs/BASELINE_LAUNCH_CHECKLIST.md`](BASELINE_LAUNCH_CHECKLIST.md) | The six-item pre-launch operator pass that must be walked through before triggering a 730d baseline (preflight, smoke, Alertmanager wiring, MISP scale, RAM/disk, fresh-baseline deploy and re-feed) |
| [`docs/RUNBOOK.md`](RUNBOOK.md) § 8 | Operator triage tree for `_MispFallbackHardError` (the fallback's 4 hard-failure modes: errors-payload, unexpected-shape, non-200 and cap-hit; and a failed or incomplete primary event listing) |

---

_Last updated: 2026-12-27_

## History

- 2026-12-27 — "A node you created": what a node without a `tlp` gets, what `edgeguard_enriched = false` means, and a level you set that the node already shows. `clear neo4j --edgeguard-only` gives such a node back to its creator, your own `SOURCED_FROM` link is no record to EdgeGuard, and a campaign takes no names from an actor with `edgeguard_enriched = false`. Section 1 names the links between the two layers.
- 2026-12-26 — `values_stale`, `values_left_out` and the `Source` node's `settle_due_since` and `settle_refs_due` join the properties never to pass on.
- 2026-12-24 — No generic `USES`: the link compiler writes the technique links; the sync's own writer is gone.
- 2026-12-24 — `n.tlp` is the level of a node's open view, whose fields hold open records only; restricted-only nodes are served by no API or export. New: "Reading open data with Cypher" (§ 3.4), filters for nodes, links and `SOURCED_FROM` edges, and what EdgeGuard does with the values of a node a partner created.
- 2026-12-24 — Merges of two names of one actor or malware: a partner's link moves to the kept node as written (it was joined with EdgeGuard's link of the pair), and a node another system created is neither merged into nor merged away. A partner's `SOURCED_FROM` stays beside EdgeGuard's (the sync took it over).
- 2026-12-24 — STIX (§3.2): an SRO built from several graph links takes the open ones when there are any (it took the most restrictive marking), or a partner's link alone.
- 2026-12-24 — `Campaign`, `RUNS`, `PART_OF_CAMPAIGN`: a campaign with an open link is open and built from its open links only; before, one restricted link made it restricted.
- 2026-12-24 — `Campaign`, `RUNS`, `PART_OF_CAMPAIGN`: counts, dates, zones and members come from records within the campaign's level, the level also reads the linked nodes, and a partner's campaigns and campaign links are never changed or doubled.
- 2026-12-23 — `REFERS_TO` (§3.2): written by the link compiler, `sources = ["edgeguard"]`; a link the scanner wrote stays the scanner's.
- 2026-12-23 — `TARGETS` and `AFFECTS` (§3.2): written by the link compiler from the source records, at the end of the sync and in build step 2d, with a level (`tlp`, `restricted_refs`). The types, labels and confidences are unchanged; a sector only a node's `zone[]` holds gives no link.
- 2026-12-23 — `EXPLOITS` from an `Indicator` (§3.2): written by the link compiler from the indicator's own CVE tag, at the end of the sync and in build step 2d, with a level (`tlp`, `restricted_refs`). The type and the label are the same; the confidence is the attribute's, at least 0.7 (it was 1.0 when `build_relationships` wrote the link).
- 2026-12-23 — `USES_MALWARE`, `USES_TOOL` and `EXPLOITS` from a `ThreatActor` or a `Malware` (§3.2): written by the link compiler at the end of the sync and in build step 2d, with a level (`tlp`, `restricted_refs`). The types, labels and confidences are the same; a claim of an unregistered source writes nothing (it was recorded as `curated_other`).
- 2026-12-23 — `INDICATES` from an `Indicator` to a `Malware` (§3.2): `source_refs` names only the pulses that name the malware (it named every pulse of the indicator's record), and the link stays while the indicator's own OTX record cites the pulse, also when the pulse no longer lists the indicator.
- 2026-12-23 — `USES_TECHNIQUE` (§3.2.1): written by the link compiler from the OTX report links, at the end of the sync and in build step 2d. The type, label and confidence are the same; `source_refs`, `misp_event_ids` and `cited_ids` are those of the reports that state the technique (the events were the indicator's), and the link has a level (`tlp`, `restricted_refs`).
- 2026-12-23 — Technique links of actors and malware: written by the link compiler at the end of the sync and in build step 2d (the link types and labels are the same; the label is now that of the open assertion with the highest confidence, so a curated claim outranks an OTX report).
- 2026-12-23 — `IN_TACTIC`, `SUBTECHNIQUE_OF` and `IMPLEMENTS_TECHNIQUE` from a `Tool` (§3.2): written by the link compiler from ATT&CK's records, with a level (`tlp`, `restricted_refs`) like the other compiled links; the labels and confidences are unchanged.
- 2026-12-22 — `INDICATES` from an `Indicator` to a `CVE` (§3.2): the link stays while the indicator's own OTX record cites the pulse, also when the pulse no longer lists the indicator; the row names the link compiler as the writer and no per-pulse cap (it still described the sync's report-scoped build).
- 2026-12-20 — Link compiler (S2c follow-up): `CVE.affected_products` no longer points at a kept-graph clean-up (a kept graph is not supported: wipe and fresh baseline).
- 2026-12-19 — `SOURCED_FROM` (§3.2): `record_tlps[]` and `link_facts[]` are internal and never exported; an item edge's events and refs follow its record entries; the curated claim edge's shape; the uncalled single-item `INDICATES` writer to `Vulnerability` is gone. §3.1 `Indicator`: no `pulse_id` property (no writer sets it; the pulses that listed an indicator are in its `alienvault_otx` `SOURCED_FROM.source_refs` and on the `ThreatReport`'s `REPORTS_INDICATOR`). Dated facts left the main text: before 2026-11-28, 2,637 CVEs that only CISA ICS described held product names in `affected_products`; `reference_urls_truncated` exists since 2026-11-07; in a graph kept across 2026-11-28, an edge written before keeps its earlier `raw_data` copy until a rebuild.
- 2026-11-30 — Node lists (§3.1, a contract change): a `ThreatActor`'s or `Malware`'s `pulse_ids[]` now name every open OTX pulse whose report names the node (before: the pulses of the attribute MISP stored first, any level), and `reported_techniques[]` the technique ids those reports state, without tactic ids (a revoked id with no technique node shows as its successor's id).
- 2026-11-30 — OTX technique links (`otx_pulse` `EMPLOYS_TECHNIQUE` / `IMPLEMENTS_TECHNIQUE`, §3.2 and §3.2.2): derived from the report links of one OTX report (not from `reported_techniques`); their OTX refs are exactly the stating reports, and a link only restricted reports state is amber with empty open lists; a partner's technique link on such a pair is left to the partner.
- 2026-11-29 — TLP: a link the sync writes from feed records or curated claims carries `r.tlp`, the least level of its assertions (none when one is white or clear; a restricted curated claim raised the link's level); the links the relationship build derives set none of their own yet. A relationship the merges collapse from links built from records takes the least restrictive `r.tlp` of the group (it took the most restrictive).
- 2026-11-29 — §3.3 and the REST endpoints: the actor summary, `/graph/explore`, `/search/indicator` and the alert enrichment read open links and open campaigns only; a restricted claim or campaign is neither listed nor counted. `/zone/{zone}`, `POST /query` and the GraphQL `campaigns` list leave out a restricted campaign. A report's own links carry `r.tlp` too.
- 2026-11-28 — §3.4: only an index on `Vulnerability(cve_id)` alone serves the `REFERS_TO` job and passes `vulnerability_schema`, a composite one does not; STIX coverage: a finding and its CVE share one `vulnerability`.
- 2026-11-28 — §3.1 `Vulnerability`: EdgeGuard writes no finding; the writers keyed on `cve_id` and the single-pair `IN` / `REFERS_TO` helpers are gone; §3.4: a finding carries no EdgeGuard uuid.
- 2026-11-28 — Vulnerability key (§3.4, §6): EdgeGuard declares no constraint on `Vulnerability`, the scanner's finding, of which several share one `cve_id`; it indexes `cve_id`, drops its old key `vulnerability_key` only in a shape it declared, and the acceptance check `vulnerability_schema` judges the label; §3.2 `REFERS_TO`: one pair per finding.
- 2026-11-28 — §4.2: the ThreatReport paragraph sits below the table again, which is whole; §10.4 retitled to what its query answers; §8.3 GraphQL counts and lists each linked node once with EdgeGuard's own pair facts, and the stated-value filters match open reports only.
- 2026-11-28 — STIX reports: §3.2 the report links are a `report`'s `object_refs`, never SROs; §3.2.x a report's `modified` and `published`; §3.3 a report's `tlp` is its current gating level, marked TLP:AMBER in STIX without a level; §4.2 a report is not an `Incident`; §8.5 Bolt readers see stored content, so the stored-content checks are the gate and the API projection is defence in depth; §10.4 an energy example.
- 2026-11-28 — §8.3: EdgeGuard's GraphQL lists and looks up the report records (`threatReports`, `vulnerabilityAdvisories`, `threatReport`, `vulnerabilityAdvisory`; the types `ThreatReport`, `VulnerabilityAdvisory` and `AdvisoryCveLink`), with no text or link lists below green; serves the NVD, ATT&CK and list-source node facts, KEV, EPSS and SSVC; and deprecates `sophistication`, `primaryMotivation`, `resourceLevel`, `detection` and `Campaign.description` (always null). §8.4: the report types need no proposal of their own.
- 2026-11-28 — §8.3: EdgeGuard's GraphQL no longer has `versionConstraints`, `sandboxVerdicts` or `abuseCategories` (a query selecting one fails validation).
- 2026-11-28 — §8.2: the GraphQL MISP links take `EDGEGUARD_MISP_PUBLIC_URL` as their base when it is set.
- 2026-11-28 — `CVE` row: the NVD and KEV source facts, `cwe_names`, `cvss_scored_by` and the description flags are node properties; the version ranges stay in MISP; wording: CISA's SSVC decision points.
- 2026-11-28 — What partners see change: KEV CVEs carry `cisa_notes` and `cisa_cwes` (GraphQL `cisaNotes` / `cisaCwes`, REST `/vulnerabilities`, STIX `x_edgeguard_cisa_cwes`), which were null; `reference_urls` are de-duplicated and ranked by tag (also STIX `x_edgeguard_reference_urls`), and a CISA ICS record's list holds at most 10 advisory URLs; STIX `tool` objects carry the tools' ATT&CK aliases; the ATT&CK labels carry `platforms`, `attack_domains`, `attack_url` and `revoked_ids`, the CVSS sub-nodes `scored_by` and `score_type`, and every ranked description its two flags, in every whole-node answer; a CVE's `SOURCED_FROM.raw_data` no longer holds NVD's version ranges or the facts on the node.
- 2026-11-28 — `Indicator` and `SOURCED_FROM`: the list sources' own facts are properties of their `SOURCED_FROM` edge (the time-variant ones dated by `values_as_of`), the file facts of a hash are Indicator properties, `url_status` follows the URLhaus edge, ThreatFox's `source_refs` name every record of a merged value, and `raw_data.pulse_name` is OTX's only.
- 2026-11-28 — §3.1: the report nodes `ThreatReport` (OTX pulse) and `VulnerabilityAdvisory` (CISA ICS advisory), which the sync writes from the report records in MISP, with their properties and the TLP keep-list; §3.2 `SOURCED_FROM`: a report node's edge names its record alone, without `raw_data`, `zones`, `stated_zones` or `stated_refs`.
- 2026-11-28 — §3.2 `REPORTS_INDICATOR` and §3.2.2 `otx_pulse_attribute`: `SOURCED_FROM.source_refs` is the history of the pulses that listed an indicator, not current membership, so a revised capped pulse can keep beyond-list links to indicators it no longer holds.
- 2026-11-28 — §3.2: the report links `REPORTS_INDICATOR`, `REPORTS_CVE`, `REPORTS_MALWARE`, `REPORTS_ACTOR`, `REPORTS_TECHNIQUE` and `STATES_TARGETED_SECTOR` (MATCH-only, replaced on revision, provenance of the one record); §3.2.2: the labels `source_report` (1.0) and `otx_pulse_attribute` (0.9); the STIX paragraph says no bundle carries the report nodes or their links yet; §3.2.1: `REPORTS_TECHNIQUE` is the fourth technique type, and a `USES` row to a `Technique` is now dropped with an ERROR line (it was dropped silently).
- 2026-11-28 — §3.2 `STATES_DEPLOYMENT_SECTOR`: an amber or red advisory's links hold no `cited_sectors`.
- 2026-11-28 — §3.2: the advisory links `ADVISES_ON_CVE` (the advisory's summary, remediation categories and product names of each CVE) and `STATES_DEPLOYMENT_SECTOR` (deployment, never targeting; never summed with the CVEs' `AFFECTS {advisory_sector}`); §3.2.2: `source_report` covers them; CVE properties: `affected_products` holds NVD's CPE strings only, also in the REST answers and the STIX `x_edgeguard_affected_products`.
- 2026-11-08 — `malware_family` evidence label (§3.2 `INDICATES` row, §3.2.2): of several malware whose name equals the family label without separators, the ATT&CK one is matched when every other is known only from OTX.
- 2026-11-08 — `description` of `ThreatActor`, `Malware`, `Technique` (sub-techniques included), `Tactic` and `Tool`: at most 500 characters, markup stripped and cut at a sentence or word end by the sync (the text stated no length for these labels). Constraints (§ shared-database contract): `ThreatReport.record_ref` and `VulnerabilityAdvisory.record_ref` are UNIQUE; constraint creation declares them before any sync writes these nodes (the list named only the other EdgeGuard labels).
- 2026-11-07 — `CVE.description`: at most 1,000 characters whatever the source, markup stripped and cut at a sentence or word end by the sync (it gave each source's own length).
- 2026-11-06 — `ThreatActor` `name`: a list in a source's actor field is not split inside parentheses or before a company's legal form, so `Black Owl (BO Team, Hackers of the Black Owl)` is `Black Owl` and `Integrity Technology Group, Inc.` one name; a name that is only a legal form (`Ltd.`) creates no node, and no name has unbalanced parentheses (the split had made names such as `black owl (bo team` and `ltd.`).
- 2026-11-06 — `Campaign`, `USES_MALWARE`, `RUNS`, `PART_OF_CAMPAIGN`: an indicator of a malware many actors share (Cobalt Strike) joins a campaign only through a link that a record reporting it cites, and a link to such a malware is campaign evidence only while it counts for one of its indicators; a campaign is deleted when its actor has no campaign evidence left; `shared_malware_actors` and `shared_malware` on the campaign.
- 2026-11-05 — `ThreatActor` `name`: state intelligence and security agencies on their own (`MOIS`, `GRU`, `Russian Federal Security Service`) are dropped like country names, and a name the canonical threat-actor reference lists as no actor (`not_actors`: reviewed OTX adversary names such as `ClickFix` or `Proton66`, a technique and a hosting network) creates no node.
- 2026-11-02 — `ATTRIBUTED_TO` (§3.2) and the `exact` row of the evidence table: no link carries `exact`, because no writer produces `Malware.attributed_to` and `build_relationships.py` step 2 runs no query; the attributions come from a threat-actor tag on the malware's attribute or from one OTX pulse (the text named step 2 as the writer of `exact` links). The `Vulnerability` row, the sector-label note and § 10.1 no longer give counts of the live graph of 2026-10-11 (none of `Vulnerability`, 7,364 nodes with `:Energy`); the row states that `merge_vulnerabilities_batch` has no pipeline caller and that a MISP `vulnerability` attribute is written as a `CVE` (it said the function serves MISP `vulnerability` objects).
- 2026-11-02 — `malware_family` evidence label (§3.2 `INDICATES` row, §3.2.2): a family label that equals no malware name or alias names the one malware whose name equals it without separators; the text named the name or alias match only.
- 2026-11-02 — Evidence labels: `mitre_derived` and `stix_relationship` removed; their only writers, the in-process STIX loader of `run_pipeline.py` and `Neo4jClient.create_malware_actor_relationship`, are removed. The CVE dates and descriptions no longer name the command-line STIX import.
- 2026-11-02 — `mitre_derived` (and the `USES_MALWARE` row): no path writes the label; the text said the in-process CLI path infers `ATTRIBUTED_TO` from ATT&CK's group-to-malware `uses`, but that path never receives those rows.
- 2026-11-02 — A campaign's indicator sample (`PART_OF_CAMPAIGN`) and its `last_seen` (`x_edgeguard_last_seen_at_source` on the Campaign SDO) read the source's own date first; the MISP record time, the time of the push, dates an indicator only when its source gave no date.
- 2026-11-02 — Secondary sector labels: campaigns get theirs from the enrichment job that builds them.
- 2026-11-01 — CVE lists: the sync writes them on the `CVE` node in batches, each CVE as `merge_cve` writes it; the note named `merge_cve` as their writer.
- 2026-11-01 — Node table, `Vulnerability`, and CVSS: NVD data lands as `CVE` + `CVSSv*` through the sync's batched CVE writes (`merge_cves_batch`, each CVE as `merge_cve` writes it); the row and the CVSS section named `merge_cve` as their writer.
- 2026-11-01 — Node table: `ThreatActor` and `Malware` carry the ATT&CK id of an ATT&CK record (`mitre_id`).
- 2026-10-25 — CVE description ranking: `stix_import` is a registered source without a description rank (the text listed a STIX import as unregistered); the `Source` row names one node per registered source, keyed by its canonical id, with `type` and `reliability`.
- 2026-10-25 — `x_edgeguard_first_seen_at_source` / `_last_seen_at_source` on a Campaign SDO are the campaign's `first_seen` / `last_seen`, the seen dates of its indicators (a source's claim, else its latest report); an indicator's stay the sources' claims.
- 2026-10-23 — `scripts/clear_neo4j.py` is listed among the destructive operations bounded by the `edgeguard_managed` marker, with `--full-wipe` as its explicit whole-database flag.
- 2026-10-23 — The STIX flow of the `run_pipeline.py` CLI is always on there (the page called it opt-in); the health reference points to TECHNICAL_SPEC.md, which replaced the README's health table; the planned SoftwareVersion bridge (§ 4.4), the access-control options (§ 8.5) and the to-do list (§ 8.6) give way to the current state and a pointer to ROADMAP.md, which lists the planned work, with the topology links of § 3.2; § 8.1 states the loopback publication of the Bolt port (it named a hosted firewall rule the repository does not hold).
- 2026-10-22 — The STIX coverage paragraph is written for any registered curated source.
- 2026-10-21 — A campaign and its `RUNS` / `PART_OF_CAMPAIGN` links carry the most restrictive TLP of the links they rest on (`build_campaign_nodes`): a campaign built on a curated-package claim was exported at the deployment default (TLP:WHITE) while its links named the package's source, claim ids and MISP event.
- 2026-10-19 — `USES_TECHNIQUE` (Indicator → Technique) is described as what it is: the OTX report the indicator came from lists the technique, not an observation that the indicator executed it.
- 2026-10-18 — `INDICATES` from an `Indicator` to a `CVE` named in the same OTX pulse (`otx_pulse`, 0.6), exported to STIX as `related-to`; the §10.2 query returns those CVEs in a column of their own (it followed only `EXPLOITS`, which no collector writes), and §10.3 joins a host's vulnerable software to the indicators of the CVE's reports.
- 2026-10-18 — The GraphQL rate limit is a setting (`EDGEGUARD_RATE_LIMIT_GRAPHQL`, default 120/minute); a reverse proxy makes every client share one limit.
- 2026-10-18 — `otx_industries` (0.6, `TARGETS` only): an OTX pulse's own industries state the sectors its campaign targets (they were `zone_classification`).
- 2026-10-18 — `ThreatActor.name`: no country or state names; an OTX adversary the same pulse lists as a malware family only when the canonical threat-actor reference knows the actor.
- 2026-10-18 — `otx_attack_ids` (`USES_TECHNIQUE` from an OTX pulse's ATT&CK ids, Q8) is 0.6, the confidence of `otx_pulse` from the same ids (it was 0.85).
- 2026-10-18 — STIX bundle coverage: times from the graph (byte-identical re-exports); an indicator no longer carries `x_edgeguard_last_updated`. § 7: IOB STIX does not ingest bundles from outside producers; EdgeGuard's outward STIX surface is `GET /stix/export` (the table had pointed to the `run_pipeline.py` file export, since removed).
- 2026-10-18 — The launch checklist row counts six items: its unicode-bypass audit item was removed.
- 2026-10-18 — Removed the procedures for data written by earlier versions (the project re-baselines after larger changes).
- 2026-10-18 — §8.2 and §8.3: EdgeGuard's `CVE` nodes are queryable through ISIM GraphQL; the `Vulnerability` nodes there are ResilMesh's, since the scheduled pipeline writes none (§3.1).
- 2026-10-17 — Rewritten as a guide to current behaviour, with history and kept-graph procedures at the end, and checked against the code: `Vulnerability` and `MAPS_TO` are not EdgeGuard output, `Technique.is_subtechnique` is true for a dotted id (every sync wrote false before), `--edgeguard-only` keeps EdgeGuard relationships between partner nodes, UNIQUE constraints cover the shared vulnerability labels, and the `misp_attribute_tag` row names the tags the sync reads.
- 2026-10-16 — Sector links name only the feeds whose `SOURCED_FROM.zones` give the sector (they named every feed of the node: on that day's graph 2,639 of 6,506 `AFFECTS` links named a feed that never gave their sector), and a sector CISA's ICS advisory states is `advisory_sector` at 0.9 on `AFFECTS` only.
- 2026-10-16 — Every indicator ages by one rule, from the latest report of any source (STIX extension definition 1.7.0), and its STIX `modified` follows its reports and aging instead of the last database write.
- 2026-10-16 — Descriptions follow a fixed source ranking named in `description_source` (extension definition 1.6.0); before, the record merged last set a `Technique` description and a CVE without an NVD record kept the first record's text.
- 2026-10-16 — NVD's record sets a CVE's list properties and the CVSS sub-nodes it asserts and CISA ICS only fills them; before, the record merged last set the whole sub-node and CISA ICS wrote 0.0 sub-scores.
- 2026-10-16 — Campaigns rest on `ATTRIBUTED_TO` or `USES_MALWARE`, name that evidence in `r.evidence_types` (extension definition 1.5.0) and are deleted with their links when it is gone (they retired before; the graph of 2026-10-11 held 202 campaigns, built from `ATTRIBUTED_TO` only); campaign provenance is sorted and keeps the 200 newest MISP event ids.
- 2026-10-16 — A `malware_family` `INDICATES` link names OTX only when a pulse names the family; the actor summary returns `malware_used`; the §10.2 sample query follows the relationships the pipeline writes (it read `INDICATES` to a `Vulnerability` and `ATTRIBUTED_TO` from the indicator, which nothing writes).
- 2026-10-15 — A CVE's `description`, `published` and `last_modified` come from NVD's record and other sources only fill them (the record merged last set them: an OTX pulse's raw `OTX_META:{...}` JSON or "Referenced in OTX pulse: <name>", CISA's short KEV description, an ICS advisory's dates); `ThreatActor`, `Malware`, `Tool` and `Tactic` descriptions are ATT&CK's text.
- 2026-10-15 — `CVE.attack_vector` comes from the CVSS that gives the score and NVD records carry every CVSS version; NVD's record status is exported as `x_edgeguard_status` (extension definition 1.2.0; a rejected CVE exported like an active one before).
- 2026-10-15 — `ATTRIBUTED_TO` from an OTX pulse only when its actors are one actor; Malware named without the ATT&CK software id suffix, with a twin merge; the actor alias and Malware twin merges, and an entity several pulses of one run list, take the most restrictive TLP.
- 2026-10-15 — FIRST EPSS and CISA SSVC on `CVE` (extension definition 1.4.0), explainability properties (1.3.0) and the `campaign_grouping` label; REST `/health` answers 503 while degraded (the note said HTTP 200 in every state); GraphQL `tlp` on every node type and `vulnerabilities` reads `CVE` (it read `Vulnerability` and returned an empty list); the Wazuh CDB list keeps the newest 50,000 entries.
- 2026-10-15 — Same-pulse links name the pulse in `r.source_refs[]` (`r.report_ids[]` dropped), sync-written sector links name the node's own source (no `source_id='misp'`), curated-package claims documented, and the CVE node score comes from its CVSS sub-nodes only.
- 2026-10-15 — The NVD/OTX sector time-range filter removed (it compared zone-less source timestamps with a timezone-aware cutoff and had not dropped a record since v2026.3.28).
- 2026-10-14 — Relationship provenance (`sources[]`, `source_refs[]`, `misp_event_ids[]`) on every edge.
- 2026-10-14 — Campaign membership as `PART_OF_CAMPAIGN`; KEV CVEs collected whatever their age.
- 2026-10-11 — Shared-database contract: `edgeguard_managed` on create only, `edgeguard_enriched` on partner nodes EdgeGuard writes to, no UNIQUE constraints on partner labels; every section restated as what is written, exported and queryable.
- 2026-10-10 — Relationships come only from items of the same source report, with an evidence label (`match_type`) and confidence, instead of whole-MISP-event co-occurrence (which had attributed one malware to up to 152 actors and made 96% of all `INDICATES` on the 2026-09 baseline); OTX pulse-level ATT&CK ids are `reported_techniques`; the ResilMesh CVE list properties are on the `CVE` node (on the 2026-09 baseline 0 of 139,410 CVE nodes carried `cwe`); `edgeguard_managed` on every edge and on `Campaign` / `Source`; `tlp:<level>` on every MISP attribute.
- 2026-10-10 — `SUBTECHNIQUE_OF`, `USES_MALWARE` and `USES_TOOL`; actor and malware `TARGETS`.
- 2026-10 — Sector link confidence 0.5 (Q7 wrote 1.0).
- 2026-06-12 — Wazuh integration phase 1: `GET /export/wazuh/cdb` serves sector IOC/CVE intelligence as Wazuh CDB lists (export lists first, by team decision of 2026-06).
- 2026-06-11 — SOC-analyst endpoint `GET /actors/{name}/summary` with alias-aware actor resolution, and read-side IOC/CVE input normalization (`src/ioc_normalize.py`).
- 2026-04-26 — `INDICATES`, `EXPLOITS`, `TARGETS` and `AFFECTS` documented with edge-level `r.misp_event_ids[]`.
- 2026-04-24 — Names padded with zero-width, bidi-control or variation-selector characters rejected as placeholders.
- 2026-04-18 — Aligned with the source-truthful timestamp model.
- 2026-04 — The generic `USES` to `Technique` split into `EMPLOYS_TECHNIQUE` and `IMPLEMENTS_TECHNIQUE` (`USES_TECHNIQUE` kept) for clearer queries and GraphRAG retrieval; the `USES` compatibility shim and the `[:EMPLOYS_TECHNIQUE|USES]` alternation of the alert query removed.
