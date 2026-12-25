# EdgeGuard Technical Specification

## For ResilMesh Engineers

---

## Neo4j Connection

```
URI:     bolt://localhost:7687
Browser: http://localhost:7474
Auth:    Configured via environment variables
```

---

## Complete Node Schema

### EdgeGuard ThreatIntel Nodes

#### CVE

The `CVE` node as EdgeGuard writes it (`merge_cve`); the ResilMesh view of the same node is [CVE (ResilMesh Detailed)](#cve-resilmesh-detailed). EdgeGuard writes no `Vulnerability`, ResilMesh's scanner finding ([Vulnerability (ResilMesh)](#vulnerability-resilmesh)).
```cypher
(:CVE {
  cve_id: STRING,           // CVE identifier (e.g., "CVE-2023-1234"; UNIQUE, cve_key)
  // Score: base score / rating of the CVE's first CVSS in the order v3.1 → v3.0 → v2 → v4.0.
  // merge_cve sets all three from the CVSS sub-nodes; no CVSS → cvss_score and
  // cvss_version null, severity UNKNOWN (never a 0.0 placeholder, a cvss: tag band or a KEV/ICS default).
  cvss_score: FLOAT,        // CVSS base score (0-10), null without CVSS
  cvss_version: STRING,     // "3.1", "3.0", "2.0" or "4.0" — which CVSS cvss_score is
  severity: STRING,         // NONE/LOW/MEDIUM/HIGH/CRITICAL, UNKNOWN without CVSS
  // Attack vector: that of the CVSS which gives cvss_score, in NVD's words; null without
  // CVSS. merge_cve sets it with the score from the CVSS sub-nodes (CVSS 3.x
  // attack_vector, CVSS 2 access_vector, the AV metric of a CVSS 4.0 vector_string); never the
  // vector-string letter (N/L/A/P), UNKNOWN or a KEV/OTX default.
  attack_vector: STRING,    // NETWORK / ADJACENT_NETWORK / LOCAL / PHYSICAL, null without CVSS
  // published / last_modified where a record carries them: set by NVD's record; a KEV,
  // CISA ICS or OTX record or a partner write fills them only where the node has none.
  // description: the text of the highest-ranked source, NVD > CISA KEV > CISA ICS > any
  // other source, named in description_source (src/description_ranking.py). A MISP metadata block
  // (OTX_META:{...}, NVD_META:{...}) and an OTX pulse reference ("Referenced in OTX pulse: <name>")
  // are never a description. At most 1,000 characters, markup stripped, cut at a sentence or word
  // end (src/text_caps.py); MISP keeps the source's whole text (NVD_META.description).
  description: STRING,      // CVE description (at most 1,000 characters)
  description_source: STRING, // The source of description ("nvd", "cisa_kev", ...)
  description_truncated: BOOLEAN, // Whether the source text was cut to the cap; set with description
  description_length: INTEGER, // Length of the whole source text after markup stripping; set with description
  zone: LIST,               // Zone(s): ['finance'], ['energy', 'global'] — always a list
  tag: STRING,              // Source tag (provenance — NOT part of UNIQUE constraint)
  source: LIST,             // Canonical source ids, accumulated (deduped); relationships carry r.sources
  confidence_score: FLOAT,  // 0.0-1.0; not a KEV marker: the MISP sync stores 0.5 for every CVE (CVE attributes
                            // carry no confidence tag; the highest value written is kept). Select KEV entries
                            // with cisa_exploit_add IS NOT NULL
  first_imported_at: DATETIME, // When EdgeGuard first stored the node (DB-local; the source's own claim is on SOURCED_FROM)
  last_updated: DATETIME,   // Last update
  active: BOOLEAN,          // true when EdgeGuard creates the node; a CVE never ages
  // NVD-enriched fields
  cwe: LIST,                // CWE identifiers (e.g., ['CWE-787'])
  ref_tags: LIST,           // Reference tags (Vendor Advisory, Patch, etc.)
  cpe_type: LIST,           // CPE types (a=application, o=os, h=hardware)
  result_impacts: LIST,     // CIA impact strings
  affected_products: LIST,  // NVD's CPE URIs only (up to 10; no other record writes it, acceptance check 17t)
  // CISA KEV fields (present when CVE is actively exploited)
  cisa_exploit_add: STRING,        // Date added to CISA KEV
  cisa_action_due: STRING,         // Federal remediation deadline
  cisa_required_action: STRING,    // Required mitigation action
  cisa_vulnerability_name: STRING, // CISA-assigned vulnerability name
  known_ransomware_use: STRING,    // CISA knownRansomwareCampaignUse: "Known" / "Unknown" (KEV records)
  // FIRST EPSS (enrich_cve_epss, after every Neo4j sync and the baseline)
  epss_score: FLOAT,               // probability of exploitation in the next 30 days, 0-1
  epss_percentile: FLOAT,          // 0-1
  epss_score_date: STRING,         // date of the EPSS file, e.g. "2026-10-11T12:00:25Z"
  epss_model_version: STRING,      // e.g. "v2026.06.15"
  epss_updated_at: DATETIME,       // time of the write
  // CISA's SSVC decision points from NVD's record (removed when the record has none)
  ssvc_exploitation: STRING,       // none / poc / active
  ssvc_automatable: STRING,        // yes / no
  ssvc_technical_impact: STRING,   // partial / total
  ssvc_version: STRING,            // SSVC version, e.g. "2.0.3"
  ssvc_timestamp: STRING           // time of CISA's decision
})
// Source provenance is on the SOURCED_FROM relationship, not a node property.
// CVSS sub-nodes (CVSSv40, CVSSv31, CVSSv30, CVSSv2) linked via HAS_CVSS_* relationships.
```

#### Indicator (IOC)
```cypher
(:Indicator {
  indicator_type: STRING,   // ipv4, ipv6, domain, url, email, hash (file digests), x509-fingerprint-sha1
                            // (TLS certificate fingerprint), filename, … — the sync's TYPE_MAPPING
  value: STRING,            // The indicator value
  zone: LIST,               // Zone(s): ['finance'] — always a list, never a string
  tag: STRING,              // Source tag (provenance — NOT part of UNIQUE constraint)
  source: LIST,             // Canonical source ids, accumulated (deduped); relationships carry r.sources
  confidence_score: FLOAT,  // 0.0-1.0; max(0.10, round(source_confidence * aging_factor, 2))
  first_imported_at: DATETIME, // When EdgeGuard first stored the node (DB-local; the source's own claim is on SOURCED_FROM)
  last_updated: DATETIME,   // Last database write (not read for aging or ordering)
  // Indicator aging (src/indicator_aging.py): one rule for every Indicator, whoever supplied it.
  last_reported_at: DATETIME,   // Latest report of any source: min(MISP timestamp, source last_seen); forward only
  last_reported_source: STRING, // The source of that report
  last_reported_ref: STRING,    // The MISP attribute uuid of that report
  last_reported_basis: STRING,  // source_date / misp_recorded: the kind of date of that report; forward only
  last_recorded_at: DATETIME,   // Latest MISP timestamp of a report; forward only
  source_confidence: FLOAT,     // Highest confidence a source gave (incoming values only)
  aging_basis: STRING,          // last_reported_basis, or first_imported without a report: what the age counts from (set by the rule)
  aging_tier: INTEGER,          // 0 below 90 days, 1 from 90, 2 from 180, 3 from 365 (EDGEGUARD_AGING_TIER_DAYS)
  aging_factor: FLOAT,          // 1.0 / 0.85 / 0.70 / 0.55 (EDGEGUARD_AGING_FACTORS)
  aging_since: DATETIME,        // When the current aging state began (basis + tier start, or + 730 days once retired)
  aging_evaluated_at: DATETIME, // When the aging values were last written (a write, or a job run that changed them); the rule runs at the database's time, lifted to it
  active: BOOLEAN,              // false from 730 days without a report (EDGEGUARD_AGING_RETIRE_DAYS) or by hand
  retired_at: DATETIME,         // decay: basis + 730 days; a manual decommission keeps its own
  retired_by: STRING,           // 'decay', or another value / none for a manual decommission
  misp_event_ids: LIST,     // Accumulated MISP event ids (set, deduped)
  misp_attribute_ids: LIST, // Accumulated MISP attribute UUIDs (stable cross-instance, from attr.uuid; set, deduped)
  uuid: STRING,             // Deterministic uuid5(namespace, canonical(label, natural_key))
                            // — same value on local + cloud Neo4j; equals the UUID portion of the
                            // corresponding STIX SDO id. See src/node_identity.py.
  // OTX enrichment fields
  attack_ids: LIST,              // MITRE ATT&CK technique ids the open OTX reports that link the indicator state
  targeted_countries: LIST,      // ISO country codes from the OTX pulse; only from a white, clear or green pulse
                                 // (an amber or red pulse, or one that states no known TLP, keeps them in its report record)
  // ThreatFox enrichment fields
  malware_family: STRING,        // Associated malware family name
  malware_malpedia: STRING,      // Malpedia URL for the malware family
  reference: STRING,             // Source URL (ThreatFox IOC page, etc.)
  reporter: STRING,              // Who reported the IOC
  // VT enrichment fields
  yara_rules: LIST,                  // Crowdsourced YARA rule names; absent, never [], without any (union over copies)
  sigma_rules: LIST,                 // Sigma detection rule titles; absent, never [], without any (union over copies)
  threat_label: STRING,              // VirusTotal popular_threat_classification.suggested_threat_label
  threat_category: STRING,           // VirusTotal popular threat category (trojan, ransomware, ...)
  // File facts of a hash (MalwareBazaar, VirusTotal; src/feed_facts.py), set when a source gives them
  file_md5: STRING,                  // MD5 of the file, 32 lower-case hex characters
  file_sha1: STRING,                 // SHA-1 of the file, 40 lower-case hex characters
  file_size: INTEGER,                // Size in bytes (VirusTotal)
  // URLhaus / Feodo Tracker fields (carried in the TF_META comment)
  url_status: STRING,                // URLhaus online / offline, from the newest open URLhaus record,
  url_status_as_of: DATE_TIME,       // whose date this is (the SOURCED_FROM edge holds the newest record of any level)
  last_online: STRING,               // URLhaus and Feodo: last date the source saw it online
  // OTX pulse names on the node (the link compiler reads the same values from the OTX record entries, pf / pp / sa, not from these lists)
  pulse_malware_families: LIST,      // malware families named by the OTX pulse(s) that listed the IOC, without an ATT&CK software id suffix
  pulse_malware_actor_pairs: LIST,   // "family::adversary::pulse" pairs named by the same pulse, the family without the suffix
  several_actor_pulses: LIST,        // The OTX pulses that listed the IOC and that the OTX collector judged, with the canonical threat-actor reference, to name several actors (OTX_META.sap; a judgement by name without it, OTX_META.sapn, is not stored), as its open OTX records state them; for reading only: the link compiler and check 13b read the marks of every OTX record (SOURCED_FROM.record_tlps)
  // Not set by the sync: domain and hostnames (written only from an item that carries them; no MISP record
  // carries them). abuse_categories is not written (no MISP key holds it): absent on a rebuilt graph; neither
  // GraphQL nor the REST graph view returns it.
  // The source's own facts of a list-source record are properties of its SOURCED_FROM edge, one value per
  // source (docs/KNOWLEDGE_GRAPH.md, SOURCED_FROM). Edge only: threat_type, threat_types, malware_families,
  // ports, feed_tags, confidence_level, listing_reason, listing_family, ip_country_code, file_type, and the
  // time-variant c2_status, abuse_confidence_score, detection_malicious, detection_total with values_as_of.
  // Edge and node: malware_family, malware_malpedia, reference and reporter (the node keeps the value of the
  // last source that gave one; build_relationships step 9 reads the node's malware_family). Edge, and
  // on the node from open records: the time-variant url_status (above). The lure file names (file_name, meaningful_name)
  // stay in MISP.
  // OTX enrichment
  indicator_role: STRING             // Role classification (C2, Dropper, etc.)
})
// Source provenance is on the SOURCED_FROM relationship, not a node property.
```

#### Malware
```cypher
(:Malware {
  name: STRING,             // Malware name, without an ATT&CK software id suffix ("Cobalt Strike - S0154" -> "cobalt strike")
  mitre_id: STRING,         // ATT&CK software id (S####) of a MITRE record; not part of the key
  aliases: LIST,            // Other names, including a source's suffixed name ("Cobalt Strike - S0154")
  merged_from: LIST,        // ATT&CK-id twins the enrichment job merge_malware_attack_twins folded in (steps 9b / 2d resolve these names to this node)
  malware_types: LIST,      // Types (trojan, ransomware, etc.)
  description: STRING,      // Ranked text: MITRE ATT&CK > a curated source > any other source; at most 500 characters, markup stripped (src/text_caps.py)
  description_source: STRING, // The source of description ("mitre_attck", ...)
  description_truncated: BOOLEAN, // Whether the source text was cut to the cap; set with description
  description_length: INTEGER, // Length of the whole source text after markup stripping; set with description
  platforms: LIST,          // ATT&CK's platforms in ATT&CK's spelling (MITRE records only; replaced by each)
  attack_domains: LIST,     // enterprise / ics / mobile, every domain of the software (MITRE records only)
  attack_url: STRING,       // The object's attack.mitre.org page (https://attack.mitre.org/software/S0154; MITRE records only)
  revoked_ids: LIST,        // ATT&CK ids revoked in favour of this one (build_relationships, from the pinned map)
  tag: STRING,              // Source tag (provenance — NOT part of UNIQUE constraint)
  source: LIST,             // Canonical source ids, accumulated (deduped); relationships carry r.sources
  uses_techniques: LIST,    // Optional MITRE IDs from STIX malware→technique **uses** (MISP **MITRE_USES_TECHNIQUES:**)
  pulse_ids: LIST,          // Open OTX pulses whose report names the node (build step 1c; sorted, at most 512, null when none)
  reported_techniques: LIST, // Technique ids those reports state (build step 1c; sorted, at most 512, null when none)
  confidence_score: FLOAT,  // 0.0-1.0
  first_imported_at: DATETIME, // When EdgeGuard first stored the node (DB-local; the source's own claim is on SOURCED_FROM)
  last_updated: DATETIME,   // Last update
  deprecated: BOOLEAN,      // ATT&CK's status: set and cleared by an ATT&CK record; another source only sets it
  misp_event_ids: LIST      // Accumulated MISP event ids (set, deduped)
})
```

#### ThreatActor
```cypher
(:ThreatActor {
  name: STRING,             // Actor name
  mitre_id: STRING,         // ATT&CK group id (G####) of a MITRE record; not part of the key
  aliases: LIST,            // Known aliases
  description: STRING,      // Ranked text: MITRE ATT&CK > a curated source > any other source; at most 500 characters, markup stripped (src/text_caps.py)
  description_source: STRING, // The source of description ("mitre_attck", ...)
  description_truncated: BOOLEAN, // Whether the source text was cut to the cap; set with description
  description_length: INTEGER, // Length of the whole source text after markup stripping; set with description
  attack_domains: LIST,     // enterprise / ics / mobile, every domain of the group (MITRE records only)
  attack_url: STRING,       // The group's attack.mitre.org page (https://attack.mitre.org/groups/G0016; MITRE records only)
  revoked_ids: LIST,        // ATT&CK group ids revoked in favour of this one (build_relationships)
  // No sophistication, primary_motivation or resource_level: no source gives them.
  source: LIST,             // Canonical source ids, accumulated (deduped); relationships carry r.sources
  uses_techniques: LIST,    // MITRE IDs from STIX actor **uses** technique; drives (Actor)-[:EMPLOYS_TECHNIQUE]->(Technique) edges in build_relationships.py. Property name retained as-is (STIX-side contract).
  uses_malware: LIST,       // MITRE group → malware **uses** claims; drives USES_MALWARE (the link compiler)
  uses_tools: LIST,         // MITRE group → tool **uses** claims; drives USES_TOOL (the link compiler)
  pulse_ids: LIST,          // Open OTX pulses whose report names the node (build step 1c; sorted, at most 512, null when none)
  reported_techniques: LIST, // Technique ids those reports state (build step 1c; sorted, at most 512, null when none)
  merged_from: LIST,        // Duplicate actor names the enrichment job merge_alias_duplicate_actors folded in
  confidence_score: FLOAT,  // 0.0-1.0
  first_imported_at: DATETIME, // When EdgeGuard first stored the node (DB-local; the source's own claim is on SOURCED_FROM)
  deprecated: BOOLEAN,      // ATT&CK's status: set and cleared by an ATT&CK record; another source only sets it
  last_updated: DATETIME    // Last update
})
```

#### Technique (MITRE ATT&CK)
```cypher
(:Technique {
  mitre_id: STRING,         // T#### or T####.###
  name: STRING,             // Technique name
  description: STRING,      // Ranked text: MITRE ATT&CK > a curated source > any other source; at most 500 characters, markup stripped (src/text_caps.py)
  description_source: STRING, // The source of description
  description_truncated: BOOLEAN, // Whether the source text was cut to the cap; set with description
  description_length: INTEGER, // Length of the whole source text after markup stripping; set with description
  is_subtechnique: BOOLEAN, // true when mitre_id is dotted (T####.###), whatever the record says
  tactic_phases: LIST,      // Kill-chain phase shortnames (IN_TACTIC)
  attack_domain: STRING,    // enterprise / ics / mobile (default enterprise); ATT&CK's record sets it, another only fills it
  platforms: LIST,          // ATT&CK's platforms, every platform: tag in ATT&CK's spelling (src/attack_platforms.py);
                            // ATT&CK's "None" is no platform; MITRE records only, replaced by each
  attack_url: STRING,       // The technique's attack.mitre.org page (https://attack.mitre.org/techniques/T1059/001)
  revoked_ids: LIST,        // Technique ids revoked in favour of this one (build_relationships, from the pinned map)
  // No detection property: ATT&CK 20.1 gives no detection text and MISP holds none.
  deprecated: BOOLEAN,      // ATT&CK's status: set and cleared by an ATT&CK record; another source only sets it
  source: LIST,             // Canonical source ids, accumulated (deduped); relationships carry r.sources
  confidence_score: FLOAT,  // 0.0-1.0
  first_imported_at: DATETIME, // When EdgeGuard first stored the node (DB-local; the source's own claim is on SOURCED_FROM)
  last_updated: DATETIME    // Last update
})
```

#### Tactic (MITRE ATT&CK)
```cypher
(:Tactic {
  mitre_id: STRING,         // TA####
  name: STRING,             // Tactic name
  shortname: STRING,        // Kill-chain phase name (e.g. "initial-access"), matched by Technique.tactic_phases
  attack_domain: STRING,    // enterprise / ics / mobile (default enterprise); ATT&CK's record sets it, another only fills it
  description: STRING,      // Ranked text, as on Technique (at most 500 characters)
  description_source: STRING,
  description_truncated: BOOLEAN, // Whether the source text was cut to the cap; set with description
  description_length: INTEGER, // Length of the whole source text after markup stripping; set with description
  attack_url: STRING,       // The tactic's attack.mitre.org page (https://attack.mitre.org/tactics/TA0001)
  deprecated: BOOLEAN       // ATT&CK's status: set and cleared by an ATT&CK record; another source only sets it
})
```

#### Campaign (built by enrichment)
```cypher
(:Campaign {
  name: STRING,             // "<actor name> Campaign"
  actor_name: STRING,       // The ThreatActor it groups
  indicator_count: INTEGER, // Active indicators at the last run
  malware_count: INTEGER,   // Member malware at the last run
  first_seen: DATETIME,     // Earliest first seen of its indicators (a source's claim, else its latest report); moves later only when no indicator of the campaign, active or expired, gives the date any more
  last_seen: DATETIME,      // Latest last seen of its indicators (per source its own date first: the last-seen claim, else its latest report when the source dated it, else the first-seen claim, else the MISP record time); moves earlier only when no indicator of the campaign, active or expired, gives the date any more
  zone: LIST,               // Union of the indicators' zones
  active: BOOLEAN,          // true while an active indicator counts for it
  tlp: STRING               // level of the links it rests on, the least restricted ones of its actor (a link is as restricted as the strictest of itself and its two nodes); absent when none has one
})
// build_campaign_nodes in src/enrichment_jobs.py; what a campaign rests on: src/campaign_evidence.py
```

#### Sector
```cypher
(:Sector {
  name: STRING              // Sector name: healthcare / energy / finance
})
```

#### Tool (MITRE ATT&CK)
```cypher
(:Tool {
  mitre_id: STRING,         // Tool ID (S0001)
  name: STRING,             // Tool name
  description: STRING,      // Ranked text: MITRE ATT&CK > a curated source > any other source; at most 500 characters, markup stripped (src/text_caps.py)
  description_source: STRING, // The source of description ("mitre_attck", ...)
  description_truncated: BOOLEAN, // Whether the source text was cut to the cap; set with description
  description_length: INTEGER, // Length of the whole source text after markup stripping; set with description
  aliases: LIST,            // The tool's alias: tags (ATT&CK's x_mitre_aliases), accumulated
  platforms: LIST,          // ATT&CK's platforms (MITRE records only; replaced by each)
  attack_domains: LIST,     // enterprise / ics / mobile (MITRE records only)
  attack_url: STRING,       // The tool's attack.mitre.org page (https://attack.mitre.org/software/S0039)
  revoked_ids: LIST,        // Software ids revoked in favour of this one (build_relationships)
  tag: STRING,              // Source tag
  tool_types: LIST,         // Classification labels
  uses_techniques: LIST,    // MITRE IDs from STIX uses relationships
  zone: LIST,               // Detected zones
  source: LIST,             // Canonical source ids, accumulated (deduped); relationships carry r.sources
  deprecated: BOOLEAN,      // ATT&CK's status: set and cleared by an ATT&CK record; another source only sets it
  confidence_score: FLOAT   // 0.0-1.0
})
```

#### Alert
```cypher
(:Alert {
  alert_id: STRING,         // Unique alert ID
  source: STRING,           // Alert source (wazuh, suricata)
  zone: LIST,               // Zone(s) — always a list, like all other node types
  timestamp: DATETIME,      // Alert timestamp
  severity: INTEGER,        // 0-10 severity
  description: STRING,      // Alert description
  indicator: STRING,        // Related indicator
  indicator_type: STRING,   // Type of indicator
  malware: STRING,          // Related malware
  cve: STRING,              // Related CVE
  enriched: BOOLEAN,        // true once every enrichment query answered; false before, and when one failed
  enrichment_data: STRING,  // JSON: the answer's query_metadata (as metadata) and enrichment; metadata.error = why a query failed
  enrichment_latency_ms: FLOAT,
  enrichment_timestamp: DATETIME, // When the enrichment was stored
  received_at: DATETIME,    // When received
  last_updated: DATETIME    // Last update
})
```

#### ThreatReport (one per AlienVault OTX pulse record)
```cypher
(:ThreatReport {
  record_ref: STRING,       // Key: "alienvault_otx:<pulse id>" (UNIQUE threatreport_key)
  uuid: STRING,             // compute_node_uuid('ThreatReport', {record_ref}) = the MISP Event Report uuid
  record_id: STRING,        // The pulse id
  source: LIST,             // ["alienvault_otx"]; no source_id property (that is the Source key)
  url: STRING,              // The pulse page (left out over 500 characters)
  title: STRING, title_truncated: BOOLEAN,          // Cut at a word end to 255 characters
  summary: STRING, summary_truncated: BOOLEAN,      // The description without markup, at most 500 characters
  description_length: INTEGER, description_edited: BOOLEAN,
  published: DATETIME, last_modified: DATETIME,     // DATE_TIME (CVE.published is an ISO string)
  revision: INTEGER,
  tlp: STRING,              // Gating level: most restrictive of the record's, the event's and the report's tlp tags
  report_tag_tlp: STRING,   // The level the report's MISP tags state
  misp_event_ids: LIST, misp_report_timestamp: INTEGER, record_digest: STRING, node_rules_version: STRING,
  industries: LIST, industries_truncated: BOOLEAN,  // The pulse's own industries (30 x 64)
  stated_zones: LIST,       // Zones the industries state
  inferred_zones: LIST,     // Zones keyword detection finds in title, description, tags (no global)
  zone: LIST,               // stated_zones, else ["global"]; gives the sector labels
  targeted_countries: LIST, targeted_countries_truncated: BOOLEAN, targeted_country_codes: LIST,
  report_tags: LIST, report_tags_truncated: BOOLEAN,
  reference_urls: LIST, reference_urls_truncated: BOOLEAN,
  adversary: STRING, adversary_truncated: BOOLEAN,  // Whole up to 200 characters, else none
  indicator_count: INTEGER, indicators_listed: INTEGER,
  edgeguard_managed: BOOLEAN, edgeguard_enriched: BOOLEAN, first_imported_at: DATETIME, last_updated: DATETIME
  // plus the link writer's counters and state (report_nodes.LINK_PHASE_NODE_PROPS), kept by node writes, and the
  // settler's link_tlp_settled (the level the sync last carried to the feed links that cite the record).
  // Restricted (tlp not white/clear/green): only report_nodes.RESTRICTED_KEEP: no title, summary, stated text or
  // names (nor malware_names, actor_names, invalid_attack_ids), no zone; id lists (misp_event_ids, technique_ids) stay.
})
```

#### VulnerabilityAdvisory (one per CISA ICS advisory record)
```cypher
(:VulnerabilityAdvisory {
  record_ref: STRING,       // Key: "cisa_ics:<tracking id>" (UNIQUE vulnerabilityadvisory_key)
  uuid: STRING, record_id: STRING, source: LIST, url: STRING,
  title: STRING, title_truncated: BOOLEAN, summary: STRING, summary_truncated: BOOLEAN,
  description_length: INTEGER, description_edited: BOOLEAN,
  published: DATETIME, last_modified: DATETIME, revision: INTEGER,   // revision: CSAF revision-history entries
  tlp: STRING, report_tag_tlp: STRING,
  misp_event_ids: LIST, misp_report_timestamp: INTEGER, record_digest: STRING, node_rules_version: STRING,
  kind: STRING,             // ICSA or ICSMA
  csaf_url: STRING, csaf_version: STRING,           // csaf_version: CSAF tracking.version
  vendors: LIST, vendors_truncated: BOOLEAN,        // 100 x 200
  products: LIST, product_count: INTEGER, products_truncated: BOOLEAN,  // The first 30 (300 characters each)
  deployment_sectors: LIST, // CISA's sector names (src/ics_sectors.py)
  deployment_zones: LIST,   // Zones of those sectors, never global; no zone property, no sector label
  deployment_countries: LIST, deployment_country_codes: LIST,
  vendor_headquarters: STRING, vendor_headquarters_codes: LIST,
  cve_count: INTEGER,
  edgeguard_managed: BOOLEAN, edgeguard_enriched: BOOLEAN, first_imported_at: DATETIME, last_updated: DATETIME
})
// Written by Neo4jClient.merge_reports_batch (closed schema; KNOWLEDGE_GRAPH.md § Report nodes). The SOURCED_FROM
// edge of a report node holds source, source_refs = [record_ref], misp_event_ids, imported_at, updated_at,
// src_uuid, trg_uuid, edgeguard_managed, and never raw_data, zones, stated_zones or stated_refs.
```

---

### ResilMesh Topology Nodes

#### IP
```cypher
(:IP {
  address: STRING,          // IP address
  status: STRING,           // active/inactive
  version: INTEGER,         // 4 or 6
  tag: STRING,              // Data provenance tag
  first_seen: DATETIME,     // First observed
  last_updated: DATETIME    // Last update
})
```

#### Host
```cypher
(:Host {
  hostname: STRING,         // Hostname
  tag: STRING,              // Data provenance tag
  first_seen: DATETIME,     // First observed
  last_updated: DATETIME    // Last update
})
```

#### Device
```cypher
(:Device {
  device_id: STRING,        // Device identifier
  tag: STRING,              // Data provenance tag
  first_seen: DATETIME,     // First observed
  last_updated: DATETIME    // Last update
})
```

#### Node (Topology)
```cypher
(:Node {
  node_id: STRING,          // Node identifier
  degree_centrality: FLOAT, // Graph metric
  pagerank_centrality: FLOAT, // Graph metric
  tag: STRING,              // Data provenance tag
  first_seen: DATETIME,     // First observed
  last_updated: DATETIME    // Last update
})
```

#### Subnet
```cypher
(:Subnet {
  range: STRING,            // CIDR range (e.g., "192.168.1.0/24")
  note: STRING,             // Optional note
  version: INTEGER,         // 4 or 6
  tag: STRING,              // Data provenance tag
  first_seen: DATETIME,     // First observed
  last_updated: DATETIME    // Last update
})
```

#### SoftwareVersion
```cypher
(:SoftwareVersion {
  version: STRING,          // Version string
  cve_timestamp: STRING,    // CVE data timestamp
  tag: STRING,              // Data provenance tag
  first_seen: DATETIME,     // First observed
  last_updated: DATETIME    // Last update
})
```

#### NetworkService
```cypher
(:NetworkService {
  port: INTEGER,            // Port number
  protocol: STRING,         // tcp/udp/icmp
  service: STRING,          // Service name (http, ssh, etc.)
  tag: STRING,              // Data provenance tag
  first_seen: DATETIME,     // First observed
  last_updated: DATETIME    // Last update
})
```

#### Application
```cypher
(:Application {
  name: STRING,             // Application name
  tag: STRING,              // Data provenance tag
  first_seen: DATETIME,     // First observed
  last_updated: DATETIME    // Last update
})
```

#### User (ResilMesh)
```cypher
(:User {
  username: STRING,         // Username
  tag: STRING,              // Data provenance tag
  first_seen: DATETIME,     // First observed
  last_updated: DATETIME    // Last update
})
```

#### Role
```cypher
(:Role {
  role_name: STRING,        // Role name
  permission: STRING,       // Permission level
  tag: STRING,              // Data provenance tag
  first_seen: DATETIME,     // First observed
  last_updated: DATETIME    // Last update
})
```

#### Component
```cypher
(:Component {
  name: STRING,             // Component name
  tag: STRING,              // Data provenance tag
  first_seen: DATETIME,     // First observed
  last_updated: DATETIME    // Last update
})
```

#### Mission
```cypher
(:Mission {
  name: STRING,             // Mission name
  description: STRING,      // Mission description
  structure: STRING,        // Structure info
  criticality: INTEGER,     // Criticality level
  tag: STRING,              // Data provenance tag
  first_seen: DATETIME,     // First observed
  last_updated: DATETIME    // Last update
})
```

#### OrganizationUnit
```cypher
(:OrganizationUnit {
  name: STRING,             // Unit name
  tag: STRING,              // Data provenance tag
  first_seen: DATETIME,     // First observed
  last_updated: DATETIME    // Last update
})
```

#### MissionDependency
```cypher
(:MissionDependency {
  dependency_id: STRING,    // Dependency identifier
  tag: STRING,              // Data provenance tag
  first_seen: DATETIME,     // First observed
  last_updated: DATETIME    // Last update
})
```

---

### ResilMesh CVE/CVSS Nodes

#### CVE (ResilMesh Detailed)
```cypher
(:CVE {
  cve_id: STRING,           // CVE identifier
  description: STRING,      // Description; the ranked text, NVD > CISA KEV > CISA ICS > any other source; at most 1,000 characters (src/text_caps.py)
  description_source: STRING, // EdgeGuard extension: the source of description
  description_truncated: BOOLEAN, // Whether the source text was cut to the cap; set with description
  description_length: INTEGER, // Length of the whole source text after markup stripping; set with description
  published: STRING,        // Publication date; NVD's record sets it, any other record only fills it
  last_modified: STRING,    // Last modified date; same rule
  // NVD's record also sets cwe, ref_tags, cpe_type, result_impacts, reference_urls and
  // affected_products; any other record only fills them, except affected_products, which no other record
  // writes (NVD's CPE strings only; a CISA ICS advisory's product names are on ADVISES_ON_CVE). A CVSS sub-node NVD has asserted keeps NVD's
  // values (a CISA ICS payload only fills missing properties) until an NVD record without that version.
  // cisa_exploit_add, cisa_action_due, cisa_required_action and cisa_vulnerability_name are set by a
  // CISA KEV record and only filled by any other (NVD's copy included), in either order of the sync.
  cpe_type: LIST,           // CPE types
  result_impacts: LIST,     // Impact results
  ref_tags: LIST,           // Reference tags
  cwe: LIST,                // CWE identifiers
  cwe_names: LIST,          // "CWE-89: <name>" for each id of cwe the pinned MITRE CWE list names; written where
                            // the node's cwe is the record's, so it always names cwe (none for NVD-CWE-noinfo)
  // EdgeGuard additions, set by merge_cve from the CVSS sub-nodes: cvss_score,
  // cvss_version, severity, and attack_vector (NVD's word for the attack vector of the CVSS that
  // gives the score; null without CVSS). See :CVE above for their rules.
  attack_vector: STRING,    // NETWORK / ADJACENT_NETWORK / LOCAL / PHYSICAL, null without CVSS
  cvss_score: FLOAT,        // null without CVSS
  cvss_scored_by: STRING,   // scored_by of the CVSS sub-node that gives cvss_score (an e-mail or UUID)
  cvss_version: STRING,     // "3.1", "3.0", "2.0" or "4.0"; null without CVSS
  severity: STRING,         // rating of that score; UNKNOWN without CVSS
  // Further EdgeGuard properties written by merge_cve (the MISP → Neo4j sync writes CVEs in batches,
  // merge_cves_batch, each as merge_cve writes it):
  status: LIST,             // NVD record status, ["active"] or ["rejected"]
  reference_urls: LIST,     // NVD's reference URLs ranked by tag (Exploit, Patch, Vendor Advisory, Mitigation, Third
                            // Party Advisory, other, untagged, Broken Link last), each once, at most 10, none over 500
  affected_products: LIST,  // NVD's CPE URIs only (up to 10, each starting "cpe:"; acceptance check 17t)
  known_ransomware_use: STRING, // CISA KEV knownRansomwareCampaignUse, "Known" / "Unknown"
  epss_score: FLOAT,        // and epss_percentile, epss_score_date, epss_model_version, epss_updated_at (FIRST EPSS; see CVE above)
  ssvc_exploitation: STRING, // and ssvc_automatable, ssvc_technical_impact, ssvc_version, ssvc_timestamp (CISA's SSVC decision points from NVD's record)
  cisa_exploit_add: STRING, // and the other CISA KEV fields (see CVE above); zone, source and tlp as on every EdgeGuard node
  // NVD's own facts, set from NVD's record on any node, a null removing them (docs/KNOWLEDGE_GRAPH.md, "CVE source facts"):
  nvd_vuln_status: STRING,  // NVD's analysis state (Analyzed, Deferred, ...)
  exploit_urls: LIST,       // and patch_urls, advisory_urls: NVD's references so tagged, at most 5 each
  exploit_urls_truncated: BOOLEAN, // and patch_urls_truncated, advisory_urls_truncated, reference_urls_truncated
  cna_vendors: LIST,        // and cna_products: the CNA's names, at most 20
  // KEV's own facts, set from KEV's record on any node, a null removing them:
  cisa_short_description: STRING, // KEV's shortDescription, at most 500; with cisa_short_description_truncated
  cisa_notes: STRING,       // KEV's notes, at most 1,200, cut after a ';'; with cisa_notes_truncated
  cisa_cwes: LIST,          // KEV's CWE ids
  cisa_forensic_triage: STRING, // "Yes" / "No"
  cisa_vendor_project: STRING, // and cisa_product: KEV's vendorProject and product, whole
  // The version ranges (NVD_META.version_constraints) stay in MISP.
  tag: STRING,              // Data provenance tag
  first_seen: DATETIME,     // First observed (merge_resilmesh_cve); the MISP sync path writes first_imported_at
  last_updated: DATETIME    // Last update
})
```

#### CVSSv2
```cypher
(:CVSSv2 {
  vector_string: STRING,           // CVSS vector
  base_score: FLOAT,               // Base score
  base_severity: STRING,           // Severity
  access_vector: STRING,           // AV component
  access_complexity: STRING,       // AC component
  authentication: STRING,          // Au component
  confidentiality_impact: STRING,  // C component
  integrity_impact: STRING,        // I component
  availability_impact: STRING,     // A component
  impact_score: FLOAT,             // Impact subscore
  exploitability_score: FLOAT,     // Exploitability subscore
  ac_insuf_info: BOOLEAN,          // Additional flags
  obtain_user_privilege: BOOLEAN,
  obtain_other_privilege: BOOLEAN,
  obtain_all_privilege: BOOLEAN,
  user_interaction_required: BOOLEAN,
  tag: STRING,                     // Data provenance tag
  first_seen: DATETIME,            // First observed
  last_updated: DATETIME           // Last update
})
```

#### CVSSv30
```cypher
(:CVSSv30 {
  vector_string: STRING,           // CVSS vector
  base_score: FLOAT,               // Base score
  base_severity: STRING,           // Severity
  attack_vector: STRING,           // AV component
  attack_complexity: STRING,       // AC component
  privileges_required: STRING,     // PR component
  user_interaction: STRING,        // UI component
  scope: STRING,                   // S component
  confidentiality_impact: STRING,  // C component
  integrity_impact: STRING,        // I component
  availability_impact: STRING,     // A component
  impact_score: FLOAT,             // Impact subscore
  exploitability_score: FLOAT,     // Exploitability subscore
  tag: STRING,                     // Data provenance tag
  first_seen: DATETIME,            // First observed
  last_updated: DATETIME           // Last update
})
```

#### CVSSv31
```cypher
(:CVSSv31 {
  vector_string: STRING,           // CVSS vector
  base_score: FLOAT,               // Base score
  base_severity: STRING,           // Severity
  attack_vector: STRING,           // AV component
  attack_complexity: STRING,       // AC component
  privileges_required: STRING,     // PR component
  user_interaction: STRING,        // UI component
  scope: STRING,                   // S component
  confidentiality_impact: STRING,  // C component
  integrity_impact: STRING,        // I component
  availability_impact: STRING,     // A component
  impact_score: FLOAT,             // Impact subscore
  exploitability_score: FLOAT,     // Exploitability subscore
  scored_by: STRING,               // Who scored the metric (NVD's source: an e-mail or UUID), beside the payload;
                                   // NVD's while NVD asserts the sub-node; on every CVSS sub-node version
  score_type: STRING,              // NVD's type of the metric: Primary / Secondary
  tag: STRING,                     // Data provenance tag
  first_seen: DATETIME,            // First observed
  last_updated: DATETIME           // Last update
})
```

#### CVSSv40
```cypher
(:CVSSv40 {
  vector_string: STRING,           // CVSS vector
  base_score: FLOAT,               // Base score
  base_severity: STRING,           // Severity
  tag: STRING,                     // Data provenance tag
  first_seen: DATETIME,            // First observed
  last_updated: DATETIME           // Last update
})
```

#### Vulnerability (ResilMesh)

ResilMesh's scanner finding, one per host or software version, so several findings share one `cve_id`. EdgeGuard writes none and declares no constraint on the label; it indexes `cve_id` (`vulnerability_cve`), and the link compiler links each finding that carries `cve_id` to its CVE (`REFERS_TO`, one pair per finding; [RESILMESH_INTEROPERABILITY.md](RESILMESH_INTEROPERABILITY.md) §3.1).
```cypher
(:Vulnerability {
  vuln_id: STRING,          // Vulnerability ID
  cve_id: STRING,           // The CVE the finding names; several findings share one (EdgeGuard's property name)
  description: STRING,      // Description, as the scanner writes it
  status: LIST,             // Status flags
  tag: STRING,              // Data provenance tag
  first_seen: DATETIME,     // First observed
  last_updated: DATETIME    // Last update
})
```

---

## Complete Relationship Schema

### EdgeGuard ThreatIntel Relationships

| Relationship | From | To | Properties |
|--------------|------|-----|------------|
| `EMPLOYS_TECHNIQUE` | ThreatActor | Technique | **Attribution.** `confidence_score` + `match_type` per evidence: `mitre_explicit` (0.95, `uses_techniques`) or `otx_pulse` (0.6, one OTX report states the actor and the technique through its report links; the OTX refs are exactly the stating reports, a report that is not open in `restricted_refs`, and `tlp` follows); curated-package claims: see below the table; `created_at`, `updated_at`, `edgeguard_managed`, `src_uuid`, `trg_uuid`. From a ThreatActor written by the link compiler, with `restricted_refs`, `restricted_event_ids`, `attribute_tlp`, `claim_tlps` and `tlp`. |
| `IMPLEMENTS_TECHNIQUE` | Malware / Tool | Technique | **Capability.** Same properties as `EMPLOYS_TECHNIQUE`; `mitre_explicit` (0.95) via `uses_techniques`, `otx_pulse` (0.6) from the report links of one OTX report, as for `EMPLOYS_TECHNIQUE` (from a Tool only `mitre_explicit`); written by the link compiler from the node's `mitre_attck` records, the report links and the node's facts; curated-package claims: see below the table. |
| `ATTRIBUTED_TO` | Malware | ThreatActor | Written by the link compiler from records (`src/link_kinds.py`; the sync's settle and `build_relationships.py` step 2d): `match_type='otx_pulse'` (0.6: an OTX report that links both, or a pulse pair of the indicators' OTX records; the pulse in `source_refs[]`; only from a pulse whose actors are one actor) or `misp_attribute_tag` (a threat-actor tag fact of the malware); the provenance fields of `link_tlp.derive` (`sources`, `source_refs`, `restricted_refs`, `misp_event_ids`, `restricted_event_ids`, `claim_tlps`, `attribute_tlp`, `tlp`); `created_at`/`imported_at`, `updated_at`, `edgeguard_managed`, `src_uuid`, `trg_uuid` |
| `INDICATES` | Indicator | Malware | Written by the link compiler from records (as `ATTRIBUTED_TO`): `match_type='otx_pulse'` (0.6: an OTX report that links both, or that links the malware while the indicator's own OTX record cites it, or a pulse family of an OTX record whose report has no node) **or** `malware_family` (0.8, Q9: a record's family label) **or** `misp_attribute_tag` (a malware tag fact); the provenance fields of `link_tlp.derive`; `edgeguard_managed`. No code path writes the `misp_cooccurrence` level (0.5) |
| `INDICATES` | Indicator | `CVE` | `match_type='otx_pulse'` (0.6): an OTX report links the indicator and the CVE, or links the CVE while the indicator's own OTX record cites it and the report no longer lists the indicator (the link compiler, as `ATTRIBUTED_TO`; the pulse in `source_refs[]`; no cap on a report's indicators or CVEs); "named in the same report", never an exploitation claim; the `CVE` node is matched by `cve_id`, never created; `created_at`/`imported_at`, `updated_at`, `edgeguard_managed`, `src_uuid`, `trg_uuid` |
| `EXPLOITS` | Indicator | `Vulnerability` or `CVE` | `confidence_score` the MISP attribute's, at least 0.7, `match_type='cve_tag'` (the indicator's own CVE tag; no collector writes one); written by the link compiler |
| `EXPLOITS` | ThreatActor / Malware | `CVE` | Curated packages only: `match_type` = the package's curated label (`coreideas_curated` / `curated_other`), `confidence_score` 0.85; written by the link compiler; the claim's level in `claim_tlps`, `tlp` the least level of the link's assertions (null for white or clear) |
| `USES_TECHNIQUE` | Indicator | Technique | One OTX report that links both, or that links the technique while the indicator's own OTX record cites it (`match_type='otx_attack_ids'`, `confidence_score` 0.6); the link compiler |
| `REFERS_TO` | `Vulnerability` | `CVE` (and reverse) | Written by the link compiler (`link_kinds.K23`, `link_kinds.K24`) |
| `RUNS` | ThreatActor | Campaign | `build_campaign_nodes()`; `match_type='campaign_grouping'`; rests on the actor's `ATTRIBUTED_TO` and `USES_MALWARE` links to malware (`evidence_types`), the least restricted ones only, so a campaign with an open link is open; `tlp` is their level; a campaign whose actor has no campaign evidence left is deleted with its links (a link to a malware many actors share is evidence only while a record it cites reported one of the malware's indicators) |
| `PART_OF_CAMPAIGN` | Malware, Indicator | Campaign | `build_campaign_nodes()`; a malware with a link the campaign rests on is a member, a shared malware only while one of its links counts for one of its indicators; an indicator joins through `INDICATES` to a member; an indicator of a malware at least `EDGEGUARD_CAMPAIGN_SHARED_MALWARE_ACTORS` (default 7) actors are linked to joins only through a link that a record reporting it cites (`evidence_types`; `tlp` the most restrictive level of the links it rests on) |
| `USES_MALWARE` | ThreatActor | Malware | `match_type='mitre_explicit'` (0.95, MITRE group → software `uses`); written by the link compiler; curated-package claims: see below the table |
| `USES_TOOL` | ThreatActor | Tool | As `USES_MALWARE` (a curated claim names the tool by its ATT&CK id) |
| `SUBTECHNIQUE_OF` | Technique | Technique | `match_type='mitre_explicit'`, 1.0 (from the dotted ATT&CK id; both ends in the same `attack_domain`); written by the link compiler from the sub-technique's `mitre_attck` records, with the provenance fields of `link_tlp.derive` (as `ATTRIBUTED_TO`) |
| `IN_TACTIC` | Technique | Tactic | `match_type='kill_chain_phase'`, 1.0 (both ends in the same `attack_domain`); written by the link compiler from the technique's `mitre_attck` records (as `SUBTECHNIQUE_OF`) |
| `TARGETS` | Indicator, ThreatActor, Malware | Sector | `match_type='otx_industries'`, 0.6, where an OTX pulse's own industries state the sector (its campaign targets it), else `zone_classification`, 0.5 (one label table, `src/sector_evidence.py`; never to `global`); written by the link compiler from the sectors of the node's source records and its sector tags, with the provenance fields of `link_tlp.derive`: only the records that give the sector are named |
| `AFFECTS` | Vulnerability / CVE | Sector | `match_type='advisory_sector'`, 0.9, where CISA's ICS advisory states the sector (the product is deployed in it), else `zone_classification`, 0.5 (one label table, `src/sector_evidence.py`; an OTX pulse's industries never label `AFFECTS`; never to `global`); written by the link compiler as `TARGETS`, a `Vulnerability`'s from the records of its `CVE` |
| `SOURCED_FROM` | any EdgeGuard node | Source | Per-source provenance: `raw_data`, `imported_at`, `updated_at`, `confidence`, `source`, `source_reported_first_at`, `source_reported_last_at`, `src_uuid`, `trg_uuid`, `edgeguard_managed`, `record_tlps` (one entry per MISP attribute of that source; the edge's values below follow them) and `link_facts` (one entry per tag row of those attributes; both internal, never exported), that source's `misp_event_ids[]` and `source_refs[]`, `tlp` (the most restrictive level of that source's records for the node), `zones`, `stated_zones` and `stated_refs` (what a link to a `Sector` reads), and on an Indicator's edge `last_recorded_at`, `last_reported_at`, `last_reported_source` and `last_reported_ref` (indicator aging), and on a list source's Indicator edge its own facts (`src/feed_facts.py`: `threat_type` to `detection_total`, the time-variant ones dated by `values_as_of`) ; a report node's edge names its record alone, and a curated claim edge (subject → the curated `Source`) holds only `edgeguard_managed`, `source`, empty `source_refs` and `misp_event_ids`, `link_facts` (its claims), `tlp` (the most restrictive of them), `updated_at`, `src_uuid` and `trg_uuid` — see `docs/KNOWLEDGE_GRAPH.md` "SOURCED_FROM edge schema" |
| `INVOLVES` | Alert | Indicator | `created_at`, `updated_at`, `source` (`'resilmesh'`) (`neo4j_client` alert path) |
| `ADVISES_ON_CVE` | VulnerabilityAdvisory | `CVE` | One per CVE of the CISA ICS advisory record (`cve_ids`): `summary` (500 characters), `summary_truncated`, `remediation_categories` (CSAF's, sorted), `affected_product_names` (the first 10, 300 characters each), `affected_product_count`, `affected_products_truncated`; `match_type='source_report'`, 1.0; MATCH-only (the CVE is never created), replaced exactly on revision (`link_version`, `links_write_id`); a restricted advisory's link keeps `affected_product_count` and no text |
| `STATES_DEPLOYMENT_SECTOR` | VulnerabilityAdvisory | Sector | The zones of the advisory's canonical CISA deployment sectors (`src/ics_sectors.py`), never `global`; `cited_sectors` (the CISA names behind the zone); `match_type='source_report'`, 1.0; deployment, never targeting (the advisory has no `zone` or sector label) |

The report links (`ADVISES_ON_CVE`, `STATES_DEPLOYMENT_SECTOR` and the `ThreatReport` types of `docs/KNOWLEDGE_GRAPH.md` "Report links") also carry `tlp` (the report's), `confidence_score`, `link_version`, `links_write_id`, `imported_at`, `updated_at`, `src_uuid`, `trg_uuid` and `edgeguard_managed`, and their lists name the one record (`sources = [source]`, `source_refs = [record_ref]`).

Every relationship in this table except `SOURCED_FROM` and `INVOLVES` also carries `sources[]`, `source_refs[]` and `misp_event_ids[]` (who asserts it, the sources' record ids, the MISP events; see `docs/KNOWLEDGE_GRAPH.md` "Relationship provenance"). On a link built from records these three lists name the open assertions only (white, clear, green); the link may also carry `restricted_refs[]` (`"<level>|<key>"` per assertion at amber, amber+strict or red), `restricted_event_ids[]` (their MISP events, at most 200), `claim_tlps[]` (`"<level>|<key>"` per curated claim), `attribute_tlp` (the least level of its open assertions that are neither report records nor curated claims) and `tlp` (the least level of all its assertions; null for white or clear). `restricted_refs`, `restricted_event_ids` and `claim_tlps` are null when there is nothing to hold, never an empty list (`docs/KNOWLEDGE_GRAPH.md` "Relationship provenance", "Levels of a link"). Relationships carry no `source_id`, `source_ids` or `report_ids` property; `Source.source_id` is the key of the `Source` node.

Curated packages also add claims to `EMPLOYS_TECHNIQUE`, `IMPLEMENTS_TECHNIQUE`, `USES_MALWARE` and `USES_TOOL`. A claim has the package's curated label (`match_type`) and `confidence_score` 0.85. A link takes both from its open assertion with the highest confidence (ATT&CK 0.95, a claim 0.85, an OTX report 0.6, a technique tag at its attribute's confidence). Each claim's level (the package's TLP level) goes to `claim_tlps`; an open claim's ref is in `source_refs` and its source in `sources`, a claim at amber, amber+strict or red goes to `restricted_refs` and its source leaves `sources`. The link's `tlp` is the least level of all its assertions, null for white or clear, so a white galaxy claim beside an amber curated claim leaves the link open (see `docs/KNOWLEDGE_GRAPH.md`, "Curated packages").

### ResilMesh Topology Relationships

| Relationship | From | To | Properties |
|--------------|------|-----|------------|
| `ON` | SoftwareVersion | Host | created_at |
| `TO` | Role | Device | created_at |
| `ASSIGNED_TO` | Role | User | created_at |
| `HAS_IDENTITY` | Device | Host | created_at |
| `HAS_IDENTITY` | Host | Device | created_at |
| `IS_A` | Node | Host | created_at |
| `IS_A` | Host | Node | created_at |
| `HAS_ASSIGNED` | IP | Node | created_at |
| `HAS_ASSIGNED` | Node | IP | created_at |
| `PART_OF` | IP | Subnet | created_at |
| `PART_OF` | Subnet | Subnet | created_at |
| `PART_OF` | Subnet | OrganizationUnit | created_at |
| `PART_OF` | OrganizationUnit | OrganizationUnit | created_at |
| `FOR` | Mission | OrganizationUnit | created_at |
| `SUPPORTS` | Mission | Component | created_at |
| `PROVIDED_BY` | Component | Host | created_at |
| `FROM` | Component | MissionDependency | created_at |
| `TO` | Component | MissionDependency | created_at |
| `IS_CONNECTED_TO` | Node | Node | start, end, created_at |
| `ON` | NetworkService | Host | status, created_at |
| `HAS_IDENTITY` | Component | Application | created_at |
| `HAS_IDENTITY` | Application | Component | created_at |
| `IN` | SoftwareVersion | Vulnerability | created_at |
| `REFERS_TO` | Vulnerability | CVE | created_at |
| `REFERS_TO` | CVE | Vulnerability | created_at |
| `HAS_CVSS_v2` / `HAS_CVSS_v30` / `HAS_CVSS_v31` / `HAS_CVSS_v40` | CVE, and CVSSv2 / CVSSv30 / CVSSv31 / CVSSv40 | CVSSv2 / CVSSv30 / CVSSv31 / CVSSv40, and CVE (both directions, as in the ResilMesh model) | src_uuid, trg_uuid, edgeguard_managed, sources, misp_event_ids |

### Bridge Relationships (EdgeGuard ↔ ResilMesh)

| Relationship | From | To | Properties |
|--------------|------|-----|------------|
| `RESOLVES_TO` | Indicator | IP | created_at, source, confidence_score |
| `MAPS_TO` | Vulnerability | CVE | created_at, source, confidence_score |
| `TARGETS` | Malware | Host | created_at, source, confidence_score |

These three bridges are planned; no pipeline path writes them today. The Vulnerability ↔ CVE link EdgeGuard writes is `REFERS_TO`, and the planned Indicator → IP bridge is named `INDICATOR_RESOLVES_TO` (see [RESILMESH_INTEROPERABILITY.md](RESILMESH_INTEROPERABILITY.md) § 3.2).

---

## Constraints

### UNIQUE Constraints (20 — see `Neo4jClient.create_constraints` in `src/neo4j_client.py` for the canonical list)

> **Note:** no constraint includes `tag`: provenance lives on `SOURCED_FROM`
> edges, so an entity merges across sources on its natural key alone. The
> constraints below mirror the live Cypher in `Neo4jClient.create_constraints`
> (`src/neo4j_client.py`). **Single source of truth** is the source file;
> this block is a snapshot and may drift between releases. The schema setup
> creates each constraint `IF NOT EXISTS` and never drops a live one: an old
> constraint is dropped only in a shape EdgeGuard declared under its name and
> no longer declares (`src/constraint_shapes.py`: the compound keys of
> v2026.3.28 that end in `tag`, and `vulnerability_key`). A constraint Neo4j
> cannot build (nodes that break it) is logged at WARNING (`[SCHEMA]`) and
> counted as an error. A constraint of an old name in a shape EdgeGuard never
> declared stays and is logged at INFO; the live key of that name, at DEBUG.

```cypher
// EdgeGuard constraints — single-key (no tag); entities merge across sources
CREATE CONSTRAINT source_key FOR (s:Source) REQUIRE (s.source_id) IS UNIQUE;
CREATE CONSTRAINT cve_key FOR (c:CVE) REQUIRE (c.cve_id) IS UNIQUE;
CREATE CONSTRAINT indicator_key FOR (i:Indicator) REQUIRE (i.indicator_type, i.value) IS UNIQUE;
CREATE CONSTRAINT malware_key FOR (m:Malware) REQUIRE (m.name) IS UNIQUE;
CREATE CONSTRAINT actor_key FOR (a:ThreatActor) REQUIRE (a.name) IS UNIQUE;
CREATE CONSTRAINT technique_key FOR (t:Technique) REQUIRE (t.mitre_id) IS UNIQUE;
CREATE CONSTRAINT tactic_key FOR (t:Tactic) REQUIRE (t.mitre_id) IS UNIQUE;
CREATE CONSTRAINT tool_key FOR (t:Tool) REQUIRE (t.mitre_id) IS UNIQUE;
CREATE CONSTRAINT sector_key FOR (s:Sector) REQUIRE (s.name) IS UNIQUE;
CREATE CONSTRAINT campaign_key FOR (c:Campaign) REQUIRE (c.name) IS UNIQUE;
// CVSS sub-nodes — one per CVE (scores are properties of the vuln, not the source)
CREATE CONSTRAINT cvssv2_key FOR (n:CVSSv2) REQUIRE (n.cve_id) IS UNIQUE;
CREATE CONSTRAINT cvssv30_key FOR (n:CVSSv30) REQUIRE (n.cve_id) IS UNIQUE;
CREATE CONSTRAINT cvssv31_key FOR (n:CVSSv31) REQUIRE (n.cve_id) IS UNIQUE;
CREATE CONSTRAINT cvssv40_key FOR (n:CVSSv40) REQUIRE (n.cve_id) IS UNIQUE;

// ResilMesh topology — only the keys that are unique in CRUSOE's own model as well.
// Device, NetworkService, SoftwareVersion, Application, Role, User and Vulnerability are
// deliberately NOT constrained: their keys recur legitimately in the partner's data (the same
// software version per product, the same port/protocol per host, the same cve_id on the findings
// of several hosts), so DDL on those labels belongs to ResilMesh. EdgeGuard indexes
// Vulnerability.cve_id (vulnerability_cve) and drops its old key vulnerability_key only in a
// shape it declared (UNIQUE on cve_id, or on (cve_id, tag)).
CREATE CONSTRAINT ip_key FOR (n:IP) REQUIRE (n.address) IS UNIQUE;
CREATE CONSTRAINT host_key FOR (n:Host) REQUIRE (n.hostname) IS UNIQUE;
CREATE CONSTRAINT subnet_key FOR (n:Subnet) REQUIRE (n.range) IS UNIQUE;
// Alert: alert_id is the idempotency key of the alerts EdgeGuard's own processor writes
CREATE CONSTRAINT alert_key FOR (n:Alert) REQUIRE (n.alert_id) IS UNIQUE;
// Report records: one node per OTX pulse / CISA ICS advisory record, keyed by the record's source_refs string
CREATE CONSTRAINT threatreport_key FOR (r:ThreatReport) REQUIRE (r.record_ref) IS UNIQUE;
CREATE CONSTRAINT vulnerabilityadvisory_key FOR (r:VulnerabilityAdvisory) REQUIRE (r.record_ref) IS UNIQUE;
```

---

## Indexes

### Performance Indexes (snapshot — see `Neo4jClient.create_indexes` in `src/neo4j_client.py` for the canonical list)

```cypher
// EdgeGuard indexes (28 shown — query-performance subset; the per-node
// uuid indexes and delta-sync timestamp indexes are omitted here. The
// canonical list is Neo4jClient.create_indexes: 52 EdgeGuard statements.)
CREATE INDEX source_id_idx FOR (s:Source) ON (s.source_id);
CREATE INDEX vulnerability_cve FOR (v:Vulnerability) ON (v.cve_id);
CREATE INDEX indicator_value FOR (i:Indicator) ON (i.value);
CREATE INDEX indicator_type FOR (i:Indicator) ON (i.indicator_type);
CREATE INDEX indicator_source FOR (i:Indicator) ON (i.source);
CREATE INDEX indicator_zone FOR (i:Indicator) ON (i.zone);
CREATE INDEX malware_name FOR (m:Malware) ON (m.name);
CREATE INDEX actor_name FOR (a:ThreatActor) ON (a.name);
CREATE INDEX technique_mitre FOR (t:Technique) ON (t.mitre_id);
CREATE INDEX indicator_active FOR (i:Indicator) ON (i.active);
CREATE INDEX vulnerability_active FOR (v:Vulnerability) ON (v.active);
// No index on a scalar MISP id: readers match against misp_event_ids[] /
// misp_attribute_ids[] via list-membership predicates (`eid IN n.misp_event_ids`).
CREATE INDEX tactic_shortname FOR (t:Tactic) ON (t.shortname);
CREATE INDEX technique_tactic_phases FOR (t:Technique) ON (t.tactic_phases);
CREATE INDEX cvssv31_cve_id FOR (n:CVSSv31) ON (n.cve_id);
CREATE INDEX cvssv30_cve_id FOR (n:CVSSv30) ON (n.cve_id);
CREATE INDEX cvssv2_cve_id FOR (n:CVSSv2) ON (n.cve_id);
CREATE INDEX cvssv40_cve_id FOR (n:CVSSv40) ON (n.cve_id);
CREATE INDEX campaign_actor_name FOR (c:Campaign) ON (c.actor_name);
CREATE INDEX campaign_zone FOR (c:Campaign) ON (c.zone);
CREATE INDEX indicator_last_updated FOR (i:Indicator) ON (i.last_updated);
CREATE INDEX vulnerability_last_updated FOR (v:Vulnerability) ON (v.last_updated);
CREATE INDEX cve_cve_id FOR (c:CVE) ON (c.cve_id);
// GraphRAG retrieval shapes: CVSS range scans
// (cvss_score >= $min) + KEV filters (cisa_exploit_add IS NOT NULL / >= $since)
CREATE INDEX cve_cvss_score FOR (c:CVE) ON (c.cvss_score);
CREATE INDEX cve_cisa_exploit_add FOR (c:CVE) ON (c.cisa_exploit_add);
// Report nodes: newest first, and full text over the public text (a restricted report holds no title or
// summary); their uuid indexes (threatreport_uuid, vulnerabilityadvisory_uuid) are among those omitted
CREATE INDEX threatreport_published FOR (r:ThreatReport) ON (r.published);
CREATE INDEX vulnerabilityadvisory_published FOR (r:VulnerabilityAdvisory) ON (r.published);
CREATE FULLTEXT INDEX report_text FOR (n:ThreatReport|VulnerabilityAdvisory) ON EACH [n.title, n.summary];
CREATE FULLTEXT INDEX entity_text FOR (n:ThreatActor|Malware|Tool|Technique|Tactic) ON EACH [n.name, n.description];

// ResilMesh topology indexes are ResilMesh's own DDL. On those labels EdgeGuard creates only the
// uuid indexes (IP, Host, Device, Subnet, NetworkService, SoftwareVersion, Application, Role, User)
// — see Neo4jClient.create_indexes.
```

---

## API Endpoints

### FastAPI Query Engine

All data endpoints require the `X-API-Key` header (`_verify_api_key`,
constant-time compare) and are rate-limited (shared read limit;
`POST /admin/query` has its own stricter admin limit and additionally
requires `X-Admin-Token`). `GET /health` is public. The interactive
documentation routes (`/docs`, `/redoc`, `/openapi.json`) are served
without a key only when `EDGEGUARD_ENV` names a non-production
environment; in production they require the key. The routes are those of
`src/query_api.py`; alert *enrichment* is **not** a REST
endpoint; it is NATS-based via `src/alert_processor.py` (see *NATS
Topics* below).

The REST and the GraphQL API start without Neo4j: they wait up to 10 s for
the connection, then answer `/health` with 503 and refuse the data endpoints
until it is there; between two connect attempts they pause 30 s
(`src/neo4j_connection.py`).

| Method | Path | Description | Parameters |
|--------|------|-------------|------------|
| GET | `/health` | Health check — **HTTP 200** when Neo4j is healthy, **HTTP 503** while degraded (no connection yet, a connect attempt in progress, or a failed `Neo4jClient.health_check()`: ping + APOC); the JSON body in both cases holds `status` (`ok`/`degraded`), `neo4j_connected`, `version` and `git_sha` (the deployed commit from `EDGEGUARD_GIT_SHA`, `null` when unset). | - |
| POST | `/query` | Natural-language threat query; a campaign whose own TLP is restricted is never returned (see *Restricted links* below) | `query`, `zone`, `limit`, `return_cypher` (body) |
| POST | `/search/indicator` | Search a single indicator. Input is canonicalized via `ioc_normalize.canonicalize_lookup` (refang, NFC, case-fold, type resolution) before querying — see *Type Mapping* below. `related` lists the related nodes' properties in a stable order — Malware, ThreatActor and CVE / Vulnerability, then the reports that list the indicator (ThreatReport, VulnerabilityAdvisory; newest `published` first, a report without one last), before Technique, Campaign, Sector and other labels, at most 10 per kind; a report node shows only its API fields (`report_nodes.api_projection`: no title, summary or other stated text unless its TLP is white, clear or green; never its record digest, rule version or link state) plus `node_label` and `text_withheld` — and `relationships` (same order) the relationship type, direction (`outgoing` = indicator → node) and labels of each. A neighbour reached only through a restricted link, or a campaign whose own TLP is restricted, is left out (see *Restricted links* below); a report's own link is not gated, so a restricted report stays listed through the projection. When one value is stored under several types, the indicator of the resolved type answers (the `indicator_type` given, mapped to the graph type — `md5` → `hash` — or the type inferred from the value), otherwise the lowest type; `related` and `relationships` are that indicator's alone. | `value`, `indicator_type`, `zone` (body) |
| GET | `/zone/{zone}` | Threats for a zone/sector, newest first by one clock for every label: `coalesce(last_reported_at, first_imported_at, created_at)`, an indicator's latest report, otherwise when the node entered the graph (a campaign's `created_at`); nodes without a time last, ties by `uuid`. `last_updated`, which every sync and campaign rebuild moves, is not read. A campaign whose own TLP is restricted is neither listed nor counted in `summary` (see *Restricted links* below) | `zone` (path), `limit`, `severity` |
| GET | `/indicators` | List indicators with filters; `indicator_type` `md5` / `sha1` / `sha256` / `sha512` selects the stored `hash` indicators whose value is a hexadecimal string of that digest's length (32 / 40 / 64 / 128), `hash` every file digest; `source` takes a source's canonical id or one of its variants, in any case (`otx` = `alienvault_otx`; KNOWLEDGE_GRAPH.md, "Source nodes") | `indicator_type`, `zone`, `source`, `limit`, `offset` |
| GET | `/vulnerabilities` | List CVEs | `severity`, `zone`, `limit` |
| GET | `/reports` | Report records: `ThreatReport` (OTX pulse) and `VulnerabilityAdvisory` (CISA ICS advisory) nodes, newest `published` first (a report without one last, then `record_ref`). Each shows its API fields (`report_nodes.api_projection`: no title, summary or other stated text unless its TLP is white, clear or green) plus, per link kind of its label, the number of linked EdgeGuard nodes, each counted once (`indicators_total`, `cves_total`, `malware_total`, `actors_total`, `techniques_total`, `sectors_total`) and, for an open report, the first 10 names in natural-key order (`malware`, `actors`, `cves`, `techniques`, `sectors`; an advisory `cves`); a restricted report's lists are null and its totals stay. `source` takes `alienvault_otx` / `cisa_ics` or a variant; `zone` implies ThreatReport and `deployment_zone` VulnerabilityAdvisory (422 with the other source); `country` is a two-letter code (targeted or deployment country; `include_worldwide` adds advisories deployed worldwide); `cve`, `actor` and `malware` match a linked node; `zone`, `deployment_zone`, `country`, `vendor`, `cve`, `actor` and `malware` match open reports only; `since` / `until` bound `published` (ISO 8601, UTC without a zone; 422 for a bad value or `since` not before `until`); `linked` true / false keeps reports with / without a link. Response `{reports, total, limit, offset}` | `source`, `zone`, `deployment_zone`, `country`, `include_worldwide`, `vendor`, `cve`, `actor`, `malware`, `since`, `until`, `linked`, `limit` (1-100, default 20), `offset` (0-100,000) |
| GET | `/reports/{identifier}` | One report record by `record_ref` (exact, case-sensitive), uuid or `report--<uuid>` (404 `Report not found` otherwise, also for an empty identifier or one over 300 characters): `{report, links}`, one link entry per type of its label with `relationship_type`, `target_label`, `total` (EdgeGuard nodes, each counted once) and, for an open report, up to 50 `items` in natural-key order, one per node (EdgeGuard nodes only; the edge facts below from EdgeGuard's own link, null for a node only another writer's edge joins): `REPORTS_INDICATOR` `indicator_type`, `value`, `active`, `match_type`; `REPORTS_MALWARE` / `REPORTS_ACTOR` `name`; `REPORTS_CVE` `cve_id`, `cvss_score`, `severity`; `REPORTS_TECHNIQUE` `mitre_id`, `name`, `cited_ids`; `STATES_TARGETED_SECTOR` `name`, `cited_industries`; `ADVISES_ON_CVE` `cve_id`, `cvss_score`, `severity` and the pair facts (`summary`, `summary_truncated`, `remediation_categories`, `affected_product_names`, `affected_product_count`, `affected_products_truncated`); `STATES_DEPLOYMENT_SECTOR` `name`, `cited_sectors`. A restricted report's entries carry `total` only (`items` null) | `identifier` (path) |
| GET | `/vulnerabilities/{cve_id}/advisories` | The CISA ICS advisories that `ADVISES_ON_CVE` a CVE (normalised id; 422 when it is none), newest `published` first, up to 50, each advisory once as `{advisory, <the six pair facts>}` (from EdgeGuard's own link; null when only another writer's edge joins them); only white, clear or green advisories are listed and counted in `total` (an amber or red advisory is neither: a count per CVE would tell what it advises on) | `cve_id` (path) |
| GET | `/search` | Full-text search over the report records' title and summary (`report_text`) and the name and description of ThreatActor, Malware, Tool, Technique and Tactic (`entity_text`). The text is taken as plain words, all required, each matched as a whole (`text_search.lucene_query`: each word is a quoted phrase, only `\` and `"` escaped inside, so Lucene operator characters are text and `AND` / `OR` / `NOT` / `TO` are searched as words; at most 200 characters and 16 words, 422 otherwise). The indexes' analyzer splits a word such as `CVE-2021-41617`, `ICSA-26-295-11` or `a/b` into several tokens; the phrase requires them all, in order, so an id finds the records that hold it. A phrase also matches the tokens written apart (`zero-day` finds `zero day`); a word the analyzer gives no token (`*`, `&&`) finds nothing alone and is left out beside other words. The index name is a bound parameter. `{terms, reports, entities, unavailable}`: report hits are white, clear or green reports through the projection, with `score`; entity hits `{node_label, name, mitre_id, tlp, score}` (an entity without a TLP counts at `EDGEGUARD_DEFAULT_TLP`); the two lists' scores are not comparable. A missing index empties its list and is named in `unavailable`; 503 when every searched index is missing. The route's log line holds the text's length and term count, never the text, and the API's access log keeps the request path without its query string (a reverse proxy in front logs request lines as it is configured) | `q`, `kind` (`reports`\|`entities`\|`all`), `limit` (1-50, default 20) |
| GET | `/graph/explore` | Cytoscape.js-formatted graph data for the interactive Graph Explorer (4 views; the default `attacks` view is `(Indicator)-[:INDICATES]->(Malware)`, edges in graph direction — see [GRAPH_EXPLORER.md](GRAPH_EXPLORER.md)); open links only: a restricted link is neither drawn nor counted in `stats` | `view`, `zone`, `limit` |
| GET | `/stix/types` | Discovery — list supported STIX export object types (`indicator`, `actor`, `technique`, `cve`, `report`); each `returns` names the graph relationships the export walks at `depth=2`, `relationship_mappings` lists the STIX relationship each graph relationship becomes, from the exporter's own table, and `report_object_refs` the report links a `report`'s `object_refs` name (target STIX type, depth, fixed cap per report) | - |
| GET | `/stix/export/{object_type}/{identifier}` | STIX 2.1 bundle centred on a threat-intel object; CVE / technique / indicator identifiers are normalized before lookup; actor lookup is case-insensitive and alias-aware. Every related-node collection is bounded by `limit` (default 100, maximum 500, `422` outside `[1, 500]`; deterministic `ORDER BY` before truncation). Bundles carry the EdgeGuard producer `identity` (`created_by_ref`), the `extension-definition` declaring the `x_edgeguard_*` top-level properties, and the STIX 2.1 TLP `marking-definition` objects referenced by `object_marking_refs` (from `n.tlp`); the bundle parses under strict `stix2.parse`. Every graph relationship with a STIX form is exported, curated-package claims included, and each SRO carries its provenance (`confidence`, `external_references` from `source_refs`, `x_edgeguard_match_type`, `x_edgeguard_sources`, `x_edgeguard_source_refs`, `x_edgeguard_misp_event_ids`). `report`: a report record (`record_ref`, exact and case-sensitive, uuid or `report--<uuid>`) as a STIX `report` whose `object_refs` name its links' EdgeGuard targets, read from the graph with fixed caps (never from `depth` or `limit`, the record's own indicators first), plus the referenced objects up to `limit` per link type; no SRO for a report link; a report without a linked object answers the empty bundle with `X-EdgeGuard-Report-Unlinked: true`; a report without a known TLP is marked TLP:AMBER and a restricted one carries no text; `modified` is the latest of `created`, `last_updated` and `links_updated_at`; at `depth=2` a `cve` bundle adds the CISA ICS advisories on it. Bundles declare extension definition 1.8.0, which declares, besides the relationship provenance: the `report` properties (`x_edgeguard_object_ref_counts`, `x_edgeguard_object_refs_truncated`, `x_edgeguard_published_estimated`, the record's counts and stated lists, `x_edgeguard_advises_on_cve`); the NVD, KEV and ATT&CK node facts (`x_edgeguard_nvd_vuln_status`, the reference URLs by tag, `x_edgeguard_cwe_names`, `x_edgeguard_cvss_scored_by`, KEV's short description and notes, `x_edgeguard_description_truncated` / `_length`, `x_edgeguard_platforms`, `x_edgeguard_attack_domains`, `x_edgeguard_attack_url`, `x_edgeguard_revoked_ids`) and an indicator's file facts; NVD's record status `x_edgeguard_status` on `vulnerability`; the explainability properties `x_edgeguard_cited_ids` (SROs) and `x_edgeguard_merged_from` (`intrusion-set`); FIRST EPSS and CISA's SSVC on `vulnerability`; `x_edgeguard_evidence_types` on the SROs of campaign links; `x_edgeguard_description_source` on SDOs with a description; and the aging of an indicator (`x_edgeguard_last_reported_at`, `x_edgeguard_last_reported_source`, `x_edgeguard_last_reported_ref`, `x_edgeguard_source_confidence`, `x_edgeguard_aging_basis`, `x_edgeguard_aging_tier`, `x_edgeguard_active`, `x_edgeguard_retired_by`; an indicator's `modified` is the latest of `created`, `last_recorded_at` and `aging_since`). Every `created` / `modified` / `valid_from` comes from the graph (re-exports are byte-identical); indicators carry `confidence` and `valid_until`; the response names the build in `X-EdgeGuard-Git-Sha` — see [RESILMESH_QUICKSTART_STIX.md](RESILMESH_QUICKSTART_STIX.md) | `object_type`, `identifier` (path), `depth`, `limit` |
| GET | `/actors/{name}/summary` | SOC-analyst actor summary: profile + attributed malware (`malware`, up to 10), the malware the actor uses (`malware_used`, `USES_MALWARE`, up to 10, sorted; listed because a campaign rests on either link), employed techniques (up to 15), the campaigns the actor runs (up to 5; a campaign whose own TLP is restricted is left out) and the newest threat reports that name it (`reports`, `REPORTS_ACTOR`, up to 5, white, clear or green only, each `record_ref`, `title`, `published`, `url`; `reports_total` counts the white, clear or green ones, each once: a restricted report is neither listed nor counted), each with its total count; the malware, techniques and campaigns come through open links only, so a restricted claim is neither listed nor counted (see *Restricted links* below); `sophistication` and `motivation` are deprecated and always null (no source gives them). Alias-aware, case-insensitive; deterministic canonical-name-over-alias resolution. | `name` (path) |
| GET | `/export/wazuh/cdb` | Sector IOC/CVE intelligence as a **Wazuh CDB list** (text/plain `key:value` lines; active entries only; url/ipv6 keys skipped — CDB keys cannot contain `:`). At most 50,000 entries, newest first (entries without the time last), ties by key, so the cap keeps the most recent entries: indicators by their latest report (`coalesce(last_reported_at, first_imported_at)`), CVEs by `last_updated`; `X-EdgeGuard-Truncated: true` (and a log warning) says the list was cut. `X-EdgeGuard-Entries` / `X-EdgeGuard-Skipped` count the lines written and skipped. The `indicator_type` filter follows `/indicators` (md5 / sha1 / sha256 / sha512 → `hash` of that length). | `list` (`indicators`\|`cves`), `zone`, `indicator_type`, `min_confidence` |
| POST | `/admin/query` | Raw read-only Cypher (admin-gated: `X-Admin-Token` + admin rate limit; read-only session; write and server commands, `LOAD CSV`, names of `apoc`, `dbms`, `genai` and `ai`, procedures that do not only read, comments and unicode escapes answer 400). It returns the rows as stored: a report node's properties are not projected here, unlike on every other route | `cypher`, `parameters` (body; at most 20 parameters) |

**Restricted nodes.** A node's public fields hold what its open records say (white, clear or green), and `n.tlp` is the level of that view (`docs/KNOWLEDGE_GRAPH.md`, "The open view of a node"). Every route, resolver, export and the alert enrichment serve a node, also at the end of a link, only through one predicate, `link_tlp.node_served`: EdgeGuard created or enriched it, and its `tlp` is open. A node only restricted records give is neither listed nor counted, and a lookup of it answers as for an unknown value. Report nodes (ids, dates and counts) and campaigns (their own level) keep their rules.

**Restricted links.** A link the link compiler writes from feed records carries the least level of its assertions (`r.tlp`; none when one is white or clear), so it is restricted only when every record that asserts it is. The campaign links carry the most restrictive level of the links they rest on (a campaign rests on the least restricted links of its actor only, so one with an open link is open), a report's own links carry the report's TLP, and a campaign carries its own. Its kinds are `ATTRIBUTED_TO` from a Malware, `INDICATES`, `IN_TACTIC`, `SUBTECHNIQUE_OF`, `IMPLEMENTS_TECHNIQUE` from a Tool or a Malware, `EMPLOYS_TECHNIQUE` from a ThreatActor, `USES_TECHNIQUE` from an Indicator, `USES_MALWARE`, `USES_TOOL`, `EXPLOITS` from a ThreatActor, a Malware or an Indicator, and the links to a Sector: `TARGETS` from an Indicator, a ThreatActor or a Malware and `AFFECTS` from a CVE or a Vulnerability; `REFERS_TO` between a Vulnerability and its CVE states no record and is always open. On a technique link an OTX report that is not open stays in `restricted_refs`, and an ATT&CK assertion keeps its level in `attribute_tlp`. The actor summary, `/graph/explore`, `/search/indicator` and the alert enrichment read a link only when it is open: no `tlp`, or white, clear or green, compared without case (`campaign_evidence.open_tlp`, the levels of `report_records.PUBLIC_TLP`). A campaign counts only when its own TLP is open. A restricted link (amber, amber+strict, red) or campaign is neither listed nor counted: a count per actor or indicator would tell what the restricted record or claim says. A target that an open link also joins is listed. In `/search/indicator` a report's own link is not gated: a restricted report stays a neighbour of the indicator, with ids, dates and counts only. Three node lists read campaign nodes: `/zone/{zone}`, `POST /query` and the GraphQL `campaigns` list. Each lists and counts a campaign only when its own TLP is open. GraphQL follows none of these links; a restricted report's link lists are null (its ids, dates and counts stay). The STIX export is unchanged: it marks each relationship with the most restrictive level of its endpoints and `r.tlp`.

**GraphQL service (default port 4001):** `GET /health` returns **HTTP 200** only when Neo4j is healthy (the same `Neo4jClient.health_check()`: ping + APOC) and **503** when the driver is missing or the check fails, which suits strict load-balancer and Kubernetes probes. The body holds `status`, `neo4j_connected` and `git_sha`, as on the REST API. The other REST routes check only that the driver is connected (`Neo4jClient.is_connected()`, a fast check) before they query, and answer 503 while it is not.

### Example Queries

#### Search Indicator
```bash
# Defanged/mixed-case paste is fine — the value is canonicalized
# (refang + NFC + case-fold) to the graph's merge key before lookup.
curl -X POST http://localhost:8000/search/indicator \
  -H "Content-Type: application/json" \
  -H "X-API-Key: $EDGEGUARD_API_KEY" \
  -d '{
    "value": "hxxp://evil[.]com/payload",
    "indicator_type": "url"
  }'
```

#### Natural Language Query
```bash
curl -X POST http://localhost:8000/query \
  -H "Content-Type: application/json" \
  -H "X-API-Key: $EDGEGUARD_API_KEY" \
  -d '{
    "query": "Find malware targeting energy sector",
    "zone": "energy",
    "limit": 10
  }'
```

#### Get Zone Threats
```bash
curl -H "X-API-Key: $EDGEGUARD_API_KEY" \
  "http://localhost:8000/zone/healthcare?limit=20"
```

> Alert enrichment has no REST endpoint — ResilMesh alerts arrive on the
> NATS subjects below and `src/alert_processor.py` enriches them against the graph.
> **Publishing the enriched response back is not wired:** the handler
> returns the response to its caller and the only `publish` in the code is the
> `NATSClient.publish` method itself. Subject, response schema and delivery guarantees
> are pending agreement with ResilMesh; the planned work is listed in
> [ROADMAP.md § ResilMesh integration](ROADMAP.md#resilmesh-integration).

---

## NATS Topics

### Subscribe (EdgeGuard ← ResilMesh)

| Topic | Description | Status |
|-------|-------------|------------------|
| `resilmesh.alerts.zone.*` (`healthcare`, `energy`, `finance`, `global`) | Zone alerts → `alert_processor.handle_resilmesh_alert` | **Implemented** as a wildcard subscription. No deployable consumer service yet (no compose service, DAG task or CLI command); `demo/alert_enrichment_demo.py` runs the enrichment read-only against the configured Neo4j, without NATS ([DEMO.md](DEMO.md)). |
| `resilmesh.threats.zone.{zone}` | Zone-specific threat intel | Planned — nothing subscribes or publishes |
| `resilmesh.cve.kev` | Known Exploited Vulnerabilities | Planned — nothing subscribes or publishes |

### Publish (EdgeGuard → ResilMesh)

| Topic | Description | Status |
|-------|-------------|------------------|
| `resilmesh.enriched.alerts` | Enriched alert responses | Planned — the response is built but not published (see the note above) |
| `resilmesh.threats.cross_zone` | Cross-zone threat alerts | Planned — no code path |

---

## Alert Format

### Input (ResilMesh → EdgeGuard)

```json
{
  "alert_id": "wazuh-001",
  "source": "wazuh",
  "zone": "healthcare",
  "timestamp": "2026-03-07T10:30:00Z",
  "tags": ["healthcare", "finance"],
  "threat": {
    "indicator": "192.168.1.100",
    "type": "ip",
    "malware": "TrickBot",
    "cve": "CVE-2021-43297",
    "description": "Suspected TrickBot C2 communication",
    "severity": 9,
    "source_ip": "192.168.1.100",
    "dest_ip": "185.220.101.45",
    "hostname": "hospital-server-01",
    "user": "admin",
    "device_type": "MRI Scanner",
    "protocol": "IEC61850"
  }
}
```

### Output (EdgeGuard → ResilMesh)

The response is the `EnrichedAlert` dataclass of `src/alert_processor.py` serialised with
`to_dict()`. Publishing it back to NATS is not implemented yet (the processor returns it to its
caller). The schema, with placeholders in angle brackets (the list entries are objects,
as the code builds them):

```json
{
  "alert_id": "wazuh-001",
  "enriched": true,
  "edgeguard_version": "<CalVer from pyproject.toml>",
  "latency_ms": "<milliseconds>",
  "query_metadata": {
    "indicator_found": "<true | false>",
    "malware_found": "<true | false>",
    "actor_found": "<true | false>",
    "techniques_found": "<count>",
    "cves_found": "<count>",
    "assets_found": 0,
    "users_found": 0
  },
  "enrichment": {
    "indicator": "<canonical indicator value>",
    "indicator_type": "<graph type: ipv4, ipv6, domain, url, hash, ...>",
    "known_malware": [{"name": "<malware>", "family": null, "malware_types": ["<type>"], "description": "<text or null>"}],
    "threat_actors": [{"name": "<actor>", "aliases": ["<alias>"], "description": "<text or null>"}],
    "techniques": [{"mitre_id": "<T####>", "name": "<technique>", "description": "<text or null>"}],
    "cves": [{"cve_id": "<CVE id>", "cvss_score": "<score or null>", "severity": "<severity or null>",
              "evidence": [{"relationship": "<EXPLOITS | INDICATES>", "match_type": "<cve_tag | otx_pulse>",
                            "meaning": "<the indicator's own CVE tag | named in the same OTX report as the indicator>"}]}],
    "assets": [],
    "users": [],
    "confidence": "<the indicator's confidence_score>",
    "first_seen": "<per source its first-seen claim, else its latest report: the earliest, never after the first import>",
    "last_updated": "<per source its own date first: the last-seen claim, else its latest report when the source dated it, else the first-seen claim, else the MISP record time; the latest; the last update when no source dated it>",
    "sectors_affected": ["<zone>"],
    "cross_zone_detected": "<true when more than one zone>",
    "recommendations": ["<generated from the fields above>"]
  },
  "original_alert": { "...": "copy of the incoming alert" }
}
```

What the enrichment reads: `(Indicator)-[:INDICATES]->(Malware)`, `(Malware)-[:ATTRIBUTED_TO]->(ThreatActor)`,
`(ThreatActor)-[:EMPLOYS_TECHNIQUE]->(Technique)`, `(Indicator)-[:EXPLOITS]->` a `CVE` or
`Vulnerability` node (the indicator's own CVE tag, which no collector writes) and `(Indicator)-[:INDICATES]->(CVE)`
(a CVE named in the same OTX report as the indicator). Each of these links counts only when it is open (*Restricted links* above): a restricted link adds no malware, actor, technique or CVE, and no count. `cves` has one entry per CVE id; `evidence` lists each
link of the CVE once (relationship type, `match_type`, meaning), the indicator's own claim first, and the
recommendation for a CVE linked only by the same report says so. The score and
severity are taken as a pair from one node: the `CVE` node's (a null score with severity `UNKNOWN` when
the CVE has no CVSS), or the `Vulnerability` node's when no `CVE` node of that id states them. A
CVE the alert names is listed with `"source": "alert"`, a malware the alert names with the
description `From alert (not in graph)`. `known_malware[].family` is always null: no writer sets a `family`
property on `Malware` nodes (the family a feed gives an indicator is `Indicator.malware_family`). `assets` and
`users` stay empty: no code path writes
`(Alert)-[:TARGETS]->(Asset)` or `(Alert)-[:INVOLVES_USER]->(User)`.

`enriched` is `true` only when every enrichment query answered. When one failed, the answer is
`enriched: false` with the reason in `query_metadata.error`, from `process_alert` and from the read-only
`enrich_alert_read_only` of the demo ([DEMO.md](DEMO.md)) alike, and the `Alert` node stores both (`enriched: false` and no answer when the database is gone by then). The parts of
`enrichment` that were not read then hold their defaults (empty lists, confidence `0.0`), so read `enriched` before
taking an empty list as "nothing known". The reason is fixed text: `Graph database unavailable`, or
`Enrichment query failed` with Neo4j's status code when the server gave one; the driver's own message goes to the log
only, because it names the server. An alert that is rejected, that names no indicator, or that finds no database is
`enriched: false` with its reason and an empty `enrichment`.

---

## Performance targets

The values below are design targets. None of them is measured in production today: the API
exposes no latency histogram, the alert enrichment path has no deployed consumer, and no load
test has been run against the edge deployment. They
are the acceptance thresholds for a future measurement, not guarantees.

| Metric | Target | Measurement (planned) |
|--------|--------|-------------|
| Graph query latency (median) | <100-150ms | Neo4j query log |
| End-to-end p95 response | ≤2.0 seconds | API response time |
| Alert enrichment latency | <200ms | Enrichment pipeline |
| Cross-zone threat query | <300ms | Multi-zone queries |
| Node creation | <50ms | Individual MERGE |
| Relationship creation | <30ms | Individual MERGE |

---

## Type Mapping

### Indicator Type Normalization

| Input type (ResilMesh alert or MISP attribute) | EdgeGuard Type | Detection |
|----------------|----------------|-----------|
| `ip` | `ipv4` or `ipv6` | The address, parsed with Python's `ipaddress` |
| `ip-src`, `ip-dst` (MISP) | `ipv4` or `ipv6` | The address decides (`ioc_normalize.ip_address_type`; CIDR blocks and `address\|port` values included), because MISP has one type for both families; a value that is not an address stays `ipv4` |
| `ipv4` | `ipv4` | Direct mapping |
| `ipv6` | `ipv6` | Direct mapping |
| `domain`, `hostname` | `domain` | Direct mapping |
| `file_hash`, `md5`, `sha1`, `sha256`, `sha512` | `hash` | Direct mapping: one type for every file digest |
| `x509-fingerprint-sha1` (MISP) | `x509-fingerprint-sha1` | Direct mapping: the SHA-1 fingerprint of a TLS certificate (SSL Blacklist), not a file hash |
| `url` | `url` | Direct mapping |
| `email`, `email-src`, `email-dst` | `email` | Direct mapping |

**Read-side lookup canonicalization:** the table above
describes the *write* side. Every read entrypoint that
resolves analyst/sensor input against the graph — REST
`POST /search/indicator`, the STIX export
(`/stix/export/{object_type}/{identifier}`), and NATS alert enrichment —
first passes the input through `src/ioc_normalize.py::canonicalize_lookup`:
defang reversal (`hxxp://` → `http://`, `1.2.3[.]4` → `1.2.3.4`), Unicode
NFC, case-folding to the write-side merge key (a `url` gets its scheme and
host lower-cased and keeps the case of its path, as the write side keys it,
and so does any `scheme://host` value given without a type:
[KNOWLEDGE_GRAPH.md § Indicator identity](KNOWLEDGE_GRAPH.md#indicator-identity)), and full write-side
`TYPE_MAPPING` parity (e.g. `hostname` → `domain`, `btc` → `bitcoin`, MISP
`text` → `unknown`; blank/`unknown` types are shape-inferred). This
guarantees a lookup keys the same `(indicator_type, value)` node the MISP
sync MERGEd; a parity test pins the read- and write-side vocabularies
together so they cannot drift.

**Indicator-type filters:** the `indicator_type` filters of
`GET /indicators`, `GET /export/wazuh/cdb` and the GraphQL `indicators`
query accept `md5` / `sha1` / `sha256` / `sha512` and select the `hash`
nodes whose value is a hexadecimal string of that digest's length (32 /
40 / 64 / 128; `ioc_normalize.indicator_type_filter`), because the sync
stores every file digest as `hash`. `hash` selects every file digest; any
other type is compared as given.

---

## Configuration

### Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `NEO4J_URI` | `bolt://localhost:7687` | Neo4j connection URI |
| `NEO4J_USER` | `neo4j` | Neo4j username |
| `NEO4J_PASSWORD` | - | Neo4j password |
| `NATS_SERVERS` | - | Documented NATS server URLs. No code path reads this variable today: `NATSClient` receives its server list from its caller and no consumer service is deployed (see *NATS Topics*). |
| `MISP_URL` | `https://localhost:8443` | MISP instance URL |
| `MISP_API_KEY` | - | MISP API key |
| `EDGEGUARD_MISP_HTTP_HOST` | (unset) | Optional HTTP `Host` when URL hostname ≠ Apache `ServerName` (e.g. Docker DNS `misp_misp_1` vs vhost `misp-edgeguard`). See [MISP_SOURCES.md](MISP_SOURCES.md). |
| `EDGEGUARD_NEO4J_SYNC_CHUNK_SIZE` | `500` | MISP→Neo4j (`run_misp_to_neo4j`): max **parsed items** per **Python** merge chunk (RAM). **`0`** or **`all`** = single pass (OOM risk). **Not** the MISP event search page size — see [COLLECTION_AND_SYNC_LIMITS.md](COLLECTION_AND_SYNC_LIMITS.md). |
| `EDGEGUARD_MISP_PREFETCH_EXISTING_ATTRS` | `true` | **`MISPWriter`**: before push, prefetch existing **`(type, value)`** on the **target** MISP event and skip duplicates. |
| `EDGEGUARD_OTX_INCREMENTAL_LOOKBACK_DAYS` | `3` | **OTX** scheduled runs: initial **`modified_since`** lookback when no incremental cursor. |
| `EDGEGUARD_OTX_INCREMENTAL_OVERLAP_SEC` | `300` | **OTX**: subtracted from the stored cursor when querying `modified_since` (clock skew / API timing). |
| `EDGEGUARD_OTX_INCREMENTAL_MAX_PAGES` | `25` | **OTX**: max API pages per scheduled run. |
| `EDGEGUARD_MITRE_CONDITIONAL_GET` | `true` | **MITRE** scheduled runs: **`If-None-Match`** / **ETag**; **304** skips download. Baseline still fetches full bundle. |
| `EDGEGUARD_MISP_BATCH_THROTTLE_SEC` | `5.0` | Pause (seconds) between each batch of 500 attributes pushed to MISP, and after every 50 attribute edits (NVD incremental updates, CISA KEV in-place edits, re-reported-indicator refreshes). Prevents memory exhaustion on large events. |
| `EDGEGUARD_MISP_EVENT_FETCH_THROTTLE_SEC` | `2.0` | Pause (seconds) between fetching consecutive MISP events during sync. |
| `EDGEGUARD_MAX_EVENT_ATTRIBUTES` | `50000` | Events exceeding this attribute count are deferred until the smaller events are done (small events first; curated package events after all others). `0` = disable. |
| `EDGEGUARD_MISP_PAGE_SIZE` | `500` | MISP `/events/index` page size used by the **primary** index path in `run_misp_to_neo4j._fetch_edgeguard_events_via_requests_index`. |
| `EDGEGUARD_MISP_MAX_PAGES` | `100` | MISP `/events/index` page cap on the primary index path. A listing that reaches the cap with a full last page fails the sync run (events beyond the cap were not listed; the DAG keeps its cursor), also when no EdgeGuard event was listed; raise it when the index for the window can exceed `EDGEGUARD_MISP_MAX_PAGES` × `EDGEGUARD_MISP_PAGE_SIZE` rows (50,000 by default). A page that fails after the first raises `_MispFallbackHardError`. |
| `EDGEGUARD_BASELINE_LOCK_MAX_AGE_SEC` | `172800` (48h) | Age after which the `baseline_lock` sentinel is pruned when no run state decides: a failed `edgeguard_baseline` run (kept so that it can be resumed), a run whose state the Airflow REST API does not give, or a legacy process sentinel written on another host. 48h gives a 16h buffer above the baseline's 32h `dagrun_timeout`. See `src/baseline_lock.py`. |
| `EDGEGUARD_API_KEY` | - | Shared secret for the REST and GraphQL data endpoints (`X-API-Key`); required when `EDGEGUARD_ENV` is production (unset or empty counts as production). |
| `EDGEGUARD_ENV` | - (production) | Environment name; `dev`, `development`, `local`, `staging`, `test` are non-production. Forwarded to every container by `docker-compose.yml`. |
| `EDGEGUARD_API_HOST` / `EDGEGUARD_API_PORT` / `EDGEGUARD_API_WORKERS` | `127.0.0.1` / `8000` / `1` | REST bind address, port and worker count (compose: `0.0.0.0`, 8000 published on loopback, 2 workers). |
| `EDGEGUARD_GRAPHQL_HOST` / `EDGEGUARD_GRAPHQL_PORT` / `EDGEGUARD_GRAPHQL_WORKERS` / `EDGEGUARD_GRAPHQL_PLAYGROUND` / `EDGEGUARD_GRAPHQL_MAX_DEPTH` | `127.0.0.1` / `4001` / `1` / `false` / code default | GraphQL bind, port, workers, interactive explorer, query depth cap. |
| `EDGEGUARD_CORS_ORIGINS` | `http://localhost,http://localhost:3000` | CORS allowlist of both APIs (comma-separated). |
| `EDGEGUARD_MAX_BODY_BYTES` | `1048576` | Request body cap of both APIs. |
| `EDGEGUARD_ALLOW_UNAUTH` | - | Last-resort opt-in to start an API without a key on a non-loopback bind (documented in `.env.example`). |
| `EDGEGUARD_ENABLE_ADMIN_QUERY` / `EDGEGUARD_ADMIN_TOKEN` | `false` / - | Raw Cypher route `POST /admin/query` and its token. |
| `LOG_LEVEL` | `INFO` | Logging level |

**Internal constants (no env override today; tune by editing `src/run_misp_to_neo4j.py` or `src/collectors/misp_writer.py`):**

| Constant | Value | Where | Why |
|----------|-------|-------|-----|
| `_FALLBACK_PAGE_SIZE` | `500` | `fetch_edgeguard_events` | PyMISP / requests-restSearch fallback per-page batch; the fallback asks for event headers only (`metadata`) with `eventinfo` `%EdgeGuard%` and keeps EdgeGuard rows client-side |
| `_FALLBACK_MAX_PAGES` | `200` | `fetch_edgeguard_events` | 100K-event safety cap on fallback. Hitting it raises `_MispFallbackHardError`. |
| `EVENT_LOOKUP_PAGE_SIZE` | `500` | `MISPWriter._restsearch_events_for_name` | Event headers per page of the writer's event lookup (`eventinfo` exact name + `metadata`) |
| `EVENT_LOOKUP_MAX_PAGES` | `40` | `MISPWriter._restsearch_events_for_name` | Pages the lookup reads on a MISP older than 2.4.177, which ignores `eventinfo`; reaching the cap fails the lookup and creates no event |

**Collection vs sync limits (baseline caps, incremental caps, MISP prefetch, OTX/MITRE incremental env, MISP restSearch fallback `500` per page, Neo4j chunk `500`, `MISPCollector` internals):** [COLLECTION_AND_SYNC_LIMITS.md](COLLECTION_AND_SYNC_LIMITS.md).

---

*Technical Specification Version: 2.0*
*For ResilMesh Engineers*

---

_Last updated: 2026-12-25_

## History

- 2026-12-25 — Alert enrichment: a failed query answers and stores `enriched: false` with a reason that names no server (`process_alert` said `true`).
- 2026-12-25 — The REST and the GraphQL API start without Neo4j and connect when it is there; `/admin/query` answers with nodes, relationships, paths and times.
- 2026-12-24 — Campaigns: a campaign with an open link is open and built from its open links only.
- 2026-12-24 — `EMPLOYS_TECHNIQUE` starts at an actor only.
- 2026-12-24 — `/admin/query`: what it refuses.
- 2026-12-24 — Restricted nodes: one predicate for every route, resolver, export and the alert enrichment; `Indicator.attack_ids` come from the open OTX reports.
- 2026-12-23 — Link compiler: `REFERS_TO` between a finding and its CVE is compiled at the sync's settle and in step 2d; the enrichment job that wrote it is gone.
- 2026-12-23 — Relationship schema: `TARGETS` and `AFFECTS` are written by the link compiler from the source records, with the records' levels (`tlp`, `restricted_refs`).
- 2026-12-23 — Relationship schema: `EXPLOITS` from an Indicator is written by the link compiler, at its MISP attribute's confidence (at least 0.7).
- 2026-12-23 — Relationship schema: `USES_MALWARE`, `USES_TOOL` and `EXPLOITS` from a ThreatActor or a Malware are written by the link compiler (ATT&CK's lists, the curated claims).
- 2026-12-23 — Relationship schema: `INDICATES` Indicator → Malware also from an OTX report that no longer lists the indicator, while the indicator's own record cites it.
- 2026-12-23 — Relationship schema: `USES_TECHNIQUE` from an Indicator is written by the link compiler from the OTX report links.
- 2026-12-23 — Relationship schema: the technique links of actors and malware are written by the link compiler (ATT&CK's list, the OTX report links, the nodes' facts).
- 2026-12-23 — Relationship schema: `IN_TACTIC`, `SUBTECHNIQUE_OF` and `IMPLEMENTS_TECHNIQUE` from a Tool name the link compiler as their writer.
- 2026-12-22 — Relationship schema: `INDICATES` Indicator → `CVE` also from an OTX report that no longer lists the indicator, while the indicator's own record cites it.
- 2026-12-19 — Link compiler (S2c): `Indicator.several_actor_pulses` is no longer read by a link writer or check (the records' marks are). `ATTRIBUTED_TO` and both `INDICATES` rows name the link compiler (the sync's settle and build step 2d) as their writer and the fields of `link_tlp.derive`; the sync path and the per-pulse caps are gone; the node's pulse lists are no longer read by a link writer.
- 2026-12-19 — Link records (S1b): `SOURCED_FROM.record_tlps` on the item edges; their events, refs, zones and `tlp` follow the entries. `SOURCED_FROM.link_facts` (internal, never exported, like `record_tlps`) and the curated claim edge's shape. Node schema: `Malware` and `ThreatActor` list `pulse_ids` and `reported_techniques` (build step 1c); `ThreatActor` also `uses_malware`, `uses_tools` and `merged_from`.
- 2026-11-30 — Relationship schema: the `otx_pulse` `EMPLOYS_TECHNIQUE` / `IMPLEMENTS_TECHNIQUE` links come from the report links of one OTX report (not `reported_techniques`) and, with steps 5 and 6, carry the restricted lists, `attribute_tlp` and `tlp`.
- 2026-11-29 — Relationship schema: a link built from records keeps its open and restricted assertions apart; new link properties `restricted_refs`, `restricted_event_ids`, `claim_tlps`, `attribute_tlp` and `tlp`, `SOURCED_FROM.tlp`, and the report node key `link_tlp_settled`; a curated claim's level goes to `claim_tlps` (every link a claim touched carried the package's level in `tlp`). "Restricted links" names the links that carry a level: a link the sync writes carries the least level of its assertions, the links the relationship build derives set none of their own yet.
- 2026-11-29 — Restricted links: the actor summary, `/graph/explore`, `/search/indicator` and the alert enrichment read a link only when it is open, and a campaign only when its own TLP is open; a restricted claim or campaign is neither listed nor counted. A report's own link stays in `/search/indicator`. `/zone/{zone}`, `POST /query` and the GraphQL `campaigns` list leave out a restricted campaign. GraphQL follows none of these links.
- 2026-11-29 — `/search`: each word is a quoted phrase, so a word the analyzer splits into several tokens (a CVE id, an advisory id, `a/b`) matches as a whole; the tokens of an escaped word were ORed, and a CVE id found unrelated reports.
- 2026-11-28 — Node schema: the first block is the `CVE` node EdgeGuard writes (it was headed `Vulnerability`); `Vulnerability (ResilMesh)` is the scanner's finding, with `cve_id`, which EdgeGuard does not write or rank.
- 2026-11-28 — Constraints: the schema setup drops the compound keys of v2026.3.28 only in their old shape, so it no longer drops and rebuilds the live keys at every startup; a constraint it cannot create is a WARNING and an error.
- 2026-11-28 — Constraints: 20, none on `Vulnerability` (ResilMesh's finding, several per `cve_id`); the old key `vulnerability_key` is dropped only in a shape EdgeGuard declared.
- 2026-11-28 — Report routes: each linked node counted and listed once, edge facts from EdgeGuard's own link only; `/vulnerabilities/{cve_id}/advisories` and the actor summary count open reports only (`restricted_total` removed); the stated-value filters of `/reports` match open reports only; an identifier over 300 characters is the fixed 404; the access log keeps paths without query strings; the report view fields are typed in the OpenAPI document.
- 2026-11-28 — STIX: the `report` export type (`report_object_refs` in `/stix/types`), CISA ICS advisories in `cve` bundles and extension definition 1.8.0 with the report properties and the NVD, KEV, ATT&CK and file node facts.
- 2026-11-28 — `/actors/{name}/summary`: `sophistication` and `motivation` are deprecated and always null (no source gives them).
- 2026-11-28 — REST: `/reports`, `/reports/{identifier}`, `/vulnerabilities/{cve_id}/advisories` and the full-text `/search`; the actor summary lists the newest open threat reports that name the actor.
- 2026-11-28 — GraphQL and `/graph/explore` no longer return `version_constraints`, `sandbox_verdicts` or `abuse_categories` (no writer fills them).
- 2026-11-28 — `EDGEGUARD_MAX_EVENT_ATTRIBUTES`: curated package events are synced after the deferred large events.
- 2026-11-28 — CVE: the NVD and KEV source facts are node properties (`nvd_vuln_status`, the tagged URLs with their `_truncated` flags, `cna_vendors` / `cna_products`, the KEV texts, ids and names), with `cwe_names` and `cvss_scored_by`; CVSS sub-nodes carry `scored_by` and `score_type`; `reference_urls` are ranked by tag; ranked descriptions carry `description_truncated` and `description_length`.
- 2026-11-28 — ATT&CK: `platforms`, `attack_domains`, `attack_url`, tool `aliases` and `revoked_ids` on MITRE's nodes; `Technique.detection` and the actor fields `sophistication`, `primary_motivation`, `resource_level` are no longer written.
- 2026-11-28 — Indicator schema: `file_md5`, `file_sha1`, `file_size` and `threat_category` on hash Indicators; `url_status` follows the URLhaus edge; `yara_rules` / `sigma_rules` absent without any; `abuse_categories` not written; the list-source facts are on the `SOURCED_FROM` edge, four of them (`malware_family`, `malware_malpedia`, `reference`, `reporter`) also on the node (the text listed them as not on the node yet); the relationship table's `SOURCED_FROM` row names them.
- 2026-11-28 — Report node schema, review: a restricted report node holds no stated name list of the link phase; `src/text_search.py` holds the full-text index names and definitions.
- 2026-11-28 — Node schema: `ThreatReport` and `VulnerabilityAdvisory`, the report nodes the sync writes from MISP's report records, with their `SOURCED_FROM` shape; indexes: their `published` and the full-text indexes `report_text` and `entity_text` (52 EdgeGuard index statements); `/search/indicator` lists report neighbours through the report projection, `/admin/query` returns them raw.
- 2026-11-28 — CVE schema, review: the NVD-enriched `affected_products` line also says NVD's CPE URIs only.
- 2026-11-28 — Relationship schema: the advisory links `ADVISES_ON_CVE` and `STATES_DEPLOYMENT_SECTOR` and the common properties of the report links; CVE: `affected_products` holds NVD's CPE URIs only (no other record writes it).
- 2026-11-08 — Indicator: `domain`, `hostnames` and `abuse_categories` are set by no sync path; the list-source fields of `TF_META` stay in MISP; `targeted_countries` comes only from a white, clear or green pulse. Technique: no `platforms` property (ATT&CK's platforms are in the record's `raw_data` on `SOURCED_FROM`); `detection` is always an empty string, since MISP holds no ATT&CK detection text.
- 2026-11-07 — CVE: MISP's `NVD_META` holds the source's whole description and the source facts not yet on the node (NVD analysis state, tagged references, CNA pairs, CVSS scorers, CWE names, KEV notes, CWE ids and forensic-triage flag).
- 2026-11-07 — Descriptions: at most 1,000 characters on `CVE` and `Vulnerability` and 500 on `Malware`, `ThreatActor`, `Tool`, `Technique` and `Tactic`, markup stripped and cut at a sentence or word end by the sync (`src/text_caps.py`).
- 2026-11-07 — Constraints `threatreport_key` and `vulnerabilityadvisory_key` (`record_ref`) for the report labels, created before any sync writes their nodes.
- 2026-11-06 — `RUNS`, `PART_OF_CAMPAIGN`: an indicator of a malware many actors share joins a campaign only through a link that a record reporting it cites; a campaign is deleted when its actor has no campaign evidence left.
- 2026-11-02 — Node schema: `Malware` no longer lists `family`, which no writer sets, and `known_malware[].family` of the alert enrichment is null (the schema and the sample showed a family); `deprecated` is listed on `Malware`, `ThreatActor` and `Tool`, and on `Tactic` with its clearing by an ATT&CK record (it was listed set-only on `Tactic`). A campaign's `last_seen` and the enrichment's `last_updated` take per source its own date first, the first-seen claim before the MISP record time (they named the last-seen claim, else the latest report). `EDGEGUARD_BASELINE_LOCK_MAX_AGE_SEC`: the age applies when no run state decides (it was described as a cross-host TTL).
- 2026-11-02 — Read-side lookup canonicalization: a `url`, and a `scheme://host` value given without a type, is looked up with its scheme and host lower-cased, as the write side now keys a `url`.
- 2026-11-02 — `ATTRIBUTED_TO`: `match_type='exact'` (Q2) is on no link: no collector, sync path or merge writes `Malware.attributed_to`, so `build_relationships.py` step 2 runs no query and no link carries this label.
- 2026-11-02 — `CVE.published` / `last_modified`: a STIX import is no longer named among the records that fill them (the command-line STIX import is removed).
- 2026-11-01 — `CVE` properties: the MISP → Neo4j sync writes CVEs in batches (`merge_cves_batch`, each CVE as `merge_cve` writes it); the comment named `merge_cve` as the sync's path.
- 2026-11-01 — `Malware` and `ThreatActor` carry the ATT&CK id of a MITRE record (`mitre_id`); `deprecated` is cleared by an ATT&CK record of the active object (it was never cleared).
- 2026-10-25 — `GET /indicators`: the `source` filter takes a source's canonical id or a variant (until then only the canonical id matched).
- 2026-10-25 — Campaign `first_seen` / `last_seen` and the alert enrichment's `first_seen` / `last_updated`: the seen dates of the indicators (a source's claim, else its latest report; the first seen never after the first import), not EdgeGuard's import and update times for indicators without a claim.
- 2026-10-23 — The GraphQL `/health` behaviour and body and the REST routes' connection check are described here; the page pointed to a README table, which this page replaces; the note on the NATS response points to ROADMAP.md, which lists the planned work (it pointed to a to-do list in RESILMESH_INTEROPERABILITY.md § 8.6).
- 2026-10-21 — A campaign and its `RUNS` / `PART_OF_CAMPAIGN` links carry the most restrictive TLP of the links they rest on (`build_campaign_nodes`): a campaign built on a curated-package claim was exported at the deployment default (TLP:WHITE) while its links named the package's source, claim ids and MISP event.
- 2026-10-18 — `INDICATES` from an Indicator to a `CVE` named in the same OTX pulse (`otx_pulse`, 0.6); the alert enrichment reads it, and each CVE entry names its links (`evidence`).
- 2026-10-18 — `TARGETS` to a sector an OTX pulse's own industries state carries `otx_industries`, 0.6 (it was `zone_classification`).
- 2026-10-18 — `GET /health` reports the deployed commit as `git_sha` (`EDGEGUARD_GIT_SHA`).
- 2026-10-18 — `USES_TECHNIQUE` from an OTX pulse's ATT&CK ids (`otx_attack_ids`, step 8) is created at 0.6, the confidence of every other link from those ids (it was 0.85).
- 2026-10-18 — STIX export row: times from the graph (byte-identical re-exports), indicator `confidence` and `valid_until`, the `X-EdgeGuard-Git-Sha` header.
- 2026-10-18 — The `INDICATES` row no longer names the removed co-occurrence calibration job.
- 2026-10-18 — Removed the procedures for data written by earlier versions (the project re-baselines after larger changes).
- 2026-10-17 — Rewritten as a guide to current behaviour: change notes moved to this history, the handling of data from earlier versions to the appendix.
- 2026-10-17 — Corrected against the code: a CVE's `confidence_score` is 0.5 from the MISP sync and does not mark KEV entries; NVD and CISA KEV ownership of CVE properties; Technique fields and the Tactic, Campaign and Sector schemas; the `SOURCED_FROM` properties; `HAS_CVSS_v*` in both directions; 19 UNIQUE constraints; the uuid indexes EdgeGuard creates on ResilMesh labels instead of ResilMesh indexes no code creates; `EDGEGUARD_MISP_MAX_PAGES` (a listing that reaches the cap fails the sync run), `EDGEGUARD_MISP_BATCH_THROTTLE_SEC`, `EDGEGUARD_OTX_INCREMENTAL_OVERLAP_SEC` and the `MISP_URL` default.
- 2026-10-16 — Links to a `Sector` name only the feeds that gave the sector; `AFFECTS` is `advisory_sector` (0.9) where CISA's ICS advisory states the sector.
- 2026-10-16 — One indicator aging rule for every Indicator: the report and aging properties on `Indicator` (`last_reported_*`, `last_recorded_at`, `source_confidence`, `aging_*`, `active`, `retired_*`), evaluated at the database's time and never moved backwards; `CVE.active` set on create only; `/zone/{zone}` and the Wazuh CDB list ordered by the latest report (they read `last_updated`); STIX extension definition 1.7.0.
- 2026-10-16 — Descriptions of CVE, Vulnerability, Malware, ThreatActor, Tool and Technique chosen by a fixed source ranking and named in `description_source`; STIX extension definition 1.6.0.
- 2026-10-16 — Campaigns rest on `ATTRIBUTED_TO` or `USES_MALWARE` (`evidence_types`; a campaign without evidence is deleted); the actor summary returns `malware_used`; STIX extension definition 1.5.0.
- 2026-10-16 — Alert enrichment reads `(Indicator)-[:EXPLOITS]->` a `CVE` or `Vulnerability` node (it read `INDICATES` to a `Vulnerability`, which nothing writes, and listed only a CVE the alert named); the Output sample shows the objects the code builds (it showed plain strings); the read-only demo replaced the removed mock.
- 2026-10-16 — `Indicator.several_actor_pulses`; the writer's event lookup constants; the restSearch fallback asks for EdgeGuard event headers only, 500 per page (the doc named a single 1000-event search).
- 2026-10-15 — Malware named without the ATT&CK software id suffix, with `aliases` and `merged_from` (twin merge); MITRE's record sets the Malware, ThreatActor and Tool descriptions, NVD's record the CVE description, `published` and `last_modified`; an OTX pulse reference is never a CVE description.
- 2026-10-15 — Same-pulse `ATTRIBUTED_TO` only from a pulse whose actors are one actor; `pulse_malware_actor_pairs` carry the pulse (`family::adversary::pulse`).
- 2026-10-15 — API table matched to the code: REST `/health` answers 503 while degraded; the actor summary returns campaigns (it said indicators); the `/admin/query` body is `cypher` with `parameters`; `/search/indicator` answers with the resolved type's indicator and only its neighbours, in a stable order with `relationships`; md5 / sha1 / sha256 / sha512 filters select `hash` indicators by length (they never matched); the Wazuh CDB export keeps the newest entries under its cap and reports a cut list (it kept the alphabetically first keys); `/stix/types` lists `relationship_mappings`; the Graph Explorer's default view is `(Indicator)-[:INDICATES]->(Malware)`.
- 2026-10-15 — STIX export of every graph relationship with a STIX form, each SRO with its provenance (extension definition 1.1.0), then NVD's record status (1.2.0), `x_edgeguard_cited_ids` / `x_edgeguard_merged_from` (1.3.0), and FIRST EPSS with CISA's SSVC (1.4.0).
- 2026-10-15 — CVE properties `epss_*` and `ssvc_*`; `attack_vector` in NVD's words from the CVSS that gives the score (it was the vector letter, `UNKNOWN` or a KEV/OTX default); MISP `ip-src` / `ip-dst` resolve to `ipv4` or `ipv6` (IPv6 addresses were stored as `ipv4`); SSL Blacklist fingerprints typed `x509-fingerprint-sha1` (they were file hashes); relationship table completed; the three bridge relationships marked planned.
- 2026-10-14 — CVE score from the first CVSS (v3.1 → v3.0 → v2 → v4.0) with `cvss_version`, a null score and severity `UNKNOWN` without CVSS; `known_ransomware_use`.
- 2026-10-14 — Every relationship built from the sources carries `sources[]`, `source_refs[]` and `misp_event_ids[]`, and `source_id`, `source_ids` and `report_ids` were dropped from relationships; campaign membership renamed from `PART_OF` to `PART_OF_CAMPAIGN`; curated packages add claims to existing links.
- 2026-10-13 — VirusTotal `threat_label` and the URLhaus / Feodo Tracker fields `url_status` / `last_online` reach the graph.
- 2026-10-11 — Shared-database contract: EdgeGuard creates no UNIQUE constraint on the ResilMesh labels `Device`, `NetworkService`, `SoftwareVersion`, `Application`, `Role` and `User` (earlier builds did).
- 2026-10-11 — The interactive API documentation routes require the key in production.
- 2026-10-10 — Report-scoped linking: same-pulse `INDICATES` / `ATTRIBUTED_TO` (`otx_pulse`) replaced whole-event co-occurrence, so the `misp_cooccurrence` level is no longer written; OTX pulse techniques as `reported_techniques`; `SUBTECHNIQUE_OF`, `USES_MALWARE` / `USES_TOOL` and `TARGETS` from actors and malware added.
- 2026-06-12 — `GET /export/wazuh/cdb` added, the first Wazuh integration deliverable.
- 2026-06-11 — API Endpoints table rewritten against the routes of `src/query_api.py` (no `GET /stats` or `POST /enrich`; alert enrichment is NATS-based); the `cve_cvss_score` and `cve_cisa_exploit_add` indexes for GraphRAG retrieval; read-side lookup canonicalization (`ioc_normalize.canonicalize_lookup`).
- 2026-04-26 — Constraints corrected: no constraint includes `tag` (provenance lives on `SOURCED_FROM` edges); env settings and edge names corrected.
- 2026-04-24 — `EDGEGUARD_BASELINE_LOCK_MAX_AGE_SEC` default raised from 24 h to 48 h; the restSearch fallback pages 500 events per page and raises `_MispFallbackHardError` at its page cap.
- 2026-04-17 — The `indicator_original_source` / `vulnerability_original_source` indexes removed (the property had no readers); the indexes on scalar MISP ids removed in favour of `misp_event_ids[]` / `misp_attribute_ids[]`.
- 2026-04-16 — Deterministic node `uuid` (`src/node_identity.py`).
- 2026-04-15 — The generic `USES` technique edge split into `EMPLOYS_TECHNIQUE` and `IMPLEMENTS_TECHNIQUE`.
- 2026-03-28 — First version.
