# Neo4j sample queries (EdgeGuard)

Run these in Neo4j Browser (e.g. `http://localhost:7474`).

> This is an illustrative operator cookbook. The full **test-pinned analyst
> query catalog** (19 GraphRAG shapes: IOC triage, sector relevance, CVE/KEV
> prioritization, ATT&CK hunting, actor investigation) lives in
> `tests/test_cypher_query_catalog.py::_TI_GRAPHRAG` and runs against the
> live graph via `scripts/run_cypher_catalog_http.py`.

> **Restricted data.** Neo4j Browser passes no TLP gate: these queries also return
> nodes and links that only amber or red records state. Before you pass a result on,
> keep the open ones: `n.tlp IN ['white', 'clear', 'green']` on every node and
> `coalesce(r.tlp, 'white') IN ['white', 'clear', 'green']` on every link and every
> `Campaign` (one without `tlp` is open; `Sector` and `Source` have no level). In a
> database another system writes to, add `coalesce(n.edgeguard_enriched, true)` on every
> node: one with `false` can hold a value of a restricted or a deleted record.
> `sources`, `source_refs` and `misp_event_ids` on a link name open records only, so
> they are empty on a link only restricted records state; never pass on the lists that
> name the restricted ones
> ([RESILMESH_INTEROPERABILITY.md § 3.3](RESILMESH_INTEROPERABILITY.md)).
> `SOURCED_FROM` is the exception: it keeps the records of every level, and its `tlp`
> does not know the level of the reports they cite. For the open sources and events of
> a node, read `n.source` and `n.misp_event_ids` instead (same document, § 3.4,
> "Reading open data with Cypher").

---

## Basic Stats

### Count all nodes by type
```cypher
MATCH (n) 
RETURN labels(n)[0] as type, count(n) as count
ORDER BY count DESC
```

### Count by zone

`zone` is a list (for example `['healthcare', 'energy']`), so the query unwinds it and counts each node once per zone, as `get_stats()` does ([DATA_QUALITY.md](DATA_QUALITY.md#zone-counts-in-the-statistics)):

```cypher
MATCH (n)
WHERE n.zone IS NOT NULL
UNWIND n.zone AS zone
RETURN zone, count(DISTINCT n) AS count
ORDER BY count DESC
```

---

## Vulnerabilities

> **Label note:** the MISP→Neo4j sync writes every CVE as `merge_cve()` writes it, in batches (`merge_cves_batch`) → the **`:CVE`** label (`MISPToNeo4jSync._sync_to_neo4j_chunk` in `src/run_misp_to_neo4j.py`: CVEs with and without CVSS sub-nodes alike). The **`:Vulnerability`** label is **empty** on a graph the pipeline builds (no sync, link or enrichment step creates a `:Vulnerability` node), so query `:CVE`. If a graph may hold `:Vulnerability` nodes, use the portable form `MATCH (v) WHERE v:CVE OR v:Vulnerability`.

> **Scores:** `c.cvss_score` / `c.severity` are the base score and rating of the CVE's first CVSS in the order v3.1 → v3.0 → v2 → v4.0, and `c.cvss_version` names the version. A CVE without any CVSS (rejected, or awaiting NVD analysis without a CNA score) has a null score and severity `UNKNOWN`.
>
> **Attack vector:** `c.attack_vector` is the attack vector of the same CVSS, in NVD's words — `NETWORK`, `ADJACENT_NETWORK`, `LOCAL`, `PHYSICAL` — and null without CVSS.

### Network-exploitable CVEs
```cypher
MATCH (c:CVE)
WHERE c.attack_vector = 'NETWORK' AND c.cvss_score >= 7.0
RETURN c.cve_id, c.cvss_score, c.cvss_version, c.attack_vector
ORDER BY c.cvss_score DESC
LIMIT 20
```

### Find critical CVEs
```cypher
MATCH (c:CVE)
WHERE c.cvss_score >= 9.0
RETURN c.cve_id, c.cvss_score, c.cvss_version, c.severity, c.zone
ORDER BY c.cvss_score DESC
LIMIT 20
```

### CVEs without a CVSS 3.x / 2 score
```cypher
MATCH (c:CVE)
WHERE c.cvss_score IS NULL OR c.cvss_version = '4.0'
RETURN coalesce(c.cvss_version, 'none') AS cvss, c.severity, count(*) AS cves
ORDER BY cves DESC
```

### Find healthcare-tagged CVEs
Sectors are stored on the **`zone`** property (list of strings) at MERGE time. After the post-sync `apply_sector_labels()` call (`Neo4jClient.apply_sector_labels` in `src/neo4j_client.py`, run at the end of every sync; `global` is never a label), nodes ALSO get secondary labels (e.g. `:CVE :Healthcare`); campaigns get theirs when `build_campaign_nodes` builds them, after the sync. For portable queries — pre or post `apply_sector_labels` — use the `zone` property:

```cypher
MATCH (c:CVE)
WHERE 'healthcare' IN coalesce(c.zone, [])
RETURN c.cve_id, c.cvss_score, c.description
LIMIT 20
```

### Find actively exploited CVEs (CISA KEV)
`cisa_exploit_add` (date added to the CISA Known Exploited Vulnerabilities
list) is range-indexed. Both NVD-enriched and CISA-only CVEs carry it.

```cypher
MATCH (c:CVE)
WHERE c.cisa_exploit_add IS NOT NULL
RETURN c.cve_id, c.cisa_exploit_add, c.cisa_vulnerability_name, c.cvss_score
ORDER BY c.cisa_exploit_add DESC
LIMIT 20
```

### Exploit URLs of KEV CVEs
NVD's references tagged `Exploit` (at most 5; `exploit_urls_truncated` says whether NVD lists more), beside
CISA's notes and its forensic-triage flag. Both are set by their own source's record and removed when it drops them.

```cypher
MATCH (c:CVE)
WHERE c.cisa_exploit_add IS NOT NULL AND c.exploit_urls IS NOT NULL
RETURN c.cve_id, c.exploit_urls, c.exploit_urls_truncated, c.cisa_forensic_triage, c.cisa_notes
ORDER BY c.cisa_exploit_add DESC
LIMIT 20
```

---

## Indicators

### Find suspicious IPs
```cypher
MATCH (i:Indicator {indicator_type: 'ipv4'})
WHERE i.confidence_score > 0.5
RETURN i.value, i.confidence_score, i.zone
LIMIT 20
```

### Find malicious domains
```cypher
MATCH (i:Indicator {indicator_type: 'domain'})
RETURN i.value, i.confidence_score, i.zone
LIMIT 20
```

---

## Threat Actors

### List all threat actors
```cypher
MATCH (a:ThreatActor)
RETURN a.name, a.aliases, a.confidence_score
LIMIT 20
```

### Resolve an actor by name OR alias ("Cozy Bear" → APT29)
`aliases` is populated by the alias round trip (MISP `alias:` tags). `a.name`
is stored lowercase; aliases keep display case.

```cypher
WITH 'Cozy Bear' AS name
MATCH (a:ThreatActor)
WHERE a.name = toLower(trim(name))
   OR any(x IN coalesce(a.aliases, []) WHERE toLower(trim(x)) = toLower(trim(name)))
RETURN a.name, a.aliases, a.zone
LIMIT 5
```

---

## Techniques

### Find techniques by tactic phase
```cypher
// `merge_technique` in src/neo4j_client.py writes `tactic_phases`,
// `is_subtechnique` (from the dotted id), `attack_domain`, `deprecated`, `name`,
// `description` and `description_source`, and from MITRE's record `platforms` and `attack_url`.
// There is no `detection` property: MISP holds no detection text.
MATCH (t:Technique)
WHERE 'lateral-movement' IN t.tactic_phases
RETURN t.mitre_id, t.name, t.attack_url
LIMIT 20
```

### Techniques and software by ATT&CK platform
`platforms` is ATT&CK's list in ATT&CK's spelling (`Windows`, `macOS`, `SaaS`, `Network Devices`, ...), on MITRE's
`Technique`, `Malware` and `Tool` nodes; an object ATT&CK gives no platform (its `None`) has no `platforms`.

```cypher
MATCH (n)
WHERE (n:Technique OR n:Malware OR n:Tool) AND 'Network Devices' IN n.platforms
RETURN labels(n)[0] AS label, n.mitre_id, n.name, n.platforms
ORDER BY label, n.mitre_id
LIMIT 25
```

### Revoked ATT&CK ids a technique replaces
`revoked_ids` names the ids ATT&CK revoked in favour of a node's id (from the pinned map); a pulse that still cites
`T1086` links to `T1059.001`.

```cypher
MATCH (t:Technique)
WHERE t.revoked_ids IS NOT NULL
RETURN t.mitre_id, t.name, t.revoked_ids
ORDER BY size(t.revoked_ids) DESC
LIMIT 10
```

---

## Malware & MITRE techniques

### Malware with explicit IMPLEMENTS_TECHNIQUE → Technique (MITRE STIX)
Requires **`uses_techniques`** on **`Malware`** (from MITRE collector + MISP **`MITRE_USES_TECHNIQUES:`** + sync) and **`build_relationships.py`**.

```cypher
MATCH (m:Malware)-[r:IMPLEMENTS_TECHNIQUE]->(t:Technique)
WHERE r.match_type = 'mitre_explicit'
RETURN m.name, t.mitre_id, t.name, r.match_type, r.confidence_score
LIMIT 25
```

Drop the `WHERE` to also see the OTX-reported links (`otx_pulse`, 0.6; their `source_refs` are the OTX reports that state the pair) and the curated ones (0.85). A consumer that shows only open links filters on the level: `WHERE r.tlp IS NULL OR r.tlp IN ['white', 'clear', 'green']`; `source_refs` name open records only, a restricted record is in `restricted_refs`.

`IMPLEMENTS_TECHNIQUE` (malware/tool capability) is distinct from `EMPLOYS_TECHNIQUE` (actor attribution); both become STIX 2.1 `relationship_type: "uses"` on export. To query all three specialized technique types at once:

```cypher
MATCH (n)-[r:EMPLOYS_TECHNIQUE|IMPLEMENTS_TECHNIQUE|USES_TECHNIQUE]->(t:Technique)
RETURN labels(n)[0] AS source_label, n.name AS source_name,
       type(r) AS rel_type, t.mitre_id, t.name, r.confidence_score
LIMIT 50
```

---

## Alert Enrichment Example

### Trace indicator → malware → threat actor (attribution chain)
```cypher
MATCH (i:Indicator)-[:INDICATES]->(m:Malware)
MATCH (m)-[:ATTRIBUTED_TO]->(a:ThreatActor)
RETURN i.value AS indicator, m.name AS malware, a.name AS actor
LIMIT 10
```

### CVEs named in the same OTX report as an indicator
```cypher
// INDICATES to a CVE says only that one OTX pulse names both (r.source_refs names the pulse);
// the indicator's own claim to exploit a CVE is EXPLOITS (cve_tag).
MATCH (i:Indicator {value: $value})-[r:INDICATES]->(c:CVE)
WHERE r.match_type = 'otx_pulse' AND (r.tlp IS NULL OR r.tlp IN ['white', 'clear', 'green'])
RETURN c.cve_id AS cve, c.cvss_score AS cvss, c.severity AS severity, r.source_refs AS reports
ORDER BY cve
```

---

## Edge provenance (`r.misp_event_ids[]`, `r.sources[]`, `r.source_refs[]`)

Every relationship built from the sources carries `r.misp_event_ids[]`,
together with `r.sources[]` and `r.source_refs[]` (see "Who asserts a link"
below).

### Indicators with their MISP-event provenance edges

```cypher
MATCH (i:Indicator)-[r:INDICATES]->(m:Malware)
WHERE size(coalesce(r.misp_event_ids, [])) > 0
RETURN i.value, i.indicator_type, m.name,
       r.misp_event_ids[0..5] AS misp_events_first5,
       size(r.misp_event_ids) AS misp_event_count
ORDER BY misp_event_count DESC
LIMIT 25
```

### Find INDICATES edges that share MISP events with a known indicator

```cypher
// Use case: pivoting from one IoC to others pushed in the same MISP event(s).
// EdgeGuard's MISP events are per-source, per-day buckets (EdgeGuard-{source}-{date},
// continued in -part2, -part3, ... for a large day), so a shared event means
// "same source, same day" (for a split day, the same part), not "same report".
MATCH (a:Indicator {value: $known_value})-[ra:INDICATES]->(:Malware)
WITH ra.misp_event_ids AS shared_events
MATCH (b:Indicator)-[rb:INDICATES]->(m:Malware)
WHERE any(eid IN rb.misp_event_ids WHERE eid IN shared_events)
RETURN b.value, m.name, rb.misp_event_ids
LIMIT 50
```

```cypher
// Report-level pivot: other IoCs whose INDICATES link cites the same source
// record, e.g. the same OTX pulse ("alienvault_otx:<pulse id>" in r.source_refs).
MATCH (a:Indicator {value: $known_value})-[ra:INDICATES]->(:Malware)
UNWIND coalesce(ra.source_refs, []) AS ref
MATCH (b:Indicator)-[rb:INDICATES]->(m:Malware)
WHERE b <> a AND ref IN coalesce(rb.source_refs, [])
RETURN ref, b.value, m.name
LIMIT 50
```

### Who asserts a link, and where is the record

Every relationship built from the sources carries `r.sources[]` (who asserts it), `r.source_refs[]`
(the sources' own record ids, `"<source>:<id>"`) and `r.misp_event_ids[]`
(`docs/KNOWLEDGE_GRAPH.md`, "Relationship provenance"). On a link to a `Sector` they name only
the feeds that gave that sector.

```cypher
// The evidence behind one actor's techniques, strongest first
MATCH (a:ThreatActor {name: $actor})-[r:EMPLOYS_TECHNIQUE]->(t:Technique)
RETURN t.mitre_id, t.name, r.match_type, r.confidence_score,
       r.sources, r.source_refs[0..5] AS records, r.misp_event_ids[0..5] AS misp_events
ORDER BY r.confidence_score DESC, size(r.sources) DESC
LIMIT 50
```

```cypher
// Corroboration: links that two or more independent sources state
MATCH (x)-[r]->(y)
WHERE size(coalesce(r.sources, [])) >= 2
RETURN type(r) AS rel, r.sources AS sources, count(*) AS links
ORDER BY links DESC
LIMIT 25
```

### Measuring CISA ICS and ATT&CK for ICS

**CISA ICS.** A sector CISA's ICS advisory states is a statement of where the affected product is
**deployed**: the CVE's `AFFECTS` link to the sector carries `match_type = 'advisory_sector'` (0.9), and
the `SOURCED_FROM` edge of the CVE to `cisa_ics` lists it in `stated_zones`; the link cites in `r.source_refs`
only the advisories whose sector note names that sector (the edge's `stated_refs`, `"<zone>|cisa_ics:<id>"`),
not every advisory that names the CVE. It is never a `TARGETS`
link, so it never answers "who targets energy". A sector EdgeGuard infers from text (NVD, KEV, OTX pulse
text) is `zone_classification` (0.5): **a query that filters sector links on `match_type =
'zone_classification'` alone misses CISA's and OTX's statements**; filter on `type(r)` instead, or on every
label.

```cypher
// What CISA ICS states, per sector: by CISA alone, or also inferred by another feed
MATCH (:CVE)-[r:AFFECTS]->(s:Sector)
WHERE r.match_type = 'advisory_sector'
RETURN s.name AS sector, count(*) AS stated,
       sum(CASE WHEN r.sources = ['cisa_ics'] THEN 1 ELSE 0 END) AS cisa_only,
       sum(CASE WHEN size(r.sources) > 1 THEN 1 ELSE 0 END) AS also_inferred
ORDER BY sector
```

```cypher
// The same through the per-source zones, with the advisories, which advisory names which sector,
// and CISA's own sector names
MATCH (c:CVE)-[sf:SOURCED_FROM]->(:Source {source_id: 'cisa_ics'})
WITH c, sf, apoc.convert.fromJsonMap(sf.raw_data) AS rec
RETURN c.cve_id, sf.stated_zones AS stated_sectors, sf.source_refs AS advisories,
       sf.stated_refs AS advisories_per_sector, rec.ics_sectors AS cisa_sector_names
LIMIT 25
```

```cypher
// The CISA ICS advisories a sector link cites (only those that name the sector)
MATCH (c:CVE)-[r:AFFECTS]->(s:Sector)
WHERE r.match_type = 'advisory_sector'
RETURN c.cve_id, s.name AS sector, [x IN r.source_refs WHERE x STARTS WITH 'cisa_ics:'] AS advisories
LIMIT 25
```

```cypher
// CISA ICS CVEs whose advisory names no tracked sector (Water, Critical Manufacturing, ...)
MATCH (c:CVE)-[sf:SOURCED_FROM]->(:Source {source_id: 'cisa_ics'})
WHERE sf.zones = ['global']
RETURN count(c) AS cisa_cves_without_a_tracked_sector
```

**OTX's industries.** An OTX pulse that classifies itself into industries states, through its author, which
sectors its campaign targets: an indicator's, actor's or malware's `TARGETS` link to such a sector carries
`match_type = 'otx_industries'` (0.6), the `SOURCED_FROM` edge to `alienvault_otx` lists the sector in
`stated_zones` and each pulse that stated it in `stated_refs` (`"<zone>|alienvault_otx:<pulse id>"`), and the
link cites those pulses. A sector only the pulse's text gave stays `zone_classification`, and a CVE the pulse names keeps
`zone_classification` on `AFFECTS`.

```cypher
// Who targets energy, by the kind of evidence: OTX statements and inferences
MATCH (n)-[r:TARGETS]->(:Sector {name: 'energy'})
WHERE n:ThreatActor OR n:Malware
RETURN CASE WHEN n:ThreatActor THEN 'ThreatActor' ELSE 'Malware' END AS label, r.match_type AS evidence,
       count(*) AS links, collect(n.name)[..10] AS examples
ORDER BY label, evidence
```

```cypher
// Every sector link by kind of evidence (every label; never filter on one alone)
MATCH (n)-[r:AFFECTS|TARGETS]->(s:Sector)
RETURN type(r) AS rel, labels(n)[0] AS label, s.name AS sector, r.match_type AS evidence, count(*) AS links
ORDER BY rel, label, sector, evidence
```

**ATT&CK for ICS.** Only `Technique` and `Tactic` nodes carry `attack_domain`; a group or software item in
both ATT&CK bundles keeps the Enterprise item, and no `ThreatActor`, `Malware` or `Tool` node carries a
domain. Measure ICS through the links into ICS techniques (`IMPLEMENTS_TECHNIQUE`, `EMPLOYS_TECHNIQUE`,
`SUBTECHNIQUE_OF`) and `IN_TACTIC` from an ICS technique to an ICS tactic:

```cypher
// Links into ATT&CK for ICS techniques, by relationship type and start label (a ThreatReport's REPORTS_TECHNIQUE
// rows count the OTX reports that list an ICS technique)
MATCH (n)-[r]->(t:Technique {attack_domain: 'ics'})
RETURN type(r) AS rel, labels(n)[0] AS label, count(*) AS links, count(DISTINCT n) AS nodes
ORDER BY links DESC
```

```cypher
// ICS techniques in ICS tactics (IN_TACTIC runs from a technique to a tactic, never into a technique)
MATCH (t:Technique {attack_domain: 'ics'})-[:IN_TACTIC]->(tc:Tactic {attack_domain: 'ics'})
RETURN tc.name AS tactic, count(t) AS ics_techniques
ORDER BY ics_techniques DESC
```

```cypher
// The malware and actors with ATT&CK for ICS techniques
MATCH (n)-[:IMPLEMENTS_TECHNIQUE|EMPLOYS_TECHNIQUE]->(t:Technique {attack_domain: 'ics'})
RETURN labels(n)[0] AS label, n.name AS name, collect(DISTINCT t.mitre_id) AS ics_techniques
ORDER BY size(ics_techniques) DESC
LIMIT 25
```

---

## Threat reports

A `ThreatReport` is one OTX pulse as its report record in MISP states it ([KNOWLEDGE_GRAPH.md § Report nodes](KNOWLEDGE_GRAPH.md#report-nodes)); its links name the members the record states (`REPORTS_INDICATOR`, `REPORTS_CVE`, `REPORTS_MALWARE`, `REPORTS_ACTOR`, `REPORTS_TECHNIQUE`, `STATES_TARGETED_SECTOR`). An amber or red report keeps its links but holds no title or summary: filter on `tlp` before reading text. These queries are for analysts; they are not written for the partner's query guard, which does not yet accept the TLP literals or the report vocabulary.

### The newest public reports on the energy sector

```cypher
MATCH (r:ThreatReport)-[:STATES_TARGETED_SECTOR]->(:Sector {name: 'energy'})
WHERE r.tlp IN ['clear','white','green'] AND r.published IS NOT NULL
WITH r ORDER BY r.published DESC LIMIT 5
RETURN r.title AS title, r.published AS published, r.targeted_country_codes AS countries,
       r.summary AS summary, r.url AS url,
       [(r)-[:REPORTS_MALWARE]->(m:Malware) | m.name] AS malware,
       [(r)-[:REPORTS_ACTOR]->(a:ThreatActor) | a.name] AS actors,
       [(r)-[:REPORTS_CVE]->(c:CVE) | c.cve_id] AS cves
ORDER BY published DESC LIMIT 5
```

`published` is a DATE_TIME (`date(r.published)` gives the day). Count a sector's reports by `STATES_TARGETED_SECTOR` or by the indicators' `TARGETS {match_type: 'otx_industries'}`, never both: they are one statement of the pulse read two ways.

### A report's members by type

```cypher
MATCH (r:ThreatReport {record_ref: $ref})-[e]->(t)
WHERE type(e) IN ['REPORTS_INDICATOR', 'REPORTS_CVE', 'REPORTS_MALWARE', 'REPORTS_ACTOR', 'REPORTS_TECHNIQUE',
                  'STATES_TARGETED_SECTOR']
RETURN type(e) AS type, e.match_type AS evidence, count(t) AS members,
       collect(coalesce(t.value, t.cve_id, t.mitre_id, t.name))[..10] AS first_members
ORDER BY type
```

### The members beyond a capped report's list

A capped record lists only the first of its pulse's indicators (`indicator_count > indicators_listed`); the others are linked through the indicators' own pulse citations, labelled `otx_pulse_attribute`:

```cypher
MATCH (r:ThreatReport) WHERE r.indicator_count > r.indicators_listed
OPTIONAL MATCH (r)-[e:REPORTS_INDICATOR {match_type: 'otx_pulse_attribute'}]->(i:Indicator)
RETURN r.record_ref AS report, r.indicator_count AS in_the_pulse, r.indicators_listed AS listed,
       count(i) AS linked_beyond_the_list, r.indicators_beyond_cap_unlinked AS not_in_the_graph
ORDER BY in_the_pulse DESC
```

### Reports with members no node stands for

```cypher
MATCH (r:ThreatReport) WHERE r.unresolved_total > 0
RETURN r.record_ref AS report, r.unresolved_indicators AS indicators, r.unresolved_cves AS cves,
       r.unresolved_malware AS malware, r.unresolved_actors AS actors, r.unresolved_techniques AS techniques,
       r.links_retry_after AS next_try
ORDER BY r.unresolved_total DESC LIMIT 25
```

`scripts/verify_report_links.py --record <ref>` compares one report member by member with its record in MISP.

## CISA ICS advisories

A `VulnerabilityAdvisory` is one CISA ICS advisory as its report record in MISP states it ([KNOWLEDGE_GRAPH.md § Report links](KNOWLEDGE_GRAPH.md#report-links)). `ADVISES_ON_CVE` links each CVE it names, with what the advisory says of that CVE (`summary`, `remediation_categories`, `affected_product_names`: the advisory's full product names, unlike the node's `products`, which are its product-tree labels). `STATES_DEPLOYMENT_SECTOR` links the sectors its products are deployed in: deployment, never targeting, and the same statement as the CVEs' `AFFECTS {match_type: 'advisory_sector'}`, so count by one or the other. `deployment_countries` is `Worldwide` on almost every advisory (996 of the 1,030 of 2026-11-27): a question about a country should also match `Worldwide`. `CVE.affected_products` holds NVD's CPE strings only; ask the advisory link for product names.

### Energy advisories whose CVEs have no vendor fix

Public advisories only, and CVEs the advisory has an entry for: a restricted advisory's links withhold the remediation
categories, and a CVE the record lists without an entry states none (both would read as "no vendor fix").

```cypher
MATCH (a:VulnerabilityAdvisory)-[:STATES_DEPLOYMENT_SECTOR]->(:Sector {name:'energy'})
MATCH (a)-[r:ADVISES_ON_CVE]->(c:CVE)
WHERE a.tlp IN ['white', 'clear', 'green'] AND r.affected_product_count IS NOT NULL
  AND NOT 'vendor_fix' IN coalesce(r.remediation_categories, [])
RETURN a.record_id, a.title, a.published, c.cve_id, r.remediation_categories, r.affected_product_names
ORDER BY a.published DESC LIMIT 20
```

### Advisories deployed in a country (or worldwide)

```cypher
MATCH (a:VulnerabilityAdvisory)
WHERE a.tlp IN ['white', 'clear', 'green']
  AND ('US' IN coalesce(a.deployment_country_codes, []) OR 'Worldwide' IN coalesce(a.deployment_countries, []))
RETURN a.record_id, a.title, a.deployment_countries, a.cve_count
ORDER BY a.published DESC LIMIT 20
```

### The products an advisory names for a CVE, against NVD's CPE strings

```cypher
MATCH (a:VulnerabilityAdvisory)-[r:ADVISES_ON_CVE]->(c:CVE {cve_id: $cve})
RETURN a.record_id, r.affected_product_names, r.affected_product_count, r.affected_products_truncated,
       c.affected_products AS nvd_cpe_strings
```

*Save queries to test the prototype*

_Last updated: 2026-12-27_

## History

- 2026-12-27 — The note on restricted data: the filter for a database another system writes to.
- 2026-12-24 — A note on restricted data: the open-node and open-link filters for results that are passed on.
- 2026-12-23 — Technique links: no step number for the OTX-reported ones (the link compiler writes them).
- 2026-11-30 — Technique and same-report samples: filter on `r.tlp` for open links; the `source_refs` of an OTX technique link are the reports that state the pair.
- 2026-11-28 — Samples: exploit URLs of KEV CVEs, techniques and software by ATT&CK platform, revoked ids a technique replaces; a platform filter now works, and `detection` is absent.
- 2026-11-28 — Threat reports: the newest public reports on a sector, a report's members by type, the members beyond a capped report's list and the reports with unresolved members; the ICS link count notes the reports' `REPORTS_TECHNIQUE` rows.
- 2026-11-28 — CISA ICS advisories, review: the energy advisories without a vendor fix keep to public advisories and to CVEs the advisory has an entry for.
- 2026-11-28 — CISA ICS advisories: energy advisories without a vendor fix, advisories deployed in a country (or worldwide), an advisory's product names for a CVE against NVD's CPE strings.
- 2026-11-08 — Technique sample: `detection` is always an empty string; the platforms are in `raw_data` on the `SOURCED_FROM` edge, not on the node.
- 2026-11-02 — Label note: `:Vulnerability` is empty on a graph the pipeline builds, as no step creates such a node (the note gave the production snapshot of 2026-05-25: 99,757 `:CVE`, 0 `:Vulnerability`).
- 2026-11-02 — Sector labels: campaigns get theirs from `build_campaign_nodes`, after the sync.
- 2026-11-01 — Label note: the sync writes CVEs in batches (`merge_cves_batch`), each as `merge_cve()` writes it.
- 2026-10-25 — The shared-event pivot: a source/date past `EDGEGUARD_MISP_EVENT_SPLIT_ABOVE` attributes continues in `-part<N>` events, so a shared event means the same part of a split day.
- 2026-10-18 — Sample query: the CVEs named in the same OTX report as an indicator (`INDICATES` to a `CVE`).
- 2026-10-18 — Sector links: OTX's industries statement (`otx_industries`) and a query of who targets a sector by evidence.
- 2026-10-18 — Removed the procedures for data written by earlier versions (the project re-baselines after larger changes).
- 2026-10-18 — *Count by zone* unwinds the `zone` list and counts each node once per zone.
- 2026-10-17 — Main text restated as a guide to current behaviour; change history moved to this section and queries for graphs built by earlier versions to the appendix.
- 2026-10-17 — The `IMPLEMENTS_TECHNIQUE` sample filters on `mitre_explicit`, because OTX-reported and curated links share the type; code references name functions instead of line numbers; the properties `merge_technique` writes are listed.
- 2026-10-16 — "Measuring CISA ICS and ATT&CK for ICS": CISA's sector statements (`advisory_sector` on `AFFECTS`, `SOURCED_FROM.stated_zones`, the advisories a sector link cites) and ATT&CK for ICS through the links into ICS techniques; a link to a `Sector` names only the feeds that gave the sector.
- 2026-10-15 — Attack-vector note and the network-exploitable CVE sample; `r.misp_event_ids[]` on every relationship built from the sources; the MISP-event pivot states that events are per-source, per-day buckets, and a report-level pivot on `r.source_refs[]` was added.
- 2026-10-14 — Score note (`cvss_version`; unscored CVEs have a null score, not 3.0 / LOW), the sample for CVEs without a CVSS 3.x / 2 score, and the relationship-provenance samples (`r.sources[]`, `r.source_refs[]`).
- 2026-06-12 — CISA-KEV sample (`cisa_exploit_add`, range-indexed), the alias-aware actor-resolve sample, and the pointer to the test-pinned `_TI_GRAPHRAG` catalog.
- 2026-05-25 — The Vulnerabilities samples query the `:CVE` label the sync writes instead of the empty `:Vulnerability` label, verified against the live graph.
- 2026-04-28 — Sectors are stored both on the `zone` property and as secondary labels after `apply_sector_labels()`; the `zone` property is recommended for portable queries.
- 2026-04-26 — The technique sample filters on `t.tactic_phases` instead of the never-written `t.platforms`; the edge-provenance section was added.
- 2026-04-15 — The generic `USES` edge to a technique became `IMPLEMENTS_TECHNIQUE` for malware and tools, distinct from `EMPLOYS_TECHNIQUE` for actors.
- 2026-03-28 — First version of the sample queries.
