# EdgeGuard Architecture

## Overview

EdgeGuard is a **Graph-Augmented xAI Threat Intelligence System** for edge infrastructure — a collaboration between **IICT-BAS + Ratio1**, financed by **ResilMesh**.

---

## Data Flow

```
┌─────────────────────────────────────────────────────────────┐
│                    EXTERNAL SOURCES                         │
│  (OTX, NVD, CISA, MITRE, VirusTotal, Feodo, URLhaus...)    │
└─────────────────────────┬───────────────────────────────────┘
                          │
                          ▼
┌─────────────────────────────────────────────────────────────┐
│              COLLECTORS (per source)                       │
│  • Fetch data from 11 active sources (+ 1 flag-guarded:     │
│    MalwareBazaar; + 2 sector placeholders)                  │
│  • Detect zone(s) using detect_zones_from_text()          │
│  • Return indicators with zone: ['healthcare', 'finance'] │
└─────────────────────────┬───────────────────────────────────┘
                          │
                          ▼
┌─────────────────────────────────────────────────────────────┐
│                     MISP (hub)                             │
│  • Receives all data from collectors                      │
│  • Tags with source (e.g., "source:AlienVault-OTX", "source:NVD") │
│  • Tags with zone(s): "zone:Finance", "zone:Healthcare"  │
│    - ALL detected specific zones get tagged equally       │
│    - Events organized by zone in MISP                     │
│  • Stores everything (single source of truth)             │
│  • Report records: one Event Report per OTX pulse and     │
│    per CISA ICS advisory (src/report_records.py)          │
└─────────────────────────┬───────────────────────────────────┘
                          │
                          ▼
┌─────────────────────────────────────────────────────────────┐
│   MISP → Neo4j (Airflow: MISPToNeo4jSync.run)              │
│  • Fetches EdgeGuard events (``/events/index`` + filter; restSearch fallback) │
│  • Fetches each event: whole up to 20,000 attributes,       │
│    larger ones as metadata + /attributes/restSearch pages   │
│    of 5000 (EDGEGUARD_MISP_PAGED_FETCH_ABOVE)               │
│  • parse_attribute() per flat row                           │
│  • MERGE nodes + relationships (not a STIX bundle load)     │
│  • MISP ``Object`` / nested attrs: not ingested (flat       │
│    ``Attribute`` list only) — see run_misp_to_neo4j logs    │
│  • Event Reports (report records): read with each event;    │
│    after all events one ThreatReport / VulnerabilityAdvisory│
│    node per record (text only when white/clear/green)       │
└─────────────────────────┬───────────────────────────────────┘
                          │
                          ▼
┌─────────────────────────────────────────────────────────────┐
│                     Neo4j                                  │
│  • Indicator, CVE, Malware, ThreatActor, Technique, …     │
│  • ``zone`` and ``source`` as arrays on nodes               │
│  • Zone relationships per event; records on SOURCED_FROM   │
└─────────────────────────┬───────────────────────────────────┘
                          │
                          ▼
┌─────────────────────────────────────────────────────────────┐
│              POST-SYNC (edgeguard_neo4j_sync + baseline)   │
│  1. build_relationships.py —                                │
│     Actor → Technique (EMPLOYS_TECHNIQUE, MITRE explicit),  │
│     Malware → Technique (IMPLEMENTS_TECHNIQUE, MITRE),      │
│     Actor/Malware pulse_ids, reported_techniques from the   │
│     open OTX reports that name them (step 1c),              │
│     step 2d: the link compiler's ATTRIBUTED_TO, INDICATES   │
│     (Malware, CVE), IN_TACTIC, SUBTECHNIQUE_OF and Actor/   │
│     Malware/Tool/Indicator → Technique from the records and │
│     the OTX report links over every start node,             │
│     CVE-tag EXPLOITS, sector edges, Vulnerability ↔ CVE     │
│     (REFERS_TO) — no event co-occurrence                    │
│  2. enrichment_jobs — actor alias merge, Malware twin       │
│     merge, indicator aging, campaigns                       │
│     (RUNS/PART_OF_CAMPAIGN), FIRST EPSS                     │
└─────────────────────────────────────────────────────────────┘
```

### Pipeline flow (what actually runs where)

**Airflow (the production path and the baseline path on every install)** — `dags/edgeguard_pipeline.py` calls `MISPToNeo4jSync().run()`:

```
Collectors → MISP → [per MISP event] parse_attribute() → dedupe → zone edges (same event only)
              → sync_to_neo4j() (Python chunks) → create_misp_relationships_batch() (UNWIND batches) → Neo4j
→ [after every event] report phase → settler → link compiler settle (its kinds, over the nodes the run touched)
```

No STIX bundle is materialized on this path: each MISP attribute is parsed into EdgeGuard item dicts. The sync writes no report-scoped relationship rows: it stores each attribute's record (`record_tlps`) and tag facts (`link_facts`) on the item's `SOURCED_FROM` edge, and the link compiler (`src/link_compiler.py`, kinds in `src/link_kinds.py`) writes `Malware → ATTRIBUTED_TO → ThreatActor`, `Indicator → INDICATES → Malware`, `Indicator → INDICATES → CVE`, `Technique → IN_TACTIC → Tactic`, `Technique → SUBTECHNIQUE_OF → Technique`, `ThreatActor → EMPLOYS_TECHNIQUE → Technique` and `Malware / Tool → IMPLEMENTS_TECHNIQUE → Technique` from those records and the report links, at the end of the sync (the settle, over the nodes the run touched) and in `build_relationships.py` step 2d (over every start node). Nothing is paired across the whole per-source, per-day event, and no report-scoped pair is capped (see [KNOWLEDGE_GRAPH.md](KNOWLEDGE_GRAPH.md), "The link compiler"). **Node** merges use Python-side chunks (`EDGEGUARD_NEO4J_SYNC_CHUNK_SIZE`); **relationship** writes use **`EDGEGUARD_REL_BATCH_SIZE`** (default **500** definitions per UNWIND). Optional **`EDGEGUARD_DEBUG_GC`** enables `gc.collect()` after each node chunk (diagnostics; can hurt RAM on small workers).

**CLI / `run_pipeline.py` (development only)** — **`python src/run_pipeline.py`** runs the enabled collectors once into MISP and writes nothing to Neo4j; the MISP → Neo4j sync above is the one path from MISP into the graph. Its `--baseline`, `--fresh-baseline`, `--baseline-days` and `--stix-flow` exit with code 2: every baseline runs through the `edgeguard_baseline` DAG ([AIRFLOW_DAGS.md § One baseline path](AIRFLOW_DAGS.md#one-baseline-path)).

STIX leaves EdgeGuard only through the graph exporter, **`GET /stix/export/{object_type}/{identifier}`** (`src/stix_exporter.py`, [RESILMESH_QUICKSTART_STIX.md](RESILMESH_QUICKSTART_STIX.md)).

**After sync** — DAG **`edgeguard_neo4j_sync`** runs **`build_relationships.py`**, then **`enrichment_jobs.run_all_enrichment_jobs`** (bridge, actor alias merge, Malware ATT&CK-id twin merge, indicator aging — one rule for every Indicator, evaluated at the database's current time, as in every Indicator write, or at a node's `aging_evaluated_at` when that is later, so a re-run of an older run never moves a node's aging back ([AIRFLOW_DAGS.md](AIRFLOW_DAGS.md#airflow-task-run_neo4j_sync-edgeguard_neo4j_sync-dag), *Indicator aging time*) —, campaigns, FIRST EPSS). Baseline DAG runs the same pattern after **`full_neo4j_sync`**.

---

## Zone Detection

### Keywords and zone scoring
Sector keywords live in **`config.py`** as **`SECTOR_KEYWORDS`**. Matching is **not** a simple “any keyword hits” boolean — production code uses:

- **`detect_zones_from_text(text, default_zone=..., context=...)`** — weighted scores per sector, **negative keyword** exclusions, compiled regex patterns (**`_SECTOR_PATTERNS`**), and **`ZONE_DETECT_THRESHOLD`** (default **1.5**, env **`EDGEGUARD_ZONE_DETECT_THRESHOLD`**). Context weights: `name`/`alias`/`title` **3.0**, `description` **2.0**, `body` **1.5**, `tag` **1.0** — see `config.py`.
- **`detect_zones_from_item(item)`** — combines multiple fields with **`ZONE_ITEM_COMBINED_THRESHOLD`** (default **1.5**, env **`EDGEGUARD_ZONE_ITEM_THRESHOLD`**). **NVD** uses this with **`description`** + **`comment`** filled from **`configurations_to_zone_text()`** (CPE criteria + vendor/product tokens), not `json.dumps` of the raw JSON.

Collectors pass contextual text into these helpers; items carry **`zone`** as a **list** (e.g. `['finance', 'healthcare']` or `['global']`).

**`src/config.py`** is the source of truth for the keywords, weights and thresholds; simplified pseudo-code does not reproduce the scoring.

### MISP → Neo4j Zone Resolution (Priority Layers)

When attributes are read from MISP and written to Neo4j, zone resolution follows a three-layer priority model implemented in `run_misp_to_neo4j.py`:

```
Priority 1: Attribute-level zone tags  (most precise — exclusive if specific)
Priority 2: Event-level zone/sector tags + zone from Event.info  (merged; "global" dropped if any specific exists)
Priority 3: "global"  (fallback only)
```

**MISP events created by `MISPWriter`** use **`EdgeGuard-{source}-{date}`** as the event name (continued in `-part2`, `-part3`, ... once the event holds `EDGEGUARD_MISP_EVENT_SPLIT_ABOVE` attributes, OTX events excepted; [COLLECTION_AND_SYNC_LIMITS.md § MISP event parts](COLLECTION_AND_SYNC_LIMITS.md#misp-event-parts)), with the **`EdgeGuard`** tag at event level. The report records (one MISP Event Report per OTX pulse and per CISA ICS advisory) go to the source's day event, or, once that event holds more than `EDGEGUARD_MISP_EVENT_SPLIT_ABOVE` attributes (OTX included), to **`EdgeGuard-{source}-{date}-reports`**, which holds no attributes; the sync reads that event like every EdgeGuard event, reads the reports of every event with it, and makes each record one `ThreatReport` (pulse) or `VulnerabilityAdvisory` (advisory) node ([MISP_SOURCES.md § Report records](MISP_SOURCES.md#report-records-event-reports), [KNOWLEDGE_GRAPH.md § Report nodes](KNOWLEDGE_GRAPH.md#report-nodes)). **Zone classification** lives exclusively on **attribute-level tags** (`zone:Finance`, `zone:Healthcare`) — a single event can contain multi-zone attributes. Attribute `zone:` tags are the primary classification signal for Neo4j sync.

**Collectors → MISP:** Optional **per-event attribute prefetch** and **source-specific** incremental cursors reduce duplicate writes when event names rotate by date — see [COLLECTORS.md](COLLECTORS.md) § *Duplicate avoidance*.

Merging rule — never drop zones from any source:
```python
# Collect from all sources, prefer specific over global
all_zones = set(event_tag_zones) | {zone_from_event_name}
specific  = {z for z in all_zones if z != "global"}
result    = sorted(specific) if specific else ["global"]
```

Examples of the rule:
- **Zone combination:** event tags `zone:finance` + `zone:healthcare` → `['finance', 'healthcare']`, and `zone:global` + `zone:healthcare` → `['healthcare']` (event names carry no zone; `_extract_zone_from_event_name` returns None)
- **No fallback override:** no attribute zone, event has `zone:healthcare` tag, event name `GLOBAL` → `['healthcare']`

All zone values are validated against `VALID_ZONES` in `config.py` before any write.

### MISP → Neo4j sync chunking (worker memory)

`sync_to_neo4j()` merges parsed items in **Python-side chunks** to limit RAM on huge attribute counts. Env **`EDGEGUARD_NEO4J_SYNC_CHUNK_SIZE`**: default **`500`**; **`0`** or **`all`** (case-insensitive) forces a **single pass** (all parsed items merged at once, **OOM risk** on tens of thousands of items — expert/debug only). `Neo4jClient.merge_*_batch` still UNWINDs in sub-batches. Relationship creation uses **`EDGEGUARD_REL_BATCH_SIZE`** and **`Neo4jClient.create_misp_relationships_batch`** (per-query error handling; partial success possible — see module docstring). See [CONFIGURATION.md](CONFIGURATION.md#misp--neo4j-sync), [AIRFLOW_DAGS.md](AIRFLOW_DAGS.md), and [HEARTBEAT.md](HEARTBEAT.md) for worker OOM vs Airflow “task failed” symptoms.

### ThreatActor / Malware / Tool → Technique Relationship Sources

**`(ThreatActor)-[:EMPLOYS_TECHNIQUE]->(Technique)`**, **`(Malware)-[:IMPLEMENTS_TECHNIQUE]->(Technique)`**, and **`(Tool)-[:IMPLEMENTS_TECHNIQUE]->(Technique)`** are built from the **explicit STIX `uses` relationship objects** in the MITRE ATT&CK bundle — **not** from substring / `CONTAINS` matching and **not** from cross-event co-occurrence (which yields 0 for actor/technique pairs).

The edge types distinguish **attribution** (an actor employs a TTP) from **capability** (malware or a tool implements a TTP), which matters for both Cypher query clarity and GraphRAG retrieval. The node property **`uses_techniques`** keeps its name because it is a STIX-side serialization field.

The MITRE collector populates **`uses_techniques: [T1059, ...]`** on each **ThreatActor**, **Malware**, and **Tool** item; malware IDs round-trip through MISP via the **`MITRE_USES_TECHNIQUES:`** attribute comment (same idea as **`NVD_META:`** for CVEs). The OTX collector puts a pulse's `attack_ids` on its malware/actor items as **`reported_techniques`** (JSON key `rt`, with the pulse id as `pid`) — never as `uses_techniques`. The graph takes a pulse's techniques from its report record instead: the link compiler links an actor or a malware to a technique when one OTX report states both through its report links (`EMPLOYS_TECHNIQUE` / `IMPLEMENTS_TECHNIQUE`, `match_type='otx_pulse'`, 0.6, never `mitre_explicit`); the link names exactly the reports that state it, each by its level ([KNOWLEDGE_GRAPH.md](KNOWLEDGE_GRAPH.md#relationship-provenance-who-asserts-a-link), "OTX technique links"). The node's own `reported_techniques` and `pulse_ids` come from the report links as well (step 1c): the ids of the open reports that name the node and the technique ids they state, no tactic id; the sync no longer writes them ([KNOWLEDGE_GRAPH.md](KNOWLEDGE_GRAPH.md#evidence-labels-report-provenance-tlp)). The link compiler writes the links of all three labels from the node's ATT&CK records and this list (`t.mitre_id` in `uses_techniques`, a revoked id read as its successor), with the specialized edge type of each label. Edge confidence **`0.95`**, **`match_type = 'mitre_explicit'`**.

---

See [DATA_SOURCES.md](DATA_SOURCES.md) for the complete source inventory.

---

## MISP Zone Tagging (Equal Importance Logic)

### MISPWriter Helper: `_get_zones_to_tag()`

The `MISPWriter` class includes a `_get_zones_to_tag()` helper that implements equal-importance zone tagging:

```python
def _get_zones_to_tag(self, item: Dict) -> List[str]:
    """
    Determine which zone tags to apply based on equal-importance logic.
    
    Rules:
    - All detected specific zones (healthcare, energy, finance) are equal - tag ALL
    - Global is special:
      * If specific zones + global detected → tag only specific zones (global is implicit)
      * If ONLY global detected → tag global as primary
    
    Returns:
        List of zone names to tag
    """
    # Get zones from zone array property
    zones = item.get('zone', [DEFAULT_SECTOR])
    if not isinstance(zones, list):
        zones = [zones] if zones else [DEFAULT_SECTOR]
    
    # Filter logic:
    # - If 'global' in zones AND other zones exist: exclude 'global' (it's implicit)
    # - If ONLY 'global' in zones: keep 'global'
    # - Otherwise: keep all zones
    specific_zones = [z for z in zones if z and z != 'global']
    
    if specific_zones:
        # We have specific zones - tag them all equally
        return specific_zones
    else:
        # Only global - tag it
        return [z for z in zones if z] or [DEFAULT_SECTOR]
```

### Tagging Rules

| Scenario | Example `zone` | Tags Applied |
|----------|----------------|--------------|
| Single specific zone | `['finance']` | `zone:Finance` |
| Multiple specific zones | `['finance', 'healthcare']` | `zone:Finance`, `zone:Healthcare` |
| Specific + global | `['finance', 'global']` | `zone:Finance` (global implicit) |
| Only global | `['global']` | `zone:Global` |

### MISP Tags Applied

When data is pushed to MISP, it gets tagged with:

| Tag Category | Example | Description |
|--------------|---------|-------------|
| Zone | `zone:Finance` | All detected zones (equal importance) |
| Source | `source:AlienVault-OTX` | Original data source |
| Confidence | `confidence:high` | Indicator attributes only: `high` ≥ 0.8, `medium` ≥ 0.5, `low` < 0.5 of the collector's confidence_score; the sync stores 0.8 / 0.5 / 0.3 |
| TLP | `tlp:white` | On every attribute — the source's own level (OTX `pulse_tlp`) or `EDGEGUARD_DEFAULT_TLP` |
| Severity | `severity:high` | For vulnerabilities; `severity:unknown` when the CVE has no CVSS |
| CVSS | `cvss:critical` | Rating of the CVE's CVSS score (`none`, `low`, `medium`, `high`, `critical`), from its first CVSS in the order v3.1 → v3.0 → v2 → v4.0. No tag when the CVE has no CVSS. The sync takes the score itself from NVD_META, never from this tag |
| Malware Family | `malware-family:emotet` | For malware indicators |

---

## Neo4j Schema

### Nodes
- **Indicator** - IP, domain, URL, hash, certificate fingerprint
- **CVE** - vulnerabilities, written by the sync in batches (`merge_cves_batch`, each CVE as `merge_cve` writes it); `Vulnerability` is ResilMesh's scanner finding (several per CVE), which EdgeGuard does not write and links to its CVE by `REFERS_TO`
- **CVSSv2 / CVSSv30 / CVSSv31 / CVSSv40** - score sub-nodes of a CVE
- **Malware**, **ThreatActor**, **Technique**, **Tactic**, **Tool** - ATT&CK and feed entities
- **Campaign** - built by enrichment
- **Sector** - healthcare / energy / finance
- **Source** - data sources
- **Alert** - ResilMesh alerts

### Properties
```python
# Indicator node — zone is ALWAYS a list, never a single string
{
    'value': '192.168.1.1',
    'indicator_type': 'ipv4',
    'zone': ['finance', 'healthcare'],  # Array — no separate 'zones' property
    'tag': 'alienvault_otx',            # First source's tag (provenance only — NOT part of the UNIQUE key (indicator_type, value))
    'source': ['alienvault_otx'],       # On Neo4j node: property name is ``source`` (list); merged via apoc.coll.toSet
    'confidence_score': 0.8,
}
# Per-source raw payload and merge metadata also live on ``SOURCED_FROM`` edges.
# See KNOWLEDGE_GRAPH.md → SOURCED_FROM and neo4j_client.merge_node_with_source.
```

### Relationships

| Relationship | From → To | How it is created |
|---|---|---|
| `SOURCED_FROM` | Node → Source | Every merge; carries `raw_data`, `confidence`, `imported_at`, `updated_at`, `source_reported_first_at`, `source_reported_last_at`, `src_uuid`, `trg_uuid`, `edgeguard_managed`, that source's `misp_event_ids[]` and `source_refs[]`, which the links derived after the sync copy; `record_tlps` (one entry per MISP attribute of the source) and `link_facts` (one per tag row), both internal and never exported; `tlp`; on an edge with entries, `misp_event_ids`, `source_refs`, `zones` and `tlp` follow the entries; the zones this source's records gave the node (`zones`), the part of them the source stated itself (`stated_zones`: CISA ICS, and OTX for the sectors a pulse's own industries name) and which record stated which zone (`stated_refs`); on an Indicator's edge, that source's latest report (`last_recorded_at`, `last_reported_at`, `last_reported_source`, `last_reported_ref`, forward only). A CVE's edge replaces `raw_data` with the source's latest record on every write from MISP; other labels keep the record that created the edge. A curated claim edge (subject → the curated `Source`) holds only the claims' facts and their `tlp`. **One edge per (entity, source) pair** — multi-source IOCs preserve full per-source provenance. See [KNOWLEDGE_GRAPH.md → SOURCED_FROM edge schema](KNOWLEDGE_GRAPH.md#sourced_from-edge-schema). |
| `EMPLOYS_TECHNIQUE` | ThreatActor / Campaign → Technique | Attribution — MITRE STIX **`uses`** → `uses_techniques` on actor (`match_type='mitre_explicit'`, 0.95); one OTX report that states the actor and the technique through its report links (`match_type='otx_pulse'`, 0.6; a report that is not open is in `restricted_refs`); a curated package's claim (the package's curated label, 0.85). An actor's links come from the link compiler (step 2d and the sync's settle), with the label of the open statement of the highest confidence. |
| `IMPLEMENTS_TECHNIQUE` | Malware / Tool → Technique | Capability — MITRE STIX **`uses`** → `uses_techniques` (`mitre_explicit`, 0.95); one OTX report that states the malware and the technique through its report links (`otx_pulse`, 0.6); a malware's curated-package claim as for `EMPLOYS_TECHNIQUE`. Written by the link compiler (step 2d and the sync's settle). MISP round-trip via **`MITRE_USES_TECHNIQUES:`** (`t` / `rt` / `pid`) → `build_relationships.py`. |
| `USES_TECHNIQUE` | Indicator → Technique | Report — the OTX report the indicator came from lists the technique (not that the indicator executed it): one report that links both (`REPORTS_INDICATOR` and `REPORTS_TECHNIQUE`), or that links the technique while the indicator's own OTX record cites it (`match_type='otx_attack_ids'`, 0.6, the confidence of every link from a pulse's ATT&CK ids). Written by the link compiler (step 2d and the sync's settle). |
| `ATTRIBUTED_TO` | Malware → ThreatActor | The link compiler, from the records: an OTX report that links both, the pulse pairs the indicators carry, and the malware's threat-actor tag facts (`otx_pulse` 0.6, `misp_attribute_tag`), only from a pulse whose actors are one actor; written at the sync's settle and in `build_relationships.py` step 2d. No attribution is derived from whole-event co-occurrence. Actor/malware `aliases` survive the MISP round-trip via `alias:` tags. The exact match of a malware's own `attributed_to` claim against an actor's `name` or `aliases` (`match_type='exact'`, 1.0, step 2) writes nothing: no collector, sync path or merge writes `Malware.attributed_to`, so the step runs no query. |
| `INDICATES` | Indicator → Malware | The link compiler, from the records: an OTX report that links both, or that links the malware while the indicator's own OTX record cites it, and the record's pulse families for a report without a node (`otx_pulse`, 0.6), the family label of each record (`malware_family`, 0.8) and the indicator's malware tag facts; written at the sync's settle and in `build_relationships.py` step 2d. No query links by whole-event `misp_event_ids[]` co-occurrence. |
| `INDICATES` | Indicator → CVE | The link compiler, from an OTX report that links both, or that links the CVE while the indicator's own OTX record cites it (in the collected reports an IPv4 address goes off the list after about 30 days) (`match_type='otx_pulse'`, 0.6, no cap on a report's indicators or CVEs; the pulse in `r.source_refs[]`), at the sync's settle and in `build_relationships.py` step 2d. "Named in the same report", not an exploitation claim; the `CVE` node is matched by `cve_id`, never created by the link. |
| `EXPLOITS` | Indicator → CVE/Vulnerability; ThreatActor / Malware → CVE | The CVE a tag on the indicator's own MISP attribute names (`match_type='cve_tag'`, the attribute's confidence, at least 0.7; written by the link compiler; no collector writes such a tag); never derived from event co-membership or a shared report. Actor and malware links come only from curated packages (the package's curated label, 0.85; written by the link compiler between existing nodes; each claim's level, the package's TLP level, in `r.claim_tlps`, and `r.tlp` the least level of the link's assertions, null for white or clear). |
| `IN_TACTIC` | Technique → Tactic | MITRE ATT&CK tactic phases, within one ATT&CK domain; the link compiler, from the technique's ATT&CK records, at the sync's settle and in `build_relationships.py` step 2d |
| `SUBTECHNIQUE_OF` | Technique → Technique | Sub-technique → parent technique (MITRE dotted id) |
| `USES_MALWARE` | ThreatActor → Malware | MITRE explicit group → malware `uses`; also a curated package's claim (curated label, 0.85); the link compiler |
| `USES_TOOL` | ThreatActor → Tool | MITRE explicit group → tool `uses`; also a curated package's claim (curated label, 0.85); the link compiler |
| `TARGETS` | Indicator / ThreatActor / Malware → Sector | The sectors of the node's source records and its own sector tags → the link compiler: `otx_industries`, 0.6, where an OTX pulse's own industries state the sector, else `zone_classification`, 0.5; never to `global`; each link names only the records that give its sector (`src/link_kinds.py`, `src/sector_evidence.py`) |
| `AFFECTS` | Vulnerability/CVE → Sector | The sectors of the CVE's source records (a `Vulnerability` takes those of its CVE) → the link compiler: `advisory_sector`, 0.9, where CISA's ICS advisory states the sector (the product is deployed in it), else `zone_classification`, 0.5; each link names only the records that give its sector |
| `RUNS` | ThreatActor → Campaign | Built by `enrichment_jobs.build_campaign_nodes()` for an actor with an `ATTRIBUTED_TO` or `USES_MALWARE` link to a malware with an active indicator (`r.evidence_types`, `src/campaign_evidence.py`); an indicator of a malware many actors share counts only through a link that a record reporting it cites; a campaign whose actor has no campaign evidence left is deleted with its links |
| `PART_OF_CAMPAIGN` | Malware / Indicator → Campaign | Built by `enrichment_jobs.build_campaign_nodes()`; a type of its own because `PART_OF` is ResilMesh's asset hierarchy |

On the links the sync and the relationship build add to, `sources` grows as a set (no duplicates on re-sync) and names open assertions only. Report links and campaign links replace their lists on every write, the link compiler writes each of its links whole from its records, and the settler moves a record whose level changed ([KNOWLEDGE_GRAPH.md](KNOWLEDGE_GRAPH.md), "Levels of a link").
`imported_at` is set once on first creation (`ON CREATE SET`) and never overwritten.

**Source-truthful timestamps on `SOURCED_FROM` edges:**
The edge properties `r.source_reported_first_at` /
`r.source_reported_last_at` carry the per-source first/last claim
("NVD says it published 2013-01-15", "AbuseIPDB says it first reported
2024-01-15"). They are updated via MIN/MAX CASE with NULL short-circuit so
stale imports cannot regress earlier claims. Node-level
`n.first_imported_at` (ON CREATE SET only) and `n.last_updated`
(refreshed every MERGE) carry only DB-local truths — they cannot be
misread as real-world claims. STIX export aggregates MIN across all
edges for `valid_from`; when no source claim exists, `valid_from`
falls back to `first_imported_at` and the SDO is stamped with
`x_edgeguard_first_seen_inferred=true` so consumers can filter for
source-truthful evidence. The complete
**timestamp semantic model** is documented in
[`docs/TIMESTAMPS.md`](TIMESTAMPS.md) — invariants (honest-NULL +
tz-aware UTC), per-collector source-field mapping, and the STIX 2.1 export
contract for Indicator vs. Vulnerability vs. Report SDOs.

**MISP traceability on edges:** every relationship built from the sources
carries `r.misp_event_ids[]` (the MISP events), together with `r.sources[]`
(who asserts it) and `r.source_refs[]` (the sources' own record ids): the
sync writes the three lists from the MISP attribute, and the links derived
afterwards (`build_relationships.py`, the campaign and Vulnerability↔CVE
links of `enrichment_jobs.py`) copy them from the subject node's
per-source `SOURCED_FROM` edge or inherit them from the links they are
built on (`src/relationship_provenance.py`; [KNOWLEDGE_GRAPH.md](KNOWLEDGE_GRAPH.md),
"Relationship provenance"). This includes the `EXPLOITS`, `TARGETS` and `AFFECTS` links; the link
compiler derives `ATTRIBUTED_TO` and `INDICATES` from their records
(`relationship_provenance.derive_with`). On the links the sync and the relationship build add to,
`r.misp_event_ids[]` accumulates via the
`apoc.coll.toSet(coalesce + CASE)` pattern, the same shape as the node-level
array, so a re-sync is idempotent; on a link built from records it holds the
events of the open assertions only (the others are in `r.restricted_event_ids[]`),
and report links and campaign links replace it on every write. Readers use
list-membership predicates (`eid IN n.misp_event_ids`); no scalar
`_misp_event_id` field exists.

Per-attribute IDs are deliberately **not** stored on edges (cardinality
blowup for marginal benefit) — attribute UUIDs live on the Indicator
node only as `i.misp_attribute_ids[]`.

**MISP traceability on Indicator nodes:** `i.misp_attribute_ids[]` holds the
originating MISP attribute UUIDs — the stable cross-instance identifiers
from `attr.uuid`, set in
[run_misp_to_neo4j.py `parse_attribute`](../src/run_misp_to_neo4j.py).

**Array-only provenance:** every MISP-derived consumer
(the STIX export among them) reads only
`misp_event_ids[]` / `misp_attribute_ids[]`; nodes carry no first-seen
scalars `misp_event_id` / `misp_attribute_id`. A node from several events
is tracked via the array's full list of contributing events with
`any(eid IN n.misp_event_ids WHERE eid IN $active_ids)` semantics. No query
in `build_relationships.py` links by event co-occurrence.

**Cross-environment traceability:** every node carries a
deterministic `n.uuid` = `uuid5(namespace, canonical(label, natural_key))`
and every MISP-derived edge carries `r.src_uuid` / `r.trg_uuid`. Same input
→ same uuid on every Neo4j instance, so:

- A delta-sync push to a cloud Neo4j MERGEs nodes by uuid (no natural-key
  resolution); edges re-attach via `MATCH (a {uuid: $src_uuid})` /
  `MATCH (b {uuid: $trg_uuid})`.
- Edge documents are self-describing for LLM/RAG consumers — `src_uuid` /
  `trg_uuid` resolve back to nodes lazily.
- The UUID portion of a STIX SDO id (from `src/stix_exporter.py
  _deterministic_id`) **equals** the corresponding Neo4j `n.uuid` for
  Indicator, Malware, ThreatActor (→ STIX intrusion-set), Technique
  (→ STIX attack-pattern), Vulnerability, CVE, Sector, Campaign. Tool is
  the one documented exception — see [CLOUD_SYNC.md](CLOUD_SYNC.md).

The implementation lives in [src/node_identity.py](../src/node_identity.py)
and is wired into every node MERGE in `Neo4jClient` and into the link
compiler (`src/link_compiler.py`); every uuid is stamped at write time.

---

## Data Sources (12 collector sources + 2 placeholders)

> **Single source of truth — `src/source_registry.py`.** Adding a new
> data source is a one-line `Source(...)` entry there. Five registries
> (`neo4j_client.SOURCES`, `edgeguard.DEFAULT_SOURCES`,
> `config.SOURCE_TAGS`, `source_truthful_timestamps._RELIABLE_FIRST_SEEN_SOURCES`,
> `MISPWriter.SOURCE_TAGS`) all derive from it, because a registry
> maintained by hand that misses a source fails silently, each in a
> different way (see the module docstring for the full failure-mode
> catalog).

| Code | Full Name | Type | Collector Module |
|------|-----------|------|------------------|
| alienvault_otx | AlienVault OTX | Threat Intel | otx_collector.py |
| nvd | NVD | Vulnerability DB | nvd_collector.py |
| cisa_kev | CISA KEV | Advisory | cisa_collector.py |
| mitre_attck | MITRE ATT&CK | Framework | mitre_collector.py |
| virustotal | VirusTotal | Threat Intel | `vt_collector.py` (scheduled, `edgeguard_medium_freq`); `virustotal_collector.py` (`run_pipeline.py` collector `virustotal_enrich` only — no DAG task) |
| abuseipdb | AbuseIPDB | IP Reputation | abuseipdb_collector.py |
| feodo_tracker | Feodo Tracker | Threat Intel | finance_feed_collector.py |
| ssl_blacklist | SSL Blacklist | Threat Intel | finance_feed_collector.py |
| urlhaus | URLhaus | Threat Intel | global_feed_collector.py |
| threatfox | ThreatFox | Threat Intel | global_feed_collector.py |
| malwarebazaar | MalwareBazaar | Threat Intel | global_feed_collector.py (flag-guarded, `EDGEGUARD_ENABLE_MALWAREBAZAAR`) |
| cisa_ics | CISA ICS Advisories | Advisory | cisa_ics_collector.py (on by default; `EDGEGUARD_ENABLE_CISA_ICS=false` turns it off) |
| healthcare | Healthcare Feeds | Threat Intel | healthcare_feed_collector.py (placeholder) |
| energy | Energy Feeds | Threat Intel | energy_feed_collector.py (placeholder) |

The registry also holds the MISP hub (`misp`, the fallback for an attribute without a known source tag) and two curated sources with no collector: `coreideas` (Core Ideas) and `misp_galaxy`. Their packages are imported once into MISP with `scripts/import_curated_package.py`, and the sync writes their claims as relationships of existing types without creating nodes ([KNOWLEDGE_GRAPH.md](KNOWLEDGE_GRAPH.md), "Curated packages").

---

## Limit Logic

See [COLLECTION_AND_SYNC_LIMITS.md](COLLECTION_AND_SYNC_LIMITS.md) for detailed limit reference.

---

## Key Files

| File | Purpose |
|------|---------|
| `src/config.py` | Settings, sector keywords and detection, per-source collection limits (`get_effective_limit`) |
| `src/tls_verify.py` | The one rule for `EDGEGUARD_SSL_VERIFY` / `SSL_VERIFY` (fail-closed; `config.SSL_VERIFY` and the scripts read it) |
| `src/collectors/misp_writer.py` | MISP writes: day events, attributes with their tags (`_get_zones_to_tag()`) and metadata comments (`NVD_META`, `TF_META`, `MITRE_*`), and the report records as Event Reports (`push_reports`) |
| `src/collectors/otx_collector.py` | AlienVault OTX collector |
| `src/collectors/nvd_collector.py` | NVD CVE collector |
| `src/collectors/cisa_collector.py` | CISA KEV collector |
| `src/collectors/mitre_collector.py` | MITRE ATT&CK collector |
| `src/collectors/abuseipdb_collector.py` | AbuseIPDB blacklist collector (one request per run, daily cache) |
| `src/collectors/vt_collector.py` | VirusTotal — primary `VTCollector` used by medium-freq DAG |
| `src/collectors/virustotal_collector.py` | VirusTotal — `VirusTotalCollector`, CLI / on-demand enrichment (not scheduled) |
| `src/collectors/finance_feed_collector.py` | Feodo, SSL Blacklist collectors |
| `src/collectors/global_feed_collector.py` | URLhaus, ThreatFox, MalwareBazaar collectors |
| `src/collectors/cisa_ics_collector.py` | CISA ICS advisories (CSAF 2.0), on by default (`EDGEGUARD_ENABLE_CISA_ICS`) |
| `src/cwe_names.py` | CWE names from the pinned MITRE CWE list (`src/reference/cwe_names.json`, built by `scripts/build_cwe_names.py`); the NVD and KEV collectors write them into `NVD_META` |
| `src/collectors/virustotal_budget.py` | VirusTotal free-tier daily ledger (budget, per-run cap, lookup memory) |
| `src/source_key_check.py` | Live check of the source API keys (preflight, baseline task `source_key_check`) |
| `src/collectors/healthcare_feed_collector.py` | Healthcare placeholder |
| `src/collectors/energy_feed_collector.py` | Energy placeholder |
| `src/collectors/misp_collector.py` | Reads existing MISP events — library code; no DAG or CLI step runs it |
| `src/run_misp_to_neo4j.py` | **Airflow MISP→Neo4j** sync (`fetch_edgeguard_events`, `parse_attribute`, `sync_to_neo4j`) |
| `src/run_pipeline.py` | Development tool: the enabled collectors, once, into MISP; nothing to Neo4j |
| `src/enrichment_jobs.py` | The five post-sync enrichment jobs ([KNOWLEDGE_GRAPH.md](KNOWLEDGE_GRAPH.md)) |
| `src/cve_feed_enrichment.py` | FIRST EPSS scores on existing `CVE` nodes, written without MISP |
| `src/build_relationships.py` | Post-sync graph links on exact keys, each with `match_type` and confidence |
| `src/indicator_aging.py` | The one Indicator aging rule (basis, tiers, retirement, `aging_evaluated_at`) |
| `src/campaign_evidence.py` | What a campaign rests on (`ATTRIBUTED_TO` / `USES_MALWARE`; shared malware, `EDGEGUARD_CAMPAIGN_SHARED_MALWARE_ACTORS`) |
| `src/sector_evidence.py` | Evidence label and confidence of links to `Sector` (`zone_classification` 0.5, `otx_industries` 0.6, `advisory_sector` 0.9) and the zones a record states |
| `src/description_ranking.py` | Fixed source ranking of node descriptions |
| `src/text_caps.py` | Caps on the texts the sync writes to Neo4j (`cap_text`: markup stripped, cut at a sentence or word end) |
| `src/report_records.py` | Report records (schema `edgeguard.report.v1`; one MISP Event Report per OTX pulse and per CISA ICS advisory): normalisation, digest, Event Report content, report uuid, `report_pending`; network-free, `push_reports` writes them ([MISP_SOURCES.md](MISP_SOURCES.md)) |
| `src/attack_platforms.py` | ATT&CK's platform names in ATT&CK's spelling; the sync maps the `platform:` tags it reads with `canonical_attack_platforms` |
| `src/relationship_provenance.py` | `sources` / `source_refs` / `misp_event_ids` on derived links; curated claims |
| `src/baseline_lock.py` | Baseline lock sentinel (collectors and sync tasks skip while a baseline holds it) |
| `src/collectors/vulnerability_update.py` | CISA KEV whole-catalogue compare; in-place edits of the stored MISP copies |
| `dags/edgeguard_pipeline.py` | Six primary DAGs (collection + baseline + sync + enrichment tasks) |
| `dags/edgeguard_metrics_server.py` | Optional long-running Prometheus metrics DAG(s) |
| `src/query_api.py` | REST API on port 8000: queries, STIX 2.1 and Wazuh CDB exports, explorer data |
| `src/graphql_api.py` | **GraphQL API** — Strawberry/FastAPI endpoint on port 4001, the port ISIM uses |
| `src/graphql_schema.py` | Strawberry type definitions of the GraphQL API |
| `src/neo4j_client.py` | Graph writes, schema setup and identifier validators |
| `src/stix_exporter.py` | Graph → STIX 2.1 bundles (deterministic UUIDv5 ids) |
| `src/edgeguard.py` | The `edgeguard` CLI ([CLI.md](CLI.md)) |
| `src/airflow_client.py` | Airflow REST API client of the CLI and the baseline lock |
| `src/health_check.py` | MISP and Neo4j connectivity check |
| `src/resilience.py` | Circuit breakers and retry helpers |
| `src/metrics_server.py`, `src/metrics_exporter.py` | Prometheus metrics; the exporter of the Compose `metrics` service |
| `src/source_registry.py` | Registered sources, their MISP tags and curated sources |
| `src/nats_client.py`, `src/alert_processor.py` | NATS client and ResilMesh alert enrichment — library code; no service runs a consumer |
| `plugins/edgeguard_dag_run_state.py` | Airflow listener plugin: marks each DAG run in progress for Prometheus |

---

## GraphQL API (Port 4001)

EdgeGuard exposes a GraphQL endpoint on port 4001, the port of ResilMesh's ISIM GraphQL service. Its CVE and CVSS types follow the ISIM data model, but the schema is EdgeGuard's own (camelCase fields, `filter` inputs), so a client written for ISIM's schema adapts its queries ([RESILMESH_INTEROPERABILITY.md § 8.2](RESILMESH_INTEROPERABILITY.md#82-preferred-access-method--isim-graphql)).

### Endpoint

```
POST http://localhost:4001/graphql     # queries and mutations
GET  http://localhost:4001/graphql     # GraphiQL only if EDGEGUARD_GRAPHQL_PLAYGROUND=true (default false; docs/CONFIGURATION.md)
GET  http://localhost:4001/health      # liveness: HTTP 200 if Neo4j ping+APOC OK, else 503 (REST /health on :8000 behaves the same; docs/TECHNICAL_SPEC.md)
```

### Example queries

```graphql
# Fetch a CVE with linked CVSS sub-nodes (v4 / v3.1 / v3.0 / v2 — whichever exist)
# baseScore / baseSeverity fall back from linked CVSS when the CVE node has no score
query {
  cve(cveId: "CVE-2024-12345") {
    cveId description published baseScore baseSeverity
    cvssV40 { baseScore baseSeverity vectorString }
    cvssV31 { baseScore vectorString attackVector }
    cvssV30 { baseScore vectorString attackVector }
    cvssV2  { baseScore accessVector }
  }
}

# List critical vulnerabilities in the healthcare sector (the CVE nodes, highest score first)
query {
  vulnerabilities(filter: { zone: "healthcare", minCvss: 9.0, limit: 20 }) {
    cveId description status severity cvssScore cvssVersion published tlp
  }
}

# List active indicators with confidence > 0.7
query {
  indicators(filter: { zone: "energy", activeOnly: true, minConfidence: 0.7 }) {
    value indicatorType confidenceScore source
  }
}

# Threat actors, malware, techniques, tactics, campaigns all available
query {
  threatActors { name description descriptionSource }
  campaigns     { name zone confidenceScore firstSeen }
}

# OTX pulses on the energy sector, newest first, with the malware they name, and the
# CISA ICS advisories deployed in energy with what each states about its CVEs
query {
  threatReports(filter: { zone: "energy", limit: 10 }) {
    recordRef title published tlp textWithheld malware malwareTotal
  }
  vulnerabilityAdvisories(filter: { deploymentZone: "energy", limit: 10 }) {
    recordRef title published cves { cveId remediationCategories affectedProductCount } cvesTotal
  }
}
```

### Types exposed

| GraphQL Type | Shared with ISIM | Status |
|---|---|---|
| `CVE` | ✅ queryable via ISIM today | Fully aligned |
| `Vulnerability` | ✅ queryable via ISIM today | Fully aligned |
| `CVSSv2`, `CVSSv31`, `CVSSv40` | ✅ ISIM schema | Fully aligned |
| `Indicator` | ❌ EdgeGuard extension | Planned ISIM schema extension |
| `ThreatActor` | ❌ EdgeGuard extension | Planned ISIM schema extension |
| `Malware` | ❌ EdgeGuard extension | Planned ISIM schema extension |
| `Technique`, `Tactic` | ❌ EdgeGuard extension | Planned ISIM schema extension |
| `Campaign` | ❌ EdgeGuard extension | Planned ISIM schema extension |
| `ThreatReport`, `VulnerabilityAdvisory` (with `AdvisoryCveLink`) | ❌ EdgeGuard extension | EdgeGuard's own types |

Every type that maps an EdgeGuard node carries `tlp`, the node's TLP level (null when it has none); a report's `tlp` is its current gating level, and below green a report's text fields and link lists are null with `textWithheld` true ([RESILMESH_INTEROPERABILITY.md § 8.3](RESILMESH_INTEROPERABILITY.md#83-isim-graphql-schema-coverage-for-edgeguard-data)). `vulnerabilities` returns the `Vulnerability` type built from the `CVE` nodes the sync writes; `cvssScore` is null for a CVE without CVSS, named by `cvssVersion` otherwise. An `indicators` filter on `md5` / `sha1` / `sha256` / `sha512` selects the stored `hash` indicators of that digest length.

See [`RESILMESH_INTEROPERABILITY.md` §8.4](RESILMESH_INTEROPERABILITY.md) for the proposed ISIM schema extension that would make Indicator/ThreatActor/Malware/Technique/Campaign queryable from ResilMesh directly.

---

## See Also

- [COLLECTORS.md](COLLECTORS.md) — Per-collector documentation with examples
- [README.md](../README.md) — Project overview and quick start
- [KNOWLEDGE_GRAPH.md](KNOWLEDGE_GRAPH.md) — Full node/relationship schema and Cypher examples
- [RESILMESH_INTEGRATION_GUIDE.md](RESILMESH_INTEGRATION_GUIDE.md) — How EdgeGuard connects to ResilMesh/CRUSOE via NATS
- [AIRFLOW_DAGS.md](AIRFLOW_DAGS.md) — Airflow CLI, env vars, troubleshooting
- [HEARTBEAT.md](HEARTBEAT.md) — Heartbeats, zombies, SIGKILL/OOM vs successful graph writes
- [DATA_SOURCES_RATE_LIMITS.md](DATA_SOURCES_RATE_LIMITS.md) — API rate limits and cost reference
- [DOCUMENTATION_AUDIT.md](DOCUMENTATION_AUDIT.md) — Historical record of doc ↔ code verification passes; reading order: [SETUP_GUIDE.md § Start here](SETUP_GUIDE.md#start-here--then-read-these-next-operator-path)
- [docs/README.md](README.md) — Index of every document

---

_Last updated: 2026-12-24_

## History

- 2026-12-24 — `build_relationships` named as it runs: step 1c (the OTX node lists) and step 2d (the 22 kinds of the link compiler).
- 2026-12-23 — Link compiler: `REFERS_TO` between a finding and its CVE is compiled at the sync's settle and in step 2d; the enrichment job that wrote it is gone.
- 2026-12-23 — Link compiler: it writes the links to the sectors (`TARGETS`, `AFFECTS`) from the source records; the sync's rows and build steps 7a–7d are gone.
- 2026-12-23 — Link compiler: it writes `EXPLOITS` from an Indicator too, from the CVE tags of its MISP attributes (build steps 3a and 3b only log).
- 2026-12-23 — Link compiler: it writes `USES_MALWARE`, `USES_TOOL` and `EXPLOITS` from an actor or a malware too, from ATT&CK's lists and the curated claims (build steps 2b and 2c only log).
- 2026-12-23 — `INDICATES` Indicator → Malware also from an OTX report that no longer lists the indicator, while the indicator's own record cites it; the record's pulse families count only for a report without a node.
- 2026-12-23 — Link compiler: it writes `USES_TECHNIQUE` from an Indicator too, from the OTX report links (build step 8 only logs).
- 2026-12-23 — Link compiler: it writes the technique links of actors and malware too, from ATT&CK's lists, the OTX report links and the nodes' facts (build steps 5, 5b, 6 and 6b only log).
- 2026-12-23 — Link compiler: it also writes `IN_TACTIC`, `SUBTECHNIQUE_OF` and `IMPLEMENTS_TECHNIQUE` from a Tool.
- 2026-12-22 — `INDICATES` Indicator → CVE also from an OTX report that no longer lists the indicator, while the indicator's own record cites it.
- 2026-12-19 — Link compiler (S2c): `ATTRIBUTED_TO` and both `INDICATES` kinds are written by the link compiler from the records, at the sync's settle and in build step 2d; the sync no longer writes report-scoped rows (no per-pulse caps), and steps 9 and 9b are compiled in step 2d (their slots only log).
- 2026-12-19 — `SOURCED_FROM`: the row names `record_tlps`, `link_facts` and `tlp`, the entries an item edge's lists follow, and the curated claim edge. Relationship lists: only the links the sync and the relationship build add to grow as sets; report and campaign links replace theirs, and `misp_event_ids` on a link built from records holds open events only.
- 2026-11-30 — OTX node lists: a node's `reported_techniques` and `pulse_ids` come from the open OTX reports that name it (build step 1c); the sync no longer writes them. The post-sync diagram names step 1c.
- 2026-11-30 — OTX technique links: steps 5b and 6b derive the `otx_pulse` `EMPLOYS_TECHNIQUE` / `IMPLEMENTS_TECHNIQUE` links from the report links of one OTX report, not from `reported_techniques`, which stays in MISP (`rt`).
- 2026-11-29 — Curated claims: each claim's level is in `r.claim_tlps` and a link's `r.tlp` is the least level of its assertions; it was the package's level on every link a claim touched.
- 2026-11-28 — Nodes: `Vulnerability` is ResilMesh's finding; EdgeGuard writes none.
- 2026-11-28 — GraphQL types: `ThreatReport`, `VulnerabilityAdvisory` and `AdvisoryCveLink`, with an example query of both report lists.
- 2026-11-28 — STIX: the sync's MISP → STIX conversion helpers, which no pipeline step called, are removed; STIX leaves EdgeGuard only through the graph exporter.
- 2026-11-28 — GraphQL example: the actor query selects fields the graph holds; no source gives `sophistication` or `primaryMotivation`.
- 2026-11-28 — Report nodes: the MISP → Neo4j sync reads the Event Reports of every event with its attributes and, after all events, writes one `ThreatReport` or `VulnerabilityAdvisory` node per report record; it read no report before.
- 2026-11-08 — CISA ICS is one of the 11 active sources (on by default; `EDGEGUARD_ENABLE_CISA_ICS=false` turns it off); MalwareBazaar is the one flag-guarded source. MISP holds report records: one Event Report per OTX pulse and per CISA ICS advisory, in the day event or the `EdgeGuard-{source}-{date}-reports` event. The sync does not read them. Key Files: `src/report_records.py`, `src/cwe_names.py` and `src/attack_platforms.py`; the `misp_writer.py` row names the day events, the metadata comments and the report records (`push_reports`).
- 2026-11-07 — `src/text_caps.py` in the module table.
- 2026-11-06 — An indicator of a malware that at least `EDGEGUARD_CAMPAIGN_SHARED_MALWARE_ACTORS` (7) actors share counts for a campaign only through a link that a record reporting it cites (`src/campaign_evidence.py`).
- 2026-11-02 — `ATTRIBUTED_TO`: no collector, sync path or merge writes `Malware.attributed_to`, so `build_relationships.py` step 2 runs no query and no link carries this label (the row described the exact match as a producer).
- 2026-11-02 — `run_pipeline.py` runs the collectors into MISP only: its STIX import into Neo4j (`load_stix21_to_neo4j`), its actor-technique and malware-actor writes at confidence 0.7, its `EXPLOITS` pass and its VirusTotal writes (`src/enrichment.py`, deleted) are removed, and `--baseline` exits 2 (it built a reduced graph). The Key Files rows and the VirusTotal row follow.
- 2026-11-01 — Node list: the sync writes CVEs in batches (`merge_cves_batch`, each CVE as `merge_cve` writes it); the list named `merge_cve`.
- 2026-11-01 — The `run_pipeline.py` CLI is development only (it was "optional"): its STIX import writes nodes without the lists `build_relationships.py` links by, so its baseline is a reduced graph; Airflow is the baseline path on every install.
- 2026-10-25 — The STIX flow states how each loaded object's source is named: `x_edgeguard_source`, resolved to the canonical id, or `stix_import` for an object without it; an object whose `x_edgeguard_source` the registry does not know reaches no `Source` node (the text said every imported record does). An event's own `source:*` tag names its source before its name does, and the event of a curated package is skipped (its objects were loaded as nodes attributed to `misp`, the source its name gave). An event name that gives no registered source is attributed to `misp` (until then to `"unknown"`, which reached no `Source` node).
- 2026-10-25 — MISP event names: the `-part2`, `-part3`, ... events past `EDGEGUARD_MISP_EVENT_SPLIT_ABOVE` attributes (OTX events are not split).
- 2026-10-25 — The MISP → Neo4j box states the event fetch: whole up to `EDGEGUARD_MISP_PAGED_FETCH_ABOVE` (default 20,000) attributes, larger events as `/events/restSearch` metadata plus `/attributes/restSearch` pages of 5000 (the box said the full event JSON is loaded).
- 2026-10-23 — Key Files lists `src/tls_verify.py`, the one rule for `EDGEGUARD_SSL_VERIFY` / `SSL_VERIFY`.
- 2026-10-23 — Key Files takes the module notes of the README's project tree, corrected: `run_pipeline.py` always takes the STIX flow, no step runs `MISPCollector`, `query_api.py` also serves the STIX and Wazuh exports and the explorer data; the GraphQL API runs on ISIM's port with its own schema (the page said it is queried exactly as ISIM); the README pointers name CONFIGURATION.md, TECHNICAL_SPEC.md, SETUP_GUIDE.md and docs/README.md; Key Files lists `abuseipdb_collector.py` and keeps one short clause per file.
- 2026-10-19 — `USES_TECHNIQUE` (Indicator → Technique) is described as what it is: the OTX report the indicator came from lists the technique, not an observation that the indicator executed it.
- 2026-10-18 — `INDICATES` from an Indicator to a `CVE` named in the same OTX pulse (`otx_pulse`, 0.6), written by the sync.
- 2026-10-18 — `TARGETS` carries `otx_industries` (0.6) where an OTX pulse's own industries state the sector.
- 2026-10-18 — `USES_TECHNIQUE` from an OTX pulse's ATT&CK ids (`otx_attack_ids`, step 8) is created at 0.6, the confidence of every other link from those ids (it was 0.85).
- 2026-10-18 — The MISP-event STIX file export of `run_pipeline.py` (`--stix`, `export_to_stix21`) is removed; STIX leaves EdgeGuard only through `GET /stix/export`.
- 2026-10-18 — The co-occurrence calibration job was removed from the post-sync enrichment jobs (no current code writes the edges it rescored).
- 2026-10-18 — Removed the procedures for data written by earlier versions (the project re-baselines after larger changes).
- 2026-10-17 — Rewritten as a guide to current behaviour: change notes moved to this history, the handling of graphs from earlier versions to the appendix.
- 2026-10-17 — Corrected against the code: 12 collector sources (2 flag-guarded) and 2 placeholders, the seven enrichment jobs, the node list, `tag` outside the Indicator key, the `SOURCED_FROM` properties and when `raw_data` is replaced, what `RUNS` rests on, `confidence:*` tags on indicator attributes only, 20 link steps, no DAG task for `VirusTotalCollector`, further key files, and the zone example with two event tags.
- 2026-10-16 — Links to a `Sector` name only the feeds whose `SOURCED_FROM.zones` give the sector; `AFFECTS` is `advisory_sector` (0.9) where CISA's ICS advisory states the sector.
- 2026-10-16 — One indicator aging rule for every Indicator (`src/indicator_aging.py`), evaluated at the database's current time or a node's later `aging_evaluated_at` and run before the campaign builder; `mark_inactive_nodes` removed.
- 2026-10-16 — Campaigns rest on `ATTRIBUTED_TO` or `USES_MALWARE` (`src/campaign_evidence.py`); a campaign whose actor has neither link is deleted.
- 2026-10-16 — The OTX collector's several-actor mark is stored on `Indicator` nodes (`several_actor_pulses`); the mark judged without the canonical reference serves only the sync.
- 2026-10-15 — Same-pulse `ATTRIBUTED_TO` only from a pulse whose actors are one actor; the Malware ATT&CK-id twin merge and FIRST EPSS join the post-sync jobs.
- 2026-10-15 — GraphQL `vulnerabilities` reads the `CVE` nodes (it read the `Vulnerability` label, which the sync does not write, and returned an empty list); every node type carries `tlp`; digest-length indicator filters; REST `/health` answers 503 while degraded.
- 2026-10-15 — Curated packages (`coreideas`, `misp_galaxy`, introduced 2026-10-14) add claims to the technique, `USES_MALWARE` / `USES_TOOL` and `EXPLOITS` links; a claim sets its label and confidence only on a link it creates, and actor / malware `EXPLOITS` carry the package's TLP.
- 2026-10-14 — Every relationship built from the sources carries `sources[]`, `source_refs[]` and `misp_event_ids[]`; the relationship properties `source_id`, `source_ids` and `report_ids` dropped.
- 2026-10-14 — Campaign membership renamed from `PART_OF` to `PART_OF_CAMPAIGN`, since `PART_OF` is ResilMesh's asset hierarchy.
- 2026-10-14 — `cvss:` MISP tag only for a CVE with a CVSS score (unscored CVEs had been tagged `cvss:low`), `severity:unknown` without one.
- 2026-10-10 — Report-scoped linking replaced whole-event co-occurrence: `INDICATES` and `ATTRIBUTED_TO` only between items of one OTX pulse, `EXPLOITS` only from CVE tags, OTX `attack_ids` as `reported_techniques` (`otx_pulse`, 0.6) instead of `mitre_explicit`; TLP tag on every attribute; `SUBTECHNIQUE_OF`, `USES_MALWARE` / `USES_TOOL` and `TARGETS` from actors and malware added.
- 2026-06-11 — Actor and malware aliases survive the MISP round-trip via `alias:` tags; the alias attribution-forgery branch removed.
- 2026-04-23 — `INDICATES`, `EXPLOITS`, `TARGETS` and `AFFECTS` carry `r.misp_event_ids[]` (backfill script for older graphs); the scalar `_misp_event_id` removed.
- 2026-04-18 — `src/source_registry.py` became the single source registry from which five registries derive; source-truthful timestamps on `SOURCED_FROM` edges with `x_edgeguard_first_seen_inferred` on STIX export.
- 2026-04-17 — The scalars `misp_event_id` / `misp_attribute_id` replaced by the arrays (array-only provenance).
- 2026-04-16 — Deterministic node `uuid` and edge `src_uuid` / `trg_uuid` (`src/node_identity.py`); `misp_attribute_ids[]` from `attr.uuid`.
- 2026-04-15 — The generic `USES` technique edge split into `EMPLOYS_TECHNIQUE` (attribution) and `IMPLEMENTS_TECHNIQUE` (capability).
- 2026-03 — Zone resolution merges attribute, event and event-name zones and prefers specific zones over `global` (fixes for zone combination and fallback override).
