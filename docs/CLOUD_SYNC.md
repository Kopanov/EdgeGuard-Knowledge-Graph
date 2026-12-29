# Cross-environment tracking, reproducibility, and graph transfer

EdgeGuard runs Neo4j locally for ingest and enrichment. The same graph
shows up in multiple downstream contexts — production cloud Neo4j, xAI /
GraphRAG retrieval, STIX bundles to ResilMesh, partner shares. This doc
explains:

1. **The logic** — how every node and every relationship receives a
   deterministic identifier at MERGE time.
2. **Why it matters** — what reproducibility, AI-workflow, and transfer
   guarantees that gives you.
3. **The recipes** — copy-paste patterns for the common workflows.

## TL;DR — the contract

- Every documented node carries `n.uuid` = `uuid5(EDGEGUARD_NODE_UUID_NAMESPACE, canonical(label, natural_key))`.
- Every documented edge carries `r.src_uuid` and `r.trg_uuid` — the same
  deterministic uuids as the connected nodes.
- The same `(label, natural_key)` produces the **same UUID on every Neo4j
  instance, in every Python process, on every machine, forever**. UUIDv5
  is a pure function of its inputs.
- The UUID portion of a STIX 2.1 SDO id (from `src/stix_exporter.py`)
  **equals** the corresponding Neo4j `n.uuid` for the same logical
  entity (Indicator, Malware, ThreatActor → intrusion-set, Technique →
  attack-pattern, CVE → vulnerability, Sector, Campaign — Tool documented
  exception).

The implementation is in [src/node_identity.py](../src/node_identity.py).
Wiring is in [src/neo4j_client.py](../src/neo4j_client.py),
[src/build_relationships.py](../src/build_relationships.py), and
[src/enrichment_jobs.py](../src/enrichment_jobs.py).

---

## The logic — how each node receives a uuid

### Step 1 — define the natural key

For every node label EdgeGuard writes, its UNIQUE constraint already nominates
which properties identify a node uniquely. `src/node_identity.py _NATURAL_KEYS` is
the single Python-side mirror of those keys (`_LABEL_NATURAL_KEY_FIELDS` is
its lowercase view). The table lists the threat-intelligence labels:

| Neo4j label | Natural key fields | STIX type used in canonical string |
|---|---|---|
| Indicator | `indicator_type`, `value` | `indicator` |
| Malware | `name` | `malware` |
| ThreatActor | `name` | `intrusion-set` (MITRE convention) |
| Technique | `mitre_id` | `attack-pattern` |
| Tactic | `mitre_id` | `x-mitre-tactic` |
| Tool | `mitre_id` | `tool` (¹) |
| CVE | `cve_id` | `vulnerability` |
| Sector | `name` | `identity` |
| Campaign | `name` | `campaign` |
| Source | `source_id` | `x-edgeguard-source` |
| CVSSv2 / v30 / v31 / v40 | `cve_id` | `x-edgeguard-cvssv*` |
| ThreatReport / VulnerabilityAdvisory | `record_ref` | `report` |

¹ Tool is the documented STIX-parity exception — see "Caveats" below.

`Vulnerability` is ResilMesh's scanner finding: several findings share one
`cve_id`, EdgeGuard declares no constraint on the label, writes none and
stamps no uuid on one ("CVE and Vulnerability nodes" below). `_NATURAL_KEYS`
keeps `cve_id` for it only as the identity of a CVE's STIX `vulnerability`
object, which the exporter builds under that label.

`_NATURAL_KEYS` also covers the ResilMesh topology labels (IP `address`,
Host `hostname`, Device `device_id`, Subnet `range`, NetworkService `port` +
`protocol`, SoftwareVersion `version`, Application `name`, Role
`permission`), User (`username`, `domain`; type `x-edgeguard-user`) and Alert
(`alert_id`; type `x-edgeguard-alert`). The two report labels, `ThreatReport`
(an OTX pulse) and `VulnerabilityAdvisory` (a CISA ICS advisory), are keyed by
`record_ref`, the record's exact `source_refs` string; both map to the STIX
type `report`, so a report's uuid depends on `record_ref` only, and the same
uuid is the uuid of the record's MISP Event Report
([MISP_SOURCES.md § Report records](MISP_SOURCES.md#report-records-event-reports)).
The MISP → Neo4j sync writes one such node per report record
([KNOWLEDGE_GRAPH.md § Report nodes](KNOWLEDGE_GRAPH.md#report-nodes)). A label without an entry in
`NEO4J_TO_STIX_TYPE` uses its lowercased label name as the type in the
canonical string.

### Step 2 — build the canonical string

The serialization rule (`canonical_node_key` in `node_identity.py`) is:

```
canonical = f"{stix_type}:{natural_key_string}".lower()
```

…where `natural_key_string` joins the per-label key fields with `|` in the
documented order, after each field value is NFC-normalized, trimmed and has
`|` escaped as `%7C` (`canonicalize_field_value`).

An `Indicator` keeps the value exactly as its node stores it, neither
lower-cased nor escaped, since the case of a URL's path is part of the URL:

```
canonical = f"indicator:{indicator_type.lower()}|{value}"
```

…where `value` is the node's `value` (`canonicalize_merge_key`: lower case for
hashes, domains, addresses and the like; a URL with its scheme and host in
lower case and its path as given). Two nodes therefore never share a uuid.

Concrete examples:

| Logical entity | Canonical string |
|---|---|
| Indicator(indicator_type="ipv4", value="203.0.113.5") | `"indicator:ipv4\|203.0.113.5"` |
| Indicator(indicator_type="url", value="http://example.com/Set.exe") | `"indicator:url\|http://example.com/Set.exe"` |
| Malware(name="Emotet") | `"malware:emotet"` |
| ThreatActor(name="APT28") | `"intrusion-set:apt28"` |
| Technique(mitre_id="T1059") | `"attack-pattern:t1059"` |
| CVE(cve_id="CVE-2024-1234") | `"vulnerability:cve-2024-1234"` |
| Sector(name="healthcare") | `"identity:healthcare"` |
| VulnerabilityAdvisory(record_ref="cisa_ics:ICSA-26-281-01") | `"report:cisa_ics:icsa-26-281-01"` |

The trailing `.lower()` is what gives STIX parity — `_deterministic_id` in
the STIX exporter does exactly the same thing; an indicator's STIX id is
made of `compute_node_uuid` itself (`_stix_ref_for`).

### Step 3 — hash with the fixed namespace

```python
EDGEGUARD_NODE_UUID_NAMESPACE = uuid.UUID("5f2e1f9a-6a1b-5e0f-9b25-ed9ea2d574cb")
n.uuid = str(uuid.uuid5(EDGEGUARD_NODE_UUID_NAMESPACE, canonical))
```

Worked example:

```
Indicator(indicator_type="ipv4", value="203.0.113.5")
  canonical:  "indicator:ipv4|203.0.113.5"
  uuid5:      "6ca3af4a-4bf1-57c9-846d-ec8f80861fd0"
```

This same line of code, run on any Python 3.x on any operating system at
any point in time, will produce `6ca3af4a-...-861fd0`. That's the
reproducibility guarantee.

### Step 4 — stamp the node at MERGE time

Every node MERGE in `Neo4jClient` computes the uuid in Python and threads
it into the Cypher as `$node_uuid`:

```python
# src/neo4j_client.py merge_node_with_source (the six single-item helpers); the batch writers
# merge_indicators_batch / merge_cves_batch compute the uuid per row the same way
node_uuid = compute_node_uuid(label, key_props)
session.run("""
    MERGE (n:<Label> {<key_props>})
    ON CREATE SET n.uuid = $node_uuid
    SET n.uuid = coalesce(n.uuid, $node_uuid),
        ...
""", node_uuid=node_uuid, ...)
```

`coalesce(n.uuid, $node_uuid)` is defensive — the same uuid is computed
on every call, but the coalesce ensures an existing value is never
overwritten (it also keeps a re-stamp of nodes that are already stamped
idempotent).

### Frozen things — never change without a graph-wide migration

- `EDGEGUARD_NODE_UUID_NAMESPACE` — changing it invalidates every uuid in
  every running Neo4j AND every STIX bundle ever shipped. `src/stix_exporter.py`
  checks at import that its `EDGEGUARD_STIX_NAMESPACE` equals this namespace
  and raises `RuntimeError` when they differ.
- `_NATURAL_KEYS` (and its lowercase view `_LABEL_NATURAL_KEY_FIELDS`) —
  changing the field order or set for a label changes the canonical string
  for every existing node of that label.
- `NEO4J_TO_STIX_TYPE` — changing a mapping breaks STIX parity.
- The `.lower()` at the end of `canonical_node_key`, and an Indicator's value
  as stored — changing either breaks STIX parity.

---

## The logic — how each relationship receives src_uuid / trg_uuid

There are **two mechanisms**, both converging on the same property shape
(`r.src_uuid` and `r.trg_uuid` strings holding the connected nodes' uuids).
Different code paths use different mechanisms because they have different
information available at the time of the MERGE.

### Mechanism B (default) — read live `src.uuid` / `trg.uuid` from the MATCHed nodes

Used by every MISP-derived edge MERGE in the codebase, including:

- The link compiler's links (`src/link_compiler.py`: the sync's settle and step 2d of `src/build_relationships.py`), `REFERS_TO` among them
- The HAS_CVSS_v* edges in `Neo4jClient._merge_cvss_node`
- The RUNS / PART_OF_CAMPAIGN edges in `enrichment_jobs.build_campaign_nodes`

The pattern: every endpoint has been MERGEd (and stamped with `n.uuid`)
upstream by the time the edge MERGE runs, so the SET reads the live value
off the bound variable:

```cypher
MATCH (i:Indicator) WHERE i.cve_id IS NOT NULL
MATCH (v:Vulnerability {cve_id: i.cve_id})
MERGE (i)-[r:EXPLOITS]->(v)
SET r.src_uuid = coalesce(r.src_uuid, i.uuid),
    r.trg_uuid = coalesce(r.trg_uuid, v.uuid)
```

The coalesce never replaces an endpoint uuid already on the edge, and it
never invents one: if an endpoint has no `n.uuid`, the edge property stays
null too (no silent drift). On a fresh baseline every endpoint carries
`n.uuid`, so both properties are set.

No writer precomputes endpoint uuids in Python: an incomplete key (e.g. an
Indicator with no `indicator_type`) would yield a uuid that does not match the
actual node's `n.uuid`, which the node MERGE computes from the real key.

### Mechanism A (limited) — Python precomputation for AUTO-CREATEd nodes

Mechanism B requires the endpoint to be MERGEd by an upstream pass that
stamps `n.uuid`. For nodes that are AUTO-CREATEd inside the same Cypher
that builds an edge (where there's no upstream MERGE pass), the uuid
must be precomputed in Python and injected as a parameter / Cypher CASE
literal. Two places use this:

- **Sector** auto-CREATE in the link compiler (`link_compiler._sector_merge`:
  `TARGETS` from Indicator, ThreatActor and Malware, `AFFECTS` from CVE and
  Vulnerability), the sector uuids embedded as a Cypher CASE expression;
  `global` is never linked. The sync creates the three sectors with the same
  statement when it connects (`Neo4jClient.ensure_sectors`): the report links
  match a sector and never create one.
- **Campaign** auto-CREATE in `enrichment_jobs.build_campaign_nodes` —
  pre-fetch qualifying actor names, compute `compute_node_uuid("Campaign",
  {"name": f"{actor_name} Campaign"})` for each, pass as a `$campaign_uuids`
  map keyed by actor name. The MERGE looks it up via
  `c.uuid = $campaign_uuids[a.name]`.

Same template pattern for both: `ON CREATE SET <node>.uuid = <expr>`
plus an idempotent `SET <node>.uuid = coalesce(<node>.uuid, <expr>)`.

### What about SOURCED_FROM?

SOURCED_FROM edges follow Mechanism B — the connected node is MERGEd
upstream and the Source node is created by `ensure_sources()` at startup
with a deterministic uuid. The SET reads `n.uuid` and `s.uuid` directly.

### Cross-mechanism guarantee

Both mechanisms produce the **same uuid** for the same logical
endpoint, because both delegate to `node_identity.compute_node_uuid`
(directly in A, transitively via the upstream node MERGE in B).
So an edge's `src_uuid` and `trg_uuid` always equal the connected nodes'
`n.uuid`, regardless of which path created the edge.

---

## Why it matters

### Reproducibility

The uuid for any logical entity is a **pure function of its label +
natural key**. Practical implications:

- Two analysts running the same ingest pipeline against the same MISP
  produce graphs with **identical uuids** — without ever coordinating.
- If you wipe your local Neo4j and re-run the pipeline from MISP, every
  node gets the same uuid it had before. Reports referencing
  `Indicator(uuid=6ca3af4a-...)` keep resolving.
- A uuid in a published paper, a Slack thread, a notebook, or a
  Grafana panel is a **stable address** — anyone with access to a Neo4j
  ingested from the same MISP can resolve it.
- Audit trail: a STIX bundle dated 2026-01 referencing
  `indicator--6ca3af4a-...` is provably the same logical entity as
  whatever has `n.uuid = "6ca3af4a-..."` in Neo4j today, with no
  translation table needed.

This is the property that makes "EdgeGuard graphs are reproducible
artifacts" true rather than aspirational.

### AI workflow integration

The two properties — node uuid + edge endpoint uuids — change what's
possible for downstream AI consumers.

**GraphRAG / retrieval over live Neo4j.** The standard pattern is
"retrieve a seed entity, expand 1-2 hops, serialize to LLM context".
Without endpoint uuids, an expanded edge identifies its endpoints only by
the nodes' natural-key fields — fine when the LLM sees both endpoints,
brittle when the context budget forces edge-only chunks. With
`r.src_uuid` / `r.trg_uuid`, every edge in the retrieved subgraph is
self-addressing.

**Concrete RAG chunk** for a "what do we know about CVE-2024-1234"
query:

```json
[
  {
    "kind": "node",
    "uuid": "85b67b2e-bb0c-5a7a-ae6f-2b6cc1aa077b",
    "label": "CVE",
    "props": {"cve_id": "CVE-2024-1234", "severity": "HIGH", "cvss_score": 8.1}
  },
  {
    "kind": "node",
    "uuid": "6ca3af4a-4bf1-57c9-846d-ec8f80861fd0",
    "label": "Indicator",
    "props": {"indicator_type": "ipv4", "value": "203.0.113.5", "confidence_score": 0.85}
  },
  {
    "kind": "edge",
    "type": "EXPLOITS",
    "src_uuid": "6ca3af4a-4bf1-57c9-846d-ec8f80861fd0",
    "trg_uuid": "85b67b2e-bb0c-5a7a-ae6f-2b6cc1aa077b",
    "props": {"confidence_score": 0.8, "match_type": "cve_tag"}
  }
]
```

The LLM can be instructed: "any uuid you cite in your answer must be one
of the chunk uuids above." Citations become trivially verifiable. The
human (or another agent) can resolve any uuid back to Neo4j with a
single MATCH.

**Cross-bundle linkage.** Because the UUID portion of a STIX SDO id
equals the Neo4j n.uuid, an LLM that consumes both EdgeGuard's STIX
bundles AND its Neo4j queries can join across them with
`stix_id.split("--")[1] == n.uuid`. No translation layer.

**Embedding deduplication.** A vector store keyed on `n.uuid` won't
re-embed the same logical entity twice, even if the entity is rebuilt
from scratch in Neo4j between embedding runs.

### Transferring data between Neo4j instances

Several scenarios beyond the production cloud-sync:

| Scenario | Mechanism | What uuids buy you |
|---|---|---|
| Local → cloud (production) | Custom delta sync | Edges re-attach by uuid; no natural-key resolution. Fast. |
| Local → staging (dev) | `apoc.export.cypher.all` + replay | The replay's MERGEs by natural key happen to produce the **same uuids** as the source — verifiable post-import via `count(*) = count(distinct uuid)`. |
| Backup → restore (cold) | `neo4j-admin database dump`/`load` | Topology preserved; uuids preserved as ordinary properties. No semantic change. |
| Subgraph export → re-import | Hand-written Cypher producing JSON | Edges in the export are self-describing — the re-import doesn't need every node, just the ones referenced by `src_uuid`/`trg_uuid` it sees. |
| Multi-tenant fan-out | Same producer pipeline → N consumer instances | Every consumer gets identical uuids for shared entities. Consumers can reconcile/dedup locally. |
| Re-derive after pipeline change | Wipe, re-ingest from MISP | Uuids are reproducible — published references still resolve. |

The common thread: uuid is the **portable identifier** that survives the
choice of transfer mechanism. Pick the mechanism for cost/cadence
reasons; the identifier is the same either way.

Every mechanism above copies the whole graph or a part of it, so its output
(an `apoc.export.*` file, a dump, a JSON export) is an internal copy: it holds
the restricted nodes and links and, on each `SOURCED_FROM` edge, the two
internal lists `record_tlps` and `link_facts`. Keep such a file where the
graph itself is kept; never hand it to a partner. A hand-written export that
reads edge properties leaves both lists out, as the recipes below do
(`apoc.map.removeKeys(properties(r), ["link_facts", "record_tlps"])`).

---

## Recipes

**A copy is an internal graph.** A graph these recipes fill holds the same
restricted (non-open) nodes and links as the local one, so it is read and
shared under the same rules; partners get data through EdgeGuard's exits
(REST, GraphQL, STIX), which apply the open view. Every recipe that copies an
edge's properties leaves out the two internal inputs of the link levels on a
`SOURCED_FROM` edge, `record_tlps` (one entry per MISP attribute that gave the
node) and `link_facts` (the link statements of those attributes' tags and of
curated claims): `apoc.map.removeKeys(properties(r), ["link_facts", "record_tlps"])`.
They are never exported, and a copy needs neither.

### Recipe 1 — push deltas keyed by uuid

This is the production path from the local graph to the cloud. Producer side
(local). `$since` is the time of the previous successful push, and
`$primary_labels` is the list of labels that carry a uuid
(`node_identity.supported_labels()`, the keys of `_NATURAL_KEYS`). A node can
also carry secondary sector labels (`:Finance`, `:Healthcare`, …, added by
`Neo4jClient.apply_sector_labels`, and on campaigns set by
`enrichment_jobs.build_campaign_nodes`), so the delta names the node's primary
label separately from its full label list:

```cypher
// Nightly: collect every node written or aged since the previous push.
// Every write sets last_updated; the indicator aging job sets
// aging_evaluated_at and does not touch last_updated.
MATCH (n)
WHERE (n.last_updated >= datetime($since) OR n.aging_evaluated_at >= datetime($since))
  AND n.uuid IS NOT NULL
RETURN [l IN labels(n) WHERE l IN $primary_labels][0] AS label,
       labels(n) AS labels, n.uuid AS uuid, properties(n) AS props
```

```cypher
MATCH (a)-[r]->(b)
WHERE r.updated_at >= datetime($since)
  AND r.src_uuid IS NOT NULL AND r.trg_uuid IS NOT NULL
RETURN type(r) AS rel_type,
       r.src_uuid AS src_uuid, r.trg_uuid AS trg_uuid,
       apoc.map.removeKeys(properties(r), ["link_facts", "record_tlps"]) AS props
```

Consumer side (cloud) — for each node delta. The MERGE matches on the
primary label only, so a node that gained a sector label locally still
matches its cloud copy; `apoc.create.addLabels` then adds the labels it
lacks. The delta goes in as both the on-create and the on-match
properties, so a change to an existing node (aging, a KEV revision, NVD
data) reaches the cloud copy. A property the local node no longer has is
absent from `properties(n)`, so the copy keeps it: when `build_relationships`
step 1c sets a node's `pulse_ids` or `reported_techniques` to none (its only
open OTX pulse turned amber), the copy keeps naming that pulse until it is
rebuilt from a fresh baseline:

```cypher
UNWIND $node_deltas AS d
CALL apoc.merge.node([d.label], {uuid: d.uuid}, d.props, d.props)
YIELD node
CALL apoc.create.addLabels(node, d.labels)
YIELD node AS labelled
RETURN count(labelled)
```

**Report nodes need replacement, not a merge.** A `ThreatReport` or `VulnerabilityAdvisory` node has a closed
schema: each local write replaces the node's properties (a key the record no longer gives, or that an amber or red
record withholds, is removed) and sets or removes its sector labels to follow its `zone` (`:Energy` ...). The
recipe above adds properties with `+=` semantics and only adds labels, so on the cloud copy a withheld title or a
stale sector label would stay. Apply report deltas with property replacement and label removal:

```cypher
UNWIND $report_deltas AS d
CALL apoc.merge.node([d.label], {uuid: d.uuid}, d.props, {})
YIELD node
SET node = d.props
WITH node, d
CALL apoc.create.removeLabels(node, [l IN ['Energy', 'Finance', 'Healthcare'] WHERE NOT l IN d.labels])
YIELD node AS stripped
CALL apoc.create.addLabels(stripped, d.labels)
YIELD node AS labelled
RETURN count(labelled)
```

`d.props` must be the node's whole property map (`properties(n)` on the local side), so `SET node = d.props` leaves
exactly the local keys. A report node deleted locally (its record deleted in MISP or gone from its event) is one of
the deletions the reconcile below finds.

For each edge delta — **MUST use label-scoped MATCH** (see warning below):

```cypher
UNWIND $edge_deltas AS e
// Scope MATCHes to the source/target labels carried in the edge delta —
// A uuid is unique per label, not across labels (see "CVE and
// Vulnerability nodes" below), and a bare `MATCH (a {uuid: ...})` would
// non-deterministically pick whichever node Neo4j returns first.
MATCH (a) WHERE a.uuid = e.src_uuid AND e.src_label IN labels(a)
MATCH (b) WHERE b.uuid = e.trg_uuid AND e.trg_label IN labels(b)
CALL apoc.merge.relationship(a, e.rel_type, {}, e.props, b, e.props)
YIELD rel
RETURN count(rel)
```

The on-match properties use `+=` semantics: a property removed locally
stays on the cloud copy, so also compare the two graphs periodically (full
snapshot comparison, see the reconciliation below). For the levels of a link
this only over-restricts: a `restricted_refs` or `tlp` the local link no longer
holds stays on the copy. A list value is replaced whole, so a ref that moves
from `source_refs` to `restricted_refs` leaves the copy's open list too.

This means the producer-side edge serialization must include the connected
nodes' primary labels:

```cypher
// Producer side — include src_label / trg_label in every edge delta.
// labels(a)[0] could be a sector label; pick the primary label instead.
MATCH (a)-[r]->(b)
WHERE r.updated_at >= datetime($since)
  AND r.src_uuid IS NOT NULL AND r.trg_uuid IS NOT NULL
RETURN type(r)                                      AS rel_type,
       r.src_uuid                                   AS src_uuid,
       r.trg_uuid                                   AS trg_uuid,
       [l IN labels(a) WHERE l IN $primary_labels][0] AS src_label,
       [l IN labels(b) WHERE l IN $primary_labels][0] AS trg_label,
       apoc.map.removeKeys(properties(r), ["link_facts", "record_tlps"]) AS props
```

The uuid index (`CREATE INDEX <label>_uuid` in
`Neo4jClient.create_indexes`) keeps endpoint MATCHes O(1).

> **CVE and Vulnerability nodes.** EdgeGuard writes a CVE as one `(:CVE)`
> node. A `(:Vulnerability)` node is ResilMesh's scanner finding (several
> per CVE), linked to its CVE by `REFERS_TO`; EdgeGuard writes none and
> stamps no uuid on one, so the `REFERS_TO` edges of a finding without a
> uuid carry a null end uuid and stay out of the delta. Always include
> the label in the MATCH (`MATCH (n:CVE {uuid: $u})`) when resolving an
> edge endpoint or a STIX SDO id back to Neo4j. The label is implicit in
> every edge document via the `src_label` / `trg_label` fields shown
> above.

**The delta carries no deletions.** Campaigns and campaign links without
evidence (`enrichment_jobs.build_campaign_nodes`), CVSS sub-nodes that NVD
stops supplying (`Neo4jClient._replace_nvd_owned_cve_data`), merged
duplicate actors and malware, and report nodes whose record left MISP
(`Neo4jClient.delete_report_nodes`) disappear locally but stay in the cloud.
So do the links the link compiler removes, at the sync's settle or in build
step 2d: an OTX technique link no report states any more, an attribution; and the
`SOURCED_FROM` edges the sync deletes when they are left with no record entry
and no fact (an attribute deleted in MISP, a record whose `source:` tag moved it
to another feed, a curated claim moved to another curated source). The
node reconcile below does not find them, since their nodes stay; rebuild a
cloud copy from each fresh baseline, or compare the edges of both sides the
same way (type, `src_uuid`, `trg_uuid`).

**Campaigns need their own step.** A campaign whose evidence became less
restricted is deleted and built anew with the same uuid, and an open campaign
loses what became restricted (each is stamped, so the delta holds it). The delta only adds to the copy, so the copy
would keep the old labels, values and links on a campaign that is open. Before
the node delta, delete on the cloud every campaign the delta holds
(`DETACH DELETE`, by `uuid` and the label `Campaign`), then load it with **all**
its local `RUNS` and `PART_OF_CAMPAIGN` links, whatever their `updated_at`.
Reconcile periodically: run the query below on both sides, compare the
`(label, uuid)` pairs and delete the cloud-only ones, label-scoped:

```cypher
// On LOCAL and CLOUD
MATCH (n) WHERE n.uuid IS NOT NULL
RETURN [l IN labels(n) WHERE l IN $primary_labels][0] AS label, n.uuid AS uuid
```

```cypher
// CLOUD: $cloud_only = the pairs found only on the cloud side
UNWIND $cloud_only AS d
MATCH (n) WHERE n.uuid = d.uuid AND d.label IN labels(n)
DETACH DELETE n
```

### Recipe 2 — extract a self-describing subgraph for an LLM / RAG store

```cypher
// Seed: the CVE node (EdgeGuard's label; a Vulnerability is ResilMesh's finding,
// see "CVE and Vulnerability nodes" above). Pull 1 hop on each side. Output is fully
// self-describing — every edge document carries src_uuid + trg_uuid, every node
// carries uuid.
MATCH (v:CVE {cve_id: $cve_id})
OPTIONAL MATCH (i:Indicator)-[r1:EXPLOITS|INDICATES]->(v)
OPTIONAL MATCH (v)-[r2:AFFECTS]->(s:Sector)
WITH collect(DISTINCT v) + collect(DISTINCT i) + collect(DISTINCT s) AS nodes,
     collect(DISTINCT r1) + collect(DISTINCT r2) AS rels
UNWIND nodes AS n WITH nodes, rels, n WHERE n IS NOT NULL
RETURN
  collect(DISTINCT {
    kind: 'node',
    uuid: n.uuid,
    label: labels(n)[0],
    props: properties(n)
  }) AS node_chunks,
  [r IN rels WHERE r IS NOT NULL | {
    kind: 'edge',
    type: type(r),
    src_uuid: r.src_uuid,
    trg_uuid: r.trg_uuid,
    props: apoc.map.removeKeys(properties(r), ["link_facts", "record_tlps"])
  }] AS edge_chunks
```

Each chunk in the result is independently meaningful. An LLM can be
given a subset and still reason about the relationships because every
`src_uuid` / `trg_uuid` resolves back to the source. An indicator reaches
the CVE in two ways, and the edge document's `type` keeps them apart:
`INDICATES` (`match_type` `otx_pulse`: the indicator and the CVE are named
in the same OTX report) and `EXPLOITS` (`cve_tag`: the indicator's own CVE
tag).

### Recipe 3 — re-derive after pipeline change (reproducibility check)

```bash
# 1. Snapshot current graph for comparison: stop Neo4j and dump offline
#    as in BACKUP.md (Community Edition refuses to dump a database in use)
mkdir -p backups/neo4j && sudo chown 7474:7474 backups/neo4j
docker compose stop -t 300 neo4j
docker compose run --rm --no-deps -v "$PWD/backups/neo4j:/backups" neo4j neo4j-admin database dump neo4j --to-path=/backups --overwrite-destination=true
docker compose start neo4j
mv backups/neo4j/neo4j.dump backups/neo4j/before-rebuild.dump

# 2. Wipe + re-ingest from MISP (simulates a from-scratch rebuild)
edgeguard clear neo4j --force   # dev/test only; batched delete of every node, recorded in the destructive-ops audit trail
python src/run_misp_to_neo4j.py --full   # re-runs the production ingest

# 3. Sample uuids from before vs after — must match for any (label, natural_key)
#    that exists in both, since uuids are pure functions of those.
```

```cypher
// In a separate Neo4j with the before-rebuild snapshot loaded:
MATCH (i:Indicator) WHERE i.uuid = "6ca3af4a-4bf1-57c9-846d-ec8f80861fd0"
RETURN i.indicator_type, i.value;
//        ipv4              203.0.113.5    ← same in the rebuilt graph
```

This isn't a unit test — it's an operational sanity check that the uuid
contract holds in production. Useful after any change to
`node_identity.py`, `stix_exporter._deterministic_id`, or the per-label
natural-key constraints in `Neo4jClient.create_constraints`.

### Recipe 4 — share a STIX bundle and resolve back to Neo4j

```python
# Consumer side, given a STIX bundle from EdgeGuard:
import json

# STIX type → Neo4j label(s): the names differ (vulnerability → CVE,
# EdgeGuard's node of the CVE record; see "CVE and Vulnerability nodes" in
# Recipe 1).
STIX_TO_NEO4J_LABELS = {
    "indicator":      ["Indicator"],
    "malware":        ["Malware"],
    "intrusion-set":  ["ThreatActor"],
    "attack-pattern": ["Technique"],
    "x-mitre-tactic": ["Tactic"],
    "tool":           ["Tool"],
    "vulnerability":  ["CVE"],
    "identity":       ["Sector"],
    "campaign":       ["Campaign"],
}

bundle = json.load(open("from_edgeguard.json"))
for sdo in bundle["objects"]:
    if "--" not in sdo.get("id", ""):
        continue
    stix_type, uuid_part = sdo["id"].split("--", 1)
    labels = STIX_TO_NEO4J_LABELS.get(stix_type, [])
    if not labels:
        continue  # SROs and unknown types
    # Scope MATCH to the candidate label(s).
    cypher = (
        "MATCH (n) WHERE n.uuid = $u AND any(lbl IN $labels WHERE lbl IN labels(n)) "
        "RETURN labels(n) AS labels, properties(n) AS props"
    )
    rows = neo4j.session().run(cypher, u=uuid_part, labels=labels)
    # … now you have the live properties of the source node(s)
```

No id-mapping table, no fuzzy joins. The STIX→Neo4j round-trip is the
shortest possible path. The label-scoped MATCH is required because a uuid
is unique per label only — see Recipe 1's "CVE and Vulnerability nodes"
callout.

## Operator runbook

No backfill script ships. Every node MERGE in `src/neo4j_client.py` and
every edge MERGE in `src/build_relationships.py` stamps `n.uuid`,
`r.src_uuid`, and `r.trg_uuid` at write time, so a fresh baseline populates
uuids on every node and edge in the graph. The heal path for any schema
drift is: pause ingest, wipe, rebaseline (see `docs/MIGRATIONS.md`).

Post-baseline verification:

```cypher
MATCH (n) WHERE n.uuid IS NULL RETURN labels(n)[0] AS label, count(n) AS missing;
// Expected: empty result for every documented label.

MATCH ()-[r]->() WHERE r.src_uuid IS NULL OR r.trg_uuid IS NULL
RETURN type(r) AS rel_type, count(r) AS missing;
// Expected: empty for every edge type that connects documented labels.
```

---

## First-run: stand up a fresh cloud Neo4j

Scenario: you have a production local Neo4j (the source of truth) and want to
spin up an **empty** cloud Neo4j as a sync target. Recipe 1 (delta push) only
covers incremental updates — for the initial population you need a full
snapshot. Steps:

1. **Deploy EdgeGuard ≥ 2026.4.x on the cloud-side worker** (or sync
   service) so it has access to `compute_node_uuid` and the Neo4j client.
   The cloud RECEIVER does not run any collectors — it only consumes deltas.

2. **Provision the cloud Neo4j** (`neo4j:2026.03+` to match the production
   pin in the top-level `docker-compose.yml`; APOC plugin installed).
   Recommended cluster sizing: ≥ 8GB heap, ≥ 16GB page cache for a
   500K-node / 1M-edge graph.

3. **Initialize the cloud schema** by running the standard EdgeGuard startup
   sequence — this creates the 20 UNIQUE constraints + 27 `<label>_uuid` indexes
   declared in `Neo4jClient.create_constraints` / `create_indexes`:

   ```bash
   # On the cloud-side worker
   PYTHONPATH=src python -c "from neo4j_client import Neo4jClient; \
              c = Neo4jClient(); c.connect(); \
              c.create_constraints(); c.create_indexes(); c.close()"
   ```

   Index creation is online (non-blocking) but populating them on a fresh
   empty graph is instant.

4. **Confirm the LOCAL side was populated by a fresh baseline against the
   current code** (so every node carries a non-NULL `n.uuid`). This is
   critical: if any local node has `n.uuid IS NULL`, the delta query in
   Recipe 1 EXCLUDES it from the export → it never reaches cloud → silent
   data loss. A fresh baseline is the canonical way to populate uuids; no
   separate backfill script ships (see [MIGRATIONS.md](MIGRATIONS.md)).
   Verify:
   ```cypher
   // On LOCAL Neo4j
   MATCH (n) WHERE n.uuid IS NULL RETURN labels(n)[0] AS label, count(n) AS missing;
   // MUST return empty before proceeding.
   ```

5. **Run the FULL snapshot push** (a one-shot variant of Recipe 1 with no
   `last_updated` filter):

   ```cypher
   // LOCAL: extract every node with a uuid ($primary_labels as in Recipe 1)
   MATCH (n) WHERE n.uuid IS NOT NULL
   RETURN [l IN labels(n) WHERE l IN $primary_labels][0] AS label,
          labels(n) AS labels, n.uuid AS uuid, properties(n) AS props
   ```

   Stream those into the cloud receiver and apply via:

   ```cypher
   // CLOUD: MERGE by uuid (label-scoped: a uuid is unique per label)
   UNWIND $rows AS d
   CALL apoc.merge.node([d.label], {uuid: d.uuid}, d.props, d.props) YIELD node
   CALL apoc.create.addLabels(node, d.labels) YIELD node AS labelled
   RETURN count(labelled)
   ```

   Then for edges (extract LOCAL, apply CLOUD with the label-scoped MATCH
   pattern of Recipe 1's edge-delta consumer).

6. **Verify counts match** between local and cloud per-label and per-rel-type.
   ```cypher
   // RUN ON BOTH local + cloud, compare the output
   MATCH (n) RETURN labels(n)[0] AS label, count(n) AS c ORDER BY label;
   MATCH ()-[r]->() RETURN type(r) AS rel, count(r) AS c ORDER BY rel;
   ```

7. **Smoke test**: GraphQL query a representative node by uuid on both sides
   and verify the response is identical.

After this initial population, switch to Recipe 1 (delta push) for ongoing
sync, with its periodic reconciliation for deletions. Cadence: nightly is
typical; hourly works for low-volume environments.

---

## Rollback recipes

### Rollback A — undo a bad sync

If a delta sync corrupted the cloud graph (wrong data, partial application,
schema drift), the safest path is **restore from the cloud Neo4j snapshot**
taken before the sync. EdgeGuard does not have an automated undo for sync
operations — incremental MERGEs leave no audit trail.

Pre-flight before every sync:

```bash
# CLOUD-side: snapshot before any sync run. The dump runs offline (Community Edition
# refuses a database in use); --to-path is a directory, which receives neo4j.dump.
STAMP=$(date +%F-%H%M)
systemctl stop neo4j
mkdir -p /backups/cloud-pre-sync-$STAMP
neo4j-admin database dump neo4j --to-path=/backups/cloud-pre-sync-$STAMP --overwrite-destination=true
systemctl start neo4j
```

To restore:

```bash
# CLOUD-side: stop Neo4j, restore, restart (--from-path is the directory that holds neo4j.dump)
systemctl stop neo4j
neo4j-admin database load neo4j --from-path=/backups/cloud-pre-sync-2026-04-17-1400 --overwrite-destination=true
systemctl start neo4j
```

### Rollback B — drop all uuid fields (urgent cleanup)

Not normally needed (the fields are inert when unused), but documented for
emergencies:

```cypher
// One-shot cleanup — removes every uuid field from every node and edge.
// IRREVERSIBLE without a fresh baseline (no backfill script ships).
MATCH (n) SET n.uuid = null;
MATCH ()-[r]->() SET r.src_uuid = null, r.trg_uuid = null;

// Drop the 27 uuid indexes (range indexes; otherwise they sit empty).
// List them:
SHOW INDEXES YIELD name WHERE name ENDS WITH '_uuid' RETURN name;
// then, for each name returned:
DROP INDEX <name> IF EXISTS;
```

### Rollback C — re-stamp uuids after a canonicalization change

No backfill script ships. If you've changed
`node_identity.canonicalize_field_value` (e.g. added a new normalization
rule), the existing nodes' uuids are stale. The heal path is the
same as for any schema drift in this project: pause ingest, wipe,
rebaseline.

```bash
# Dev / test only — never on a graph anyone else is reading.
python scripts/clear_neo4j.py --force   # deletes the nodes EdgeGuard created (edgeguard_managed = true), recreates the Source nodes, clears the collector checkpoints
edgeguard baseline   # or trigger the edgeguard_baseline DAG
```

If you want a label-scoped re-stamp without a full wipe (e.g. only
Indicators have a new canonicalization), null the property and run a
one-shot refresh through `merge_indicators_batch` from a small driver
script, which re-computes the uuid via `node_identity.compute_node_uuid`
on every call.

## CVE and Vulnerability nodes — read this before writing recipes

- `(:CVE)` — the CVE record, NVD-canonical, ResilMesh-shared. Created by the MISP → Neo4j sync (`Neo4jClient.merge_cves_batch`, which writes each CVE as `merge_cve` writes it) from the CVE attributes in MISP; NVD's record takes precedence for the fields it supplies. The label belongs to the ResilMesh schema, which the shared database also uses. Its uuid is the uuid of the CVE's STIX `vulnerability` SDO.
- `(:Vulnerability)` — ResilMesh's scanner finding: one per host or software version, so several findings share one `cve_id`, and ResilMesh sets their key. EdgeGuard writes none and stamps no uuid on one. The link compiler links each finding that carries `cve_id` to its CVE with a `REFERS_TO` pair, which carries a null end uuid where the finding has none and so stays out of the delta.

**Always scope MATCH-by-uuid to the LABEL:**

```cypher
✅ CORRECT — label-scoped MATCH
MATCH (c:CVE {uuid: $u}) RETURN c;

❌ WRONG — a uuid is unique per label only; another system's node may carry it
MATCH (n {uuid: $u}) RETURN n;
```

**For delta sync recipes**: every `MERGE`/`MATCH` keyed on `n.uuid` must
include the label. Recipe 1 already does this with the
`e.src_label IN labels(a)` guard — keep that pattern.

**For STIX exporter consumers**: a STIX bundle has ONE `vulnerability` SDO
per CVE, built from the `(:CVE)` node. The cloud side MERGEs the `(:CVE)`
by its uuid; a finding is ResilMesh's data and travels with ResilMesh's
own sync, not in EdgeGuard's delta.

## Caveats

- **Topology / ResilMesh-owned nodes** (`Component`, `Mission`,
  `OrganizationUnit`, `MissionDependency`, `Node`) are not in
  `_NATURAL_KEYS` — they don't get uuids (a deferred follow-up). Use full
  dump/restore for those if needed.
- **Tool**'s natural key in Neo4j is `mitre_id`, but the STIX exporter uses
  `name`. Tool SDO IDs do NOT have UUID parity with Neo4j `n.uuid`. Worth
  reconciling in a follow-up if Tool round-trips become important.

---

_Last updated: 2026-12-29_

## History

- 2026-12-29 — The dump command of recipe 3 mounts the backup folder itself.
- 2026-12-26 — The uuid of an `Indicator` hashes its value as the node stores it (it hashed the lower-cased, escaped value): a URL with upper case in its path has another uuid and STIX id than before, so a cloud copy is rebuilt with the graph. An indicator an alert creates gets its uuid too.
- 2026-12-25 — The re-stamp hint names `merge_indicators_batch` only; the unused `merge_indicator` is removed.
- 2026-12-24 — Mechanism B: the sync's own batch templates are gone, the link compiler writes the links.
- 2026-12-24 — `build_relationships` named as it runs: step 1c (the OTX node lists) and step 2d (the 22 kinds of the link compiler).
- 2026-12-24 — Campaigns of a delta replace those of the copy, with all their links.
- 2026-12-24 — The delta carries no deletions: the sync also deletes the `SOURCED_FROM` edges of attributes deleted in MISP.
- 2026-12-23 — Link compiler: `REFERS_TO` between a finding and its CVE is compiled at the sync's settle and in step 2d; the enrichment job that wrote it is gone.
- 2026-12-23 — The `Sector` nodes of sector links are created in one place, the link compiler.
- 2026-12-23 — The delta carries no deletions: the link compiler removes the technique links nothing states any more, also at the sync's settle.
- 2026-12-19 — Recipes 1 and 2 strip `link_facts` and `record_tlps` from every copied edge, and a copy is an internal graph (an export file of any transfer mechanism too); Mechanism A and B no longer list the single-item link writers, which are gone. The delta carries no deletion of a `SOURCED_FROM` edge the sync deletes once it holds no entry and no fact. Counts follow the code again (27 `<label>_uuid` indexes, 18 batch templates), the schema command runs with `src` on the path, and Recipe 3 runs the ingest as `python src/run_misp_to_neo4j.py`; the uuid example names the writers that stamp it (the six single-item helpers through `merge_node_with_source`, and the batch writers).
- 2026-11-30 — Recipe 1, node deltas: a node property set to none locally stays on the copy; a node list build step 1c clears (`pulse_ids`, `reported_techniques` of a node whose only open pulse turned amber) keeps naming that pulse there until the copy is rebuilt.
- 2026-11-30 — Recipe 1: a link `build_relationships` removes (an OTX technique link no report states, a step 2d attribution) and a link property removed locally stay on a cloud copy; rebuild the copy from each fresh baseline or compare edges too.
- 2026-11-28 — Natural keys: the uuid table lists `CVE`, not `Vulnerability`, ResilMesh's finding, which has no EdgeGuard key or uuid.
- 2026-11-28 — CVE and Vulnerability nodes: EdgeGuard writes a CVE as one `CVE` node; a `Vulnerability` is ResilMesh's finding without an EdgeGuard uuid, and its `REFERS_TO` edges stay out of the delta; the twin-node design is gone.
- 2026-11-28 — Cloud schema: the startup sequence creates 20 UNIQUE constraints, none on `Vulnerability` (ResilMesh's finding, several per `cve_id`).
- 2026-11-28 — Report nodes: the sync writes `ThreatReport` and `VulnerabilityAdvisory` nodes; their deltas need property replacement and sector-label removal on the cloud side (the node recipe adds properties and labels only), and a report node deleted locally is one of the deletions the reconcile finds.
- 2026-11-07 — The report labels `ThreatReport` and `VulnerabilityAdvisory`, keyed by `record_ref` and mapped to the STIX type `report`; the uuid of a report node is the uuid of its MISP Event Report; the cloud schema setup creates 21 UNIQUE constraints (`threatreport_key` and `vulnerabilityadvisory_key` added).
- 2026-11-02 — Mechanism B lists the three remaining standalone relationship helpers, which no pipeline path calls (it counted six; three were removed with the retired in-process load); Mechanism A names the sync's batch writer, `create_misp_relationships_batch`, as the path that creates Sector nodes (it named the uncalled helpers).
- 2026-11-02 — Sector labels: campaigns get theirs from `build_campaign_nodes`.
- 2026-11-01 — `(:CVE)`: the sync writes CVEs in batches (`merge_cves_batch`, each CVE as `merge_cve` writes it); the text named `merge_cve`.
- 2026-10-23 — The re-stamp recipe states that `clear_neo4j.py --force` deletes the nodes EdgeGuard created (`edgeguard_managed = true`), not every node of the EdgeGuard labels.
- 2026-10-19 — Recipe 2 seeds on the `CVE` node and takes both links from an indicator, `INDICATES` (named in the same OTX report) and `EXPLOITS` (the indicator's own CVE tag), kept apart by the edge type; it seeded on the `Vulnerability` twin and took `EXPLOITS` only.
- 2026-10-18 — Removed the procedures for data written by earlier versions (the project re-baselines after larger changes).
- 2026-10-17 — Main text restated as a guide to current behaviour; change history moved to this section and the notes for graphs written by earlier builds to the appendix (the revert of the uuid deploy is no longer a rollback recipe, so the uuid cleanup and re-stamp recipes are Rollback B and C).
- 2026-10-17 — Rollback A dumps offline and passes directories to `--to-path` / `--from-path`, as Recipe 3 and BACKUP.md do.
- 2026-10-17 — Recipe 1 and the full snapshot merge the delta as on-match properties too, because `{}` left changed nodes and edges stale in the cloud; the delta selects nodes aged since `$since` (`aging_evaluated_at`), names the primary label, because secondary sector labels made `apoc.merge.node` miss and `labels(a)[0]` pick a sector, and gains a reconciliation for deletions.
- 2026-10-17 — Recipe 3 dumps offline and wipes with `edgeguard clear neo4j --force`, because a `Neo4jClient()` that never connected deleted nothing; the re-stamp recipe uses `clear_neo4j.py --force` (`--yes` is not an option).
- 2026-10-17 — Counts follow the code (19 UNIQUE constraints, 25 range `<label>_uuid` indexes with a cleanup recipe that compiles, 17 batch templates, sector steps 7a–7d); CVE nodes are created by the MISP → Neo4j sync, the standalone helpers stamp `r.src_uuid` / `r.trg_uuid`, and `_NATURAL_KEYS` is named as the mirror of the natural keys, with field canonicalization and the topology, User and Alert labels.
- 2026-04-18 — Migration and backfill scripts removed: a fresh baseline populates the uuids.
- 2026-04-17 — The first-run procedure for a fresh cloud Neo4j, the rollback recipes and the CVE / Vulnerability twin-node design section added.
- 2026-04-16 — The 11 batch templates of `create_misp_relationships_batch` read the bound nodes' uuids (Mechanism B) instead of precomputing them in Python (the former Mechanism A), which mismatched for incomplete from_keys; the dual-label routing helper (Mechanism C) was removed.
- 2026-04-16 — Document created: deterministic node uuids and edge endpoint uuids, reproducibility, AI-workflow use and transfer recipes.
