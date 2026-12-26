# EdgeGuard STIX 2.1 export — guide for threat-intelligence platforms and ResilMesh

The fastest path to pulling STIX 2.1 bundles out of EdgeGuard's
threat-intel graph. Intended for anyone who consumes STIX: a
threat-intelligence platform or SIEM integrating EdgeGuard as a source,
or a ResilMesh integrator running a first smoke test. The design
decisions behind the bundles are in § 8, the open points in § 9.

---

## 1. Prerequisites

- EdgeGuard Query API reachable (default `http://127.0.0.1:8000`; in
  production `https://edgeguard.org` or the ResilMesh-side hostname)
- A valid `X-API-Key` (ask the EdgeGuard team — this is the internal
  read key; per-partner credentials are an open point, § 9)
- `curl` + `jq` installed (the smoke script uses both)

```bash
export EDGEGUARD_API_BASE="http://127.0.0.1:8000"
export EDGEGUARD_API_KEY="<your-key>"
```

## 2. Discovery

```bash
curl -s -H "X-API-Key: $EDGEGUARD_API_KEY" \
    "$EDGEGUARD_API_BASE/stix/types" | jq .
```

Returns the list of supported `object_type` values, their primary
relation, what each export walks (`returns`, every graph relationship
at `depth=2`), and a working example identifier per type.
`relationship_mappings` lists the STIX relationship each graph
relationship becomes (in graph direction: `graph_relationship`,
`graph_source`, `graph_target`; the SRO: `source`, `relationship_type`,
`target`, reversed where STIX 2.1 models the pair the other way round),
taken from the exporter's own table; a pair not listed is exported as
`related-to`. `report_object_refs` lists the report links a `report`'s
`object_refs` name (`report_label`, `graph_relationship`, `target_label`,
`target_type`, the `depth` at which an export includes the targets, and
the fixed `cap` per report); they are references, never relationship
objects. Hit this first — every other endpoint in the exporter is
discoverable from it.

Abbreviated response:

```json
{
  "media_type": "application/stix+json;version=2.1",
  "default_depth": 2,
  "supported_depths": [1, 2],
  "default_limit": 100,
  "max_limit": 500,
  "object_types": [
    {"name": "indicator", "example": "1.2.3.4", "primary_relation": "indicates→malware"},
    {"name": "actor",     "example": "APT28",   "primary_relation": "intrusion-set uses malware"},
    {"name": "technique", "example": "T1059",   "primary_relation": "actors uses technique"},
    {"name": "cve",       "example": "CVE-2021-44228", "primary_relation": "indicators related-to CVE"},
    {"name": "report",    "example": "cisa_ics:ICSA-26-281-02",
     "identifier": "report record reference (alienvault_otx:<pulse id>, cisa_ics:<advisory id>) or report uuid",
     "primary_relation": "report refers to malware and intrusion-sets (pulse) / vulnerabilities (advisory)"}
  ],
  "relationship_mappings": [
    {"graph_relationship": "ATTRIBUTED_TO", "graph_source": "malware", "graph_target": "intrusion-set",
     "relationship_type": "uses", "source": "intrusion-set", "target": "malware"},
    {"graph_relationship": "INDICATES", "graph_source": "indicator", "graph_target": "malware",
     "relationship_type": "indicates", "source": "indicator", "target": "malware"}
  ],
  "report_object_refs": [
    {"report_label": "ThreatReport", "graph_relationship": "REPORTS_INDICATOR", "target_label": "Indicator",
     "target_type": "indicator", "depth": 2, "cap": 2000},
    {"report_label": "VulnerabilityAdvisory", "graph_relationship": "ADVISES_ON_CVE", "target_label": "CVE",
     "target_type": "vulnerability", "depth": 1, "cap": 1000}
  ]
}
```

## 3. Fetch a bundle

```bash
# Indicator (depth=2 is the default, full 1-hop)
curl -s -H "X-API-Key: $EDGEGUARD_API_KEY" \
    -H "Accept: application/stix+json;version=2.1" \
    "$EDGEGUARD_API_BASE/stix/export/indicator/1.2.3.4" | jq .

# Threat actor (matched case-insensitively by name or alias)
curl -s -H "X-API-Key: $EDGEGUARD_API_KEY" \
    "$EDGEGUARD_API_BASE/stix/export/actor/APT28" | jq .

# MITRE ATT&CK technique
curl -s -H "X-API-Key: $EDGEGUARD_API_KEY" \
    "$EDGEGUARD_API_BASE/stix/export/technique/T1059" | jq .

# CVE
curl -s -H "X-API-Key: $EDGEGUARD_API_KEY" \
    "$EDGEGUARD_API_BASE/stix/export/cve/CVE-2021-44228" | jq .

# Report record: an OTX pulse (alienvault_otx:<pulse id>) or a CISA ICS advisory
# (cisa_ics:<advisory id>), by record reference (exact and case-sensitive),
# report uuid or report--<uuid> (any case)
curl -s -H "X-API-Key: $EDGEGUARD_API_KEY" \
    "$EDGEGUARD_API_BASE/stix/export/report/cisa_ics:ICSA-26-281-02" | jq .
```

`GET /reports?linked=true` (REST) lists the report records newest first;
each `record_ref` there is a `report` identifier. A record reference is
matched exactly: `CISA_ICS:icsa-26-281-02` names no report and answers
the empty bundle, as an unknown identifier does.

The response is always a STIX 2.1 `bundle` with
`Content-Type: application/stix+json;version=2.1`. When the server sets
`EDGEGUARD_GIT_SHA`, the response header `X-EdgeGuard-Git-Sha` names the
EdgeGuard build that served it; the HTTP `Date` header gives the time.

### URL-like indicators

URL indicators contain `/` — URL-encode them so the FastAPI path
converter sees a single segment:

```bash
curl -s -H "X-API-Key: $EDGEGUARD_API_KEY" \
    "$EDGEGUARD_API_BASE/stix/export/indicator/http%3A%2F%2Fevil.com%2Fpayload"
```

(The server declares the `{identifier:path}` converter, so unencoded
URLs work too, but encoding is safer across proxies.)

## 4. Response shape

Every bundle carries:

- `type: "bundle"` + a **content-deterministic UUIDv5** `id`. The
  bundle id is `uuid5(EDGEGUARD_STIX_NAMESPACE, sha256(sorted object ids))`
  — two calls for the same seed yield **identical bundle IDs**
  (and identical object IDs, because object IDs are also deterministic
  UUIDv5 over the node's natural key, sharing the same namespace UUID).
  This makes diffing + content-addressed caching safe across versions.
  Every `created`, `modified` and `valid_from` comes from the graph,
  never from the clock (§ 8), so re-exporting the same graph state gives
  a **byte-identical** bundle. `modified` follows the node's or
  relationship's own times (§ 8). An indicator's `modified` moves when a
  source reports it with a later time or its aging state changes, which
  covers the usual changes of its `confidence` and `valid_until`; it
  does not carry `x_edgeguard_last_updated`, which every full sync
  moves. A few changes leave `modified` as it is: a report with an
  earlier time than the indicator's latest report (it can add
  provenance or raise `confidence`), a change of
  `EDGEGUARD_AGING_RETIRE_DAYS` (the projected `valid_until`), and a
  change of an endpoint's TLP (a relationship's `object_marking_refs`),
  and an operator's `clear --label` of a label a report links to: it
  deletes the report's links to those nodes without moving the report's
  `modified` until the next full sync rebuilds every link; and setting,
  changing or unsetting `EDGEGUARD_MISP_PUBLIC_URL` on the API server,
  which adds, changes or removes every `report`'s `misp` external
  reference (a deployment setting, not graph content; set it before
  consumers first ingest the reports). `modified` can also go back:
  when one of the graph links behind a relationship goes (its record was
  withdrawn), or a partner's link takes its place, the object is that of
  the remaining link, whose `created` and `modified` can be earlier and
  whose marking can be stricter.
  A consumer that must see those compares objects rather than keying on
  (`id`, `modified`) alone
- `objects: [...]` — SDOs + SROs for the seed and its neighborhood,
  plus three kinds of supporting objects in every bundle:
  the EdgeGuard producer `identity` (referenced by `created_by_ref`
  on every SDO/SRO; carries the provenance, see below), one
  `extension-definition` declaring the `x_edgeguard_*` properties, and
  the STIX 2.1 TLP `marking-definition` objects referenced by
  `object_marking_refs`

A STIX 2.1 bundle carries no other top-level keys; the bundle parses
with `stix2.parse(bundle)` under the default strict mode. Timestamps
carry at most six fractional digits, the precision `stix2` accepts.

**TLP:** a bundle holds only objects that open records (white, clear
or green) give, with the values of those records. An object only
restricted records give is not exported: a request for it returns the
empty bundle an unknown identifier returns. Reports and campaigns are
the exceptions, with their own marking (below). Every SDO carries `object_marking_refs` with one of
the four STIX 2.1 TLP marking ids, derived from the node's `tlp`
property (`white`/`clear` → TLP:WHITE, `green`, `amber`, `red`;
`amber+strict` has no STIX 2.1 built-in and is exported as TLP:RED;
an unrecognised level is exported as TLP:AMBER; a node without `tlp`
receives the deployment default `EDGEGUARD_DEFAULT_TLP`, except a
`report`, which is then marked TLP:AMBER, below, and a campaign or a
sector, which are then TLP:WHITE: a campaign has no `tlp` when all it
rests on is white or clear, and a sector has no level). Relationship
objects carry the most restrictive marking of their two endpoints and of
the relationship's own `tlp`, which is the level of the least restricted
record that states it: a relationship an open record states is open,
and one only amber records state is marked TLP:AMBER, without
`external_references`, `x_edgeguard_match_type`, `x_edgeguard_sources`,
`x_edgeguard_source_refs` or `x_edgeguard_misp_event_ids`, because these
are of open records only (a campaign's links keep their label).
The bookkeeping of restricted records in the graph (`restricted_refs`,
`restricted_event_ids`, `claim_tlps`, `record_tlps`, `link_facts`) is
never exported. Where several graph links are one STIX relationship (a
malware an actor is linked to by `ATTRIBUTED_TO` and `USES_MALWARE`),
the object is built from the open ones when there are any, and carries
nothing of a restricted one; a link another system wrote is never
folded with EdgeGuard's: the object is then that link alone. A campaign
rests on the least restricted links between its actor and a malware, and
carries their level: one with an open link holds nothing of a restricted
one, and one built on a restricted claim only is exported at no less than
the claim's level.

Each SDO built from a Neo4j node with zone tags carries
`x_edgeguard_zones: ["healthcare", "energy"]` (a node in a sector never
also carries `global`; a node in no sector carries `["global"]`). Filter bundles by
sector on the ResilMesh side without re-querying the graph.

**Indicator patterns.** The `pattern` of an `indicator` follows the
node's `indicator_type` (`_build_pattern` in `src/stix_exporter.py`):

| `indicator_type` | Pattern |
|------------------|---------|
| `ipv4`, `ipv6` (and the MISP / ResilMesh names `ip`, `ip-src`, `ip-dst`, `ip-src\|port`, `ip-dst\|port`) | `[ipv4-addr:value = '…']` or `[ipv6-addr:value = '…']`, chosen by the address itself (the declared family applies only to a value that is not an address); a `\|port` suffix is dropped |
| `domain`, `hostname` | `[domain-name:value = '…']` |
| `url` | `[url:value = '…']` |
| `email` | `[email-addr:value = '…']` |
| `hash` (every file digest) | `[file:hashes.'<ALGO>' = '…']`, the algorithm (`MD5`, `SHA-1`, `SHA-256`, `SHA-512`, `SSDEEP`, `TLSH`) from the digest; `UNKNOWN` when none fits |
| `x509-fingerprint-sha1` (SSL Blacklist TLS certificate fingerprints) | `[x509-certificate:hashes.'SHA-1' = '…']` |
| `filename` | `[file:name = '…']` |
| anything else | the type inferred from the value's shape, else `[x-edgeguard-observable:value = '…']` |

**MISP traceability:** every SDO sourced from a node with
MISP provenance also carries:

- `x_edgeguard_misp_event_ids: ["1234", "1235", ...]` — every MISP event
  that has observed this entity, taken from the node's `misp_event_ids[]`
  array. Lets ResilMesh resolve a STIX object back to the originating
  MISP events without round-tripping through Neo4j.
- `x_edgeguard_misp_attribute_ids: ["uuid-a", ...]` — every MISP attribute
  UUID that contributed to this entity, from `misp_attribute_ids[]`.
  Present on every SDO whose node a MISP attribute wrote: indicators,
  vulnerabilities, malware, intrusion-sets, attack-patterns and tools.

Both fields are omitted entirely when the source node has no MISP
references — bundles do not grow empty fields on every object.

**Relationship provenance:** every relationship (SRO) carries
the provenance of the graph relationship it comes from:

- `confidence` — 0–100, from the relationship's `confidence_score`;
- `external_references` — one per source record (`source_name` = the
  source, `external_id` = its record id), with a `url` where the record has
  a public page (OTX pulse, ThreatFox IOC, URLhaus entry, ATT&CK object, and
  a CISA ICS advisory on cisa.gov; on a sector link only the
  advisories whose sector note names that sector);
  at most 20 per SRO, the first records of the sorted list;
- `x_edgeguard_match_type` — the kind of evidence (`mitre_explicit`,
  `otx_pulse`, `malware_family`, `cve_tag`, `coreideas_curated`, …). On a
  `vulnerability related-to identity` (the graph's `AFFECTS` to a sector):
  `advisory_sector` (confidence 90) when CISA's ICS advisory states that the
  product is deployed in the sector, `zone_classification` (50) when EdgeGuard
  inferred the sector. On an `intrusion-set targets identity` and an
  `indicator related-to identity` (the graph's `TARGETS` to a sector):
  `otx_industries` (60) when an OTX pulse's own industries state that its
  campaign targets the sector (the pulse in `external_references`),
  `zone_classification` (50) when EdgeGuard inferred the sector (values of
  `x_edgeguard_match_type`, not properties of their own). Read `advisory_sector`
  as "deployed in", never as targeting, and `otx_industries` as "targeted",
  never as deployment;
- `x_edgeguard_sources` — the sources that assert the link, by their canonical
  ids (`mitre_attck`, `alienvault_otx`, `threatfox`, `coreideas`, …; the list
  with each source's variants is in KNOWLEDGE_GRAPH.md, "Source nodes");
- `x_edgeguard_source_refs` — their record ids, `"<source>:<id>"` (at most 200);
- `x_edgeguard_misp_event_ids` — the MISP events that carried the link;
- `x_edgeguard_cited_ids` — only on a link to a technique that a source cited by an id ATT&CK has
  since revoked: the ids the sources cited (an OTX pulse citing `T1562` gives a link to `T1685`
  with `["T1562"]`; definition version 1.3.0);
- `x_edgeguard_evidence_types` — only on a campaign link (`campaign attributed-to intrusion-set`,
  `indicator indicates campaign`): the relationship types of the graph
  links it rests on, `ATTRIBUTED_TO` and `USES_MALWARE` between the actor and a malware, and
  `INDICATES` on an indicator's link (`["ATTRIBUTED_TO", "USES_MALWARE"]`; definition version 1.5.0).

An `intrusion-set` the actor alias merge folded other actor nodes into carries
`x_edgeguard_merged_from`: their names (`["cl0p"]` on `clop`; version 1.3.0). The intrusion-set ids
of those names, derived from the names, do not appear in exports.

An SDO with a `description` (`vulnerability`, `malware`, `intrusion-set`, `tool`, `attack-pattern`)
carries `x_edgeguard_description_source`: the source whose text the description is,
the one a fixed ranking keeps among the sources that gave one (`vulnerability`: NVD, CISA KEV, CISA ICS,
then any other source; the others: MITRE ATT&CK, a curated source, then any other source), e.g.
`"nvd"`, `"cisa_kev"`, `"mitre_attck"` (version 1.6.0). It is absent on a `campaign`
(EdgeGuard's own text). The other sources' texts
stay in MISP, in the events `x_edgeguard_misp_event_ids` names.

An `indicator` carries its aging (version 1.7.0): every indicator ages by one rule, whoever
supplied it, from the latest report of any source. `x_edgeguard_last_reported_at` is that report's time
(the source's own last-report date capped at the MISP record time), `x_edgeguard_last_reported_source`
its source and `x_edgeguard_last_reported_ref` the MISP attribute uuid that holds it;
`x_edgeguard_source_confidence` is the highest confidence a source gave, `x_edgeguard_aging_basis` what
the age counts from (`source_date`, `misp_recorded`, `first_imported`), `x_edgeguard_aging_tier` the tier
reached (0 below 90 days, 1 from 90, 2 from 180, 3 from 365; the confidence is ×0.85 / ×0.70 / ×0.55 of
the source's), `x_edgeguard_active` whether it is active and `x_edgeguard_retired_by` who retired it
(`decay` from 730 days without a report). The indicator's `modified` is the latest of `created`, the latest
MISP record of a report and the time its aging state last changed, so it moves when a source reports the
indicator again or its confidence or lifecycle changes, not when a sync merely writes the node again.

An `indicator` also carries the standard fields platforms act on. `confidence` is the aged confidence on
the 0–100 scale (`confidence_score` × 100; the source's confidence when the node holds no aged value).
`valid_until` is when the indicator stops being valid: its retirement time when it is retired, otherwise
the time the aging rule will retire it if no source reports it again (the basis of its age plus
`EDGEGUARD_AGING_RETIRE_DAYS`, 730 days by default); a newer report moves it later. The projected value
uses the current `EDGEGUARD_AGING_RETIRE_DAYS`, so changing that setting changes the `valid_until` of an
indicator that is not yet retired without a later `modified`. An indicator the aging rule has not evaluated
(neither `aging_basis` nor `retired_at` set, because EdgeGuard holds no report or import time for it) carries
no `valid_until`. `revoked` is never set: a retired indicator expires, it is not withdrawn.

```json
{
  "type": "relationship",
  "relationship_type": "uses",
  "source_ref": "intrusion-set--…",
  "target_ref": "attack-pattern--…",
  "confidence": 95,
  "external_references": [
    {"source_name": "mitre_attck", "external_id": "G0016", "url": "https://attack.mitre.org/groups/G0016"},
    {"source_name": "alienvault_otx", "external_id": "5f3c…", "url": "https://otx.alienvault.com/pulse/5f3c…"}
  ],
  "x_edgeguard_match_type": "mitre_explicit",
  "x_edgeguard_sources": ["alienvault_otx", "mitre_attck"],
  "x_edgeguard_source_refs": ["alienvault_otx:5f3c…", "mitre_attck:G0016"],
  "x_edgeguard_misp_event_ids": ["135", "140"]
}
```

### Report records — the `report` SDO

A report record EdgeGuard holds (an OTX pulse, a CISA ICS advisory) is
exported as a STIX `report` by `/stix/export/report/{identifier}`; at
`depth=2` a `cve` bundle also holds the CISA ICS advisories on that CVE
(the first `limit` by record reference), each the same object as its own
`report` export. An OTX pulse joins no other bundle: it can name 2,000
indicators, and one indicator sits in up to 33 pulses. `POST
/search/indicator` (REST) lists the report records that link an
indicator (at most 10 of each kind, newest `published` first);
`GET /reports` has no indicator filter (an unknown query parameter is
ignored, so `?indicator=` lists every report).

An advisory carries one `object_refs` entry and one
`x_edgeguard_advises_on_cve` entry per CVE it advises on, and some
advise on hundreds, so a `cve` bundle at `depth=2` holds each of them
whole: a single CVE's bundle can reach hundreds of KB at `depth=2`
(a few KB at `depth=1`), and many advisory CVEs pass 100 KB. `limit` bounds how many advisories are
included, not their size. A consumer that does not need the advisories
asks `depth=1`, and one that needs a single advisory asks its own
`/stix/export/report/` export.

- `id` is `report--` + the report node's `uuid`, which is also the uuid of
  its MISP Event Report.
- `name` is the record's title; a restricted report, or one without a
  title, is named after the record: `AlienVault OTX pulse <pulse id>`,
  `CISA ICS advisory <advisory id>`.
- `description` is the record's summary (at most 500 characters,
  `x_edgeguard_truncated_fields` names `summary` when it was cut, and
  `x_edgeguard_description_length` gives the length of the whole text).
- `report_types` is `["threat-report"]` for a pulse and
  `["vulnerability"]` for an advisory.
- `published` is the record's date; without one, its last modification,
  else `created`, both marked `x_edgeguard_published_estimated: true`.
- `object_refs` name what the record links to in the graph (§ 2,
  `report_object_refs`): for a pulse the malware, intrusion-sets,
  indicators, vulnerabilities, attack-patterns and sector identities, for
  an advisory its vulnerabilities and deployment-sector identities. They
  come from the graph only, never from `depth` or `limit`, so one version
  of a report (`id`, `modified`) has one list; they are sorted by id and
  may name objects that are not in the bundle. Each link type has a fixed
  cap per report (2,000 indicators, 1,000 vulnerabilities, 500 of each
  other type); a type over its cap keeps its first targets and sets
  `x_edgeguard_object_refs_truncated: true`. For indicators the
  record's own list comes first (a pulse lists at most 2,000 of its
  indicators; the others are joined from the indicators' own OTX
  records), each part by type and value. `x_edgeguard_object_ref_counts`
  gives the number of linked objects per link type. Only nodes EdgeGuard
  created or enriched are named, never a partner's node. The order and
  `x_edgeguard_cited_ids` read EdgeGuard's own links only: another
  writer's link to a named node adds nothing to them.
- **Resolving `object_refs` outside the bundle.** The bundle includes at
  most `limit` (at most 500) targets per link type, the first in the
  order above, so ask `limit=500` to get as many as the export gives.
  A vulnerability's id derives from its CVE id (§ 8), and
  `x_edgeguard_advises_on_cve` names an open advisory's CVE ids, each
  exported by `/stix/export/cve/`; `GET /reports/{identifier}` lists the
  first 50 items of each link type with their natural keys. No API turns an
  `indicator--<uuid>` id back into an indicator today, so the indicators
  past the first 500 of a pulse that links more (only the largest pulses,
  up to 2,000) cannot be fetched by id; they are counted in
  `x_edgeguard_object_ref_counts`.
- No relationship object is emitted for a report's links: the links are
  its `object_refs` (STIX 2.1 has no relationship from a `report`).
- A report that links to no exported object is not exported: the answer
  is the empty bundle (the producer identity, the extension definition
  and its marking) with the header `X-EdgeGuard-Report-Unlinked: true`
  (STIX 2.1 requires at least one `object_refs` entry). An unknown
  identifier gives the same empty bundle without the header.
- **TLP.** The marking is the record's level; a record without a known
  level is marked TLP:AMBER, not the deployment default. A restricted
  report (TLP:AMBER, TLP:RED, `amber+strict` as TLP:RED, or no level)
  carries no text: no `description`, `labels`, stated lists or reference
  URLs, and the record's name. Its counts, dates and `object_refs` stay,
  under the marking.
- `external_references`: the record's page (OTX or cisa.gov); the MISP
  Event Report page (`source_name` `misp`) when the server sets
  `EDGEGUARD_MISP_PUBLIC_URL` (opening it needs an account on that MISP);
  for an open advisory its CSAF document; for an open pulse its reference
  URLs (`source_name` `reference`); at most 20.
- `labels` are an open pulse's tags.
- Extension properties of every report: `x_edgeguard_revision`,
  `x_edgeguard_last_modified` (the record's last revision, an ISO 8601
  string in the `+00:00` form of every other `x_edgeguard_*` time; on a
  `vulnerability` the property is NVD's `lastModified` text as the CVE
  node stores it), `x_edgeguard_object_ref_counts`,
  `x_edgeguard_cited_ids` (the ATT&CK ids the pulse cited for a
  referenced technique, given when one of them is a revoked id ATT&CK
  replaced by that technique), for a pulse
  `x_edgeguard_indicator_count` and `x_edgeguard_indicators_listed`, for
  an advisory `x_edgeguard_advisory_kind` (`ICSA`, `ICSMA`),
  `x_edgeguard_cve_count` and `x_edgeguard_product_count`; of an open
  report also its stated lists: `x_edgeguard_industries`,
  `x_edgeguard_targeted_countries`, `x_edgeguard_targeted_country_codes`,
  `x_edgeguard_adversary` (pulse), `x_edgeguard_csaf_version`,
  `x_edgeguard_vendors`, `x_edgeguard_products`,
  `x_edgeguard_deployment_sectors`, `x_edgeguard_deployment_zones`,
  `x_edgeguard_deployment_countries`,
  `x_edgeguard_deployment_country_codes`,
  `x_edgeguard_vendor_headquarters`, `x_edgeguard_vendor_headquarters_codes`
  (advisory), and `x_edgeguard_zones` for a pulse's sectors.
- `x_edgeguard_advises_on_cve` (an open advisory): per referenced CVE,
  sorted by `cve_id`, what the advisory states of it:
  `remediation_categories` (CSAF's categories such as `vendor_fix`),
  `affected_product_names` (the first 10), `affected_product_count`,
  `affected_products_truncated` and `summary_truncated`. The advisory's
  own text per CVE stays in REST and GraphQL.
- `created` is when EdgeGuard first stored the record, `modified` the
  latest of `created`, the node's last write and the last change of its
  links (`links_updated_at`, which every writer of a report's links
  stamps, the merges of actor and malware duplicates included).

```json
{
  "type": "report",
  "id": "report--286d25ec-e99b-5bd4-8e6e-f5d2ec7ae2b4",
  "name": "Grid Protection Alliance openPDC and openHistorian",
  "report_types": ["vulnerability"],
  "published": "2026-10-08T06:00:00Z",
  "object_refs": ["identity--…", "vulnerability--…", "vulnerability--…"],
  "object_marking_refs": ["marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"],
  "external_references": [
    {"source_name": "cisa_ics", "external_id": "ICSA-26-281-02",
     "url": "https://www.cisa.gov/news-events/ics-advisories/icsa-26-281-02"},
    {"source_name": "cisa_ics", "description": "CSAF document", "url": "https://raw.githubusercontent.com/…/icsa-26-281-02.json"}
  ],
  "x_edgeguard_object_ref_counts": {"ADVISES_ON_CVE": 6, "STATES_DEPLOYMENT_SECTOR": 1},
  "x_edgeguard_advises_on_cve": [
    {"cve_id": "CVE-…", "remediation_categories": ["vendor_fix"], "affected_product_names": ["…"],
     "affected_product_count": 2, "affected_products_truncated": false, "summary_truncated": false}
  ],
  "x_edgeguard_deployment_zones": ["energy"]
}
```

### Node facts (version 1.8.0)

Besides the report properties, version 1.8.0 declares the facts of the
source records on the other objects, each present when the node holds it:
on a `vulnerability` NVD's `x_edgeguard_nvd_vuln_status`, the reference
URLs by tag (`x_edgeguard_exploit_urls`, `x_edgeguard_patch_urls`,
`x_edgeguard_advisory_urls`, each with its `_truncated` flag, and
`x_edgeguard_reference_urls_truncated`), the CNA's
`x_edgeguard_cna_vendors` and `x_edgeguard_cna_products`, the names of
the CWE ids (`x_edgeguard_cwe_names`), CISA KEV's
`x_edgeguard_cisa_short_description` (with its flag),
`x_edgeguard_cisa_notes` (with its flag), `x_edgeguard_cisa_forensic_triage`,
`x_edgeguard_cisa_vendor_project` and `x_edgeguard_cisa_product`, and the
CVSS record that gives `x_edgeguard_cvss_score`
(`x_edgeguard_cvss_scored_by`). `x_edgeguard_affected_products` holds CPE
strings only; the product names a CISA ICS advisory states stay on the
advisory (`x_edgeguard_advises_on_cve`). On `vulnerability`, `malware`,
`intrusion-set`, `attack-pattern`, `x-mitre-tactic` and `tool`:
`x_edgeguard_description_truncated` and `x_edgeguard_description_length`
(whether the description was cut, and the length of the whole source
text). On the ATT&CK objects: `x_edgeguard_platforms` (attack-pattern,
malware, tool), `x_edgeguard_attack_domains` (intrusion-set, malware,
tool), `x_edgeguard_attack_url` (the object's ATT&CK page) and
`x_edgeguard_revoked_ids` (the ATT&CK ids revoked into the object). On an
`indicator` of a file hash: `x_edgeguard_file_md5`,
`x_edgeguard_file_sha1` and `x_edgeguard_file_size`.

### Provenance — the producer `identity`

STIX 2.1 permits only `type`, `id` and `objects` on a bundle, so the
provenance travels on the EdgeGuard producer identity (a fixed,
deterministic id; every other object's `created_by_ref` points to it):

```json
{
  "type": "identity",
  "spec_version": "2.1",
  "id": "identity--a7db38b6-f036-5ede-9307-443d46bd51c3",
  "name": "EdgeGuard Knowledge Graph",
  "identity_class": "system",
  "object_marking_refs": ["marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"],
  "extensions": {"extension-definition--a9516685-381e-5b4f-9bd4-5cad8c3b1511": {"extension_type": "toplevel-property-extension"}},
  "x_edgeguard_exporter": "stix_exporter"
}
```

The identity is the same object in every bundle (`created`
`2026-10-11T00:00:00.000Z`, `modified` `2026-10-18T00:00:00.000Z`). It
carries no export time and no build, so it never changes between
exports: the build is the `X-EdgeGuard-Git-Sha` response header (from
the `EDGEGUARD_GIT_SHA` env var set on the API container at deploy time;
absent if unset).

### EdgeGuard extension definition

All `x_edgeguard_*` properties (source-truthful and import timestamps,
`x_edgeguard_zones`, MISP traceability, NVD / CISA KEV enrichment on
`vulnerability` (including NVD's record status `x_edgeguard_status`:
`["rejected"]` or `["active"]`, FIRST EPSS as `x_edgeguard_epss_score`,
`x_edgeguard_epss_percentile`, `x_edgeguard_epss_score_date` and
`x_edgeguard_epss_model_version`, and CISA's SSVC decision points as
`x_edgeguard_ssvc_exploitation`, `x_edgeguard_ssvc_automatable`,
`x_edgeguard_ssvc_technical_impact`, `x_edgeguard_ssvc_version` and
`x_edgeguard_ssvc_timestamp`),
the relationship provenance on SROs, the identity
provenance above) are **top-level
extension properties** of the STIX 2.1 extension
`extension-definition--a9516685-381e-5b4f-9bd4-5cad8c3b1511`
(`extension_types: ["toplevel-property-extension"]`; the properties by
definition version: 1.1.0 the relationship provenance properties, 1.2.0 the record status, 1.3.0
`x_edgeguard_cited_ids` and `x_edgeguard_merged_from`, 1.4.0 EPSS and SSVC, 1.5.0
`x_edgeguard_evidence_types`, 1.6.0 `x_edgeguard_description_source`, 1.7.0 the aging
properties of an indicator, 1.8.0 the `report` properties and the node facts above). The
definition
object is included in every bundle; its `extension_properties` lists
every property name EdgeGuard can emit, and two it does not emit:
`x_edgeguard_git_sha` and `x_edgeguard_generated_at` (declaring a property
that is not emitted is valid). Each object that carries at
least one such property declares the extension in its `extensions`
map, as in the identity above. Objects without `x_edgeguard_*`
properties carry no `extensions` map.

## 5. The `depth` knob

```
GET /stix/export/{object_type}/{identifier}?depth=1   # minimal
GET /stix/export/{object_type}/{identifier}?depth=2   # full (default)
```

`depth=1` returns only the seed plus its **primary** relation type
(listed in `/stix/types`). Use it for:

- Integration smoke tests that want a minimal bundle
- UI previews that only need the first hop
- Quick sanity checks against a seeded graph

`depth=2` is the full 1-hop neighborhood and is the default. Pick this
for enrichment and analyst UIs.

| Object type | depth=1 returns                                | depth=2 adds                              |
|-------------|------------------------------------------------|-------------------------------------------|
| `indicator` | seed + `INDICATES→Malware`                     | CVE, technique, sector, campaign edges    |
| `actor`     | seed + attributed Malware                      | actor techniques, mal→tech chain, campaigns, `USES_MALWARE` / `USES_TOOL` software, exploited CVEs, targeted sectors |
| `technique` | seed + ThreatActors that employ it             | Malware, Tools, Indicators, parent and sub-techniques |
| `cve`       | seed + its Indicators (both links below)       | exploiting ThreatActors and Malware, affected Sectors, the CISA ICS advisories on it (`report`) |
| `report`    | the `report` + its malware and intrusion-sets (pulse) or vulnerabilities (advisory) | indicators, vulnerabilities, attack-patterns, sector identities (pulse); deployment-sector identities (advisory) |

An indicator is linked to a CVE in two ways, both exported as `indicator related-to vulnerability`:
the CVEs named in the same OTX report as the indicator (`INDICATES`, `x_edgeguard_match_type`
`otx_pulse`, confidence 60, an `external_references` entry per report with its OTX link), and the CVE
the indicator's own MISP record tags (`EXPLOITS`, `cve_tag`), which EdgeGuard's collectors do not
write. On a graph they built, an `indicator` bundle therefore holds, at `depth=2`, the CVEs the graph
links to the indicator, and a `cve` bundle, at `depth=1` too, the indicators linked to the CVE. The
link is built per MISP event and per OTX report, for at most 2,000 indicators and 50 CVEs of a report,
and an item MISP already held from an earlier report gets no link to a later one (see
[KNOWLEDGE_GRAPH.md](KNOWLEDGE_GRAPH.md)); so an indicator of a report that names CVEs can have none.
A CVE without such a link has no indicator, and its `depth=1` bundle holds the `vulnerability`
alone. An indicator with both links to one CVE has one SRO whose provenance merges both
(`x_edgeguard_match_type` names the stronger link's label). The ThreatActors and Malware that exploit
a CVE come from curated packages.

For `indicator`, `actor`, `technique` and a `cve` bundle's own
neighbourhood, `depth` is a Python-side filter: the Cypher fetches the
full neighbourhood and the exporter drops the non-primary groups when
`depth<2`, so the bundle shrinks but the query time does not. For a
`report`, the targets of the link types above the requested depth are
not read at all (one statement per depth), and a `cve` bundle reads its
CISA ICS advisories only at `depth=2`, so there `depth=1` also shortens
the query.

### The `limit` knob

```
GET /stix/export/{object_type}/{identifier}?limit=100   # default
GET /stix/export/{object_type}/{identifier}?limit=500   # maximum
```

`limit` bounds **each related-node collection** of the bundle (for a
technique: actors, malware, tools and indicators separately) inside
the Cypher, so a highly connected seed such as `T1059` returns at most
`limit` nodes per collection. Every collection is ordered by its
natural key before the bound is applied, so truncation is
deterministic. Values outside `[1, 500]` are rejected with `422`; the
bounds are advertised by `/stix/types` (`default_limit`, `max_limit`).

For a `report`, `depth` and `limit` bound only the objects the bundle
includes (per link type, the first `limit` in the order of its
`object_refs`, the record's own indicators first); the `report` itself
and its `object_refs` are the same at every `depth` and `limit`.

Relationship types follow the STIX 2.1 relationship summary table for
each (source, target) pair: `indicator indicates malware /
attack-pattern`, `intrusion-set uses malware` (the graph's
`ATTRIBUTED_TO`), `intrusion-set / malware / tool uses attack-pattern`,
`campaign attributed-to intrusion-set` (the graph's `RUNS`), and
`related-to` for pairs the table does not define (indicator →
vulnerability, the graph's `EXPLOITS` and `INDICATES`; indicator /
vulnerability → sector identity). The
bundles also carry `intrusion-set uses malware / tool` (the
graph's `USES_MALWARE` / `USES_TOOL`), `malware exploits vulnerability`
and `intrusion-set targets vulnerability` (`EXPLOITS` from malware and
actors), `intrusion-set targets identity` (an actor's `TARGETS` a sector),
`indicator indicates campaign` (an indicator's `PART_OF_CAMPAIGN`), and
`subtechnique-of` (`SUBTECHNIQUE_OF`, the type MITRE ATT&CK's own STIX
uses). `relationship_mappings` also lists `malware targets identity` and
`campaign uses malware`; no export walks a malware's sector or campaign
links today, so no bundle carries them. Not exported as SROs: `IN_TACTIC`
(a kill-chain phase on the `attack-pattern`), `SOURCED_FROM`, `REFERS_TO`,
`HAS_CVSS_*` and `INVOLVES`.

## 6. One-shot smoke script

```bash
scripts/resilmesh_stix_smoke.sh               # depth=2, pretty
scripts/resilmesh_stix_smoke.sh --depth 1     # depth=1, minimal
scripts/resilmesh_stix_smoke.sh --no-pretty   # raw JSON on stdout
scripts/resilmesh_stix_smoke.sh --actor "Lazarus Group" --cve CVE-2017-0144
scripts/resilmesh_stix_smoke.sh --report cisa_ics:ICSA-26-281-02
```

The script reads `/stix/types` first, then exports one object of every
listed type: the actor `APT28`, the technique `T1059`, the CVE
`CVE-2021-44228` (all three are in a baseline graph) and the newest
indicator `GET /indicators?limit=1` returns, and the newest report with
at least one link `GET /reports?linked=true&limit=1` returns; `--actor`,
`--technique`, `--cve`, `--indicator` and `--report` name others. A
failed report lookup, or a graph without a linked report, fails the
check ("no linked report"); the `report` example of `/stix/types` is
never used. Another type without one of these identifiers is exported at
its `/stix/types` example. Each export must
answer HTTP 200 with a STIX bundle that holds at least one object besides
the producer identity, the extension definition and the TLP marking
definitions: a bundle holding only those means the identifier is not in
the graph, and the check fails. The script prints the producer identity
and the build (`X-EdgeGuard-Git-Sha`) and exits `0` when every check
passes, `1` otherwise. It runs on bash 3.2 (the macOS system bash) and
later, and needs curl and jq.

## 7. Validation

EdgeGuard does not run the STIX 2.1 validator on the response. To
validate on the ResilMesh side:

```bash
pip install stix2-validator
curl -s -H "X-API-Key: $EDGEGUARD_API_KEY" \
    "$EDGEGUARD_API_BASE/stix/export/indicator/1.2.3.4" \
    > /tmp/bundle.json
stix2_validator /tmp/bundle.json
```

Notes:

- The `x_edgeguard_*` properties are declared by the EdgeGuard
  `extension-definition` (see §4), so `stix2.parse(bundle)` accepts the
  bundle in its default strict mode (`allow_custom=False`); no bundle-level
  custom properties are emitted.
- The TLP markings are the four STIX 2.1 marking definitions with their
  fixed identifiers; `stix2` rejects any deviation from them.
- The test suite checks every export path, on a real Neo4j as well, for
  the rules `stix2` does not check: re-exporting gives byte-identical
  JSON, and `modified` is never before `created`. It also asserts that
  `valid_until` is after `valid_from`. `stix2` enforces that rule when it
  builds the object, so the exporter omits a `valid_until` that is not
  later.

## 8. Design decisions

- **Groups are `intrusion-set`.** MITRE ATT&CK models named groups (APT28,
  FIN7, …) as `intrusion-set` and keeps `threat-actor` for individuals;
  no collector ingests individual actors. A consumer that expects
  `threat-actor` maps the type on its side.
- **Relationship types.** Each graph relationship becomes the
  `relationship_type` the STIX 2.1 relationship summary table defines
  for its (source, target) pair, reversed where the table models the
  pair the other way round (§ 5); a pair the table does not define is
  `related-to`. An indicator's technique link is `indicates`, the only
  relationship STIX 2.1 defines from an indicator to an attack-pattern.
  Two pairs follow MITRE ATT&CK's own STIX instead: `tool uses
  attack-pattern` and `subtechnique-of`. The table is `_SRO_BY_EDGE` in
  `src/stix_exporter.py`, served as `relationship_mappings` by
  `/stix/types`.
- **Deterministic identifiers.** Every id is
  `uuid5(5f2e1f9a-6a1b-5e0f-9b25-ed9ea2d574cb, "<type>:<natural key>".lower())`,
  but an `indicator` keeps the case of its `{value}`, which is the node's
  `value`: a URL has its scheme and host in lower case and its path as given.
  The namespace equals the one of `n.uuid` (`src/node_identity.py`, checked
  when the module loads), so the UUID part of an SDO id is the node's
  `n.uuid`. Tool is the documented exception
  ([CLOUD_SYNC.md](CLOUD_SYNC.md)): its id derives from the name, while
  `n.uuid` keys on the ATT&CK id; consumers match a tool by its
  `mitre-attack` reference.

  | SDO type | Natural key |
  |----------|-------------|
  | `indicator` | `{indicator_type}\|{value}` |
  | `malware`, `intrusion-set`, `tool`, `campaign`, `identity` (sector) | `{name}` |
  | `attack-pattern` | `{mitre_id}` |
  | `vulnerability` | `{cve_id}` |
  | `report` | `{record_ref}` (the report node's `uuid`) |
  | `relationship` | `{source_ref}\|{relationship_type}\|{target_ref}` |

- **External references.** A relationship cites EdgeGuard's own source
  records (`source_name` = the source id such as `mitre_attck` or
  `alienvault_otx`, `external_id` = the record id, § 4). An
  `attack-pattern` carries a `mitre-attack` reference (the ATT&CK id
  and its page), and so does a `tool` whose ATT&CK software id (S
  followed by four digits) is known; a `vulnerability` carries a `cve`
  reference (the CVE id and its NVD page). An ATT&CK page takes ATT&CK's
  own form, without a trailing slash (`https://attack.mitre.org/techniques/T1566/001`).
  A `report` cites its record's page (§ 4).
- **A report's links are `object_refs`.** STIX 2.1 defines no
  relationship from a `report`, and a report is a version of one record,
  so its links are its `object_refs`, read from the graph with fixed caps
  (§ 4). EdgeGuard has no STIX importer, and its ATT&CK collector ignores
  the `report` objects of ATT&CK's own bundles.
- **One top-level property extension.** Every `x_edgeguard_*` property
  sits at the top level of its object and is declared by one
  `extension-definition` of type `toplevel-property-extension` (§ 4), so
  strict parsers accept the bundle and consumers read the properties
  without unwrapping an extension.
- **TLP 1.0 markings.** Objects carry the four STIX 2.1 TLP marking
  definitions (§ 4); `clear` is exported as TLP:WHITE and
  `amber+strict`, which has no STIX 2.1 marking, as TLP:RED, never
  loosened to TLP:AMBER.
- **Where the times, the confidence and the expiry come from.** Nothing
  is read from the clock:

  | Field | Source |
  |-------|--------|
  | SDO `created` | the node's `first_imported_at`, else its `created_at` (a campaign, or a sector created by the sync) |
  | SDO `modified` | the later of `created` and the node's `last_updated` |
  | `report` `modified` | the latest of `created`, the node's `last_updated` and `links_updated_at` (the last change of its links) |
  | `report` `published` | the record's date, else its last modification, else `created` (the latter two marked `x_edgeguard_published_estimated`) |
  | `indicator` `modified` | the latest of `created`, `last_recorded_at` (the latest MISP record of a report) and `aging_since` (the latest change of its aging state) |
  | SRO `created` | the relationship's `created_at`, else its `imported_at` |
  | SRO `modified` | the later of `created` and the relationship's `updated_at`; it also moves when a restricted record joins or leaves the link, which the object does not show |
  | SRO behind several graph relationships (the edges to the `CVE` and `Vulnerability` nodes of one CVE; `ATTRIBUTED_TO` and `USES_MALWARE`) | of the links the object is built from (§ 4, TLP): the earliest `created` and the latest `modified` |
  | an object without any of these times | `2026-10-11T00:00:00.000Z` |
  | `indicator` `valid_from` | the earliest source claim of a first observation, else `first_imported_at`, else `created` (both marked `x_edgeguard_first_seen_inferred`) |
  | `indicator` `confidence` | `confidence_score` (the aged value) × 100, else `source_confidence` × 100 |
  | `indicator` `valid_until` | `retired_at`, else the basis of the age plus `EDGEGUARD_AGING_RETIRE_DAYS`; only on a node the aging rule evaluated (`aging_basis` or `retired_at`) and only when later than `valid_from`; a wrong aging setting omits it (logged) and the export stays available |
  | `malware` `is_family` | always `true`: a graph Malware node is a named family |
  | `malware_types`, `tool_types` | the node's values without the placeholder `malware` / `tool`; `unknown` when nothing else remains |

  [TIMESTAMPS.md](TIMESTAMPS.md) describes the graph's times.

## 9. Open points

- **TAXII 2.1.** A read-only TAXII 2.1 collection (discovery, one API
  root, an indicators collection, paging with `added_after`) would let
  platforms such as Microsoft Sentinel, Elastic and OpenCTI poll
  EdgeGuard by configuration alone. It is not built; the per-seed
  export above is the only STIX surface.
- **Per-partner credentials.** The export accepts the internal
  `X-API-Key` only; separate credentials per partner (HTTP Basic or
  Bearer for TAXII clients) are not built.
- **No signal when `limit` cuts a collection.** A collection that holds
  exactly `limit` objects may have been cut; the response does not say
  so.
- **ATT&CK ids on groups and malware.** Intrusion-sets and malware carry
  their ATT&CK page as `x_edgeguard_attack_url` but no `mitre-attack`
  reference: the exporter writes one for an `attack-pattern`, an
  `x-mitre-tactic` and a `tool` only, although the graph's ThreatActor
  and Malware nodes from ATT&CK hold their group or software id
  (`mitre_id`, `G…` / `S…`); adding the reference is a change in the
  exporter.
- **Pulses in other bundles.** An OTX pulse (`ThreatReport`) is exported
  only by its own `report` export, never inside an indicator, actor or
  CVE bundle (§ 4).
- **TLP 2.0 marking definitions.** Objects carry the STIX 2.1 built-in
  TLP 1.0 markings (§ 8): `clear` as TLP:WHITE and `amber+strict` as
  TLP:RED, never looser. The OASIS TLP 2.0 marking extension (with its
  own CLEAR and AMBER+STRICT definitions) is not emitted; adding it would
  change the marking of every object, not only reports.
- **Bitcoin addresses.** STIX 2.1 has no Cyber-observable type for a
  bitcoin address, so such an indicator uses the custom pattern
  `[x-edgeguard-observable:value = '…']`: valid under the patterning
  grammar, but no consumer evaluates it.

For anything surprising, file an issue with `stix-exporter` in the title.

## 10. Who owns what

| Concern                                      | Owner     |
|-----------------------------------------------|-----------|
| Threat-intel graph (Indicator, Actor, Malware, Technique, Tool, Campaign), the report records (ThreatReport: OTX pulses; VulnerabilityAdvisory: CISA ICS advisories) and the CVE + CVSS nodes EdgeGuard writes from NVD, CISA KEV and CISA ICS (shared labels: `edgeguard_managed` when EdgeGuard created them, `edgeguard_enriched` when a partner did) | EdgeGuard |
| Asset layer and scanner findings (Host, Device, IP, SoftwareVersion, Vulnerability) | ResilMesh |
| The STIX exporter itself                      | EdgeGuard |
| Downstream scoring / alerting on received bundles | ResilMesh |
| TAXII 2.1 and per-partner credentials (open points, § 9) | EdgeGuard |

See [RESILMESH_INTEGRATION_GUIDE.md](RESILMESH_INTEGRATION_GUIDE.md)
for the full node/relationship mapping across both sides.

---

_Last updated: 2026-12-26_

## History

- 2026-12-26 — Deterministic identifiers: the id of an `indicator` keeps the case of its value, so two URLs whose paths differ only in case have two ids.
- 2026-12-24 — Campaigns: a campaign with an open link is open and built from its open links only.
- 2026-12-24 — TLP: a relationship is marked with the level of the least restricted record that states it; several graph links that are one STIX relationship give an object of the open ones (it took the most restrictive marking), and a partner's link is never folded with EdgeGuard's. An actor's relationship to a malware is the same object at every `depth` and `limit`. § 4 and § 8 say when `modified` goes back, and that a restricted record moves it.
- 2026-12-24 — Objects that only restricted records give are not exported; a request for one returns the empty bundle of an unknown identifier.
- 2026-12-19 — The size of a `cve` bundle with its advisories is stated without the dated measurement (with the live advisories of 2026-11 a single CVE's bundle reached about 700 KB at `depth=2`, 6 KB at `depth=1`, and about a third of the advisory CVEs passed 100 KB).
- 2026-11-28 — Timestamps: an SRO can stand for the edges to the `CVE` and `Vulnerability` nodes of one CVE (no twin nodes).
- 2026-11-28 — Report records, other writers' links: the indicator order and `x_edgeguard_cited_ids` read EdgeGuard's own links only.
- 2026-11-28 — Report records, after review: `modified` is unchanged by `EDGEGUARD_MISP_PUBLIC_URL`; the size of a `cve` bundle with its advisories; how to resolve `object_refs` outside the bundle; `/search/indicator` (not `/reports`) lists an indicator's reports; a record reference is matched exactly; `depth` shortens the query for `report` and a `cve` bundle's advisories; a report's `x_edgeguard_last_modified` in the `+00:00` form; TLP 2.0 markings as an open point.
- 2026-11-28 — Report records: the `report` type (`/stix/export/report/`, `report_object_refs` in `/stix/types`), its `report` SDO (name and published fallbacks, graph-only `object_refs` with fixed caps and the record's own indicators first, no relationship objects, the unlinked header, TLP:AMBER without a level and no text below green, `x_edgeguard_advises_on_cve`), CISA ICS advisories in `cve` bundles, extension definition 1.8.0 with the node facts of the NVD, KEV and ATT&CK records, ATT&CK page URLs without a trailing slash, and the smoke script's `--report`.
- 2026-11-28 — Wording: the SSVC extension properties are CISA's SSVC decision points.
- 2026-11-02 — ATT&CK ids on groups and malware: the graph's ThreatActor and Malware nodes from ATT&CK hold their id (`mitre_id`), and the missing `mitre-attack` reference is a gap of the exporter (the text said the nodes hold no id). `valid_until`: an indicator the aging rule has not evaluated carries none (the text named indicators written before the rule existed).
- 2026-10-25 — `x_edgeguard_sources` named as canonical source ids, with a pointer to the list of sources and their variants.
- 2026-10-21 — A campaign and its `RUNS` / `PART_OF_CAMPAIGN` links carry the most restrictive TLP of the links they rest on (`build_campaign_nodes`): a campaign built on a curated-package claim was exported at the deployment default (TLP:WHITE) while its links named the package's source, claim ids and MISP event.
- 2026-10-18 — Indicator and CVE bundles carry the `related-to` links between an indicator and the CVEs the graph links to it as named in the same OTX report (`INDICATES`, `otx_pulse`; built per MISP event and OTX report, within the per-report caps).
- 2026-10-18 — `otx_industries` (confidence 60) on a sector link the graph holds as `TARGETS`, where an OTX pulse's own industries state the sector.
- 2026-10-18 — § 6: the smoke script runs on bash 3.2, exports identifiers a baseline graph holds (`APT28`, `T1059`, `CVE-2021-44228`, the newest indicator; flags name others) and fails a bundle without a graph object (it passed on the empty bundle of the `/stix/types` indicator example).
- 2026-10-18 — § 5 states that the collectors link no indicator to a CVE, so a `cve` bundle at `depth=1` holds the `vulnerability` alone.
- 2026-10-18 — Addressed to every STIX consumer; the design proposal (deleted, git history keeps it) folded into "Design decisions" (§ 8) and "Open points" (§ 9), and "Known gaps" and the prototype status removed. Every `created` / `modified` / `valid_from` comes from the graph, so re-exports are byte-identical (the response shape says which properties can change under the same `modified`): campaigns and sectors without `first_imported_at` take `created_at`, relationships their own times, `modified` is never before `created` (relationships and sectors had the export time, campaigns a `modified` before `created`); indicators carry `confidence` and `valid_until` and no longer `x_edgeguard_last_updated`; malware is a family and the placeholder types `malware` / `tool` are dropped; tools carry their `mitre-attack` reference; the producer identity no longer carries `x_edgeguard_generated_at` and `x_edgeguard_git_sha` (the build is the `X-EdgeGuard-Git-Sha` header; `EDGEGUARD_DETERMINISTIC_BUNDLE` removed).
- 2026-10-18 — Removed the procedures for data written by earlier versions (the project re-baselines after larger changes).
- 2026-10-17 — Rewritten as a guide to current behaviour and checked against the code: no bundle carries `malware targets identity` or `campaign uses malware`, so `x_edgeguard_evidence_types` appears on `campaign attributed-to intrusion-set` and `indicator indicates campaign` only; `x_edgeguard_misp_attribute_ids` is on every SDO a MISP attribute wrote; a node in a sector never also carries `global` in `x_edgeguard_zones`; § 9 gives EdgeGuard the CVE + CVSS nodes and ResilMesh the asset layer and scanner findings.
- 2026-10-16 — `advisory_sector` (confidence 90) on a vulnerability's sector link where CISA's ICS advisory states the sector, with the advisory's cisa.gov page in `external_references`.
- 2026-10-16 — Indicator aging (extension definition 1.7.0) and an indicator's `modified` from its reports and aging instead of the last database write; `x_edgeguard_description_source` (1.6.0); `x_edgeguard_evidence_types` on campaign links (1.5.0).
- 2026-10-15 — `/stix/types` names each export's relationships and lists `relationship_mappings`; timestamps cut to six fractional digits (the nine the driver printed made every export of a sync-written node fail with HTTP 500); EPSS and SSVC on `vulnerability` (1.4.0); `x_edgeguard_cited_ids` and `x_edgeguard_merged_from` (1.3.0); `x_edgeguard_status` (1.2.0).
- 2026-10-15 — IP patterns take `ipv4-addr` / `ipv6-addr` from the address (IPv6 indicators synced as `ipv4` were exported as `ipv4-addr`); certificate fingerprints export as `x509-certificate:hashes` (they were `file:hashes`); the new relationship mappings; `external_references` bounded at 20 and `x_edgeguard_source_refs` at 200.
- 2026-10-14 — Every relationship exported with its provenance (extension definition 1.1.0), curated-package claims included; `depth` table extended.
- 2026-10-12 — Export hardening: `?limit=` per collection, case-insensitive actor lookup, TLP marking definitions, provenance on the producer `identity` with an `extension-definition` (strict `stix2.parse` passes), STIX 2.1 relationship-table mapping and `industry-sector-ov` sectors.
- 2026-04-26 — Bundle id documented as content-deterministic UUIDv5 over the sorted object ids (it had been described as a random UUIDv4 per request); `EDGEGUARD_DETERMINISTIC_BUNDLE` documented (omits `x_edgeguard_generated_at` for reproducible output).
- 2026-04-17 — `x_edgeguard_misp_event_ids` and `x_edgeguard_misp_attribute_ids` come from the node's array properties only.
- 2026-04-16 — MISP traceability properties added.
- 2026-04-15 — First version, for the STIX 2.1 exporter prototype.
