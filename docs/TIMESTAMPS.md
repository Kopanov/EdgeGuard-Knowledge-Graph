# EdgeGuard Timestamp Semantic Model

**Status:** Canonical. All timestamp handling in the pipeline conforms
to this document. If a code change conflicts with
this spec, fix the code or update the spec — never let them drift.

This document is the single source of truth for **what each timestamp
field means**, **where each one lives**, and **how each one maps into
STIX 2.1 export**. It exists because the recurring cause of timestamp
errors is confusion between *"when did the source observe this?"* and
*"when did EdgeGuard ingest this?"*.

---

## TL;DR — the four canonical concepts

Every indicator/vulnerability carries **four canonical timestamps**, each
answering a distinct question (below); an Indicator additionally carries the
aging times (`last_reported_at`, `last_recorded_at`, `aging_since`,
`aging_evaluated_at`, `retired_at`; see Layer 3):

| # | Concept | Question | Example for CVE-2013-0156 ingested today |
|---|---------|----------|------------------------------------------|
| **1** | `source_reported_first_at` | *"When did the source claim this entity was first seen / published?"* | `2013-05-29T00:00:00+00:00` (NVD `published`) |
| **2** | `source_reported_last_at`  | *"When did the source last update this?"*                              | `2024-03-15T18:42:00+00:00` (NVD `lastModified`) |
| **3** | `first_imported_at`        | *"When did EdgeGuard first ingest this into our graph?"*               | `2026-04-21T08:00:00+00:00` |
| **4** | `last_updated`             | *"When did EdgeGuard last touch our record?"*                          | `2026-04-21T08:15:00+00:00` |

A consumer reading the full picture for that CVE understands:
**"This vulnerability was published by NIST on 2013-05-29 and last updated on
2024-03-15. EdgeGuard learned about it on 2026-04-21 and last refreshed
its record at 08:15 the same day."** Every field has one job.

---

## The two invariants

### Invariant 1 — Honest NULL

Concepts 1 and 2 (`source_reported_*`) are **NULLable**. If the source
didn't tell us when it first observed the indicator, we don't make it
up. We omit the field. Downstream consumers see NULL and know "no source
claim"; they don't see a wall-clock value masquerading as a real
observation.

The reference pattern is **AbuseIPDB blacklist** (`src/collectors/abuseipdb_collector.py`)
which omits `first_seen` for blacklist entries because the blacklist
endpoint doesn't expose it.

The anti-pattern (forbidden):

```python
# WRONG — silently lies about source observation time
"first_seen": pulse.get("created", datetime.now(timezone.utc).isoformat())
```

The correct form (mandatory):

```python
# RIGHT — honest NULL when source field is absent
"first_seen": pulse.get("created")  # may be None; coerce_iso(None) → None
```

### Invariant 2 — Always tz-aware UTC ISO-8601

Every timestamp crossing a layer boundary (collector → MISP → Neo4j → STIX)
is **either NULL or a tz-aware ISO-8601 string in UTC**. Canonical form
is `YYYY-MM-DDTHH:MM:SS+00:00` (or `Z` suffix — Neo4j and stix2 SDK both
accept either; stix2 normalizes `+00:00` to `Z` at validation time).

**Naive ISO strings are forbidden** because Neo4j's `datetime()` function
parses them as **server-local time**, not UTC. On a non-UTC Neo4j
deployment this silently shifts every naive timestamp by the server's
offset.

The single chokepoint is `coerce_iso()` in `src/source_truthful_timestamps.py`:

- Accepts: ISO string (with or without offset), Unix epoch (int/float),
  Python `datetime` (naive or aware), `None`
- Returns: `Optional[str]` — a tz-aware ISO-8601 string (naive input gets
  `+00:00`; an aware input keeps its offset) or `None`
- Naive datetime → assumes UTC, returns aware ISO
- Naive ISO string → injects `+00:00` offset
- Unparseable input → `None` (refuses to export garbage)
- Sentinel rejection: integer epochs 0 and negative (and overflow) are
  rejected; strings have no year floor (a source's pre-1970 claim passes)

`_stix_ts()` in `src/stix_exporter.py` is the STIX-boundary normalizer
that re-emits in `Z` form (stix2's `valid_from` validator rejects
`+00:00`).

---

## Where each concept lives, layer by layer

### Layer 0 — Source API response

Each provider has its own field names. The collector's job is to map
them to EdgeGuard's canonical `first_seen` / `last_seen` keys (concepts
1 and 2).

| Source | Concept 1 (`first_seen`) | Concept 2 (`last_seen`) | Notes |
|--------|--------------------------|-------------------------|-------|
| **NVD CVE 2.0** | `cve.published` | `cve.lastModified` | NIST publication timestamps. Naive ISO (no `+00:00`) — `nvd_collector.py` passes both through `coerce_iso` before emitting, which adds the UTC offset |
| **OTX pulse** | `pulse.created` | `pulse.modified` | Aware ISO. Indicator-level `indicator.created` overrides pulse-level when present, and `indicator.modified` overrides `pulse.modified` the same way. **Missing → omit** (no `now()` fallback). Not on the reliable first-seen allowlist (`reliable_first_seen=False`): the sync drops both claims, so OTX `SOURCED_FROM` edges carry no `source_reported_*` (pulse dates are publication dates). The attribute's `last_seen` still dates the indicator's aging and its seen dates (`last_reported_at`) |
| **MITRE ATT&CK** | STIX object's `created` | STIX object's `modified` | Aware ISO; canonical |
| **CISA KEV** | `dateAdded` | (not exposed; omit) | Date-only string; `coerce_iso` normalizes to `T00:00:00+00:00` |
| **CISA ICS advisory** | `initial_release_date` | `current_release_date` | CSAF aware ISO; earliest / latest over the advisories naming the CVE |
| **VirusTotal** | `attributes.first_submission_date` | `attributes.last_submission_date` | Unix epoch int; `coerce_iso` converts. **Missing → omit** (do NOT fall back to `now()`) |
| **ThreatFox** | `first_seen` | `last_seen` | `YYYY-MM-DD HH:MM:SS UTC`; `coerce_iso` strips the ` UTC` suffix |
| **URLhaus** | `dateadded` | `last_online` | Date or aware ISO |
| **Feodo Tracker** | `first_seen_utc` (earliest row of the address) | `last_online` (date; the first-seen time when both fall on the same day) | Naive UTC string / date; `coerce_iso` normalizes |
| **SSL Blacklist** | `Listingdate` | — | Naive UTC string; `coerce_iso` normalizes |
| **MalwareBazaar** | `first_seen_utc` | — | Emitted as aware UTC ISO by the collector |
| **AbuseIPDB blacklist** | (endpoint doesn't expose; omit) | `lastReportedAt` | **Reference pattern** for honest NULL |
| **MISP collector** | `event.date` | (varies) | Re-syncs from another MISP. **Missing → omit** at every emit site |

### Layer 1 — Item dict (collector → MISP writer)

Every collector emits items with these canonical keys:

```python
{
    "indicator_type": "ipv4",
    "value": "203.0.113.5",
    "first_seen": coerce_iso(source_value_or_None),   # Concept 1 (or None)
    "last_seen":  coerce_iso(source_value_or_None),   # Concept 2 (or None)
    # NO "last_updated" key — Cypher uses server-side datetime() (Concept 4)
    # NO "first_imported_at" key — Cypher uses server-side datetime() (Concept 3)
    ...
}
```

Some collectors (CISA KEV, AbuseIPDB, ThreatFox / URLhaus, Feodo Tracker / SSL Blacklist,
VirusTotal enrichment) set a wall-clock `last_updated` on their items; `MISPWriter`
does not send it, and the Neo4j writes set `n.last_updated = datetime()` whatever an item
carries. New collectors must not add it.

`parse_attribute` (`run_misp_to_neo4j.py`) puts no `last_updated` key into
the items it builds from MISP attributes: `merge_indicators_batch` sets
`n.last_updated = datetime()` server-side and never reads a supplied value.

### Layer 2 — MISP attribute

`_apply_source_truthful_timestamps` in `src/collectors/misp_writer.py`
populates the MISP 2.4.120+ native fields:

- `Attribute.first_seen` ← item's `first_seen` (passed through `coerce_iso`)
- `Attribute.last_seen`  ← item's `last_seen` (passed through `coerce_iso`)
- **Re-reported indicators:** when a collector run reports an indicator MISP already
  holds for its source and MISP last wrote the stored copy (`Attribute.timestamp`) more than
  `EDGEGUARD_MISP_REFRESH_LAST_SEEN_DAYS` ago (default 30), `MISPWriter.push_items` edits the copy
  so that MISP writes a new `Attribute.timestamp`, which brings it into the next incremental sync.
  The edit sends `Attribute.last_seen` and nothing else: the item's `last_seen` when it is later
  than the stored one, otherwise the stored value unchanged. Concept 2 therefore holds only dates
  the source sent: a refresh never writes the time of a run into it (Invariant 1 holds for
  edited attributes too), and Concept 1 does not move. See
  [COLLECTORS.md](COLLECTORS.md#re-reported-indicators).

**These are the source-truthful ones.** Do NOT confuse with:

- `Attribute.timestamp` — MISP's internal write-time epoch int. NOT a
  source claim. Used by MISP for sync/dedup. It is an epoch, not ISO.

### Layer 3 — Neo4j: nodes vs. SOURCED_FROM edges

EdgeGuard's source-truthful subsystem stores per-source claims on the
**`SOURCED_FROM` edge between the indicator node and its `Source`
node**, not on the node itself, because a node has multiple sources and
each source's claim lives on its own edge.

#### Node properties (concepts 3 and 4 — EdgeGuard-internal)

| Property | Concept | Set by | Updated |
|----------|---------|--------|---------|
| `n.first_imported_at` | 3 | Cypher `ON CREATE SET ... = datetime()` | Once, never overwritten |
| `n.last_updated`      | 4 | Cypher `SET ... = datetime()` on every MERGE | Every sync |

**Indicator aging times (`src/indicator_aging.py`).** An Indicator also keeps, forward
only, the latest report of any source: `n.last_reported_at` = `min(T, coalesce(L, T))`, where T is
the MISP attribute `timestamp` (when MISP recorded it, UTC) and L the source's own last-report date
(the attribute's `last_seen`, concept 2, capped at T), with `n.last_reported_source`,
`n.last_reported_ref` (the attribute uuid) and `n.last_reported_basis` (`source_date` / `misp_recorded`;
`n.aging_basis` is derived from it by the aging rule, `first_imported` without a report); and
`n.last_recorded_at`, the latest T. The indicator's `SOURCED_FROM` edge keeps that source's
`last_recorded_at`, `last_reported_at`, `last_reported_source` and `last_reported_ref` (not the
basis kind). The indicator ages from `coalesce(n.last_reported_at, n.first_imported_at)`;
`n.last_updated` (concept 4) is read neither for aging nor for ordering, so a re-sync of the same
data does not make an indicator look new. `n.aging_since` is when the node's aging state began.
`n.aging_evaluated_at` is the time at which the node's aging values were last written: by a write,
or by a job run that changed them; a job run that changes nothing leaves it unchanged. Every
evaluation, a write or the job, applies the rule at the database's current time (`datetime()`, a
database-local time like concept 4), lifted to this one when it is later, and stores that time
with the aging values; real time only moves forward, so a cleared or re-run task evaluates at the
time it runs, and the lift keeps two overlapping transactions or a clock set back from moving the
node's aging backwards. No DAG run passes a time. It is no source claim and is not read for
`modified`. An indicator without a record that is open at its own level has no aging values and does
not age; one that only its restricted report keeps from view goes on aging, so its values are right
when the report opens and an expired one does not keep a restricted campaign active.

#### Edge properties (concepts 1 and 2 — source-truthful per-source)

For each `(:Indicator)-[r:SOURCED_FROM]->(:Source)` edge:

| Property | Concept | Set by |
|----------|---------|--------|
| `r.source_reported_first_at` | 1 | MIN-CASE in `merge_indicators_batch` Cypher |
| `r.source_reported_last_at`  | 2 | MAX-CASE in `merge_indicators_batch` Cypher |

#### MIN/MAX CASE semantics

Each edge MERGE preserves the **earliest** reported `first_at` and the
**latest** reported `last_at` across all writes for that
(indicator, source) pair. Four-branch CASE:

```cypher
SET r.source_reported_first_at = CASE
    WHEN $first_seen_at_source IS NULL              THEN r.source_reported_first_at  -- no claim → preserve
    WHEN r.source_reported_first_at IS NULL         THEN datetime($first_seen_at_source)  -- first write
    WHEN datetime($first_seen_at_source) < r.source_reported_first_at
                                                    THEN datetime($first_seen_at_source)  -- earlier claim
    ELSE r.source_reported_first_at                                                       -- later claim → preserve
END
```

**Critical:** this CASE is internally sound but **dangerously fragile to
TZ mixing**. If one input is naive (parsed by Neo4j as server-local) and
another is tz-aware UTC, the comparison ranks them by their RAW datetime
literal, not by their absolute moment. Result: MIN picks the wrong edge.

This is why Invariant 2 is mandatory.

#### Seen dates of an indicator (campaigns, alert enrichment)

Concepts 1 and 2 come only from the sources on the reliable first-seen allowlist, so an
indicator's OTX edge has neither; every indicator edge the MISP → Neo4j sync writes has the
source's latest report, `r.last_reported_at` (the source's own last-report date capped at the MISP
timestamp, or the MISP timestamp when the source gave none). A writer that carries no MISP report
records none on the edges it writes, so such an edge dates the indicator only by a claim. The campaign build and the alert enrichment read one
definition of when an indicator was first and last reported (`src/indicator_seen_dates.py`):

| Date | Per edge | Over the indicator's edges | No edge dates it |
|------|----------|----------------------------|------------------|
| First seen | `coalesce(r.source_reported_first_at, r.last_reported_at)` | The earliest, and never later than `n.first_imported_at` (EdgeGuard has had the indicator since then, from a source or an alert; the edge keeps only the latest report, which a later report moves past the import) | `n.first_imported_at` |
| Last seen | The source's own date first: `coalesce(r.source_reported_last_at, CASE WHEN r.last_reported_at < r.last_recorded_at THEN r.last_reported_at END, r.source_reported_first_at, r.last_reported_at)` | The latest | `n.last_updated` (an indicator no source reported, such as one an alert created) |

The node's `n.last_reported_at` is no fallback: every writer records the same report on that
source's edge (the sync's batch write in the same statement), so it is the latest of its edges'
reports.

An edge does not store which kind of date its report is (the node does, `last_reported_basis`). A
report earlier than the edge's MISP record time (`r.last_recorded_at`) is a date the source gave; a
report equal to it is the record time, the time of the push. Every item of a feed that sends no
last-seen date has the record time as its report: MalwareBazaar, SSL Blacklist and most ThreatFox
IOCs. Such an edge's last date is its first-seen claim; the record time only when the edge holds no
date of the source. An OTX edge holds no claim, so an OTX indicator whose last-seen date the writer
dropped (it was earlier than the first-seen date) still dates by the record time. The comparison
stands in for the stored kind: a later record of the same source that dates the indicator earlier
than the edge's report moves `r.last_recorded_at` but not the report, so a record time kept as the
report then reads as a source date (rare).

- **Campaign** (`build_campaign_nodes`): `first_seen` is the earliest first seen of the active
  indicators it counts, `last_seen` the latest last seen (an indicator of a malware many actors
  share counts only through a link that a record reporting it cites; [KNOWLEDGE_GRAPH.md](KNOWLEDGE_GRAPH.md)
  node table, `Campaign`), both from records within the campaign's TLP level only (`served_dates`).
  `first_seen` moves earlier and `last_seen` later, so a campaign keeps the dates of an indicator that
  expired, but only while an indicator of the campaign, active or expired, gives them: a date whose
  record was deleted or is restricted now, or whose malware is no evidence any more, goes at the next
  build (check 18d, `campaigns_state_what_they_rest_on`). The date that replaces it is the next one inside
  the campaign's old dates. An indicator that had expired before the campaign was built (`retired_at`
  before `created_at`), or was never active, gives no date; one that expired since and whose date lies
  outside the old dates gives one only when no other indicator is left. `retired_at` is the day the
  indicator's age reached `EDGEGUARD_AGING_RETIRE_DAYS`, so a lower setting also takes the dates of
  indicators whose day then lies before the build. A fresh build reads the active indicators only, so its
  dates can be narrower.
  The acceptance script checks the dates after a baseline: no campaign is first seen after an
  indicator member's first date or last seen before a member's latest dated report
  (`campaign_seen_dates_cover_members`, [BASELINE_LAUNCH_CHECKLIST.md](BASELINE_LAUNCH_CHECKLIST.md)).
  The campaign's sample of up to 100 active indicators (`PART_OF_CAMPAIGN`) is ordered by the same
  last date: the latest over the indicator's edges, or its `first_imported_at` when no edge dates it
  (`sample_date`; `last_updated` moves with every write), newest first, then by value and type. The
  sample and the campaign's `last_seen` therefore follow one definition, and a feed's items do not
  rank above the other sources' because MISP recorded them last.
- **Alert enrichment** (`alert_processor`): `first_seen` and `last_updated` of the indicator,
  computed for each alert, with no stored value. An edge without a first-seen claim (such as OTX's)
  keeps only the source's latest report, so once that source reports the indicator
  again after its import, the indicator's first seen is its import time, unless another edge dates
  it earlier (a first-seen claim, which keeps the earliest date the source gave, or an earlier
  report of another source). An alert is no report: once a source dates an indicator, its last seen
  is the source's, even when an alert saw it later.

An edge keeps only a source's latest report, so the first seen of an indicator only OTX reported is
its latest report, or its first import when that is earlier: MISP keeps OTX's `created` as the
attribute's `first_seen`, and the sync drops OTX's claims.

The STIX export does not use the seen dates for indicators: an indicator's
`x_edgeguard_*_seen_at_source` properties are concepts 1 and 2 only, its `valid_from` without a
first-seen claim is `first_imported_at` (inferred), and its latest report is exported as
`x_edgeguard_last_reported_at`. A Campaign SDO's `x_edgeguard_*_seen_at_source` are the campaign's
`first_seen` / `last_seen`, so for a campaign whose indicators only OTX reported, the campaign's
first seen precedes its indicators' `valid_from`.

#### Record dates on the edge's entries (`fs`, `ls`)

Each MISP attribute behind an item edge has its own entry in `r.record_tlps` ([KNOWLEDGE_GRAPH.md § SOURCED_FROM edge schema](KNOWLEDGE_GRAPH.md#sourced_from-edge-schema)), and the entry carries that record's first and last seen dates as `fs` and `ls`. They are composed from the item's four dates (the source's claims `first_seen_at_source` and `last_seen_at_source`, the report time `reported_at` and the MISP record time `recorded_at`) by the per-edge rules of the table above, applied to the one record (`link_records.record_dates`):

| Key | Value |
|-----|-------|
| `fs` | the source's first-seen claim, else the report time |
| `ls` | the source's last-seen claim, else the report time when it is earlier than the record time, else the first-seen claim, else the report time |

The composed value is stored, not its parts, as text `YYYY-MM-DDTHH:MM:SSZ`: the instant in UTC to the second, fractions cut (a value without a zone is read as UTC, a date as its midnight in UTC), so string order is time order in Python and in Cypher. A key with no date is absent (Invariant 1). A date that does not parse is left out of the entry and counted (`record_dates_unparsed`, logged on the run's `[LINK-INPUTS]` line); the entry keeps its other values. Example: an item with first seen `2025-06-01T10:00:00.123+02:00`, report `2025-07-01T00:00:00Z` and record time `2025-07-02T00:00:00Z` gives `fs` `2025-06-01T08:00:00Z` and `ls` `2025-07-01T00:00:00Z`; an item whose report equals its record time and that has no claim gives both equal to the report.

The seen dates of the campaigns and the alert enrichment are the `fs` and `ls` of the records within the TLP level; only an edge without entries gives them by its own fields, as in the table above. The STIX export reads the two claims of the edges whose records are all open. So only an open record writes `source_reported_first_at` and `source_reported_last_at`, and both are taken off when an edge loses a record: they are the earliest and the latest of all its records, and could be the lost one's. The sync sets them again from the node's open records.

#### Report nodes (`ThreatReport`, `VulnerabilityAdvisory`)

A report node is one source record, so the record's own dates (concepts 1 and 2 of that record) sit on the node:
`n.published` and `n.last_modified`, the record's ISO 8601 UTC values stored as DATE_TIME (Bolt `datetime`), not
as strings (`CVE.published` holds NVD's string). A record without a date leaves the key absent (Invariant 1).
`n.first_imported_at` and `n.last_updated` are concepts 3 and 4, as on every node. `n.misp_report_timestamp` is
MISP's write time of the Event Report (an epoch integer, like `Attribute.timestamp`): no source claim; an
incremental sync compares it to decide whether to write the node again. The report's `SOURCED_FROM` edge holds
`imported_at` and `updated_at` only, no `source_reported_*` claim. `/search/indicator` orders report neighbours
by `published`, newest first.

### Layer 4 — STIX 2.1 export

The export layer (`src/stix_exporter.py`) is the contract that ResilMesh
and other downstream consumers read. Each STIX SDO type has a canonical
mapping.

STIX 2.1 (sections 3.2 and 3.6) identifies a version of an object by its
`id` and `modified`; `created` never changes between versions and
`modified` is never before `created`. Every exported time therefore comes
from the graph, never from the clock, and re-exporting the same graph
gives byte-identical objects:

| Object | `created` | `modified` |
|--------|-----------|------------|
| Every SDO (`_producer_created_modified`) | Concept 3 (`n.first_imported_at`), else `n.created_at` (a Campaign, or a Sector created by the sync) | The later of `created` and concept 4 (`n.last_updated`) |
| Indicator SDO (`_indicator_created_modified`) | As every SDO | The latest of `created`, `n.last_recorded_at` and `n.aging_since` |
| Relationship SRO (`_relationship_created_modified`) | `r.created_at`, else `r.imported_at` | The later of `created` and `r.updated_at` |
| SRO behind several graph relationships (edges to the `CVE` and `Vulnerability` nodes of one CVE; `ATTRIBUTED_TO` and `USES_MALWARE`) | The earliest `created` of the edges the object is built from (`_merge_rel_props`: a partner's edge alone, else the open ones, else those of the least restrictive level) | Their latest `modified` |
| Any object without one of these times | `2026-10-11T00:00:00.000Z` (`_PROVENANCE_OBJECTS_CREATED`) | The later of `created` and the `modified` source above |
| Producer identity, extension definition | Fixed constants in the code | Fixed constants, moved forward when the object's content changes |

#### Indicator SDO (STIX 2.1 §4.7)

| STIX field | Required | Maps to | Notes |
|------------|----------|---------|-------|
| `created`              | ✅ | Concept 3 (`n.first_imported_at`) via `_producer_created_modified` | When the SDO was created in our system |
| `modified`             | ✅ | The latest of `created`, `n.last_recorded_at` and `n.aging_since` (`_indicator_created_modified`); concept 4 (`n.last_updated`) is not read | When a source last reported it or its aging state last changed; never before `created` |
| `valid_from`           | ✅ | Concept 1 (`r.source_reported_first_at`, MIN across edges) `??` Concept 3 (`n.first_imported_at`) `??` the SDO's `created` | See "valid_from fallback chain" below |
| `valid_until`          | ⏵ | `n.retired_at` `??` the basis of the age (`coalesce(n.last_reported_at, n.first_imported_at)`) plus `EDGEGUARD_AGING_RETIRE_DAYS` (`indicator_aging.retirement_time`) | The real expiry the aging rule sets: the retirement, or when the rule will retire the indicator without a newer report. Only on a node the rule evaluated (`aging_basis` or `retired_at`), only when later than `valid_from`; omitted when the aging setting is wrong. The projected value uses the current `EDGEGUARD_AGING_RETIRE_DAYS`, so changing that setting changes the `valid_until` of an indicator that is not yet retired without a later `modified` |
| `confidence`           | ⏵ | `n.confidence_score` (the aged value) × 100 `??` `n.source_confidence` × 100 | Omitted when neither is a number in [0, 1] |
| `x_edgeguard_first_seen_at_source` | custom | Concept 1 (verbatim, MIN across edges) | Explicit preservation; absent if no source claim |
| `x_edgeguard_last_seen_at_source`  | custom | Concept 2 (verbatim, MAX across edges) | Explicit preservation; absent if no source claim |
| `x_edgeguard_first_imported_at`    | custom | Concept 3 | Explicit preservation |
| `x_edgeguard_last_updated`         | custom | Not emitted | The indicator's `modified` does not follow concept 4, so the property is left out: a full sync that writes the same data again does not change the exported indicator |
| `x_edgeguard_first_seen_inferred`  | custom | `true` if `valid_from` came from the fallback chain (concept 3 or the SDO's `created`); absent / `false` otherwise | Lets consumers filter for source-truthful evidence only |

#### Vulnerability SDO (STIX 2.1 §4.19)

A Vulnerability SDO represents the CVE itself. Its `created` / `modified` follow
`_producer_created_modified`, as for every SDO other than the Indicator; the CVE's own
timeline is carried in extension properties:

| STIX field | Maps to | Notes |
|------------|---------|-------|
| `created`  | Concept 3 (`n.first_imported_at`) via `_producer_created_modified` | When EdgeGuard first stored the CVE |
| `modified` | The later of `created` and concept 4 (`n.last_updated`) | When EdgeGuard last wrote it |
| `x_edgeguard_published`, `x_edgeguard_last_modified` | Node `published` / `last_modified` (NVD's record) | The CVE's own timeline (`_VULNERABILITY_PROMOTED_FIELDS`) |
| `x_edgeguard_first_imported_at`    | Concept 3 | When EdgeGuard ingested it (separate from NVD timeline) |
| `x_edgeguard_last_updated`         | Concept 4 | When EdgeGuard last refreshed |
| `x_edgeguard_first_seen_at_source` | Concept 1, MIN across the CVE's `SOURCED_FROM` edges | Earliest source claim (NVD `published`, KEV `dateAdded`, ICS `initial_release_date`) |
| `x_edgeguard_last_seen_at_source`  | Concept 2, MAX across the edges | Latest source claim |

Only Indicator SDOs carry `x_edgeguard_first_seen_inferred`; a Vulnerability SDO has no `valid_from`.

#### Report SDO (STIX 2.1 §4.16)

A `ThreatReport` (an OTX pulse) or `VulnerabilityAdvisory` (a CISA ICS advisory) node leaves the export as a
`report` (`GET /stix/export/report/{identifier}`; an advisory also inside a CVE bundle at depth 2). The report is
the source's record, not a container EdgeGuard generates, so every time comes from the node and none from the
clock (`_report_created_modified`):

| STIX field | Maps to | Notes |
|------------|---------|-------|
| `created`  | Concept 3 (`n.first_imported_at`) via `_producer_created_modified` | When EdgeGuard first stored the record |
| `modified` | The latest of `created`, concept 4 (`n.last_updated`) and `n.links_updated_at` | Moves when the record is written again or its links change: the link writer, the capped OTX join and the actor alias and malware twin merges stamp `links_updated_at`, so a changed `object_refs` is a new version |
| `published` | The record's `published` (the source's publication date), else its `last_modified`, else `created` | The last two set `x_edgeguard_published_estimated: true` |
| `x_edgeguard_last_modified` | The record's `last_modified` (the source's last revision) | ISO 8601 in the `+00:00` form of the other `x_edgeguard_*` times (`_extension_value`), not the STIX timestamp form |

`links_updated_at` is an internal property: it leaves only as `modified`. A `clear --label` of a link target's
label deletes report links without moving it, until the next full sync rebuilds the links.

### `valid_from` fallback chain

```
valid_from = source_reported_first_at IF available
          ELSE first_imported_at + set x_edgeguard_first_seen_inferred=true
          ELSE the SDO's created + set x_edgeguard_first_seen_inferred=true
```

| Branch | When | `x_edgeguard_first_seen_inferred` |
|--------|------|-----------------------------------|
| (1) Source-truthful | `r.source_reported_first_at IS NOT NULL` from any edge | absent (or `false`) |
| (2) Inferred from import time | source claim absent BUT `n.first_imported_at` present | `true` |
| (3) Inferred from the SDO's `created` | both absent: the SDO's `created` (`n.created_at`, else the fixed `2026-10-11T00:00:00.000Z`), so a re-export gives the same value | `true` |

A conscientious consumer (e.g. ResilMesh's analyst-facing UI) can filter
for `x_edgeguard_first_seen_inferred IS NULL` to show only
source-truthful evidence; an automation consumer (correlation engine)
can use `valid_from` directly without worrying about NULLs. Both
audiences are served.

---

## Windows and cursors

The same rules apply where a time window or a resume cursor is computed:

- **Sector window.** `get_sector_cutoff_date` (`src/config.py`; the start
  date of `run_misp_to_neo4j --sector`) counts `int(months * 30.437)`
  days, the average Gregorian month, so a 24-month window covers about
  731 days and loses no shoulder at its oldest end.
- **Incremental sync boundary.** When the MISP event index gives only the
  date-only `Event.date` (00:00:00 UTC), `_event_covers_since`
  (`src/run_misp_to_neo4j.py`) keeps an event whose day is on or after
  the day before `since` (`ev_day.date() >= (since - 1 day).date()`).
  `since` has a time of day and `Event.date` has none, so without the
  margin events at the window floor can be lost on every incremental run;
  the margin errs on the side of inclusion, and the few duplicates are
  resolved by MERGE.
- **OTX resume cursor.** The OTX checkpoint value
  `otx_last_pulse_modified` is parsed with `fromisoformat` and given
  `tzinfo=timezone.utc` when it is naive, so the resume cursor is always
  tz-aware (Invariant 2).

---

## How to extend this model

### Adding a new collector

1. Identify the source's first-observation timestamp field (Concept 1)
   and last-update timestamp field (Concept 2)
2. Map them to item `first_seen` / `last_seen`, **always wrapped in
   `coerce_iso`**
3. **Never** add `datetime.now()` as a fallback for missing source
   fields — omit the key; let `coerce_iso(None)` return None
4. **Never** emit `last_updated` or `first_imported_at` from the
   collector — Cypher sets these server-side
5. Add a row to the Layer 0 table above
6. If the source is reliable enough to anchor source-truthful timestamps,
   set `reliable_first_seen=True` on its `Source(...)` entry in
   `src/source_registry.py` (`_RELIABLE_FIRST_SEEN_SOURCES` in
   `source_truthful_timestamps.py` derives from it)

### Adding a new STIX SDO type

1. Identify whether the SDO represents an EdgeGuard-internal record (use
   Indicator semantics) or a real-world entity (use Vulnerability
   semantics)
2. Always use `_producer_created_modified` for `created` / `modified`
   (or document why deviating); never let `stix2` stamp a default
   timestamp, which is the wall clock
3. Always call `_apply_source_truthful_custom_props` to attach the
   `x_edgeguard_*` extensions
4. If the SDO has its own validity timestamp (analogous to
   `valid_from`), use the source-truthful → import-time → `created`
   fallback chain and set `x_edgeguard_first_seen_inferred` on the
   fallback branches
5. Add a row to the Layer 4 table above

### Modifying a timestamp helper

Any change to `coerce_iso`, `_stix_ts`, or `_clamp_future_to_now` must:

1. Preserve the contract documented above
2. Pass the property tests in `tests/test_pr_m2_timestamp_semantic_model.py`
3. Update this document if the contract changes
4. Add a regression test for the changed behaviour

---

## Test coverage

`tests/test_pr_m2_timestamp_semantic_model.py` exercises:

- **Helper unit tests** — `coerce_iso` accepts/rejects every input shape;
  always returns NULL or a tz-aware ISO-8601 string
- **Producer source-pins** — every collector that touches timestamps is
  pinned: forbidden `datetime.now()` fallbacks, required `coerce_iso`
  wrapping
- **Pipeline integration** — multi-source MIN/MAX CASE with mixed-TZ
  inputs
- **End-to-end CVE-2013 fixture** — feed `published="2013-05-29T00:00:00Z"`
  through the full pipeline; assert STIX Indicator's `valid_from == "2013-..."`,
  `created == first_imported_at`, `x_edgeguard_first_seen_at_source == "2013-..."`,
  `x_edgeguard_first_seen_inferred` absent
- **Inferred fallback fixture** — feed an indicator with no source
  `first_seen`; assert `x_edgeguard_first_seen_inferred == true`,
  `valid_from == first_imported_at`
- **Boundary tests** — epoch 0/1/9999, year 1900/9999, leap second

`tests/test_stix_exporter.py` exports every seed type twice under two
different patched clocks and asserts byte-identical JSON, `modified >=
created` on every object and `valid_until > valid_from`;
`tests/test_export_paths_neo4j.py` asserts the same on a real Neo4j.

`tests/test_indicator_seen_dates.py` checks the statements that read the
seen dates; `tests/test_campaign_seen_dates_neo4j.py` the dates a campaign
and the alert enrichment get on a real Neo4j (indicators written through
the sync's write path, and the alert path for one no source dated): an
OTX-only campaign, a claim and a report on one indicator, a report after
the first import, a stored campaign, an indicator no source dated; the
last date of every stored edge shape; a campaign sample of 100 OTX
indicators that a MalwareBazaar sample dated by the record time does not
enter, an indicator two sources report that takes one place in it by the
latest of its edges' dates, an indicator no source dated that enters it by
its first import, and a campaign whose last seen is no feed's record time.

---

## References

- STIX 2.1 spec: https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html
- §4.7 Indicator SDO: https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html#_muftrcpnf89v
- §4.19 Vulnerability SDO
- §4.16 Report SDO
- Source registry: `src/source_registry.py`
- Knowledge graph schema: [`docs/KNOWLEDGE_GRAPH.md`](KNOWLEDGE_GRAPH.md)
- ResilMesh interop: [`docs/RESILMESH_INTEROPERABILITY.md`](RESILMESH_INTEROPERABILITY.md)

---

_Last updated: 2026-12-26_

## History

- 2026-12-26 — A source's first and last claims on an edge come from open records only, and go with a record the edge loses; the readers of `fs` and `ls` are named (the text said none did).
- 2026-12-24 — Campaign dates come from records within the campaign's TLP level, and a date no indicator of the campaign gives any more goes (they only widened); one that expired before the campaign was built, or was never active, gives none.
- 2026-12-24 — An indicator that only its restricted report keeps from view goes on aging (its aging stopped, so it never expired).
- 2026-12-19 — Layer 3: each record entry of an item edge (`record_tlps`) carries its record's first and last seen dates (`fs`, `ls`), composed by the per-edge rules, in UTC to the second (`YYYY-MM-DDTHH:MM:SSZ`); a date that does not parse is left out and counted (`record_dates_unparsed`); the edge's own date fields are unchanged.
- 2026-11-28 — STIX dates: an SRO can stand for the edges to the `CVE` and `Vulnerability` nodes of one CVE (no twin nodes).
- 2026-11-28 — STIX section numbers: Indicator §4.7, Vulnerability §4.19, Report §4.16 (the SDOs are in section 4 of STIX 2.1); a report's `x_edgeguard_last_modified` takes the `+00:00` form of the other `x_edgeguard_*` times.
- 2026-11-28 — Report SDO: the subsection describes the export's report SDO of a report node (times from the node, `modified` following `links_updated_at`, the `published` fallback). The MISP → STIX converter of `run_misp_to_neo4j.py` it described before is removed (no caller), and with it the converter's branches of the `valid_from` chain and the note on them.
- 2026-11-28 — Layer 3: report nodes hold their record's `published` and `last_modified` on the node as DATE_TIME; `misp_report_timestamp` is MISP's write time of the report, no source claim.
- 2026-11-06 — Campaign seen dates: the indicators a campaign counts exclude those of a shared malware that no record of the actor's links reported (a link to a shared malware, an ATT&CK `uses` or a curated claim, had given a campaign the family's first and last dates). Dates only widen, so a graph built before keeps the wider span until a fresh baseline.
- 2026-11-02 — Report SDO: the STIX export emits none; the subsection describes the MISP → STIX converter of `run_misp_to_neo4j.py`, which no pipeline step or API calls (the subsection read as part of the export contract).
- 2026-11-02 — Seen dates of an indicator: the command-line STIX import of `run_pipeline.py`, named as a writer without a MISP report, is removed.
- 2026-11-02 — The last date of an edge is the source's own date first: its last-seen claim, its latest report when that is earlier than the MISP record time, its first-seen claim, and only then the record time. The campaign build orders its sample of 100 indicators by that date (it ordered by the node's `last_reported_at`), so the sample, the campaign's `last_seen` and the alert enrichment read one definition. On the 730-day baseline of 2026-11-01 the record time, the time of the push, had placed the items of the feeds without a last-seen date above indicators their sources reported later: 4,270 of 40,938 indicator links change (OTX 29,903 → 31,780, ThreatFox 9,960 → 8,553, MalwareBazaar 1,225 → 911, URLhaus 3 → 65, Feodo Tracker 289 → 8, SSL Blacklist 62 → 0), and 177 instead of 216 of 533 campaigns get a last seen of 1 November; a stored `last_seen` stays until a fresh baseline.
- 2026-10-25 — The acceptance script checks the campaign seen dates (`campaign_seen_dates_cover_members`).
- 2026-10-25 — Seen dates: only the edges the sync writes carry `r.last_reported_at`; the alert enrichment's import-time first seen holds for an edge without a first-seen claim; a campaign `last_seen` a build stored too late stays until a fresh baseline.
- 2026-10-25 — Seen dates of an indicator for the campaign build and the alert enrichment: per edge the source's claim, else its latest report (`r.last_reported_at`); the first seen date never later than the first import. Both had read the claims alone, so an indicator without one (one only OTX reported) was dated by EdgeGuard's import time, and a campaign whose indicators all came from OTX had the import time as its first and last seen.
- 2026-10-18 — STIX export times only from the graph: SDO `created` falls back to `created_at` (Campaign, Sector) and `modified` is never before `created`; relationships take `created_at` / `imported_at` / `updated_at` (they had the export time); the primary `valid_from` chain ends at the SDO's `created` instead of `now()`; the Indicator's `confidence` and `valid_until` (the retirement time of the aging rule); the Indicator no longer carries `x_edgeguard_last_updated`.
- 2026-10-18 — Removed the procedures for data written by earlier versions (the project re-baselines after larger changes).
- 2026-10-17 — Main text describes current behaviour only; the change notes of the timestamp model and its backwards-compatibility guide moved to History and the appendix.
- 2026-10-17 — Corrected against the code: a Vulnerability SDO's `created` / `modified` are `first_imported_at` / `last_updated` (NVD's dates are `x_edgeguard_published` / `x_edgeguard_last_modified`; only Indicator SDOs carry the inferred flag); OTX claims dropped by the reliable first-seen allowlist; CISA ICS row; `coerce_iso` keeps an aware input's offset and has no year floor for strings; an Indicator's `SOURCED_FROM` edge keeps the report values, not the basis kind; collectors that set `last_updated`; reliable sources marked by `reliable_first_seen=True` in `src/source_registry.py`.
- 2026-10-16 — Indicator aging times (`last_reported_at` with source, ref and basis, `last_recorded_at`, `aging_since`, `aging_evaluated_at`) on the Indicator and its `SOURCED_FROM` edge, forward only; aging from `coalesce(last_reported_at, first_imported_at)`, never from `last_updated`; the STIX Indicator's `modified` changed from `last_updated` to the latest of `created`, `last_recorded_at` and `aging_since`.
- 2026-10-13 — `coerce_iso` strips the ThreatFox ` UTC` suffix; before, both ThreatFox claims were unparseable and dropped.
- 2026-10 — Re-reported indicators: `MISPWriter` edits stored copies that MISP last wrote more than `EDGEGUARD_MISP_REFRESH_LAST_SEEN_DAYS` ago, so that they reach the next incremental sync.
- 2026-04 — Timestamp semantic model made canonical: `coerce_iso` injects `+00:00` into naive ISO strings (NVD times had been parsed as server-local); VirusTotal, OTX and the MISP collector (10 sites) stopped writing wall-clock time as source dates; NVD passes its dates through `coerce_iso` before emitting; the unread `last_updated` key removed from `parse_attribute`.
- 2026-04 — Export and windows: manual STIX fallback uses the `valid_from` chain and converts the MISP epoch through `coerce_iso`; `x_edgeguard_first_seen_inferred` added; sector window counts 30.437-day months; incremental boundary widened by one day; OTX resume cursor made tz-aware.
- 2026-04 — Per-source claims stored on `SOURCED_FROM` edges instead of the node (source-truthful timestamps).
