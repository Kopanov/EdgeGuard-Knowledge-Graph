# EdgeGuard-Knowledge-Graph — Bugbot Review Rules

---

## Architecture & Data Flow (read this first)

EdgeGuard is a **security-critical** graph-augmented threat intelligence pipeline. Every piece of data follows one mandatory path:

```
External Sources → Collectors → MISP (single source of truth) → Neo4j Knowledge Graph
                                                                      ↕
                                                        REST API (port 8000)  +  GraphQL API (port 4001)
```

- **Collectors** (`src/collectors/`) fetch from OTX, NVD, CISA, MITRE ATT&CK, VirusTotal, AbuseIPDB, ThreatFox, URLhaus, Feodo, SSLBlacklist CISA ICS (on unless `EDGEGUARD_ENABLE_CISA_ICS=false`) and, behind its enable flag, MalwareBazaar
- **MISP** is the only place collector output lands first — no collector writes directly to Neo4j
- **Neo4j:** `src/run_misp_to_neo4j.py` syncs from MISP (run by the `edgeguard_baseline` DAG and the scheduled sync DAG). **Development only:** `run_pipeline.py` runs the collectors into MISP and writes nothing to Neo4j; its `--baseline`, `--fresh-baseline`, `--baseline-days` and `--stix-flow` exit 2 (`docs/AIRFLOW_DAGS.md`, "One baseline path")
- **Optional allowlist:** `EDGEGUARD_COLLECT_SOURCES` — canonical names in `src/collector_allowlist.py` (import this from DAGs at parse time, **not** `collectors/__init__.py`, which loads every collector)
- **REST API** (`src/query_api.py`) — external-facing read API on port 8000
- **GraphQL API** (`src/graphql_api.py`) — Strawberry-based API on port 4001 mirroring ISIM's interface
- **Airflow DAGs** (`dags/`) orchestrate scheduled collection and sync
- **Sector zones**: `global`, `healthcare`, `energy`, `finance` — only valid values
- **Node types**: Indicator, CVE, CVSSv40 / CVSSv31 / CVSSv30 / CVSSv2 (CVE sub-nodes), Malware, ThreatActor, Technique, Tactic, Campaign, Tool, Sector, Source, Alert — `Tool` represents MITRE ATT&CK software tools (distinct from Malware)
- **MISP/PyMISP version compatibility**: `src/misp_health.py` performs a version detection check; flag any code that assumes a specific PyMISP API without guarding against version differences
- **Historical windows**: the same for every sector — `baseline_days` (default 730 days = 24 months) for a baseline, the source's incremental window otherwise; CISA KEV and the NVD KEV sweep take the whole catalogue on purpose. No collector filters by sector (see "Historical window / collection limit exceeded")
- **Resilience**: circuit breakers and retry logic protect all external calls
- **Provenance invariant**: every node EdgeGuard creates from a source record carries `first_imported_at`, `source[]`, `edgeguard_managed = true` (set on create; a node another system created that EdgeGuard writes to gets `edgeguard_enriched` instead, `true` while EdgeGuard may serve it, else `false`) and a `SOURCED_FROM` edge to its `Source` node. Derived nodes (Campaign, Sector, the CVSS sub-nodes) carry `edgeguard_managed = true` and no `SOURCED_FROM` edge. MISP-originated nodes accumulate `misp_event_ids[]` / `misp_attribute_ids[]` (there is no scalar `misp_event_id`)
- **ResilMesh deployment**: EdgeGuard runs on the same server as ResilMesh — port isolation and `edgeguard_managed` tagging are mandatory

Review every change against these principles. Flag anything that violates them.

---

## 1. SECURITY — Blocking

### Hardcoded credentials
Flag any literal API key, password, token, or secret hardcoded in source code, config files, or Dockerfiles.
Env vars (`os.getenv(...)`) and `.env.example` placeholders are fine. Actual values are not.

### Exception details leaked to HTTP callers
In `src/query_api.py`, `HTTPException(detail=...)` must never contain `str(e)`, exception messages, stack traces, file paths, or internal system details.
Always return a generic message and log the full error server-side with `exc_info=True`.

### Cypher injection
In `src/neo4j_client.py`, `src/run_misp_to_neo4j.py`:
- Node labels interpolated into f-strings must call `_validate_label()` first
- Property names interpolated into f-strings must call `_validate_prop_name()` first
- Values must always be passed as Cypher parameters (`$param`), never concatenated
- Flag any f-string Cypher query where the interpolated part could originate from external data

### Bare `except:` clauses
`except:` with no exception type catches `SystemExit` and `KeyboardInterrupt` — never allowed.
`except Exception: pass` that swallows errors silently is also a bug — at minimum log it with `exc_info=True`.

### SSL verification disabled globally
`urllib3.disable_warnings()` called unconditionally at module level silences MitM warnings for the entire process.
It must only appear inside an `if not SSL_VERIFY:` guard.

### Unvalidated zone values written to Neo4j or MISP
Zone/sector values from external sources (MISP tags, API responses, config) must be filtered through
`VALID_ZONES = {'global', 'healthcare', 'energy', 'finance'}` before being stored anywhere.
Flag any code that writes a zone value without validation.

### Credentials in Docker image
`COPY credentials/` in a Dockerfile bakes secrets into image layers permanently.
Credentials must be injected at runtime via `--env-file` or Docker secrets.

### Admin Cypher endpoint
The `/admin/query` endpoint must always use `default_access_mode="READ"` and must refuse what
`api_guard.is_refused_cypher` finds: write and server commands (`TERMINATE` runs in a read-only session), `LOAD CSV`,
every name of `apoc`, `dbms` and `genai` (in backticks or with spaces too), comments and unicode escapes, which hide
such a name. Flag any change that weakens these guards.

### Request guards of the two APIs
Both APIs hold a request body to `EDGEGUARD_MAX_BODY_BYTES` with `api_guard.BodySizeLimit`, which counts the bytes: flag
a limit that trusts `Content-Length` (a chunked request sends none). A key or token from a header is compared with
`hmac.compare_digest` on bytes: flag `==` / `!=` on it.

### MISP: whose events are read and who reads a restricted attribute
`fetch_edgeguard_events` returns only events `_of_trusted_creators` keeps: flag a listing path that skips it.
`MISPWriter._push_batch` gives an attribute tagged amber, amber+strict or red the distribution 0
(`_keep_restricted_in_own_organisation`): flag a write of attributes to MISP that does not.

### New API endpoint missing authentication
Every new `@app.get` or `@app.post` route (except `/health`) must include `dependencies=[Depends(_verify_api_key)]`.
This applies to both `src/query_api.py` (REST) and `src/graphql_api.py` (GraphQL).

### New API endpoint missing rate limiting
Every new endpoint must be decorated with `@limiter.limit(...)`.
The GraphQL `/graphql` route is a single endpoint but can be abused with deeply nested queries — see Section 12 for GraphQL-specific guards.

### API answer follows a restricted link
A link's `tlp` is the least level of its assertions ("Feed links keep open and restricted records apart"), so a link that only records or curated claims at amber, amber+strict or red assert carries a restricted level (`r.tlp`), and so do the campaign links built on one; a `Campaign` carries its own `tlp`. A REST route, a GraphQL resolver and the alert enrichment read a link between two entities only when it is open (`campaign_evidence.open_tlp`: no `tlp`, or one of `report_records.PUBLIC_TLP`, without case) and a campaign only when its own `tlp` is open, so a restricted item is neither listed nor counted (a count per actor or indicator would tell what the restricted record or claim says). Today that is the actor summary (`_ACTOR_SUMMARY_CYPHER`), the `/graph/explore` views, `/search/indicator` (`_SEARCH_RELATED_CYPHER`) and `AlertProcessor._enrich_indicator`; GraphQL follows no such link. The exception is a report's own link (`report_links.REPORT_LINK_TYPES`) in `/search/indicator`: the report projection shows a restricted report with ids, dates and counts only. The node lists that read `Campaign` nodes gate each on its own level: `/zone/{zone}` (list and summary) and the default branch of `_parse_natural_language` (`POST /query`) through `_OPEN_CAMPAIGN_NODE`, and the GraphQL `campaigns` list through `_resolve_list(..., gate=open_tlp("n"))`. Every node such a statement serves, at either end of a link, passes `link_tlp.node_served` (section 12). The STIX export marks each relationship by level instead.
Flag a new or changed statement in those places, or a new traversal in a route or resolver, that reads a link without `open_tlp` (a pattern without a variable cannot be gated), a total that counts targets the gated list does not read, a campaign read without its own level, a second list of open levels, and the removal of a gate. `tests/test_api_restricted_links_gate.py` reads the statements; `tests/test_api_restricted_links_gate_neo4j.py` runs them on amber fixtures.

### User input logged verbatim
Query strings, indicator values, or zone parameters from API requests must not be logged at INFO level.
Log at DEBUG only, and strip newlines (`\n`, `\r`) before any logging to prevent log injection.

### Threat model — source identity
EdgeGuard's source-truthful timestamp pipeline trusts the source identity carried in MISP attribute tags (`raw_data.original_source` / event-tag-resolved `source_id`). The trust boundary is the MISP write surface, not just EdgeGuard's collector accounts:
- Compromised MISP user account in a shared MISP deployment.
- Third-party feed pushing into a MISP that EdgeGuard also reads.
- Internal user manually adding an attribute and (mis)tagging it with a "trusted" source name.

Defense-in-depth lives in `src/source_trust.py`: a parent-event creator-org allowlist (`EDGEGUARD_TRUSTED_MISP_ORG_UUIDS` / `EDGEGUARD_TRUSTED_MISP_ORG_NAMES`). When configured, `extract_source_truthful_timestamps` refuses claims whose `event["Orgc"]` isn't on the allowlist — IOC ingest still succeeds, only the source-truthful timestamp claim is dropped + the `edgeguard_source_truthful_creator_rejected_total` Prometheus counter increments.

When neither env var is set, the check is BYPASSED, so pre-release and development deployments run without an allowlist. PRs that:
- Widen the trust surface (e.g. accept claims without `Orgc`, default the allowlist to `*`, weaken the case-insensitive comparison, or call `extract_source_truthful_timestamps` without plumbing `event_info` through from `parse_attribute`) — flag as a Tier-S deploy blocker.
- Add a NEW `extract_source_truthful_timestamps(...)` callsite without the `event_info=` kwarg — flag MED, the trust check is silently disabled for that path.
- Remove the `creator_org_missing` rejection (treating "no Orgc" as trusted) — flag HIGH, lets unattributable events claim authoritative status.

Per-attribute creator_user (`MISPAttribute` doesn't expose this directly — only the parent event's `Orgc` is reliably available across PyMISP versions) is a deliberate non-goal until MISP's REST surface stabilizes.

---

## 2. COLLECTORS — Blocking

### Collector bypasses MISP
All collectors must write to MISP via `self.misp_writer` before any data reaches Neo4j.
Flag any collector that calls `neo4j_client` methods directly or writes graph data without going through MISP first.

### New collector missing MISP writer
Any new `*_collector.py` file must accept `misp_writer` as a constructor parameter and call it during collection.

### API key required but not checked at startup
For **optional** third-party feeds (OTX, VirusTotal, AbuseIPDB, ThreatFox, URLhaus, MalwareBazaar — NVD works without a key, with slower rate limits), `collect(..., push_to_misp=True)` must:
1. Detect a missing/placeholder key before hammering the API (**ThreatFox**, **URLhaus** and **MalwareBazaar** share the free abuse.ch key `THREATFOX_API_KEY`; skip with `missing_threatfox_key` (ThreatFox) or `missing_abusech_key` (URLhaus, MalwareBazaar) if unset)
2. On **HTTP 401/403** or “invalid API key” responses, treat like optional failure: **`success=True`, `skipped=True`** with a `*_auth_denied` **`skip_reason_class`** (see `is_auth_or_access_denied` in `collector_utils.py`) so the DAG does not fail
3. Log a clear `WARNING` and return **`make_status(..., success=True, skipped=True, skip_reason, skip_reason_class)`** so Airflow **`run_collector_with_metrics`** records **`edgeguard_collector_skips_total`**
Flag collectors that return **`success=False`** for “no key” on optional sources, or that raise unhandled exceptions for auth failures on those feeds.

### New collector missing from `EDGEGUARD_COLLECT_SOURCES` allowlist
When adding a collector wired through **`run_collector_with_metrics`**, add its canonical task name to **`COLLECT_SOURCES_CANONICAL`** in **`src/collector_allowlist.py`** (and document in **`docs/AIRFLOW_DAGS.md`**). Otherwise operators cannot include it in **`EDGEGUARD_COLLECT_SOURCES`**.

### No pre-flight connectivity check
Before starting a full collection run, the collector should verify that the source is reachable.
Flag collectors that make 50+ API calls with no up-front connection test — a failed DNS lookup at item #1000 wastes all prior work and time.

### Collector missing circuit breaker
All external HTTP calls in collectors must be protected by a circuit breaker from `src/resilience.py`.
Flag HTTP calls that have no circuit breaker state check. A circuit breaker prevents hammering a failing API with hundreds of retries.

### Collector missing retry logic
Network requests must use `@retry_with_backoff` from `src/collectors/collector_utils.py`.
Flag bare `requests.get/post` calls not wrapped in a retry-decorated method.

### Collector missing rate limiter
Each collector must use `RateLimiter` from `src/collectors/collector_utils.py`.
Flag any collector that makes network calls without rate limiting. Also flag if the configured rate limit does not match the documented limit in `docs/DATA_SOURCES_RATE_LIMITS.md`.

### Rate limit values do not match documented source limits
If a `RateLimiter` or sleep interval is changed, verify the new value still respects the upstream source's documented API limit.
Flag any rate limiter value that is more aggressive (higher frequency) than the source allows.

### Historical window / collection limit exceeded
How far back a collector reaches comes from the run, not from the collector: `baseline_days` in baseline mode (default 730 days = 24 months, the same for every sector; `BASELINE_DAYS` / `--days`) and the source's incremental window otherwise. No collector filters by sector or on `SECTOR_TIME_RANGES`. NVD and OTX apply the window in the request; CISA KEV takes its whole catalogue in every run; CISA ICS downloads more and filters by `baseline_days` / its incremental days.

Flag any collector that uses a hardcoded absolute date instead of a relative offset from `datetime.now()`, or that hardcodes a lookback instead of taking `baseline_days` / its incremental window. Taking a whole catalogue on purpose (every CISA KEV run and the NVD KEV sweep, `docs/DATA_SOURCES.md`) is not a lookback violation.
Flag any comparison of a timestamp parsed from a source payload with a timezone-aware datetime when the parsed value is not normalised first (`tzinfo is None` → UTC). NVD and OTX send timestamps without a zone; the comparison raises `TypeError`, and inside a broad `except` the check silently never runs.
Flag any collector that ignores `resolve_collection_limit` / `get_effective_limit` (env: `EDGEGUARD_MAX_ENTRIES`, `EDGEGUARD_INCREMENTAL_LIMIT`). Sources in `config.OWN_RUN_CAP_SOURCES` apply their own per-run cap instead of `EDGEGUARD_INCREMENTAL_LIMIT` (`EDGEGUARD_<SOURCE>_MAX_PER_RUN`: MalwareBazaar 500, NVD 5,000 MISP writes, ThreatFox 10,000, URLhaus 100,000, Feodo 15,000, SSLBL 20,000, AbuseIPDB 10,000; CISA KEV compares its whole catalogue and caps only its edits, `EDGEGUARD_KEV_MAX_EDITS_PER_RUN`; CISA ICS reads at most `EDGEGUARD_CISA_ICS_MAX_ADVISORIES_PER_RUN`, 1,200 advisory files); `EDGEGUARD_MAX_ENTRIES` overrides them. Flag a source added there without its own cap, or a cap that cuts below one run's window.

### Incremental cursor moved past work that did not reach MISP
A collector with an incremental cursor advances it only over work whose MISP writes succeeded or are recorded for a retry: OTX, after a push with failures in batches MISP answered, puts every pulse an item `MISPWriter.push_items` lists in `last_push_unstored_items` names (`pulse_id` and `report_ids`; a failed batch, or a conversion drop that is systemic for the source) on its retry list (`otx_retry_pulses`, written with the cursor in one update) before the cursor moves on; after a push whose listed items all failed at their MISP event (`last_push_event_failed_items`, the lookup or creation of the event) no further than the pulses modified before the oldest pulse of the window with a listed item; after a push that stopped because MISP kept failing (`last_push_stopped`) no further than the pulses modified before the oldest pulse of the window that an item it did not send names (`last_push_unsent_items`), those pulses going on no list and the pulses of the list that such an item names keeping their entries (`_named_pulses`, also when a listed item names no pulse the run processed); and not at all when the writer gives no list or a listed item names no pulse the run processed. The pulses OTX fetches by id from the retry list never move the cursor and count toward no limit. CISA ICS and NVD advance only after a run without a failed write. NVD also requires the lastMod window to have been read completely, counts an addition as written only when MISP's answer or a lookup by value (`MISPWriter.existing_values`) shows it stored, fails the task while the cursor cannot move, and moves the cursor at most to the record where `EDGEGUARD_NVD_MAX_PER_RUN` stopped the run. NVD's lastMod results must be read one answer per time slice (`_iter_lastmod_slices`), not paged across a window that changes while it is read.
Flag a cursor update that runs before, or regardless of, the result of the push or the edits, and an OTX cursor taken from the pushed items by position (`unique[:success]`): the writer counts only the attributes it stored, so the first items by position can belong to a failed batch. Flag a change to that list that drops the items of a systemic conversion drop (the cursor would pass a payload the collector must be fixed for, with no retry) or adds values with 4-byte characters or single bad records below `CONVERT_FAILED_MIN_SHARE` (their pulse would be retried on every run until given up), a change to `last_push_event_failed_items` that adds the items of a batch MISP answered (a value MISP refuses would hold the cursor as an outage, on every run that pushes it), an OTX change that moves the cursor past a pulse with a listed item without putting it on the retry list, one that puts a pulse whose items a stopped push did not send on the retry list, or counts an attempt for it (MISP failing says nothing about the pulse; the list would fill and give pulses up during an outage), and one that pushes a pulse of the retry list in a batch with other pulses' items (`batch_key`; a value MISP refuses would fail them all, on every run). Flag an NVD change that selects the newest N records by publication date (such a selection lost 37% of new CVEs in a 30-day replay of 2026-10-14), or that re-adds a changed CVE as a new attribute instead of editing the stored one (`MISPWriter.update_attribute`). Flag a change to `Neo4jClient._replace_nvd_owned_cve_data` that clears list properties on a CVE node with a source other than NVD, or removes a CVSS sub-node another feed also asserted (an NVD record without that version takes `'nvd'` out of the `sources` of both `HAS_CVSS_*` edges and its event out of their `misp_event_ids` instead). Flag a change that lets a record other than NVD's set, rather than fill, `cwe`, `ref_tags`, `cpe_type`, `result_impacts`, `reference_urls` or `affected_products` on a CVE (`_NVD_OWNED_CVE_LISTS`), or set a property of a CVSS sub-node NVD has asserted (`'nvd'` in the `sources` of the CVE's `HAS_CVSS_*` edge to it, or the node's `tag` where the edge has no `sources`, `_cvss_legacy_sources_cypher`; `_merge_cvss_node` lets other feeds only fill it); that logs a CVE sub-write error without `merge_cve` returning False; or that passes an `NVD_META` CVSS payload to `_merge_cvss_node` without `_meta_cvss_payload` (a payload that is not an object or is left without a base score counts as absent; non-finite numbers, map / list values and `CVSS_PAYLOAD_RESERVED_NAMES` are dropped).

### Source revisions edited in place
Every CISA KEV run compares the whole catalogue with EdgeGuard's `source:CISA-KEV` copies and edits the copy of a revised entry in place, only through `src/collectors/vulnerability_update.py` (`plan_source_updates`, `push_additions`, `apply_vulnerability_edits`): one complete listing (a failed listing writes nothing), only copies in EdgeGuard events (`KnownAttribute.own_event`), each edit confirmed against the stored copy's timestamp (`written_after`), the refresh path's stop rules, and `EDGEGUARD_KEV_MAX_EDITS_PER_RUN`. A deferred edit is not a failure; a failed edit counts in the run's status.
Flag a KEV change that applies a `dateAdded` window or the generic incremental limit to incremental runs, pushes a revised entry as a new attribute, edits a copy outside an EdgeGuard event, edits without `written_after` or outside the stop rules, or counts a deferred edit as failed. Flag a new `NVD_META` key written for every source or with an empty default: it changes the digest of every stored copy and edits each once; add a key only when the item carries it. Flag a change to `Neo4jClient.merge_cve` that lets a record other than CISA KEV's set `cisa_exploit_add`, `cisa_action_due`, `cisa_required_action` or `cisa_vulnerability_name` on a node that holds a value, or that writes a CVE's `SOURCED_FROM.raw_data` only when the edge is created for a record from a MISP attribute. Flag a KEV tag policy that detaches a tag EdgeGuard does not write: `KEV_REPLACED_TAGS` names the families `severity:` and `cvss:` and the one tag `ransomware:known`, never the whole `ransomware:` namespace (an analyst's taxonomy tags).

### Collector missing status return
Every `collect()` method must return a status dict using `make_status()` from `src/collectors/collector_utils.py`.
Flag collectors that return `None`, `{}`, or ad-hoc dicts that don't match the standard schema.

### Duplicate source registration
A new source needs its own `Source` entry in `_REGISTRY` in `src/source_registry.py` (canonical id, aliases, MISP tag, `reliability`, `source_type`). `neo4j_client.SOURCES`, the sync's `MISPToNeo4jSync.SOURCE_MAPPING` (`src/run_misp_to_neo4j.py`, via `misp_tag_to_canonical_map()`) and `MISPWriter.SOURCE_TAGS` derive from it, and its `reliability` orders it in the description ranking (`src/description_ranking.py`).
Flag any source that reuses another source's canonical id / `source_id` (e.g., a new feed incorrectly mapped to `abuseipdb`).

---

## 3. MISP DATA QUALITY — Blocking

### Required MISP metadata
The day event `EdgeGuard-{source}-{date}` and its parts (`-part<N>`) carry the single event tag `EdgeGuard`; sources and zones are not event tags. Every attribute EdgeGuard writes carries:
- **Source tag**: `MISPWriter.SOURCE_TAGS` (derived from `source_registry`, e.g. `source:AlienVault-OTX`), or `source:<name>` for a source the registry does not know
- **Zone tags**: `zone:<Zone>` for each of the item's specific zones, `zone:Global` when it has only global or none (`_get_zones_to_tag`)
- **TLP tag**: `tlp:<level>` (`_tlp_tag`: the item's or the OTX pulse's level, else `EDGEGUARD_DEFAULT_TLP`, default `white`)

No attribute carries a `collection_date` or `last_updated` value: MISP's own attribute `timestamp` records the last write, and an in-place edit is confirmed against it (`written_after`).

Flag a writer path that builds an attribute without its source, zone or TLP tag, and an event given source, sector or zone tags.

### Overwriting with corrupt or empty data
Before updating an existing MISP event or attribute:
- Validate that the new value is not `None`, empty string `""`, `"unknown"`, `"N/A"`, or a bare IP placeholder like `0.0.0.0`
- Validate that dates are in a sensible range (after year 2000, not in the future)
- Validate that CVE IDs match the pattern `CVE-YYYY-NNNNN`
- Validate that IP addresses are valid (use `ipaddress` stdlib, not string checks)

Flag any merge/update path that does not validate the incoming value before overwriting.

### Duplicate event creation
Events are created only through `MISPWriter._get_or_create_event(source, date, part)`: `EdgeGuard-{source}-{date}` per source and UTC day of the push, continued in `EdgeGuard-{source}-{date}-part<N>` (N >= 2, `_event_name`) by the event split below (zones live on attribute `zone:` tags). It finds the day's event through `_restsearch_events_for_name`: `/events/restSearch` with `eventinfo` (an exact match from MISP 2.4.177 on) and `metadata: true`, paged until a row matches or a page comes back short, at most `EVENT_LOOKUP_MAX_PAGES` pages, then the exact `Event.info` match. It creates an event only inside `_cross_process_event_creation_lock` after a second lookup, never after a failed or capped lookup (`MispLookupError`), and `push_items` looks up an event only for a (source, date) group with at least one attribute left to write.
Flag a collector that creates events directly, a lookup that filters by anything other than `eventinfo` (`info` is not a restSearch parameter: MISP answers with the first events of the store, the lookup misses the day's event and a duplicate same-day event is created), asks for full events or reads one page only, and an event created after a lookup error — duplicates inflate MISP with redundant events and corrupt provenance tracking.
In `fetch_edgeguard_events`, flag an event listing not de-duplicated by event id, paging that continues after a page that brings no new event, and a listing reported complete after a failed page, a cut at the page cap or a page-1 payload that is not a listing: the run must fail, so the sync cursor is not stamped past events never listed.

### Event split
`push_items` continues a (source, date) group in parts of at most `EDGEGUARD_MISP_EVENT_SPLIT_ABOVE` attributes (`_event_split_above`). It looks later parts up only with `_find_later_parts` / `_find_event_id` (exact `Event.info`, never creating), sends a push to the first part with room, creates a new part (`_PendingPart`) only right before its first batch, and after a failed part lookup or creation creates no later part of that group and counts the attributes as failed (`_note_unstored`).
Flag a part created outside `_get_or_create_event`, a part lookup that creates, a new part opened while an existing part of the day still has room in the allotment (`_allot_to_parts`) or with no attributes to write, and a split of a group with an attribute that names a source report (`_attribute_report_ids`; the sync links report items only within one event).

### Push cap on failure time
`push_items` stops a push once MISP has kept failing for `EDGEGUARD_MISP_PUSH_MAX_FAILING_SEC` (the baseline's writer `EDGEGUARD_MISP_PUSH_MAX_FAILING_SEC_BASELINE`, and 10 minutes before its task's end), measured as wall time from the start of the first request of the current failing streak (`_failing_streak`); a batch `_push_batch` returns from ends the streak, and so does the group's event lookup when it returns. The stop is decided in `push_items` before a group's listings and lookup, before a batch (when the batch would start at or after the cap, its throttle pause and the cooldown due included) and again after the pause, the cooldown and the liveness check (a new part is created after that check), or by the retry decorator's `give_up` (`_misp_retry_gives_up`), which re-raises the last error; the lookups after a 5xx get timeouts of at most the time left (`until` of `_stored_after_server_error` / `_post_with_retries`), and a cooldown counts its probes' time and sends a probe only while the probe's timeouts fit in what is left of it; the items not sent count as failed and are listed in `last_push_unstored_items` and `last_push_unsent_items`, taken from the batches built (`_batches`), not from slices of the group.
Flag a stop signalled by an exception raised inside `_push_batch`, `_get_or_create_event`, `_find_later_parts` or `_stored_after_server_error` (their catch-alls would turn it into a failed batch or a failure at the event), an early `return` from `push_items` (the lists are written at its end), an item not sent that is neither counted nor listed, a part created after a stop, a stop on time alone (no failing streak), a clock read in `update_attribute`, or in `_post_with_retries` without `until`, a request added to a push without failures (the cooldown's probe runs only inside a cooldown, after a step), a reset of the back-off counters other than at a stop, and a change to the call `self._push_batch(event_id, batch)` (tests replace `_push_batch` with two-argument doubles; the cap reaches it through instance state read with `getattr` defaults).

### `imported_at` / `first_seen` overwritten on re-import
Original import timestamps (`imported_at`, `first_seen`) must be set with `ON CREATE SET` semantics — written once and never updated.
Flag any code path that overwrites these timestamps on subsequent imports of the same record.

### MISP health check insufficient
`src/misp_health.py` must verify:
1. Network connectivity to the MISP URL
2. Valid authentication (API key accepted)
3. MISP API version is compatible

**Product semantics:** **`healthy`** and **`healthy_for_collection`** both mean **API + DB OK**; **workers are optional** for sync/collectors. Stricter “require workers” belongs in DAGs via **`EDGEGUARD_MISP_HEALTH_REQUIRE_WORKERS`** (see **`dags/edgeguard_pipeline.py`**), not by forcing **`healthy=False`** when only workers fail.

Flag health checks that rely on substring matching like `'health' in str(response).lower()` — almost any response body (including error pages) can contain the word "health", producing false positives.
Flag health checks that do not record their result as a Prometheus metric.

### MISP Prometheus scrape target is wrong endpoint
The Prometheus scrape job for MISP must target a metrics-formatted endpoint, not a JSON API endpoint.
Scraping a JSON endpoint produces parse errors and no usable metrics. Flag any configuration that points a `scrape_config` at a MISP REST API URL.

### MISP event list / event view must be normalized before `event.get("id")`

**`fetch_edgeguard_events`** should prefer **paginated `GET /events/index`** (then **`/events`**) + client-side EdgeGuard filter before falling back to PyMISP **`restSearch`** (heavy on huge events). PyMISP `search` and REST index responses often use **`{'Event': {…}}`** or **`response` / `events`** wrappers. Code that does `event.get("id")` on the outer dict gets **`None`**, skips detail fetch, and can make sync **“succeed” with zero Neo4j writes**.

**Required patterns** (see `src/run_misp_to_neo4j.py`):
- **`normalize_misp_event_index_payload()`** after every fetch in **`fetch_edgeguard_events`**
- Sync **`requests.Session`** must send **`Accept: application/json`** (and **`Authorization`**) so MISP returns JSON, not login HTML
- **`misp_event_object_to_event_dict()`** for **`get_event`** / REST view — if PyMISP returns an object, convert via **`to_dict()`**; always fall back to REST when conversion fails
- **`coerce_misp_attribute_list()`** before iterating **`Attribute`** (single dict vs list)
- **`normalize_misp_tag_list()`** before **`tag.get("name")`** loops (tags may be strings)

Flag any new MISP→sync code that assumes a flat event dict without normalization.

### MISP attribute comment sentinels must stay paired (writer ↔ `parse_attribute`)

| Prefix | Writer | Reader |
|--------|--------|--------|
| **`NVD_META:`** | `misp_writer.create_vulnerability_attribute` | `run_misp_to_neo4j.parse_attribute` (vulnerability) |
| **`MITRE_USES_TECHNIQUES:`** | `misp_writer.create_malware_attribute`, `create_actor_attribute`, `create_tool_attribute` (actors also carry `uses_malware` / `uses_tools` as keys `m` / `s`; OTX families and adversaries their pulse's `industries` as `ind` and the sectors the later pulses of the run state as `rsz`) | `run_misp_to_neo4j.parse_attribute` → **`uses_techniques`** on **`merge_malware`** / **`merge_actor`** / **`merge_tool`** |
| **`MITRE_TACTIC_PHASES:`** | `misp_writer.create_technique_attribute` | `run_misp_to_neo4j.parse_attribute` (`tactic_phases`) |
| **`OTX_META:`** | `misp_writer.create_attribute` (OTX items), `create_vulnerability_attribute` (OTX CVEs, `_cve_pulse_meta`) | `run_misp_to_neo4j.parse_attribute` (pulse malware families, ATT&CK ids, several-actor marks, the pulses' industries `otx_industries` / `report_stated_zones`; the pulse ids of an OTX CVE, `_vulnerability_report_ids`) |
| **`TF_META:`** | `misp_writer.create_attribute` (ThreatFox items) | `run_misp_to_neo4j.parse_attribute` |

Flag new embedded JSON sentinels added on one side without the other, or truncation that breaks JSON parsing.

### `EDGEGUARD_NEO4J_SYNC_CHUNK_SIZE` (`sync_to_neo4j`)

Default **`500`** (Python-side chunk size). **`0`** or **`all`** (case-insensitive) = **single pass** over the sorted item list — same peak-memory shape as unchunked sync (**OOM risk** on large backfills). Flag changes to **`_parse_neo4j_sync_chunk_size`** / **`sync_to_neo4j`** without updates to **`.env.example`**, **`docs/CONFIGURATION.md`**, **`docs/AIRFLOW_DAGS.md`**, and related ops docs.

---

## 4. ZONE & ENRICHMENT INTEGRITY — Blocking

Each rule below has a test case that fails when the rule is broken; `scripts/debug_zone_check.py` runs the zone and linking logic standalone, without a Neo4j driver.

### `parse_attribute` must use all three zone sources with priority layers

In `run_misp_to_neo4j.py`, `parse_attribute()`, zone resolution must follow this priority:
1. If the **attribute itself** has specific zone tags → use those exclusively (most precise)
2. Otherwise → merge event-level `Tag` zones + event name (all three sources)

```python
# CORRECT priority layers
zones_from_attr = self.extract_zones_from_tags(tags)
specific_from_attr = [z for z in zones_from_attr if z != "global"]
if specific_from_attr:
    zones = sorted(specific_from_attr)   # attribute zone wins
else:
    _az = set(zones_from_attr)
    for z in self.extract_zones_from_tags(event_info.get("Tag", [])):
        _az.add(z)
    zone_from_name = self._extract_zone_from_event_name(event_info.get("info", ""))
    if zone_from_name:
        _az.add(zone_from_name)
    specific = {z for z in _az if z != "global"}
    zones = sorted(specific) if specific else ["global"]
```

Flag any version that checks only `event_info.get("info")` (event name) as fallback without also consulting `event_info.get("Tag")`. Example failure: attribute with no zone tag, event has `Tag: [{"name":"zone:healthcare"}]`, event name is `GLOBAL` → should produce `['healthcare']`, not `['global']`.

### Technique links: the link compiler only, from exact ids, never co-occurrence

`EMPLOYS_TECHNIQUE` from a `ThreatActor` (who uses it), `IMPLEMENTS_TECHNIQUE` from a `Malware` or a `Tool` (what the code can do) and `USES_TECHNIQUE` from an `Indicator` (its OTX report lists the technique) are written by the link compiler alone (`src/link_kinds.py`; see [`docs/KNOWLEDGE_GRAPH.md`](../docs/KNOWLEDGE_GRAPH.md#technique-edges-attribution-vs-capability-vs-report)). Its ATT&CK generator matches `Technique.mitre_id` with the node's `uses_techniques`, an id ATT&CK revoked read as its successor; an indicator's links come from the OTX report links alone, never from its `attack_ids`.

Flag:

- any other code that creates, merges or changes one of these links, `build_relationships.py` and the sync included;
- a match by `misp_event_id`: ATT&CK's actors and techniques come from separate MISP events, so co-occurrence never matches;
- a match by `CONTAINS`, by name or by any other fuzzy rule;
- a generic `USES` type to a Technique. The sync's parser states a link as a fact of a kind in `link_tlp.COMPILED_KINDS`; it logs any other kind as `[REL-UNKNOWN-TYPE]` (ERROR), and nothing writes such a link.

### `uses_techniques` must be populated in the MITRE collector

In `src/collectors/mitre_collector.py`, the actor item dict must include `uses_techniques` populated from the STIX relationship objects:

```python
# CORRECT: build lookup from self.relationships before constructing actor list
_actor_uses = {}
for rel in self.relationships:
    if rel["type"] == "uses" and rel["source_type"] == "actor":
        _actor_uses.setdefault(rel["source_name"], []).append(rel["target_mitre_id"])

# Then on each actor:
actors.append({
    ...
    "uses_techniques": _actor_uses.get(actor_name, []),
})
```

Flag any MITRE collector that sets `self.relationships` (the parsed STIX relationships list) but does not propagate it into **both** actor **and** malware item dicts (`uses_techniques` from `_actor_uses` / `_malware_uses`). `self.relationships` as a standalone instance variable with no consumers is dead code.

### `uses_techniques` of a malware must reach the node

The MITRE collector must populate **`uses_techniques`** on each malware dict from `_malware_uses`. `misp_writer.create_malware_attribute` must embed **`MITRE_USES_TECHNIQUES:`** JSON in the attribute comment when non-empty so `run_misp_to_neo4j` can restore the property on **`merge_malware`**. **`neo4j_client.merge_malware`** must pass **`uses_techniques`** in `extra_props`.

Flag any **`CAN_USE`** relationship or fuzzy name/description matching between Malware and Technique — that pattern is a hallucination risk.

### Zone lists come from `VALID_ZONES`

Event names carry no zone (`EdgeGuard-{source}-{date}`, `-part<N>` from the second part): `_extract_zone_from_event_name()` in `run_misp_to_neo4j.py` always returns None, and zones come from `zone:` tags (`extract_zones_from_tags`, checked against `config.VALID_ZONES`).

Flag any new hard-coded zone list instead of an import of `VALID_ZONES`.

### Zone values must be validated before storing in Neo4j or MISP

All zone values resolved from any source (MISP tags, event names, text detection) must be checked against `VALID_ZONES = frozenset({"global", "healthcare", "energy", "finance"})` before any `MERGE` or MISP push. Unrecognised zone values create orphaned Sector nodes and corrupt zone-filtered queries. `extract_zones_from_tags()` enforces this check — flag any new code path that bypasses it.

---

## 5. FALSE POSITIVES & HALLUCINATIONS — Blocking

These rules guard against the most dangerous class of bugs in threat intelligence systems: logic that *looks* correct but silently produces fabricated or spurious intelligence. False positives mislead analysts into investigating non-threats. Hallucinated relationships corrupt the graph and erode analyst trust permanently.

### Substring / `CONTAINS` matching must never be used to infer relationships

Text-based matching (e.g., `WHERE indicator.value CONTAINS malware.name`) always produces hallucinated relationships. An IP address like `1.2.3.4` will never correctly "contain" the string `Emotet`, and a CVE description containing the word "bank" does not mean that CVE targets the finance sector.

Flag any relationship-building query in `build_relationships.py` or `run_misp_to_neo4j.py` that uses `CONTAINS`, `STARTS WITH`, or Python `in` string checks to link two threat intelligence entities. The only acceptable linking methods are:
- **Explicit source data**: `uses_techniques` on **ThreatActor** and **Malware** (MITRE STIX), `cve_id` tag, `misp_event_id` shared between nodes within the same tightly-scoped event
- **Shared unique identifiers**: CVE ID, MITRE technique ID, hash value, exact domain/IP match

### Co-occurrence relationships require event size guard

Creating relationships between all indicators co-occurring in a MISP event is valid for small, targeted reports — but a bulk feed event with 500+ attributes would generate O(n²) spurious edges, all labelled as intelligence.

Any co-occurrence relationship builder (e.g., a generator in `link_kinds.py`, `build_relationships.py` co-occurrence queries) must check the event size before creating edges. Flag any code that creates co-occurrence relationships without a size cap or without reading event attribute count first:

```python
# CORRECT: only link entities from small, focused events
if len(event_attributes) <= MAX_COOCCURRENCE_EVENT_SIZE:  # e.g., 50
    # create INDICATES, EXPLOITS, etc.
```

Flag any co-occurrence loop that processes events of unlimited size — this is the single largest source of hallucinated graph edges.

### Confidence score must reflect actual evidence quality

Assigning a static `confidence_score = 0.8` to every node regardless of source quality inflates confidence uniformly and makes the score meaningless for triage. Each collector must set confidence based on concrete criteria:

| Evidence type | Acceptable score range |
|---------------|----------------------|
| MITRE ATT&CK explicit STIX relationship | 0.90 – 0.95 |
| Confirmed vulnerability with CVSS ≥ 9.0 | 0.85 – 0.95 |
| Multi-source corroboration (≥ 2 sources) | 0.70 – 0.85 |
| Single commercial feed (OTX, VT) | 0.50 – 0.70 |
| Co-occurrence inference | 0.30 – 0.50 |
| Text keyword detection only | 0.10 – 0.30 |

Links to a `Sector` take their confidence from `sector_evidence.LABEL_CONFIDENCE` (`zone_classification` 0.5, `otx_industries` 0.6, `advisory_sector` 0.9), not from this table.

Flag any node or relationship that hardcodes a confidence score above `0.70` for data that has not been explicitly corroborated by source material. Flag any relationship with `confidence_score > 0.80` and `match_type = 'misp_cooccurrence'` — co-occurrence is inherently weak signal.

### Generic entity names must never become graph nodes

Node keys like `"unknown"`, `"malware"`, `"trojan"`, `"backdoor"`, `"virus"`, `"actor"`, `"ransomware"`, or any single-character / empty string will match against thousands of unrelated records, causing massive false-positive enrichment cascades.

Flag any `MERGE` or `merge_node_with_source()` call where the primary key property could be one of these generic terms. Check the name with `node_identity.is_placeholder_name()` (`_REJECTED_PLACEHOLDER_NAMES`, which holds every term above) before writing, as `merge_malware` and `merge_actor` do (aliases are filtered the same way). Flag a new merge path for a name-keyed label that does not call it, and a second blocklist.

`ThreatActor` names also pass `actor_name_hygiene.clean_actor_names` (composites split; descriptions, country and state names, nationality adjectives and state agencies dropped) in the OTX collector, the MISP→Neo4j sync and the reference builder. In the OTX collector the actor items, the `family::adversary::pulse` pairs and the several-actor decision use one list per pulse (`pulse_all_actor_names`), from which a name the canonical reference lists as no actor (`not_actors`, `CanonicalReference.is_not_actor`) and an adversary the same pulse lists as a malware family, unless the canonical reference resolves it, are removed. The sync skips a threat-actor attribute of a listed name, and `canonical_threat_actors.actor_identities` counts it as no actor. Flag an actor path that skips the hygiene, a second country or agency list, a second not-actor list (the list lives in the reference's overrides file), and an OTX actor path that recomputes the names instead of using that list.

### Zone keyword false positives — single generic words must not trigger sector tagging

Using single common words as zone keywords (e.g., `"bank"`, `"power"`, `"care"`, `"medical"`) will match in unrelated contexts ("power off", "take care", "bank of results"). Zone keywords must be:
- Multi-word phrases preferred (e.g., `"power grid"`, `"banking trojan"`, `"medical device"`)
- Whole-word matched only (`re.search(r'\b' + re.escape(kw) + r'\b', text)`)
- Require minimum score threshold (≥ 2.0) when using weighted scoring

Flag any new zone keyword added to `SECTOR_KEYWORDS` in `config.py` that is a single common word (≤ 6 characters, no space) without a corresponding negative-keyword guard. Especially flag additions to the finance sector — words like `"card"`, `"pay"`, `"fund"` appear in non-financial threat intel constantly.

### Relationship direction must follow the semantic model

Incorrect edge direction silently produces wrong graph traversals. The canonical directions are:

```
(Indicator)   -[:INDICATES]->          (Malware)            # same OTX pulse (otx_pulse) or malware_family label (credited to the feeds whose records carry it)
(Indicator)   -[:INDICATES]->          (CVE)                # named in the same OTX pulse (otx_pulse, sync); never EXPLOITS, never a new type
(Indicator)   -[:EXPLOITS]->           (Vulnerability|CVE)  # the indicator's own CVE tag (cve_tag) only
(Malware)     -[:ATTRIBUTED_TO]->      (ThreatActor)        # malware attributed to actor
(ThreatActor) -[:USES_MALWARE]->       (Malware)            # MITRE uses / curated claim; campaign evidence with ATTRIBUTED_TO
(ThreatActor) -[:USES_TOOL]->          (Tool)
(ThreatActor) -[:EMPLOYS_TECHNIQUE]->  (Technique)          # attribution: actor performs TTP (MITRE STIX uses)
(Campaign)    -[:EMPLOYS_TECHNIQUE]->  (Technique)          # campaign-level attribution (future)
(Malware)     -[:IMPLEMENTS_TECHNIQUE]->(Technique)         # capability: malware implements TTP
(Tool)        -[:IMPLEMENTS_TECHNIQUE]->(Technique)         # capability: tool implements TTP
(Indicator)   -[:USES_TECHNIQUE]->     (Technique)          # report: the IOC's OTX report lists the TTP (link compiler)
(Technique)   -[:IN_TACTIC]->          (Tactic)             # kill-chain phase, within one ATT&CK domain (link compiler)
(Technique)   -[:SUBTECHNIQUE_OF]->    (Technique)          # sub-technique to its parent, from the dotted id (link compiler)
(ThreatActor) -[:RUNS]->               (Campaign)
(Malware|Indicator)-[:PART_OF_CAMPAIGN]-> (Campaign)     # not PART_OF, which is ResilMesh's topology relationship (IP / Subnet / OrganizationUnit)
(Indicator)   -[:TARGETS]->            (Sector)
(Vulnerability|CVE)-[:AFFECTS]->       (Sector)             # sector from the records' zones (link compiler)
```

**Sector links.** Only the link compiler writes a link to a `Sector` (`link_kinds._sector_body`), from the `z`, `sz` and `sr` of each record entry on the node's `SOURCED_FROM` edges (a `Vulnerability`: its CVE's): flag any other writer, and a change that lets the link name a feed or cite a record that did not give the sector. Flag `advisory_sector` anywhere but on `AFFECTS` from a CVE / Vulnerability whose `cisa_ics` record stated the sector (`sector_evidence.STATEMENT_LABELS`; a CISA advisory sector means "deployed in", never TARGETS), `otx_industries` anywhere but on `TARGETS` from an Indicator / ThreatActor / Malware whose `alienvault_otx` record stated the sector through its pulse's industries (a targeted industry is never a deployment statement, never AFFECTS), a stated zone of an OTX record that is not one its industries, or those of a later pulse of the run that listed the item (`report_stated_zones`), map to (`sector_evidence.stated_zones`: keyword hits stay inferred; a same-run fold of OTX items keeps each later pulse's stated zones with its pulse id, `otx_collector._fold_duplicate_pulse_item`; the industry table has one definition, `config.OTX_INDUSTRY_ZONE_ALIASES` through `config.otx_industry_zones`), a hard-coded confidence on a sector link (it comes from `sector_evidence.LABEL_CONFIDENCE`), and a statement label whose confidence is not above `zone_classification`'s. A new `SOURCED_FROM` write site of items must set `zones`, `stated_zones` and `stated_refs` (`neo4j_client._sourced_zone_items`); a report node's edge is the exception and must hold none of them ("Report nodes" below). Flag a sector link that cites every record of a stating feed instead of those recorded for its sector (`stated_refs`), and a copy of a parsed item that drops `stated_zones` or `stated_refs`.

> **Technique edges:** a Technique edge is `EMPLOYS_TECHNIQUE`, `IMPLEMENTS_TECHNIQUE` or `USES_TECHNIQUE`, never a generic `USES`. No writer has a `rel_type="USES"` route. Flag any code that **emits** `USES` for a Technique edge.

Flag **`(ThreatActor)-[:ATTRIBUTED_TO]->(Malware)`** (reversed). Flag any relationship creation that reverses the rows above. Wrong `ATTRIBUTED_TO` direction makes traversals return empty results silently.

### The link compiler is the only writer of its kinds

`src/link_compiler.py` writes every own link (`edgeguard_managed: true`) of the kinds in `link_tlp.COMPILED_KINDS` (`src/link_kinds.py`) from the records on `SOURCED_FROM`, the facts and the report links: at the end of the sync (the settle) and in `build_relationships` step 2d. Flag:

- a write (`MERGE`, `SET`, `DELETE`) of a link of a compiled kind outside the link compiler and the merges that close, delete and recompile it, and a sync row of such a kind: the sync stores the record or the fact only;
- a generator that reads a link another step or the compiler wrote, instead of the records, facts and report links;
- a `MERGE` of a compiled kind without `edgeguard_managed: true` in its pattern (it would take over a partner's link);
- a TLP order or level table of its own, instead of `link_tlp` / `report_records.TLP_LEVELS`;
- a log line that holds a title, a description, an entry or the name of a node, instead of counts, kinds and error types;
- a per-run input whose failed read gives an empty value, so that links which rest on it read as lost (the kind must fail: `read_params` raises).

### Circular enrichment — a node must not be used to enrich itself

If the same source (`source_id`) has already been recorded in `n.source`, writing back properties derived only from that source does not constitute corroboration and should not increase `confidence_score`.

Flag any enrichment path where:
1. The enrichment query matches a node by its existing properties
2. The only new data comes from the same `source_id` already in `n.source`
3. The confidence score is raised as a result

This is a form of hallucination: the system convincing itself a piece of data is more reliable because it "confirmed" itself.

### Stale data re-import must not reset or boost `confidence_score`

Re-importing the same record from the same source (common during baseline collection) must neither lower a node's confidence nor undo an Indicator's aging: on labels other than Indicator a write keeps the higher `confidence_score` (max-wins); on an Indicator the higher value is kept in `source_confidence` and `confidence_score` is recomputed by the aging rule, so a re-import of an old report does not restore an aged confidence (only a newer report moves the basis; §14 "Confidence: max-wins per label"). Flag a sync path that overwrites `source_confidence`, or a non-Indicator `confidence_score`, without comparing it with the stored value.

---

## 6. NEO4J DATA INTEGRITY — Blocking

### `CREATE` used instead of `MERGE` for nodes
All node creation in `src/neo4j_client.py` and `src/run_misp_to_neo4j.py` must use `MERGE`, not `CREATE`.
`CREATE` will produce duplicate nodes every time the sync runs. Flag every `CREATE (:Label {…})` that is not inside a `MERGE … ON CREATE SET …` pattern.

### `first_seen` / `imported_at` overwritten on update
Properties that record when a record was first seen must use `ON CREATE SET`, not `SET`.
`SET v.imported_at = timestamp()` overwrites the original value every sync. Flag it.

### `last_updated` not set on every sync
Every `MERGE` that modifies an existing node must include `SET node.last_updated = datetime()` (§19).
Flag MERGE blocks that update properties but do not refresh `last_updated`.

### Source provenance array overwritten
The node property `source` (a list) must be appended to, not replaced:
```cypher
SET n.source = apoc.coll.toSet(coalesce(n.source, []) + $source_array)
```
Flag any `SET n.source = [value]` that discards the accumulated source history. Exception: a report node (`ThreatReport`, `VulnerabilityAdvisory`) holds the one source of its record, set by every write ("Report nodes" below).

### Sector label never applied
After the sync, `Neo4jClient.apply_sector_labels()` (called once by `run_misp_to_neo4j`) adds the sector labels (`:Finance`, `:Healthcare`, `:Energy`) from each node's `zone` list, one statement per label of `SECTOR_LABELLED_NODE_LABELS` (`src/sector_labels.py`):
```cypher
MATCH (n:Indicator)
WHERE n.zone IS NOT NULL AND size(n.zone) > 0
WITH n, [z IN n.zone WHERE z <> 'global' | apoc.text.capitalize(z)] AS sectorLabels
WHERE size(sectorLabels) > 0
CALL apoc.create.addLabels(n, sectorLabels) YIELD node
RETURN count(DISTINCT node) AS labeled
```
The yielded variable must differ from the bound one. Campaigns are built after the sync, so Step 6 of `build_campaign_nodes` (`CAMPAIGN_SECTOR_LABELS_CYPHER`) sets their labels: it adds those of their zones and, on an `edgeguard_managed` campaign only, removes the sector labels its zones no longer give. A `ThreatReport` gets and loses its sector labels in its own write (`Neo4jClient.merge_reports_batch`, one `FOREACH` set/remove pair per label of `SECTOR_LABELS`, on `edgeguard_managed` nodes only), and is listed in `SECTOR_LABELLED_NODE_LABELS`. Flag removal of either call or of those pairs, a new zoned node label missing from `SECTOR_LABELLED_NODE_LABELS` (which the acceptance check `sector_labels_follow_zones` also reads), a removal of sector labels from a campaign or report node that is not `edgeguard_managed`, and a `zone` or sector label on a `VulnerabilityAdvisory` (its sectors are deployment sectors, `deployment_zones`). Without the labels, sector-filtered Cypher queries return empty results.

### Report nodes (`ThreatReport`, `VulnerabilityAdvisory`)
The sync writes one node per report record in MISP, only through `Neo4jClient.merge_reports_batch` with rows from `report_nodes.node_row`, after all events (and restricts in place, through `Neo4jClient.restrict_report_nodes`, a node whose row no longer binds when MISP now gives it a stricter TLP). Flag:
- a write of a report node through another path (`merge_node_with_source` copies every key into `SOURCED_FROM.raw_data`), a row key set other than `report_nodes.ROW_KEYS[label]`, a property outside `report_nodes.ALLOWED[label]`, or a change that drops the closed schema (`SET n = keep` on `edgeguard_managed` nodes, `keep` = the markers and `LINK_PHASE_NODE_PROPS`, the stated name lists `LINK_PHASE_STATED_LISTS` only for a row that is not restricted, then `SET n += row.props`);
- a report node `tlp` taken from `_tlp_most_restrictive_clause` (it is the record's current gating level, `report_records.sync_gating_tlp`), and a restricted row (any level but white, clear, green; unknown included) that keeps a key outside `report_nodes.RESTRICTED_KEEP` (a title, summary, stated text or name list, or `zone`); a write that loosens the TLP of a node whose row does not bind;
- on the report `SOURCED_FROM` edge: `raw_data`, `zones`, `stated_zones`, `stated_refs`, `source_id`, `+= $props`, or `source_refs` other than `[record_ref]`;
- a `source_id` property on a report node (`source_id` is the key of `Source` nodes; the row's `source_id` serves the `Source` MATCH only);
- a deletion of report nodes outside `Neo4jClient.delete_report_nodes` (EdgeGuard's nodes only, audited, under `EDGEGUARD_REPORT_SYNC_MAX_DELETIONS`), a deletion when a listing failed, a row that cannot be read or bound counted as absent, an `absent_in_event` deletion for an event whose listing holds an unreadable item, and a `row_deleted` deletion for a soft-deleted row naming another event;
- a REST route, GraphQL resolver or reader that returns report node properties without `report_nodes.api_projection` (`query_api._node_props` and `graphql_api` apply it; `/admin/query` alone returns raw rows); a REST or GraphQL answer that carries a restricted report's name lists, link items or `ADVISES_ON_CVE` pair facts (they give totals only: the statements of `src/report_queries.py` read lists under `r.tlp IN $open`), or a link filter (`cve`, `actor`, `malware`) or stated-value filter (`zone`, `deployment_zone`, `country`, `vendor`) without `r.tlp IN $open`; a count keyed by a link target that includes restricted reports (the advisories of a CVE, the reports of an actor: a count per target tells what a restricted report links to); a reader of report links that counts or lists a target once per edge instead of once (`COUNT { ... RETURN DISTINCT t }`, `report_queries.PER_TARGET`), or reads an edge fact (the pair facts, `cited_ids`, `match_type`) from an edge without `(e.edgeguard_managed = true OR e.edgeguard_enriched = true)` (another writer's edge is never the report's statement); a filter value of the report routes (`report_queries.report_filter`, shared by REST and GraphQL) interpolated into Cypher instead of bound;
- full-text search text that reaches Cypher other than through `text_search.lucene_query` (each term one quoted phrase, the backslash and then the double quote escaped inside, the phrases joined with `AND`; at most 200 characters and 16 terms), a term sent unquoted (escaped or split in Python: the index analyzer splits a CVE id or `a/b` into tokens that Lucene ORs, and its word rules keep `foo.bar` as one token), an interpolated index name (it is bound as `$index`), a report hit without `node.tlp IN $open`, or a log line that holds the search text (its length and term count only); an API entry point that does not install `access_log` (uvicorn's access line would carry a search text or filter value in the query string);
- a report log line that holds content, a title, a description, a block field of a rejected or invalid row, a MISP answer body or `str()` of a Neo4j or JSON error: report lines carry event id, row uuid, `record_ref` (only once a row is bound), lengths, `content_sha16`, counts, reason codes and exception type names;
- a report-phase failure (rule tables, listing, organisation read, state read, node row, node write, restrict, reconcile, the phase itself) that does not count in `report_errors`, or that is added to `total_errors` / `events_failed` instead;
- a full-text index definition outside `src/text_search.py`, or a changed definition under an existing index name (`IF NOT EXISTS` keeps the old one);
- a `zone`, `stated_zones`, `inferred_zones` or sector label (`:Energy`, `:Finance`, `:Healthcare`) written on a `VulnerabilityAdvisory` by any path (its node write, `apply_sector_labels`, an enrichment job, a merge), or an advisory's deployment sectors turned into a targeting claim (`TARGETS`, a `zone` on the advisory): a deployment sector says where a product is used, not who is targeted (`deployment_zones` and `STATES_DEPLOYMENT_SECTOR` only; acceptance check 17l).

### Report links (`REPORTS_INDICATOR`, `REPORTS_CVE`, `REPORTS_MALWARE`, `REPORTS_ACTOR`, `REPORTS_TECHNIQUE`, `STATES_TARGETED_SECTOR`, `ADVISES_ON_CVE`, `STATES_DEPLOYMENT_SECTOR`)
The sync links a `ThreatReport` to the members its record states, and a `VulnerabilityAdvisory` to the CVEs and deployment sectors its record names, only through `Neo4jClient.write_report_links` (plans from `report_links.plan_links`, an advisory's from `plan_advisory_links`; the templates `report_links._REPORT_LINK_CYPHER`) and, for a capped `ThreatReport`, the capped join (`CAPPED_JOIN_REBUILD_CYPHER`, `CAPPED_JOIN_UPDATE_CYPHER`), after all events. Flag:
- a writer that creates, deletes or re-points an edge incident to a report label (`ThreatReport`, `VulnerabilityAdvisory`) and does not stamp the report's `links_updated_at` (STIX `modified` reads it): the link writer's state statement, the capped join outside a rebuild when it creates an edge, and the actor alias and Malware twin merges (`enrichment_jobs._REPORT_LINKS_OF_DUPLICATES_STAMP`, before `apoc.refactor.mergeNodes`) each stamp it;
- an actor alias or Malware twin merge that moves a report's `REPORTS_ACTOR` / `REPORTS_MALWARE` links without first setting their `cited_names` to the record's plan after the merge (`report_links.merged_cited_names`, computed in Python from the batch's citation read in the merge's own transaction, set by `enrichment_jobs._report_links_of_duplicates_cite` before `apoc.refactor.mergeNodes`; the links that collapse then keep one sorted list): flag its removal, the list computed in Cypher (Java's `trim`, `toLower` and sort order are not Python's), names written to a link of a restricted report, or of a group with a restricted link (`_strongest_on_parallel_edges` gives the links of a group its most restrictive level), a decision for a family name that is not the family rule's (`family_variants` with the merge's folded names, `folded_family_names`), a merge that changes a partner's edge or combines it with another one (`_partner_links_aside` takes it out before the merge, `_partner_links_back` writes it again), and a 17p / `scripts/verify_report_links.py` comparison that no longer compares `cited_names` (`report_link_audit.compare_plan`, counts only);
- a STIX path that exports a report link as a relationship object (`stix_exporter._SRO_BY_EDGE` holds none of the eight types; a report's links are its `object_refs`), builds a `report` SDO outside `stix_exporter._report_sdo` (text and extension values from `report_nodes.api_projection` only; the marking from the report's level, a missing one AMBER, never `_marking_ref_for`), reads `object_refs` other than from the graph with the fixed caps of `_REPORT_LINKS` (never bounded by `limit` or `depth`), orders Query B other than Query A (`_report_link_order`), reads an edge fact (`cited_ids`, `match_type`, the `ADVISES_ON_CVE` pair facts) in Query A or Query B without `stix_exporter._REPORT_EDGE_OWNED` (another writer's edge still names its target but is never the report's statement), or includes an SDO whose id is not among the report's `object_refs`;
- a report link template or join that creates a node (links are MATCH-only), matches, changes or deletes an edge without `edgeguard_managed = true` (a partner's edge), sets `source`, `source_id`, `source_ids` or `report_ids`, or accumulates `sources` / `source_refs` instead of SETting them from the one record;
- a report link statement that is not in `report_links.REPORT_LINK_STATEMENTS` (the writer pin of `tests/test_report_nodes_write.py` judges what each sets on a report node), a `tx.run` / `session.run` without a timeout or whose result is not consumed;
- a restricted report's link that keeps `cited_names`, `cited_industries`, `cited_sectors` or the `ADVISES_ON_CVE` text (`summary`, `summary_truncated`, `remediation_categories`, `affected_product_names`, `affected_products_truncated`: `report_links.RESTRICTED_EDGE_TEXT`), or a `tlp` other than its node's (the node write `merge_reports_batch`, for a restricted row or a changed TLP, and `restrict_report_nodes` re-stamp them with the node in one statement, `neo4j_client._report_link_restamp_clause`); a restricted record's `link_version` that digests its stated members (it digests the record digest instead: every other input is on the node, so a version of stated names confirms a guessed name);
- an advisory link that states its record in another form than `report_links.advisory_pair` gives: one `ADVISES_ON_CVE` per CVE of `cve_ids` (never one per entry), a text over its cap (summary 500, product names 10 x 300), a product list cut without `affected_products_truncated` and an exact `affected_product_count`, a remediation category that is dropped or stored without being counted (`ics_remediation_categories_unknown` / `_dropped`), a CVE entry outside `cve_ids` left out without being counted (`ics_entries_outside_cve_ids`), or a `STATES_DEPLOYMENT_SECTOR` to `global` or to a zone the advisory's canonical sectors do not give;
- a link batch (`neo4j_client._report_link_batches`) that holds reports of two labels: a failed batch's `[REPORT-LINK-FAILED]` line and `edgeguard_neo4j_batch_permanent_failure_total` take the label and source of its first report;
- a node counter of the link writer that counts a member without its link (17i compares the links with the counters: `revoked_ids_translated` counts the translations of linked techniques only, `report_links.linked_counters`); a capped join that counts rows instead of distinct links, or skips its own beyond-list links of the write's token (a transaction run again with the same token must count them again); the capped join outside a rebuild for a report with unresolved listed members (it cannot tell a late listed member from one beyond the list);
- a re-link read (`_reread_report_records`) that logs `[REPORT-SYNC-FAILED]` (it is no report error: WARNING `[REPORT-RELINK]`, the fetchers' `relink=True`) or keeps sending requests after `REPORT_RELINK_MAX_TRANSIENT_FAILURES` MISP-wide failures in a row;
- `cited_names`, `cited_industries` or `cited_ids` missing from `_ACTOR_ALIAS_MERGE_PROPERTY_STRATEGY` (`combine`) and `_ACTOR_ALIAS_MERGE_EDGE_LIST_PROPS`, or `link_version` / `links_write_id` made lists there;
- a selection of the link types to rebuild outside `report_links.link_rebuild` / `relink_due`, and a re-link pass that is not bounded by `EDGEGUARD_REPORT_RELINK_MAX` or counts records beyond it nowhere (`report_relink_deferred`);
- a report link writer that rebuilds a record's links of a type without token retraction: every link it writes must get the write's token (`links_write_id = $write_id`) and the same transaction must then run the type's token delete (`report_links.report_link_delete_query`: the record's EdgeGuard links of the type this write did not stamp), so a member the revised record no longer states loses its link. This holds for every report link type, the advisory types included (a revised advisory that drops a CVE or a sector must lose that `ADVISES_ON_CVE` / `STATES_DEPLOYMENT_SECTOR` link). A writer that only MERGEs, deletes by another rule (a timestamp, a match_type), or commits the template and the delete in separate transactions leaves stale links or loses the old ones on a failure; only the capped join outside a rebuild (`CAPPED_JOIN_UPDATE_CYPHER`) creates without deleting, and it stamps the report's last token;
- a report check statement (`src/report_graph_checks.py`, `src/report_link_audit.py`) or a line of `scripts/verify_report_links.py` that returns or prints a report's text (title, summary, stated names, `cited_names` / `cited_industries` / `cited_sectors`, an advisory's deployment sector values, product names or link summary, a member's value): checks project ids, keys, types, lengths and counts only (the sentinel tests in `tests/test_report_graph_checks_neo4j.py`, `tests/test_report_link_checks_neo4j.py` and `tests/test_advisory_checks_neo4j.py`); and a MISP read in those scripts that uses anything but `src/misp_report_reader.py` (standard library, the per-event named report index, never the instance-wide index or `?event_id=`, exit 2 on any answer other than HTTP 200 with JSON).

### UNIQUE constraint missing for new node type
If a new EdgeGuard-owned node label is added, flag a missing `CREATE CONSTRAINT` in `Neo4jClient.create_constraints`. Missing constraints allow race-condition duplicates. Never add a UNIQUE constraint on a partner-owned label (`SHARED_LABELS_WITHOUT_UNIQUE_CONSTRAINT`: Device, NetworkService, SoftwareVersion, Application, Role, User, Vulnerability): such a constraint makes the partner's scanner writes fail, and `create_constraints` drops any such constraint an older build declared.
`Vulnerability` is ResilMesh's scanner finding, one per host or software version, so several findings share one `cve_id`; ResilMesh sets and declares the key of its findings, and EdgeGuard keeps a plain index on `cve_id` (`vulnerability_cve`). Flag any UNIQUE, NODE KEY or composite key on `Vulnerability` in EdgeGuard code, a removal of `vulnerability_cve`, and a drop of `vulnerability_key` that is not shape-checked: an old constraint whose name another system may reuse is dropped only when `SHOW CONSTRAINTS` shows it in a shape EdgeGuard declared under that name (`src/constraint_shapes.py`, `OBSOLETE_CONSTRAINT_SHAPES`, one read before any CREATE; a failed read drops nothing and counts an error). Flag any EdgeGuard write that creates, merges or labels a `Vulnerability` node (a node pattern anywhere in a `MERGE`/`CREATE` clause, a relationship pattern's end included, `SET n:Vulnerability`, `apoc.create.addLabels`, `merge_node_with_source("Vulnerability", ...)`, an APOC node write), any MATCH of one finding by `cve_id` to attach a finding-level fact (`IN`, `ON`, a property), and a writer keyed on `cve_id` as a finding's identity: EdgeGuard writes no finding, and the link compiler (`link_kinds.K23`, `link_kinds.K24`) links every finding to its CVE, one pair each, and sets nothing on the finding (`tests/test_vulnerability_findings.py`). Flag a name-only `DROP CONSTRAINT` of a name `create_constraints` still declares (it drops and rebuilds the live key at every schema setup, with no uniqueness in between): to change a key, add the old shape to `OBSOLETE_CONSTRAINT_SHAPES`. Flag a `DatabaseError` on `CREATE CONSTRAINT` counted as a success. Flag a check of the label's index by its name alone: `CREATE INDEX ... IF NOT EXISTS` creates nothing when ResilMesh's index or constraint is on `cve_id` alone, so `vulnerability_schema` accepts any ONLINE RANGE index on exactly `(cve_id)`. Flag a check that accepts a composite index starting with `cve_id`: Neo4j plans a lookup by `cve_id` alone on it as a label scan. Flag a schema setup that logs EdgeGuard's live key of an old name at INFO as a foreign shape (`constraint_shapes.LIVE_CONSTRAINT_SHAPES`), and a startup path that runs `create_indexes` before `create_constraints`: while the old key's own index covers `Vulnerability(cve_id)`, `IF NOT EXISTS` creates no index, and on an empty database the plain indexes take the schemas of nine keys.

### Direct string formatting in Cypher
Never build Cypher queries using `%` formatting, `.format()`, or f-strings with external data.
All variable data must go through parameterized queries (`session.run(query, {"param": value})`).

### Relationship `CREATE` instead of `MERGE`
Relationships between nodes must also use `MERGE` to avoid duplicate edges on repeated syncs.
Flag `CREATE (a)-[:REL]->(b)` patterns that are not inside a `MERGE` block.

### Empty or null identifier written as node key
Never write `None`, `""`, `"unknown"`, or `"N/A"` as the primary identifier of a node (e.g., `Indicator.value`, `CVE.cve_id`, `ThreatActor.name`).
Flag any path where the key property could be empty before the `MERGE` is executed.

### `MATCH (n)` full-graph scan
`MATCH (n)` without a label scans every node in the database. In a large graph this is catastrophically slow.
Flag any Cypher query that uses `MATCH (n)` without a label constraint.

### `active`: set by the aging rule on Indicators, on create only elsewhere
A node that does not age gets `active = true` on its create path only (`neo4j_client._create_active`, in `merge_node_with_source`); a node write never changes `active` of a matched node, so a node another system created keeps its own lifecycle. An Indicator's `active`, `retired_at` and `retired_by` come only from `indicator_aging.aging_map` (`aging_set_clause`): a newer report reactivates a decay retirement in the same write; a manual decommission is kept. A Campaign's `active` follows its active indicators (`enrichment_jobs.build_campaign_nodes`: Step 1 sets it true, Step 4 false). Flag any other `active` write on the match path of a non-aging label, and an Indicator write that sets `active` / `retired_at` / `retired_by` other than through `aging_set_clause`.

### Merge functions must promote queryable properties to `extra_props`
Every merge function (`merge_cve`, `merge_malware`, `merge_actor`, `merge_technique`, `merge_tactic`, `merge_tool`) must promote analyst-relevant fields to `extra_props` (or `fill_props`, for a field the current record only fills where the node has none) so they become queryable Neo4j node properties. Fields NOT in `key_props`, `extra_props` or `fill_props` go to `raw_data` on the SOURCED_FROM edge (a JSON blob invisible to Cypher queries).

Required promotions by node type:
- **CVE**: `known_ransomware_use`; `published`, `last_modified`, `cwe`, `ref_tags`, `cpe_type`, `result_impacts`, `reference_urls` (set by NVD's record, filled by any other); `affected_products` (NVD's CPE strings only: set by NVD's record, never set or filled by any other record; the guard is in `_cve_node_props`' list loop, which `merge_cve` and the batched `_prepare_cve_write` both read). Flag any write of `CVE.affected_products` from a record that is not NVD's (a CISA ICS, KEV, OTX, MISP or partner record, a fill path, a new merge function, a batch statement that sets it from another row): a CISA ICS advisory's product names belong on its `ADVISES_ON_CVE` link (`affected_product_names`), and acceptance check 17t fails on an entry without the `cpe:` prefix; 17t and the RUNBOOK clean-up judge every CVE EdgeGuard created or enriched (`edgeguard_managed` or `edgeguard_enriched`), so flag a narrowing to `edgeguard_managed` alone (a partner's CVE an EdgeGuard item wrote onto took CISA ICS product names before); `status`; the four KEV-owned `cisa_*` fields (set by CISA KEV's record, filled by any other). `cvss_score`, `severity`, `cvss_version` and `attack_vector` are NOT promoted from the record: `merge_cve` sets them from the CVSS sub-nodes (`_set_cve_score_from_cvss`). Flag any code that writes a CVE score from the record, from a `cvss:` tag, from a 0.0 placeholder or from another field (CISA KEV ransomware use, a collector default), because such a value gives an unscored CVE a score and severity it does not have (on the hosted 730-day baseline, a 0.0 placeholder showed 14,451 unscored CVEs as 3.0 / LOW). Likewise flag any code that writes a CVE's `attack_vector` from the record or invents one (`NETWORK`, `UNKNOWN`, a vector-string letter): it is NVD's word for the attack vector of the CVSS that gives the score, null without CVSS (`cvss_selection`); with mixed values, `attack_vector = 'NETWORK'` matched 3,305 of about 100,000 network-exploitable CVEs on the hosted graph of 2026-10-15.
- **Technique / Tactic**: `name`
- **Tool**: `name`, `aliases`
- **Malware**: `malware_types`, `aliases`, `uses_techniques`
- **ThreatActor**: `aliases`, `uses_techniques`, `sophistication`, `primary_motivation`, `resource_level`

`description` and `description_source` are never in `extra_props` or `fill_props` of a CVE, Malware, ThreatActor, Tool, Technique or Tactic merge (`merge_node_with_source` raises `ValueError`): the merge passes `description=CVE_DESCRIPTIONS.record(...)` / `ENTITY_DESCRIPTIONS.record(...)`, so the fixed source ranking of `src/description_ranking.py` decides (CVE: NVD > CISA KEV > CISA ICS > any other source; the other labels: MITRE ATT&CK > a curated source > any other source). A record replaces the text only when its source ranks at least as high as the stored text's, and `description_source` names that source. Flag a description written outside `DescriptionRanking.set_cypher` / `best_of_cypher` (alias and twin merges), and a new label with a description but no ranking.

Flag any new merge function that leaves `name` in raw_data only. Flag any change to a merge function that removes a field from `extra_props`.

### CVSS sub-nodes must filter None/empty values before SET
`_merge_cvss_node()` dynamically builds SET clauses from a dict. If the dict contains `None` or `""` values, they get SET as NULL on the Neo4j node, hiding valid data. The correct pattern is:
```python
filtered = {k: v for k, v in cvss_data.items() if v is not None and v != ""}
```
Flag any dynamic SET clause builder (CVSS or otherwise) that does NOT filter None/empty values before constructing the Cypher query. Exception: a report node row (`report_nodes.node_row`) sets every key of its label on purpose, and a None value removes a property the record no longer gives or its TLP withholds ("Report nodes").

### Numeric truthiness — never use `if score:` for floats
`if v.get("base_score"):` drops `0.0` (falsy in Python but a valid CVSS score). The correct pattern is:
```python
if v.get("base_score") is not None:  # keeps 0.0
```
Flag any `if data.get("score")`, `if data.get("confidence")`, `if data.get("base_score")`, or similar truthiness check on a numeric property. These silently drop zero values.

---

## 7. PYTHON CODE QUALITY — Non-blocking

### Bare `datetime.now()` without timezone — Blocking
All `datetime.now()` calls MUST use `datetime.now(timezone.utc)`. Bare `datetime.now()` without timezone is a blocking issue (Python 3.12 compatibility). `datetime.utcnow()` is also deprecated in Python 3.12 — use `datetime.now(timezone.utc)` instead. Flag any occurrence of `datetime.now()` or `datetime.utcnow()` that does not pass an explicit timezone.

### Silent exception swallowing
`except Exception: pass` hides real bugs. Flag any catch block that does nothing — at minimum `logger.debug(e, exc_info=True)`.

### Mutable default arguments
`def func(items=[])` is a classic Python bug — the list is shared across all calls.
Flag any function with a mutable default argument (list, dict, set).

### Unused imports
Flag imports that are not used anywhere in the file.

### Resource leak — unclosed connections
Neo4j driver sessions, MISP connections, and file handles opened with `open()` outside a `with` block
must be explicitly closed. Flag any resource opened without a context manager or explicit `.close()` in a `finally` block.

### Hardcoded magic numbers
Numeric literals used as limits, timeouts, or thresholds inline in logic (e.g., `if score > 0.7`) should be named constants.
Flag magic numbers that appear more than once or have unclear purpose.

### Dead code
Flag functions, classes, or imports that are defined but never called or used anywhere in the codebase.

### Missing type hints on new public functions
New public functions (not starting with `_`) should have parameter and return type hints.

---

## 8. AIRFLOW DAGS — Non-blocking

### `run_collector_with_metrics` must respect `EDGEGUARD_COLLECT_SOURCES`

At task start, if **`is_collector_enabled_by_allowlist(collector_name)`** is false, return **`make_skipped_optional_source`** with **`skip_reason_class=collector_disabled_by_config`** (do not run the collector). The DAG must import **`collector_allowlist`** from **`src/collector_allowlist.py`**, not from **`collectors`** package init.

### Neo4j sync DAG short-circuit vs real work

**`edgeguard_neo4j_sync`**: when **`check_sync_needed`** (ShortCircuitOperator) returns false, downstream **`run_neo4j_sync`**, **`build_relationships`**, and enrichment are **skipped** — a green run may mean no sync. Each writing task also skips on its own while a baseline holds the baseline lock (§18 "Baseline lock"). Document/operator expectations must stay aligned with **`docs/AIRFLOW_DAGS.md`**.

### Neo4j sync schedule and guard

`edgeguard_neo4j_sync` runs on `NEO4J_SYNC_SCHEDULE` (the cron `0 3 * * *`, from `NEO4J_SYNC_HOUR_UTC`), one hour after `edgeguard_daily` on `DAILY_COLLECTION_SCHEDULE` (`DAILY_COLLECTION_HOUR_UTC`, 02:00 UTC). `check_sync_needed` skips a run only when the last sync started at or after the latest daily collection due time (`sync_needed_since`, `last_daily_collection_due`), read from the wall clock through `_utcnow()`, never from the run's logical date; `run_neo4j_sync` stamps its start from the same `_utcnow()`. A `last_sync` later than now is an unreadable state file for both readers (`_parse_last_sync`): the guard syncs with a warning and the window falls back to the fixed `EDGEGUARD_SYNC_INTERVAL_DAYS` window. Flag a time guard measured from the last sync start (it skips the run after a forced sync), a window that can start after the run's own start, a second clock read in the guard or the window, a setting on the `airflow` service for the schedule (a changed value recreates the container and kills a running baseline), and a change of the schedule, the guard or a sync task's limits without `prometheus/alerts.yml` (`EdgeGuardNeo4jSyncStale`, the `misp_to_neo4j` entry of `edgeguard:collector_max_stale_seconds`, `EdgeGuardNeo4jSyncRunFailed`) and the derivations in `tests/test_monitoring_signals.py`.

### Dynamic start_date
`start_date = pendulum.now()` or any expression that changes on re-parse breaks Airflow scheduling.
`start_date` must be a fixed literal date like `pendulum.datetime(2025, 1, 1, tz="UTC")`.

### Missing execution_timeout on tasks
Tasks without `execution_timeout` hold worker slots indefinitely on network hangs.
Flag any `PythonOperator` or `BashOperator` without an `execution_timeout`.

### Lambda as python_callable
Lambdas cannot be pickled by Airflow's DAG serializer — use named functions or direct callables instead.

### Missing catchup=False
DAGs without `catchup=False` will backfill all missed runs since `start_date` on first deploy.

### Metrics server started at module level
`start_http_server()` or any `start_metrics_server()` call at DAG module level is forbidden.
Airflow re-parses DAG files every 30 seconds — module-level server starts will fail or bind duplicate ports.
The metrics server must only be started inside a task function.

### Credentials hardcoded in DAG
Passwords or API keys in DAG files are stored in Airflow's unencrypted DAG serialization.
Credentials must come from environment variables or Airflow Connections, not imported `config.py` values.

---

## 9. INFRASTRUCTURE — Non-blocking

### Docker service missing resource limits
Services in docker-compose files without `deploy.resources.limits.memory` can OOM the host.
Flag any new service without memory limits. Current limits: Prometheus 1 GB, Grafana 512 MB, Alertmanager 256 MB.

### Docker service missing healthcheck
New services in docker-compose files must have a `healthcheck` defined with a `start_period` so orchestrators
don't mark the service unhealthy before it finishes initializing.

### Environment variable with no entry in .env.example
Any new `os.getenv("NEW_VAR")` call must have a corresponding entry in `.env.example` with a description and example value.

### Prometheus admin API enabled
`--web.enable-admin-api` in docker-compose allows metric deletion and server shutdown.
Flag if this flag is enabled in `docker-compose.monitoring.yml`.

---

## 10. TESTING — Non-blocking

### New collector with no tests
Any new `*_collector.py` must have at least one test in `tests/` covering:
1. Successful collection returns valid status dict
2. MISP push is called
3. Missing API key is handled gracefully (no crash)
4. Network error / timeout is handled (circuit breaker or retry kicks in)

### New API endpoint with no tests
Changes to `src/query_api.py` that add or modify routes must have corresponding changes in `tests/test_query_api.py`.

### Test that doesn't assert anything
A test function with no `assert` statement (or mock assertion) is not actually testing anything. Flag it.

---

## 11. DOCUMENTATION — Non-blocking

### docs/COLLECTORS.md not updated for new collector
If a new collector file is added, flag if `docs/COLLECTORS.md` does not appear to be updated in the same PR.

### docs/DATA_SOURCES_RATE_LIMITS.md not updated for new source
If a new data source or rate limit value is added, flag if `docs/DATA_SOURCES_RATE_LIMITS.md` is not updated.

### Settings reference not updated for new env variable
If a new required environment variable is added (no default in `os.getenv`), flag if `docs/CONFIGURATION.md` and `.env.example` are not updated.

### Public function missing docstring
New public functions (not prefixed with `_`) in `src/` should have a docstring explaining purpose, parameters, and return value.

### RESILMESH_INTEROPERABILITY.md not updated for new integration touch-point
If a PR changes a port binding, relationship type, node label, property name, or zone value that affects ResilMesh's view of the graph, flag if `docs/RESILMESH_INTEROPERABILITY.md` is not updated in the same PR.

### Core graph docs for MITRE / `build_relationships` / MISP sync changes
If a PR changes **`build_relationships.py`**, **`mitre_collector.py`**, **`misp_writer`** comment sentinels, **`merge_malware` / `merge_actor`**, or MISP→Neo4j fetch/normalization, flag if these are not updated when behavior changes:
- `docs/KNOWLEDGE_GRAPH.md`
- `docs/ARCHITECTURE.md` (relationship table)
- `docs/RESILMESH_INTEROPERABILITY.md` (integration contract)
- the `_Last updated_` line and a dated `## History` entry of each changed document (`CONTRIBUTING.md` § Documentation)

### `.env.example` and `docs/AIRFLOW_DAGS.md` for new operator env vars
If a PR adds environment variables operators must set (e.g. **`EDGEGUARD_COLLECT_SOURCES`**), flag missing entries in **`.env.example`** and **`docs/AIRFLOW_DAGS.md`** (or the doc that owns that feature).

---

## 12. GRAPHQL API — Blocking

### GraphQL resolver exposes exception details
In `src/graphql_api.py`, resolver functions must never return raw exception messages or stack traces to the caller.
Catch exceptions, log them server-side with `exc_info=True`, and raise a `strawberry.exceptions.GraphQLError` with a generic message.
Flag any resolver that passes `str(e)` or `repr(e)` into a GraphQL error response.

### A reader serves a node without the node gate
Every REST route, GraphQL resolver, STIX or Wazuh export and alert enrichment read serves a node, at either end of a link too, only through `link_tlp.node_served(<var>)`: EdgeGuard created or enriched it, and its `tlp` (the level of its open view, `node_view`) is open. A node only restricted records give is neither listed nor counted, and a lookup of it answers as for an unknown value.
Flag a new or changed statement in `query_api`, `graphql_api`, `stix_exporter`, `alert_processor`, `report_queries` or `text_search` that matches a node of a source label without the gate, a count without it, an answer that tells a restricted-only node from an unknown one, and an answer made of raw node properties that does not leave out `node_view.INTERNAL_PROPERTIES`. Exceptions: report nodes (`report_nodes.api_projection`), campaigns (their own `tlp`; the STIX export marks them), a partner's `Asset`, `User` and `Alert` nodes, `/admin/query`. `tests/test_node_gate_neo4j.py` asks every reader and takes each gate out once.

### A STIX relationship mixes statements of different levels
An SRO takes the most restrictive marking of its two ends and of the link's own `tlp`. Several graph edges that are one STIX relationship give one SRO of the edges `stix_exporter._stating_edges` keeps: a partner's edges alone when there is one, else the open ones, else those of the least restrictive level.
Flag an SRO built from several edges in another way than `_merge_rel_props`, a confidence, evidence type, record or time of a restricted edge on an open SRO, a partner's edge folded with one of EdgeGuard's, and an export of `restricted_refs`, `restricted_event_ids`, `claim_tlps`, `record_tlps` or `link_facts`.

### A node field is written past the open view
The node compile (`src/node_view.py`) alone computes `source`, `tags`, `tag`, `misp_event_ids`, `misp_attribute_ids`, `zone`, `tlp` and an indicator's pulse lists and `attack_ids`, from the open records. A write of a source's value (`node_view.GATED_PROPERTIES`) needs a record that is open (`node_view.values_open`).
Flag a writer that sets a computed field outside the compile (except when it creates the node, and on a node without records), a source value written without the check, a new node property that is in none of `derived_properties`, `GATED_PROPERTIES` and `LOCAL_PROPERTIES`, and a step that asks `n.source` whether a feed gives a node (`link_records.cypher_fed_by` reads the edge, at every level).

### GraphQL resolver bypasses the ownership filter
Every list resolver (indicators, vulnerabilities, CVEs, etc.) must restrict to nodes EdgeGuard created or enriched (part of `link_tlp.node_served`; `_resolve_list` applies it while `NodeFilter.edgeguard_managed_only` is true, the default, and `link_tlp.node_open_to_all` always: the level, and no node marked `edgeguard_enriched = false`).
Flag any resolver that queries `MATCH (n:Label)` without this filter — it would expose ResilMesh-owned nodes EdgeGuard never wrote to EdgeGuard clients — and one that filters on `edgeguard_managed` alone (it hides partner CVEs EdgeGuard enriched).

### GraphQL Cypher query not parameterised
All Cypher in `src/graphql_api.py` must use `$param` placeholders passed to `session.run(query, **params)`.
Flag any f-string, `.format()`, or string concatenation used to build a Cypher query inside a resolver.

### GraphQL playground enabled in production
`EDGEGUARD_GRAPHQL_PLAYGROUND` must default to `false` and must only be `true` during development.
Flag any change that hardcodes `graphql_ide="graphiql"` without an env-var guard.

### GraphQL query depth not limited
Deeply nested GraphQL queries (e.g., Campaign → Indicator → Malware → ThreatActor → Technique…) can cause unbounded Neo4j traversals.
If a new type introduces a resolver that follows more than one graph hop, flag if there is no `LIMIT` clause in the Cypher.
All list-returning resolvers must have `LIMIT $limit` and `$limit` must be capped at a sane maximum (e.g., 1000).

### New GraphQL type has no test
Any new Strawberry type added to `src/graphql_schema.py` must have at least one corresponding test in `tests/test_graphql_api.py` that:
1. Queries the type via the TestClient
2. Asserts at least one field value is correct
3. Asserts an empty list is returned when Neo4j returns no rows (not `null`)

### GraphQL type exposes internal system fields
Fields like `driver`, `_client`, internal Neo4j node IDs, or any field prefixed with `_` must never appear in a Strawberry type definition.
Flag any `@strawberry.type` field whose name starts with `_` or whose value would reveal infrastructure details.

### New GraphQL field not added to resolver mapper
When a field is added to a Strawberry type in `graphql_schema.py`, verify that the corresponding resolver in `graphql_api.py` populates it.
Flag schema fields that are always `None` because the resolver never reads the property from the Neo4j node.

---

## 13. RESILMESH INTEROPERABILITY — Blocking

These rules protect the shared Neo4j database and prevent EdgeGuard from corrupting ResilMesh's graph or accidentally exposing ResilMesh data through EdgeGuard APIs.

### New service binds to a reserved ResilMesh port
EdgeGuard must never bind to these ports (all used by ResilMesh on the shared edge server):

| Port | ResilMesh service |
|------|-------------------|
| 8080 | Temporal (workflow orchestration) |
| 10443 | MISP HTTPS |
| 3100 | PPCTI |
| 3400 | IOB STIX |
| 8030 / 8501 | THF |
| 3443 | Shuffle |
| 4433 | Wazuh |
| 8000 | iSIM REST API (EdgeGuard also uses 8000 — intentional, different host context) |
| 4001 | iSIM GraphQL (EdgeGuard also uses 4001 — intentional, different host context) |

Flag any new `ports:` entry in docker-compose files or any `os.getenv("..._PORT", "XXXX")` default that clashes with the table above, unless the clash is intentional and documented in `docs/RESILMESH_INTEROPERABILITY.md`.

### Ownership markers on new MERGE (shared-database contract)
Every `MERGE (n:Label …)` in `src/neo4j_client.py`, `src/run_misp_to_neo4j.py`, or any enrichment job must set `n.edgeguard_managed = true` in `ON CREATE SET` only, and mark a node another system created on the match path (`neo4j_client._enriched_on_match_clause`):
```cypher
MERGE (n:Malware {name: $name})
ON CREATE SET n.edgeguard_managed = true
ON MATCH SET n.edgeguard_enriched = CASE WHEN n.edgeguard_managed = true THEN n.edgeguard_enriched ELSE coalesce(n.edgeguard_enriched, true) END
```
`false` says that no record of the node is open; only the node compile lifts it (`src/node_view.py`). Flag a writer that sets `true` over it: it has values of restricted or deleted records served.
Every EdgeGuard edge sets `r.edgeguard_managed = true`. These markers are the only way to distinguish EdgeGuard-owned nodes from ResilMesh-owned nodes in the shared graph. Flag a MERGE without the create-path marker, and any unconditional `SET n.edgeguard_managed = true`: it claims a node another system created, and the baseline wipe (`baseline_clean._wipe_neo4j` → `Neo4jClient.clear_edgeguard_managed`) would delete it.

### New relationship type collides with ResilMesh schema
Before introducing a new relationship type, verify it does not already exist in the ResilMesh schema with a different direction or semantics. Known ResilMesh relationship types to avoid reusing: `RESOLVES_TO` (reserved for `(IP)-[:RESOLVES_TO]->(DomainName)`), `HAS_CVSS_v31`, `HAS_CVSS_v2`, `IN`, `PART_OF` (ResilMesh topology: IP / Subnet / OrganizationUnit; EdgeGuard's campaign membership is `PART_OF_CAMPAIGN`).
Flag any new relationship type that is a case-insensitive match for an existing ResilMesh type.

### `cve_id` written in uppercase
The ResilMesh schema defines `cve_id` as lowercase. Flag any code that writes `CVE_id`, `CVE_ID`, or `CveId` as a Neo4j property name. The canonical form is `cve_id`.

### `status` written as a string instead of a list
The ResilMesh schema defines `status` as `LIST OF STRING` (e.g., `["active"]`, `["rejected"]`): on `CVE`, which EdgeGuard writes, and on `Vulnerability`, which only ResilMesh writes.
Flag any path that writes `status = "active"` (a scalar string) instead of `status = ["active"]` (a list).

### EdgeGuard relationship direction deviates from ResilMesh canonical model
The following directions are canonical and shared with ResilMesh — deviating breaks cross-system Cypher queries:
```
(Vulnerability)-[:REFERS_TO]->(CVE)            ← bidirectional
(CVE)-[:HAS_CVSS_v31]->(CVSSv31)               ← bidirectional
(Indicator)-[:TARGETS]->(Sector)
(Vulnerability)-[:AFFECTS]->(Sector)
(Indicator)-[:INDICATOR_RESOLVES_TO]->(IP)     ← NOT RESOLVES_TO (reserved)
```
Flag any PR that changes the direction of these relationships.

### ISIM GraphQL schema extended without documentation
EdgeGuard types (`Indicator`, `ThreatActor`, `Malware`, `Technique`, `Tactic`, `Campaign`) are planned extensions to the ISIM GraphQL schema. Any change to these types' field names or types in `src/graphql_schema.py` is a breaking change for the planned ISIM extension. Flag such changes if `docs/RESILMESH_INTEROPERABILITY.md` §8 is not updated in the same PR.

---

## 14. PROVENANCE & AUDIT TRAIL — Blocking

These rules ensure that every node in Neo4j can be traced back to its original source, and that raw data remains accessible via MISP.

### MERGE block missing SOURCED_FROM edge
Every MERGE of a node from a source record must be followed (in the same transaction or immediately after) by `MATCH (s:Source {source_id: $source_id}) MERGE (n)-[r:SOURCED_FROM]->(s)`, with `$source_id` resolved by `source_registry.canonical_source_id`, that stores the full collector payload in `r.raw_data`. Derived nodes (Campaign, Sector, the CVSS sub-nodes) have no `SOURCED_FROM` edge.
Flag any node creation path for a source record that does not create or update the `SOURCED_FROM` relationship. Without it, there is no way to retrieve the raw data that produced the node.
Flag a statement other than `Neo4jClient.ensure_sources` that creates a `Source` node (a `MERGE` or `CREATE` of `(:Source)`, also inside an edge pattern), and a `SOURCED_FROM` writer that matches the `Source` node by an id it has not resolved with `canonical_source_id`: the graph holds one `Source` node per registered source, keyed by its canonical id, and the acceptance check `source_nodes_canonical` fails on a node keyed by a variant.

### `first_imported_at` overwritten after initial import
`first_imported_at` records when a node first entered the graph and must never be updated after creation.
```cypher
// CORRECT
ON CREATE SET n.first_imported_at = datetime()
// WRONG
SET n.first_imported_at = datetime()
```
Flag any `SET n.first_imported_at` that is not inside an `ON CREATE SET` block.

### MISP id lists replaced instead of accumulated
In `merge_node_with_source` and `merge_indicators_batch`, `misp_event_ids` / `misp_attribute_ids` accumulate (`_dedup_concat_clause` / `_dedup_concat_optional_clause`); nodes have no scalar `misp_event_id` / `misp_attribute_id` property.
Flag a write that replaces either list, or writes a scalar `misp_event_id` / `misp_attribute_id` node property.

### `misp_event_url` persisted to Neo4j
`misp_event_url` is a **computed field** — it is constructed at API query time from `MISP_URL + misp_event_id`.
It must never be stored as a Neo4j node property. Flag any `SET n.misp_event_url = …` in Cypher queries.

### New node type missing `source[]` accumulation
Every node type must accumulate sources as a set, not replace:
```cypher
SET n.source = apoc.coll.toSet(coalesce(n.source, []) + $source_array)
```
Flag any `SET n.source = $source` that discards the accumulated source history.

### Confidence: max-wins per label
On every label but `Indicator` a write keeps the higher confidence:
```cypher
SET n.confidence_score = CASE
    WHEN n.confidence_score IS NULL OR $confidence > n.confidence_score
    THEN $confidence
    ELSE n.confidence_score END
```
On an `Indicator` the max-wins applies to `n.source_confidence` (`indicator_aging.source_confidence_item`, incoming values only), and `n.confidence_score` is the value of the one aging rule (`src/indicator_aging.py`): `max(0.10, round(source_confidence × factor, 2))`, with factors 0.85 / 0.70 / 0.55 from 90 / 180 / 365 days (`EDGEGUARD_AGING_TIER_DAYS`, `EDGEGUARD_AGING_FACTORS`) and retirement from `EDGEGUARD_AGING_RETIRE_DAYS` (default 730). Every Indicator write recomputes it (`merge_indicators_batch`, `merge_node_with_source`, `create_indicator_from_alert`, through `aging_set_clause`), and so does `enrichment_jobs.decay_ioc_confidence`.
Flag an Indicator write that sets `confidence_score` other than through `aging_map`, a max-wins on an Indicator's `confidence_score`, `source_confidence` filled from an aged `confidence_score`, and any path that lowers a non-Indicator node's confidence.

### `SOURCED_FROM` edge provenance
`r.raw_data` on the `SOURCED_FROM` edge is written when the edge is created (`ON CREATE SET`), except on CVE: `merge_cve` passes `refresh_raw_data=True` (the default), so the edge holds the source's latest record (a MISP copy edited in place and re-read by the sync).
`r.imported_at` is immutable after creation. `r.confidence`, `r.source`, `r.misp_event_ids`, `r.source_refs`, `r.zones` / `r.stated_zones` / `r.stated_refs` and `r.updated_at` are updated on every write; `r.source_reported_first_at` / `r.source_reported_last_at` move by MIN / MAX, and an Indicator's edge records the source's report forward only (`indicator_aging.edge_report_items`). On an item edge with record entries (`r.record_tlps`, 2026-12-19) `r.tlp`, `r.misp_event_ids`, `r.source_refs`, `r.zones`, `r.stated_zones` and `r.stated_refs` are computed from the entries in the same `SET` (so `tlp` may loosen and a list may shrink); an edge without entries keeps the old rule (`tlp` the most restrictive of the stored level and the item's, the lists accumulated).

### Record inputs on `SOURCED_FROM`
`r.record_tlps` and `r.link_facts` (2026-12-19) are built only by `link_records.encode` (sorted keys, compact, ASCII; `allow_nan=False`) and written with their prefix lists: each write strips the attribute's prefixes from every `SOURCED_FROM` edge of the node in the same statement, stores null rather than `[]`, and deletes an edge left with no entry and no fact. Flag a `json.dumps` that builds an entry or a prefix, a write that appends without stripping, a list cut or dropped for its size (log and count it instead), a log line, stat or check output that prints an entry, and any exit (REST, GraphQL, STIX, the Wazuh export, the Cypher catalog, a cloud recipe) that returns either list. The curated claim edge `MATCH`es its subject and its `Source` and never creates either.

### Feed links keep open and restricted records apart
A link built from records (`link_tlp.FEED_LINK_TYPES`, and the campaign links `CAMPAIGN_LINK_TYPES`) names its open assertions (white, clear, green: `report_records.PUBLIC_TLP`) in `sources`, `source_refs` and `misp_event_ids`, and every other assertion in `restricted_refs` (`"<level>|<key>"`) with its events in `restricted_event_ids`; a curated claim's level is in `claim_tlps`; `tlp` is the least level of all assertions (`src/link_tlp.py`; the link compiler's `relationship_provenance.derive_with`, the campaign links' `aggregated_prov_set`). A report record is at its report node's current level (the levels map, `link_tlp.load_link_levels`); a missing node counts as amber for a feed that has report nodes; an unknown level counts as amber. Flag:
- a writer that puts the ref or the MISP event of a record that is not open into `sources`, `source_refs` or `misp_event_ids` (the link compiler, a build step, a merge, the settler);
- a writer of these links other than the link compiler (`src/link_compiler.py`, `derive_with`), the campaign job (`aggregated_prov_set` with `restricted=True`) and the settler: the sync states facts and writes no link;
- a second table of TLP ranks or of open levels (reuse `report_records.TLP_RANK`, `PUBLIC_TLP`, `UNKNOWN_TLP_GATES_AS`), or a second list of curated sources (reuse `link_tlp.CURATED_SOURCES`);
- a settler change that opens a restricted entry whose report node does not exist (a ref in no entry of the levels map reads white, deleted or not), re-levels a curated or partner entry, stamps `link_tlp_settled` before every link type was settled, or does not count a failed step in `link_tlp_errors` (the run must fail);
- a check, stat or log line that prints a title, a description, a stated value or the name of a node whose `tlp` is not open (counts, uuids, record refs and ATT&CK ids only, at most 5 examples; link examples as `src_uuid -> trg_uuid`).

### OTX node lists have one writer
A `Malware`'s or `ThreatActor`'s `pulse_ids` and `reported_techniques` are `build_relationships` step 1c's recompute from the report links: the open `alienvault_otx` reports with an EdgeGuard `REPORTS_MALWARE` or `REPORTS_ACTOR` to the node, and the technique ids they state (`link_tlp.otx_node_list_values`). Flag:
- a second writer of either list: the sync's node merges (`merge_malware`, `merge_actor`, `_ARRAY_ITEM_CAPS`, `_ARRAY_ACCUMULATE_PROPS`), a parse that puts `rt` back on the item, a collector or a job; only the alias and twin merges may `combine` two nodes' lists;
- a recompute that takes a report that is not open by the levels map (`$link_levels`), a partner's report edge, a tactic or invalid id, or that keeps a node's stored lists while the OTX feed has a report node (also for a node whose OTX edge names a pulse without one: a stored list may name a deleted or amber pulse); the one exception is the OTX feed without any report node (`link_tlp.OTX_NODE_LISTS_JUDGED`): then a missing report node means no deleted record, so step 1c writes no list and check 19c judges none; flag a step 1c that writes lists then;
- a check or a step 1c count that does not read `link_tlp.otx_node_lists_query` (check 19c and the writer must judge the same lists), or a log line that names a pulse a node list leaves out (counts and node uuids only);
- a reader that takes `pulse_ids` as every pulse that names the node: a restricted association is only in the report layer, and a pulse without a report node only on the node's OTX `SOURCED_FROM` edge (read both, as `canonical_threat_actors.REPORT_ACTORS_QUERY` does).

---

## 15. ENRICHMENT JOBS — Blocking

### Enrichment job not idempotent
All enrichment jobs in `src/enrichment_jobs.py` must use `MERGE` (not `CREATE`) for every node and relationship they produce.
Running the same job twice must produce identical graph state. Flag any job that uses `CREATE` for nodes or relationships, which would produce duplicates on every pipeline run.

### Indicator aging basis
Only `Indicator` nodes age (`src/indicator_aging.py`); CVE, CVSS, Vulnerability, Malware, ThreatActor, Technique, Tactic, Tool, Sector, Source and Alert never age by time. The age counts from `coalesce(n.last_reported_at, n.first_imported_at)` (`basis_expr`): `last_reported_at` is the latest report of any source, `min(MISP attribute time, source last_seen)` (`run_misp_to_neo4j.misp_report_times`), kept forward only (`node_report_items`); `first_imported_at` dates a node no MISP report dated. The rule runs at the database's time (`DATABASE_TIME`), lifted to the node's `aging_evaluated_at` when that is later (`evaluated_at_expr`).
Flag an age computed from `n.last_updated` (every write refreshes it), a run- or Python-supplied evaluation time in production (`decay_ioc_confidence(as_of=...)` is for tests only), a report time that moves backwards, an aging statement that reads `edgeguard_managed` / `edgeguard_enriched`, and aging of any label other than Indicator.

### Indicator retirement
The aging rule (`indicator_aging.aging_map`, applied by every Indicator write and by `enrichment_jobs.decay_ioc_confidence`) retires an Indicator `EDGEGUARD_AGING_RETIRE_DAYS` (default 730) after its basis: `active = false`, `retired_by = 'decay'`, `retired_at` = basis + retire days. A newer report that brings the age below that clears a decay retirement; a manual decommission (`retired_at` with `retired_by` other than `'decay'`) is kept. The job logs per-tier, retired and per-basis counts at INFO (`[AGING]`).
Flag `retired_at = datetime()`, a retirement without `retired_by = 'decay'`, code that clears a manual decommission, and a job that writes a node whose `AGING_FIELDS` did not change (other than the one-time stamp of a node without `aging_evaluated_at`) or writes without `apoc.lock.nodes`.

### Campaign builder follows its evidence
`build_campaign_nodes` builds a Campaign for a ThreatActor with an `ATTRIBUTED_TO` (Malware→ThreatActor) or `USES_MALWARE` (ThreatActor→Malware) link to a malware that at least one active Indicator `INDICATES`; one indicator is enough. The definitions come only from `src/campaign_evidence.py` (`has_evidence`, `campaign_links`, `malware_of`, `QUALIFYING_ACTORS_QUERY`), shared with the baseline postcheck (INV-1) and `scripts/verify_fresh_baseline.py`. Every campaign link carries `match_type = 'campaign_grouping'`, the confidence of the evidence it rests on, `r.evidence_types` and replace-mode provenance. Step 1b deletes an EdgeGuard-created campaign whose actor has no campaign evidence left, Step 2b prunes a malware membership without evidence, Step 2c removes a RUNS from an actor that is not the campaign's or has no evidence, and Step 3c gives a campaign with evidence and no active indicator that counts `indicator_count` 0 and no zone. A malware at least `EDGEGUARD_CAMPAIGN_SHARED_MALWARE_ACTORS` (default 7) actors are linked to by an open link between open nodes (`open_tlp`: no `tlp` or one of `report_records.PUBLIC_TLP`), the names equal without separators (`malware_key`) together, is shared (`SHARED_MALWARE_QUERY`, `shared_malware_names`; the names are those of every Malware node of a shared key, read without links): an indicator that `INDICATES` a shared malware counts only through a link that cites a record of one of its `SOURCED_FROM` edges, both within the link's level (`report_scoped`), whichever member it reaches (`indicates_shared`, `counts_for`, `indicator_joins`, `indicator_paths`), and a link to a shared malware is evidence only while it counts for one of its indicators (`link_counts`). A campaign rests on the least restricted of its actor's evidence links only (`campaign_links`; a link's level is the strictest of the link and its nodes, `link_level`, never below open), so one with an open link is open, and the indicators, `INDICATES` links and records it counts, dates and scopes by are within it (`indicator_within`, `candidates`, `dated`). A partner's `RUNS` or `PART_OF_CAMPAIGN` is left alone: no own link beside it, no delete without `edgeguard_managed = true` (`partner_holds`). The builder reads the list once per run, passes it as `$shared_malware` with the entry parameters (`params`) to every statement that reads the definition (into `apoc.periodic.iterate` through `params`) and records it on the campaigns last (Step 7, `shared_malware_actors`, `shared_malware`); INV-1 computes it with the same query and setting, and the acceptance checks judge each campaign with its recorded list (`recorded_shared_malware`).
Flag a statement that reads a `campaign_evidence` fragment without `params(...)`, a count, date, zone or member of a campaign read without the campaign's level, a write or delete of a campaign link that ignores a partner's, a check that judges with a list computed when it runs where the campaign carries one, a judgement of sharing by the member's name alone, a candidate set of Step 1 that differs from Step 3a's, a second definition of campaign evidence, a campaign link without `evidence_types` or with a hard-coded confidence, provenance added to instead of replaced, a campaign kept without evidence, and deletion of a campaign that is not `edgeguard_managed`.

### Restricted links do not shape unmarked derived data
A value that decides the shape of derived data that carries no TLP (which derived nodes and links exist, their members, counts, dates, zones and sector labels, and lists recorded on them) counts only open links between open nodes: no `tlp`, or one of `report_records.PUBLIC_TLP` (white, clear, green; a link's `tlp` is the least level of its assertions, a node's that of its open view; `campaign_evidence.open_tlp`). A link that only restricted curated claims assert shapes only derived data that takes its level, as a campaign that rests on it takes the most restrictive level of its links (`_campaign_tlp`), and a value whose evidence is gone or restricted now does not stay (a campaign's dates lie within those of its indicators, within its level). A list read from the links (names of a group) must not grow with a restricted link: read it from the nodes. Example: the shared-malware count (`campaign_evidence.SHARED_MALWARE_QUERY`) decides the members of every campaign; counted over restricted claims, it let a reader of unmarked campaigns tell that such claims exist.
Flag a threshold, count, ranking or list that decides unmarked derived data and reads links without the open-link filter, a second list of open levels (reuse `report_records.PUBLIC_TLP`) or of curated sources (reuse `link_tlp.CURATED_SOURCES`, which `campaign_evidence` re-exports), derived data that rests on a restricted link without taking its level, and a widen-only value that keeps what no current evidence gives.

### `REFERS_TO` not bidirectional
The link compiler's two kinds that link `Vulnerability` and `CVE` nodes (`link_kinds.K23`, `link_kinds.K24`) must create **both directions**:
```cypher
(v)-[:REFERS_TO]->(c)
(c)-[:REFERS_TO]->(v)
```
This matches the ResilMesh schema. Flag any version that only creates the `(v)-[:REFERS_TO]->(c)` direction. The compiler links each finding separately (several findings may share one `cve_id`): flag a version that groups findings by `cve_id`, collapses them or sets a property on a finding. A `REFERS_TO` the scanner wrote stays the scanner's: flag a version that marks or changes it.

### Enrichment job failure not counted or raised
Every enrichment job returns a dict of counts. A failure either counts in `errors` (the alias and twin merges, per batch) or raises so the task fails (`decay_ioc_confidence` and `build_campaign_nodes`); only `enrich_cve_epss` logs and skips a feed outage by design.
Flag a job that returns `None` / `True` / `False`, or catches an error without counting or raising it.

---

## 16. CLI & INSTALLATION — Non-blocking

### `install.sh` contains hardcoded credential or URL
`install.sh` must never contain API keys, passwords, database URIs, or environment-specific hostnames.
All runtime configuration must come from `.env` (loaded at runtime) or `.env.example` (template only).
Flag any string literal in `install.sh` that looks like a credential or a non-localhost URL.

### `install.sh` missing `set -e` (fail-fast)
Installation scripts that continue after a failed command leave the system in a partially configured state that is hard to diagnose.
`install.sh` must start with `set -euo pipefail`. Flag scripts that are missing this guard.

### `Makefile` target missing error propagation
`make` targets that invoke subshells with `&&` chains are fine. Targets that use `;` to chain commands will continue even on failure.
Flag any `Makefile` target that uses `;` between commands where a failure of the first command should abort the rest.

### `.envrc` exports secret values
`.envrc` is committed to version control. It must only call `dotenv .env` to load secrets — it must never contain literal secret values.
Flag any `.envrc` that contains `export API_KEY=...` or similar assignments with non-placeholder values.

### `pyproject.toml` optional dependency version unpinned
Dependencies in `pyproject.toml` `[project.optional-dependencies]` should use `~=` (compatible release) or `>=X,<Y` version constraints, not bare package names.
Flag any optional dependency with no version constraint — this breaks reproducible installs.

### New `make` target not in the command reference
If a new `Makefile` target is added, flag if it is not listed in `docs/CLI.md` ("make targets") so developers can discover it.

---

## 17. MONITORING — Non-blocking

### New Prometheus metric uses name that collides with ResilMesh
EdgeGuard metrics must all be prefixed with `edgeguard_`. The following prefixes are reserved by ResilMesh components and must never be used:
`resilmesh_`, `isim_`, `crusoe_`, `temporal_`, `wazuh_`, `shuffle_`, `thf_`.
Flag any `Counter(...)`, `Gauge(...)`, or `Histogram(...)` whose name does not start with `edgeguard_`.

### Prometheus metric registered at module level without collision guard
Registering a Prometheus metric at module level without checking `METRICS_SERVER_AVAILABLE` will raise a `ValueError: Duplicated timeseries` when Airflow re-parses the DAG or when the module is imported twice.
```python
# CORRECT pattern
if ENABLE_PROMETHEUS_METRICS and not METRICS_SERVER_AVAILABLE and not PROMETHEUS_AVAILABLE:
    MY_COUNTER = Counter("edgeguard_...", "...")
```
Flag any `Counter(...)` / `Gauge(...)` / `Histogram(...)` at module level that is not inside this guard.

### Metrics server binds to `0.0.0.0` by default
For **bare-metal / host runs**, `EDGEGUARD_METRICS_HOST` must default to `127.0.0.1` so the Prometheus metrics endpoint is not reachable from other hosts on the shared ResilMesh server.
`0.0.0.0` is only acceptable when Prometheus runs on a separate machine and the override is explicitly documented in `.env.example`.
**Docker:** inside a compose service, container-loopback is unreachable by ANY scraper (it is not the host's loopback), so the `metrics` service (`src.metrics_exporter`, multi-process mode) binds `0.0.0.0` **in-container** and publishes `127.0.0.1:8001:8001`; Prometheus scrapes `metrics:8001` over `edgeguard_net`. That pattern (in-container any-addr + host-loopback publish) is correct. The `airflow` service publishes no metrics port: its task processes write to `PROMETHEUS_MULTIPROC_DIR`, and `EDGEGUARD_ENABLE_METRICS` only governs the in-process server of bare-metal installs. Flag instead: (a) a metrics port mapping that binds `0.0.0.0` on the HOST side, or (b) a bare-metal default of `0.0.0.0`. The in-container bind is reachable by peer containers on `edgeguard_net`; the endpoint serves only Prometheus counters/gauges (no secrets).

### Health endpoint does not reflect actual dependency status
The `/health` endpoint in both `src/query_api.py` and `src/graphql_api.py` must verify that Neo4j is reachable before returning `{"status": "ok"}`.
Flag any `/health` implementation that returns 200 unconditionally without checking the Neo4j connection.

### New data source not added to source reliability table
A new source needs its own entry in `src/source_registry.py` (canonical id, aliases, MISP tag, `reliability`, `source_type`); `neo4j_client.SOURCES`, `MISPToNeo4jSync.SOURCE_MAPPING` and `MISPWriter.SOURCE_TAGS` derive from it, and its `reliability` orders it in the description ranking.
If a new collector is added, flag if there is no corresponding registry entry with an appropriate `reliability` value (0.0–1.0), or if the source reuses another's canonical id.
Leaving a source out means its nodes get no `SOURCED_FROM` edges and no reliability weighting.

---

## 18. AIRFLOW DAG CONCURRENCY, TIMEOUTS & RETRIES — Blocking

These rules protect against stuck/hung pipelines and concurrent run races. Violations can cause silent data loss or indefinite hangs in production.

### Every DAG must have `max_active_runs=1`

All 6 DAGs in `dags/edgeguard_pipeline.py` must set `max_active_runs=1`. Without this, a slow run causes the scheduler to pile up concurrent runs that race on MISP and Neo4j writes. Flag any DAG definition (`DAG(...)`) that is missing `max_active_runs=1`.

### Every DAG must have `dagrun_timeout`

All 6 DAGs must set `dagrun_timeout=timedelta(...)`. This is wall-clock time from DAG run start — if the entire run (including retries) exceeds this, Airflow marks it failed. Without it, a stuck run hangs indefinitely.

The timeout must be **greater than** the worst-case task chain: `sum of sequential tasks' (execution_timeout x (1 + retries) + retries x retry_delay)`, using `max()` for parallel task groups, with at least 20% buffer. Flag any `dagrun_timeout` that is shorter than the worst-case calculation.

Current correct values:

| DAG | dagrun_timeout |
|-----|---------------|
| `edgeguard_pipeline` | 5h 30m |
| `edgeguard_medium_freq` | 5h |
| `edgeguard_low_freq` | 8h 30m |
| `edgeguard_daily` | 8h 30m |
| `edgeguard_neo4j_sync` | 68h |
| `edgeguard_baseline` | 32h |

### Every task must have `execution_timeout`

All `PythonOperator` and `BashOperator` tasks must set `execution_timeout`. Without it, a single task can hang forever (e.g., MISP unresponsive) within the DAG run. Flag any task missing `execution_timeout`.

### `dagrun_timeout` must be recalculated when task timeouts or retries change

If someone changes a task's `execution_timeout`, or changes `retries`/`retry_delay` in `default_args`, the parent DAG's `dagrun_timeout` may need updating. Flag such changes without a corresponding `dagrun_timeout` update and ask for verification.

### `default_args` must include `on_failure_callback`

The `default_args` dict must include `on_failure_callback` pointing to `_on_task_failure`. This ensures all task failures are logged with `[ALERT]` and optionally sent to Slack. Flag removal of this callback.

### `default_args` must include `on_success_callback`

The `default_args` dict must include `on_success_callback` pointing to `_on_task_success`. This updates the `edgeguard_dag_last_success_timestamp` Prometheus gauge for stuck-run detection. Without it, the `EdgeGuardDAGLastSuccessStale` alert becomes dead code. Flag removal of this callback.

### DAG runs are marked in progress by the listener plugin only

`edgeguard_dag_run_in_progress_start_timestamp` is written only by `plugins/edgeguard_dag_run_state.py`: `on_dag_run_running` sets the run's `start_date`, `on_dag_run_success` and `on_dag_run_failed` set 0, or the start time of the earliest other run of the same DAG still running (`_other_running_start`, read in a non-scoped session of its own). The scheduler calls these hooks in order when it starts and ends a run, and the API server calls the end hooks when a run is marked failed or successful by hand. `docker-compose.yml` must keep `AIRFLOW__CORE__PLUGINS_FOLDER` and the `./plugins` mount on the `airflow` service. Flag any code in `dags/` that writes `DAG_RUN_START` (a DAG-level callback runs late in the DAG processor and can clear the next run's mark, and none runs on a manual state change), a hook that can raise, and a new DAG missing from the `edgeguard:dag_run_max_seconds` recording rule in `prometheus/alerts.yml`. Also flag any call from a listener hook to an Airflow function decorated with `@provide_session` (`DagRun.find()` and the like) without an explicit, separate session (`create_session(scoped=False)`): without one the call uses Airflow's scoped session, which in the scheduler is the scheduling loop's own session under `prohibit_commit`; the commit attempted on exit is refused, the session is rolled back and closed, the `DagRun` the scheduler is finishing is detached, and the scheduler's next read of it raises `DetachedInstanceError` and stops the scheduler at the end of every run.

### Baseline DAG must have `is_paused_upon_creation=False`

`edgeguard_baseline` must set `is_paused_upon_creation=False`. Without this, manual triggers silently queue forever because Airflow starts DAGs paused by default. `schedule=None` (Airflow 3 has no `schedule_interval`) prevents automatic execution. Flag removal of this setting.

### Neo4j merge return values must be checked before incrementing stats

In `src/run_misp_to_neo4j.py`, every call to `merge_cve()`, `merge_malware()`, `merge_actor()`, `merge_technique()` must check the boolean return value before incrementing the stats counter. Flag any pattern like:
```python
self.neo4j.merge_malware(item, ...)
self.stats["malware_synced"] += 1  # BUG: not checking return value
```
The correct pattern is:
```python
if self.neo4j.merge_malware(item, ...):
    self.stats["malware_synced"] += 1
```
CVEs are written through `merge_cves_batch()` (`_merge_cves`), which returns one outcome per CVE: True, False or the exception `merge_cve` raised. The CVE loops must raise an exception outcome again and count `vulnerabilities_synced` only for True; the `merge_cve()` results `_merge_cves` collects in its fallback are counted by those loops, not where they are collected.

### Every write result is read inside its retry

The Neo4j driver reports an execution or commit error only when a result is read. Every `session.run` / `tx.run` in `src/` must read its result (`.consume()`, `.single()`, iteration) inside the `try` / `@retry_with_backoff` that classifies its error (`tests/test_neo4j_write_results.py::TestNoWriteResultIsDiscarded`). Batch merges pass that one summary to the counter helper; each relationship group is retried and charged on its own; single-item writes and `merge_cve`'s sub-writes (`_merge_cvss_node`, `_replace_nvd_owned_cve_data`, `_set_cve_score_from_cvss`) retry a retryable error, raise it once the retries are spent, and return False on a terminal one (`_cve_sub_write_failed`), so the sync counts the item as an error; the alias and twin merges run each batch and its follow-ups in one explicit transaction. Flag a discarded or late-read result, a result read outside its retry, and a write error logged without being returned or counted.

### Baseline lock

Every writing task of `edgeguard_neo4j_sync` (`run_neo4j_sync` and its retries, `build_relationships`, `run_enrichment_jobs`) calls `_skip_while_baseline_holds_lock` at its start (`baseline_skip_reason(own_holder=_baseline_run_holder(context))`), not only `check_sync_needed`; every collector task calls `baseline_skip_reason`. In `edgeguard_baseline` the collectors refuse while no baseline holds the lock, and `full_neo4j_sync`, the baseline's `build_relationships` and `run_enrichment_jobs` refuse unless the sentinel names their own DAG run (`_require_baseline_lock(own=True)`, `is_own_dag_run_sentinel`). A refusal of `baseline_clean` before the wipe releases the lock (`_release_lock_on_pre_wipe_refusal`), and `baseline_clean` / `baseline_start` take it again (`_retake_baseline_lock`). Flag a new Neo4j- or MISP-writing task without one of these checks, a baseline writer that runs without the lock or under another run's lock, a refusal before the wipe that keeps the lock, and a skip that stamps the sync state file.

### Collector tasks share one pool

Every collector task (scheduled and baseline) sets `pool=COLLECTOR_POOL` (`edgeguard_collectors`, `EDGEGUARD_COLLECTOR_POOL_SLOTS`, default 4, created by `docker-compose.yml` at start); sync, relationships, enrichment, health checks and the baseline lock stay outside it. Flag a collector task without it, and a `dagrun_timeout` recalculation that ignores the time a task waits for a slot (it counts against `dagrun_timeout`, not `execution_timeout`).

### `clear_checkpoint()` must preserve incremental state

`src/baseline_checkpoint.py` `clear_checkpoint(source=None)` without `include_incremental` (`edgeguard checkpoint clear` without `--include-incremental`, `python src/baseline_checkpoint.py clear`) must preserve `"incremental"` sub-dicts inside each source entry. These hold OTX `modified_since` cursors, MITRE ETags, etc. Destroying them forces scheduled runs to re-process all historical data. The fresh baseline's `baseline_clean` task passes `include_incremental=True` and clears them by design. Flag any change to `clear_checkpoint` that deletes incremental state on the global (no-source) path without `include_incremental`.

### Prometheus stuck-run alerts require gauge wiring

The `EdgeGuardDAGRunStuck` and `EdgeGuardDAGLastSuccessStale` alerts in `prometheus/alerts.yml` depend on `edgeguard_dag_run_in_progress_start_timestamp` (set by the listener plugin `plugins/edgeguard_dag_run_state.py`) and `edgeguard_dag_last_success_timestamp` (set by `_on_task_success`) being written. `EdgeGuardBuildRelationshipsSilentDeath` compares `edgeguard_neo4j_sync_last_success_timestamp` (stamped by `record_neo4j_sync` after a successful sync, scheduled or baseline) with `edgeguard_build_relationships_last_completion_timestamp` (stamped by `record_build_relationships_completion` at build_relationships' SUMMARY line). If these gauges are defined but never `.set()`, the alerts are dead code. Flag removal of `on_success_callback`, of the listener plugin or its compose mount, of the `DAG_LAST_SUCCESS`/`DAG_RUN_START` gauge definitions, or of either stamp call without also removing the corresponding alerts.

---

## 19. CROSS-FILE CONTRACTS — Blocking

These rules catch inconsistencies between Python files that interact through shared data, metrics, or conventions.

### All `datetime.now()` must use `timezone.utc`

Every call to `datetime.now()` across `src/`, `dags/`, `tests/`, and `scripts/` must pass `timezone.utc`. Bare `datetime.now()` produces naive timestamps that crash when compared to timezone-aware values (common in MISP/Airflow/Neo4j data). Flag any bare `datetime.now()` without `timezone.utc`.

### Neo4j timestamps must use Cypher `datetime()`, not Python ISO strings

All Cypher SET clauses for `first_seen`, `last_updated`, `first_imported_at` must use the Neo4j server-side `datetime()` function, not Python-side `$parameter` strings. Storing ISO strings breaks datetime comparison and `duration` arithmetic in Cypher (the indicator aging computes `duration.inDays` from `coalesce(last_reported_at, first_imported_at)`, §15). Flag any Cypher that writes `$first_seen` or `$last_updated` as string parameters instead of `datetime()`.

### Prometheus metric labels must match between `metrics_server.py` and `dags/edgeguard_pipeline.py`

Both files define the same Prometheus metrics (standalone and production paths). The label sets MUST be identical:
- `PIPELINE_ERRORS`: `["task", "error_type", "source"]`
- `DAG_RUNS_TOTAL`: `["dag_id", "status", "run_type"]`
- `INDICATORS_COLLECTED`: `["source", "zone", "status"]`
- `NEO4J_NODES`: `["label", "zone"]`
- `SOURCE_HEALTH`: `["source", "zone"]` (metric name: `edgeguard_source_health`)
- `DAG_LAST_SUCCESS`: `["dag_id"]`

`DAG_RUN_START` (`edgeguard_dag_run_in_progress_start_timestamp`, labels `["dag_id"]`) is defined only in `metrics_server.py` and written only by the listener plugin; flag a definition or write of it in `dags/`.

Flag any change to metric labels in one file without updating the other. Also flag any `.labels()` call that does not pass ALL required labels.

### Production metrics import must cover all metrics used by DAG functions

When `METRICS_SERVER_AVAILABLE` is True, the DAG imports metrics from `metrics_server.py`. ALL metrics used by unconditionally-defined functions (`record_indicators`, `record_neo4j_nodes`, `record_error`, `set_source_health`, etc.) must be imported. Flag any new metric usage in a DAG function without a corresponding import in the `METRICS_SERVER_AVAILABLE` block.

### `retry_with_backoff` semantics must be consistent

Three implementations exist: `collector_utils.py`, `neo4j_client.py`, `run_misp_to_neo4j.py`. All must use `range(max_retries + 1)` (first attempt + max_retries retries). The final error log must say `max_retries + 1` attempts. Flag any `range(max_retries)` without the `+ 1`. The `collector_utils.py` decorator also takes an optional keyword `give_up`, asked before each retry's sleep: a reason it returns re-raises the last exception at once, as after the final attempt, with its own log line. Flag a default for it that changes the decorator's other callers, a clock read without it, and a sleep that does not go through the shared `time` module (tests patch it).

### Sync state file path must be checked in both `state/` and `dags/` directories

`dags/edgeguard_pipeline.py` writes to `state/edgeguard_last_neo4j_sync.json`. `src/edgeguard.py` reads from multiple paths. Both `get_sync_status()` and `check_last_sync()` must include `state/` as a search path. Flag removal of the `state/` directory from the alt_paths list.

### `source` field contract: singular key, list value, `n.source` Neo4j property

All collector dicts must use `"source": [tag]` (singular key, list value). Neo4j node property is `n.source` (singular). Relationship properties may use `r.sources` (plural, different namespace). Flag any `"sources":` dict key in collector output, any `n.sources` in Cypher matching nodes, or any `.get("sources")` reading from Neo4j node results.

### Changes must be reflected in documentation

When code changes affect user-visible behavior (CLI commands, env vars, DAG settings, API responses), the corresponding documentation must be updated. Check: `docs/CLI.md` (commands), `docs/CONFIGURATION.md` (env vars), `README.md` (quick start, baseline procedure, interfaces), `docs/AIRFLOW_DAGS.md` (DAG settings, CLI section), `docs/DEPLOYMENT_READINESS_CHECKLIST.md` (preflight steps), `docs/PRODUCTION_READINESS.md` (component status). Flag code changes without matching doc updates.

---

_Last updated: 2026-12-24_

## History

- 2026-12-24 — The sync writes no link: the rules name the link compiler, the campaign job and the settler as the only writers of feed and campaign links, and `[REL-UNKNOWN-TYPE]` for a stated link of no kind.
- 2026-12-23 — Link compiler: `EXPLOITS` from an Indicator is its kind too, from the CVE tag facts (`to` = `Vulnerability` for both end labels); flag a reader or writer of `Indicator.cve_id`.
- 2026-12-23 — Link compiler: `USES_MALWARE`, `USES_TOOL` and `EXPLOITS` from a ThreatActor or a Malware are its kinds too (ATT&CK's lists, curated claims); flag a match of a claimed malware name against `Malware.aliases`.
- 2026-12-23 — Technique links: an indicator's `USES_TECHNIQUE` is the link compiler's too, from the OTX report links; flag a writer that reads `Indicator.attack_ids`.
- 2026-12-22 — "Feed links keep open and restricted records apart": flag a settler change that opens a restricted entry whose report node does not exist.
- 2026-12-19 — `SOURCED_FROM`: an item edge with record entries takes its `tlp` and lists from them (`tlp` no longer only tightens); new rule "Record inputs on `SOURCED_FROM`" (one encoder, the strip in the same statement, null not `[]`, no size cut, no entry in logs or exits, the curated claim edge creates nothing).
- 2026-11-30 — New rule "OTX node lists have one writer" (build step 1c recomputes `pulse_ids` and `reported_techniques` from the open reports, restricted-only nodes too; flag a second writer, a recompute of a restricted report or a tactic id, a step that keeps a restricted-only node's lists or writes lists while the OTX feed has no report node, a check that does not share step 1c's statement, and a reader that takes `pulse_ids` as every pulse).
- 2026-11-30 — New rule "Derived links removed only with both guards" (the removal of OTX technique links: the share guard, a failed upsert, covered nodes only, pinned starts, no delete of a link with another assertion, no OTX part from node properties).
- 2026-11-29 — Feed-link levels: a rule for the links built from records (open records in the open lists, the rest in `restricted_refs`; the split and level fragments; `per_row` over several rows of one link; one rank table; the settler; no text in checks and logs). `SOURCED_FROM.tlp` only tightens. The API rule: a link is restricted when only restricted records or claims assert it (a restricted curated claim set its level on the link).
- 2026-11-29 — Rule added: an API answer (the actor summary, `/graph/explore`, `/search/indicator`, the alert enrichment) reads open links and open campaigns only; a report's own link stays in `/search/indicator`; `/zone/{zone}`, `POST /query` and the GraphQL `campaigns` list read a campaign only when its own `tlp` is open.
- 2026-11-29 — Full-text search: `lucene_query` quotes each term as a phrase; flag a term sent unquoted, escaped or split in Python.
- 2026-11-28 — Vulnerability rules: only an index on exactly `(cve_id)` serves; flag a live key logged as foreign, a startup path that creates the indexes first, and a finding written at the end of a relationship pattern or by `apoc.create.addLabels`.
- 2026-11-28 — Constraint setup: flag a name-only drop of a live key and a failed CREATE counted as a success.
- 2026-11-28 — Vulnerability writers removed: flag a write that creates, merges or labels a `Vulnerability`, a MATCH of one finding by `cve_id` for a finding-level fact, and a bridge that groups findings; the examples name `CVE` and `merge_malware`.
- 2026-11-28 — Vulnerability key: `Vulnerability` joins the partner labels without a UNIQUE constraint; flag a key on it, a drop of `vulnerability_key` that is not shape-checked and a check of its index by name.
- 2026-11-28 — Neo4j sync schedule and guard: the daily 03:00 UTC cron after the 02:00 UTC collection, the collection-anchored guard on one clock, a future `last_sync` unreadable for the guard and the window, and the alert rules that derive from them.
- 2026-11-28 — Restricted links do not shape unmarked derived data: a rule (anything that decides the shape of derived data without a TLP counts open links only: open TLP, or asserted by ATT&CK or a feed beside a curated claim; a group's names come from the nodes; a value restricted evidence gave goes when the level falls); the shared-malware count reads open links only.
- 2026-11-28 — Report links, STIX: Query A and Query B read `cited_ids`, `match_type` and the pair facts from EdgeGuard's own edges only, as REST and GraphQL do.
- 2026-11-28 — Report APIs, review: stated-value filters on open reports only, no restricted count per link target, one entry per target with EdgeGuard's own edge facts, the access log without query strings.
- 2026-11-28 — Report APIs: GraphQL reads report nodes through the projection; no restricted report's name lists, link items or pair facts in REST or GraphQL, link filters on open reports only, filter values bound; full-text text only through `lucene_query`, the index name bound.
- 2026-11-28 — Report links: the STIX rule for report SDOs (`object_refs` from the graph with fixed caps, no relationship object, the projection's values, AMBER without a level).
- 2026-11-28 — The sync's MISP → STIX converter is removed (it had no caller), and with it the rules on its SCO labels and its event-zone merge; the `parse_attribute` zone rule stays.
- 2026-11-28 — Report link names through the merges: the group level the merge statement raises the links to gates the names, and family names are decided by the family rule.
- 2026-11-28 — Report links through the merges: the actor alias and Malware twin merges set the `cited_names` of the report links they move (computed in Python), and 17p / `verify_report_links.py` compare them.
- 2026-11-28 — Report node rules, review: the restrict-in-place writer and tighten-only TLP of rows that do not bind; no stated name list on a restricted node; no `absent_in_event` deletion beside an unreadable listing item, no `row_deleted` for a row of another event; every report-phase failure in `report_errors`; full-text index definitions in `src/text_search.py`.
- 2026-11-28 — Rules added for the report nodes (`ThreatReport`, `VulnerabilityAdvisory`): one writer with a closed schema, the current gating TLP and the restricted keep-list, a `SOURCED_FROM` edge without `raw_data` or zone lists, no `source_id`, deletions through `delete_report_nodes` under its cap, the API projection on every REST route, report log lines without text, report-phase failures in `report_errors`. A `ThreatReport` sets and removes its own sector labels; a `VulnerabilityAdvisory` has none. The source list, the zone lists on `SOURCED_FROM` and the None filter of dynamic SET builders name the report nodes as their exception.
- 2026-11-28 — Report link rules: a link writer rebuilds a type only with token retraction (the write token on each link, the type's token delete in the same transaction); report checks and `verify_report_links.py` return ids, keys and counts only and read MISP only through `misp_report_reader`.
- 2026-11-28 — Report link rules: every writer of edges incident to a report label stamps `links_updated_at` (the link writer, the capped join outside a rebuild, the actor alias and Malware twin merges); MATCH-only templates that never touch a partner's edge; every link statement listed for the writer pin; restricted links without stated text and at their node's TLP; the cited lists combined across merges; the bounded re-link pass.
- 2026-11-28 — Advisory link rules, review: flag a link batch that mixes report labels, a CVE entry outside `cve_ids` left out uncounted, and a 17t or clean-up scope narrowed to `edgeguard_managed` (enriched CVEs are judged too).
- 2026-11-28 — Advisory link rules: the report link rules cover `ADVISES_ON_CVE` and `STATES_DEPLOYMENT_SECTOR` (token retraction on a revised advisory, the restricted edge text, the pair caps and counts); flag a `zone`, zone list or sector label on a `VulnerabilityAdvisory`; flag any write of `CVE.affected_products` from a record that is not NVD's.
- 2026-11-06 — Campaign builder: shared malware (an indicator of a malware many actors share counts only through a link that a record reporting it cites; Step 3c; the recorded list the checks judge with); what to flag.
- 2026-11-05 — Generic entity names: the actor-name hygiene also drops state agencies; names the canonical reference lists as no actors (`not_actors`) leave the OTX collector's per-pulse list, are skipped by the sync and count as no actors in `actor_identities`; flag a second agency or not-actor list.
- 2026-11-03 — Push cap on failure time: new section (where the stop is decided, how the items not sent are counted and listed, what to flag); OTX cursor rule after a stopped push; the `give_up` keyword of `collector_utils.retry_with_backoff`.
- 2026-11-02 — OTX cursor rule: after a push with failures in batches MISP answered, the pulses with a listed item go on the retry list and the cursor moves on (the rule had the cursor stop below them); only a push whose listed items all failed at their MISP event holds it, and the pulses of the list are pushed in batches of their own.
- 2026-11-02 — Sector label rule: the labelled kinds are `SECTOR_LABELLED_NODE_LABELS` in `src/sector_labels.py`, and Step 6 of `build_campaign_nodes` labels the campaigns, removing stale labels on `edgeguard_managed` ones only (the rule named the local `edgeguard_labels` list and the sync's call only). Merge return values: the CVE loops check the per-CVE outcomes of `merge_cves_batch()` (the rule named `merge_cve()` only).
- 2026-11-02 — Architecture: `run_pipeline.py` runs the collectors into MISP only and refuses its baseline and STIX options (it loaded Neo4j through a STIX import); the SCO-labels, substring-matching and merge-return rules no longer name it, and the KEV and `SOURCED_FROM` provenance rules no longer name the reduced CVE record of its STIX import (`refresh_raw_data=False`).
- 2026-11-02 — Architecture: `run_pipeline.py` is a development path that builds a reduced graph (it was named an optional CLI path); every baseline runs through the `edgeguard_baseline` DAG.
- 2026-10-25 — MERGE block missing SOURCED_FROM edge: the edge MATCHes the `Source` node by the canonical id (the rule's pattern MERGEd the node); new flags for a statement other than `ensure_sources` that creates a `Source` node and for a `SOURCED_FROM` writer that does not resolve its id with `canonical_source_id`.
- 2026-10-25 — Duplicate event creation allows the `-part<N>` events of a source and day (`_get_or_create_event(source, date, part)`); new rule Event split: lookups of later parts never create, a part is created only right before its first batch and once the existing parts are allotted to the limit, no part after a failed lookup or creation, and a group with source-report ids is never split.
- 2026-10-25 — The optional-key rule names URLhaus and MalwareBazaar, which need the abuse.ch key (`missing_abusech_key`).
- 2026-10-25 — URLhaus per-run cap 100,000 (was 50,000): the abuse.ch v2 `recent.csv` export listed about 63,000 URLs on 2026-10-24.
- 2026-10-19 — The `USES_TECHNIQUE` pattern comment says what the link is: the indicator's OTX report lists the technique.
- 2026-10-18 — Canonical directions: `(Indicator)-[:INDICATES]->(CVE)` for an indicator and a CVE named in the same OTX pulse; `EXPLOITS` stays the indicator's own CVE tag. The `OTX_META` sentinel pair lists the OTX CVE writer (`create_vulnerability_attribute`) and reader (`_vulnerability_report_ids`).
- 2026-10-18 — Sector links: `otx_industries` (0.6) only on `TARGETS` to a sector an OTX pulse's industries state; `MITRE_USES_TECHNIQUES.ind` / `rsz`, `OTX_META.report_stated_zones`.
- 2026-10-18 — Rule added: `ThreatActor` names pass `actor_name_hygiene` (country and state names included), and the OTX actor items, pairs and several-actor decision use one list of names per pulse.
- 2026-10-18 — The rule on enrichment job failures no longer names the removed co-occurrence calibration job.
- 2026-10-18 — Removed the procedures for data written by earlier versions (the project re-baselines after larger changes).
- 2026-10-17 — Main text restated as the current rules; data written by earlier versions moved to the appendix.
- 2026-10-17 — Rules added for the CISA KEV whole-catalogue comparison with in-place edits, the CISA ICS per-run cap, the OTX cursor after a partial MISP push and the baseline-lock check in every writing task; review rules corrected against the code and extended to the changes of 2026-10-16.
- 2026-10-16 — Indicator aging and retirement, max-wins confidence per label, the description ranking, campaign evidence, the collector pool, the `eventinfo` event lookup and per-sector provenance on Sector links introduced.
- 2026-10-16 — DAG run state written by the listener plugin; the gauge `edgeguard_dag_run_start_timestamp` renamed to `edgeguard_dag_run_in_progress_start_timestamp`.
- 2026-10-15 — The NVD and OTX sector time-range filter removed, because it never applied to the zone-less source timestamps; CVE score and attack vector taken from the CVSS sub-nodes; NVD incremental runs read by lastMod cursor and edit changed CVEs in place.
- 2026-10-14 — Campaign membership written as `PART_OF_CAMPAIGN` instead of `PART_OF`, which is ResilMesh's topology relationship.
- 2026-10-12 — MalwareBazaar added behind its enable flag, with its own per-run cap.
- 2026-10-11 — Shared-database contract: ownership markers, the GraphQL ownership filter and no UNIQUE constraint on partner-owned labels.
- 2026-10-10 — CISA ICS added behind its enable flag; MISP attributes carry a `tlp:<level>` tag.
- 2026-04-21 — The `rel_type="USES"` compatibility route of `create_misp_relationships_batch` removed.
- 2026-04-18 — Source-identity threat model and the creator-org allowlist for source-truthful timestamps added.
- 2026-04-17 — Scalar `misp_event_id` / `misp_attribute_id` node properties dropped; only the accumulated lists remain.
- 2026-04-15 — Generic `USES` Technique edges split into `EMPLOYS_TECHNIQUE` and `IMPLEMENTS_TECHNIQUE`.
