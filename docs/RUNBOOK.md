# EdgeGuard On-Call Runbook

**Audience:** on-call operator responding to an alert or incident during
a baseline or incremental sync.

**Scope:** the failure modes of the 730-day baseline and the incremental
syncs, the kill-switches that let on-call revert a specific behaviour
without a code change, the baseline-day protocol, and the operating
procedures of the sync, the sources and the reference data.

**Deployment assumption:** this RUNBOOK targets the shipped `docker-compose.yml`
topology. Container names (per `container_name:` in compose):

| Service in compose | Container name |
|---|---|
| `neo4j` | `edgeguard_neo4j` |
| `airflow` | `edgeguard_airflow` (one `airflow standalone` container: the scheduler, triggerer, DAG processor and API server, each a subprocess; tasks run under the LocalExecutor) |
| `airflow_postgres` | `edgeguard_airflow_postgres` |
| `api` | `edgeguard_api` |
| `graphql` | `edgeguard_graphql` |

**MISP is NOT in this compose stack** — it's deployed separately and accessed
via `MISP_URL` (typically a sibling container or external host). MISP-side
operations below assume `docker logs <misp-container>` against your MISP
deployment, not a service in this compose file.

Kubernetes deployments should substitute `kubectl` for `docker` below.

---

## Quick reference — kill-switches

Each kill-switch is read at call time (not at module import), so a new
value takes effect once the Airflow container is recreated with it; no
code change or image rebuild is needed.

| Env var | Default | When to set | What it reverts |
|---|---|---|---|
| `EDGEGUARD_DISABLE_MERGE_COUNTER_INSPECTION` | unset (inspection active) | Result-counter inspection itself throwing (driver API drift, double-consume) — mid-baseline | `_record_batch_counters` short-circuits to a no-op: only the zero-write check stops; the batch's result is still read, so a server error in the batch is still retried and counted. Emits a `[KILL-SWITCH-ACTIVE]` WARN at module import when set so on-call can confirm the flag took effect via `docker logs edgeguard_airflow 2>&1 \| grep -m1 '\[KILL-SWITCH-ACTIVE\]'`. |
| `EDGEGUARD_EARLIEST_IOC_DATE` | `1995-01-01` | Importing pre-1995 corpora; seeing ingest silently drop historical IOCs with a `before earliest-allowed` WARN | Loosens the `_clamp_future_to_now` earliest-date floor. Accepts ISO date (e.g. `1970-01-01`). Invalid values fall back to default with a WARN. It also bounds the source date that dates an indicator for aging (`misp_report_times`). With a lower floor, older `last_seen` dates count, and those indicators may be retired (730 days). |

Set for one run (one-off):

```bash
# Docker Compose deployment: one sync run in the container with the variable set
# (a real sync, run in-process; Airflow records no task state)
docker compose exec -e EDGEGUARD_DISABLE_MERGE_COUNTER_INSPECTION=1 airflow \
  airflow tasks test edgeguard_neo4j_sync run_neo4j_sync
```

Airflow 3 has no `airflow tasks run`. A kill switch for the scheduled runs
goes in `.env`, and the airflow container must be recreated (below).

Or persistent in `.env` at repo root (compose interpolates it into the
airflow service's environment; there is no `env_file`):

```
EDGEGUARD_DISABLE_MERGE_COUNTER_INSPECTION=1
EDGEGUARD_EARLIEST_IOC_DATE=1970-01-01
```

Recreate the affected service (`docker compose up -d airflow` — `restart` does not re-read `.env`) for
the change to take effect. Revert by unsetting the variable and recreating the service the same way.

---

## Prometheus alert → paging severity

| Alert | Severity | Metric / threshold |
|---|---|---|
| `EdgeGuardMispBatchPermanentFailure` | critical | `rate(edgeguard_misp_push_permanent_failure_total[5m]) > 0` for 5m |
| `EdgeGuardMispPushStopped` | critical | `edgeguard_misp_push_stopped_total` rose in the last hour, or appeared for the first time: a MISP push stopped because MISP kept failing for longer than its cap, and the items it did not send wait for a later run; see "MISP push stopped (MISP kept failing)" |
| `EdgeGuardMispSustainedBackoff` | warning | `increase(edgeguard_misp_push_backoff_triggered_total[15m]) > 1` for 15m |
| `EdgeGuardMispHonestNullViolation` | warning | `increase(edgeguard_misp_honest_null_violation_total[1h]) > 100` for 1h |
| `EdgeGuardNeo4jIneffectiveBatch` | critical | `rate(edgeguard_neo4j_merge_ineffective_batch_total[5m]) > 0` for 5m |
| `EdgeGuardNeo4jBatchPermanentFailure` | critical | `rate(edgeguard_neo4j_batch_permanent_failure_total[5m]) > 0` for 5m |
| `EdgeGuardMergeRejectPlaceholderSpike` | warning | `increase(edgeguard_merge_reject_placeholder_total[15m]) > 10` for 15m |
| `EdgeGuardBuildRelationshipsSilentDeath` | critical | a sync completed 15 h 25 min to 36 h ago (every build_relationships attempt has ended) and no build_relationships completion stamped since, while no baseline run is in progress |
| `EdgeGuardApocBatchPartial` | warning | `increase(edgeguard_apoc_batch_partial_total[15m]) > 0` |
| `EdgeGuardMispFetchFallbackActive` | warning | `sum by (branch) (rate(edgeguard_misp_fetch_fallback_active_total{outcome="engaged"}[10m])) > 0` for 10m (sustained fallback engagement signals that the primary `/events/index` is broken) |
| `EdgeGuardMispFetchFallbackHardError` | **critical** | `sum by (branch) (rate(edgeguard_misp_fetch_fallback_active_total{outcome="hard_error"}[5m])) > 0` for 1m (the `_MispFallbackHardError` sentinel was raised; the sync task fails: the baseline's `full_neo4j_sync` at once (`retries=0`), the scheduled `run_neo4j_sync` after its retries) |
| `EdgeGuardNeo4jSyncStale` | warning | `time() - edgeguard_neo4j_sync_last_success_timestamp` above 205200 s (57 h) plus 3 × the part of `edgeguard_neo4j_sync_task_limit_seconds` above 8 h, for 1h: no MISP→Neo4j sync, scheduled or baseline, completed within the longest the daily schedule leaves between two successful syncs (the rest of a run plus the next sync's longest run at the configured limit): syncs have stopped; see "MISP → Neo4j sync schedule" |
| `EdgeGuardNeo4jSyncRunFailed` | warning | `edgeguard_pipeline_errors_total{source="edgeguard_neo4j_sync", error_type="task_failure"}` rose in the last 26 hours (the series start at 0): a task of the daily sync run failed on its last attempt, so that run did not complete; it clears 26 hours after the last failure; see "MISP → Neo4j sync schedule" |
| `EdgeGuardNeo4jFullSyncRequestPending` | warning | `edgeguard_pipeline_errors_total{task="run_neo4j_sync", error_type="full_sync_request_pending"}` rose in the last 3 days, or appeared for the first time: a requested full sync (`NEO4J_FULL_SYNC=true`) failed on its last attempt and the request stands, so no incremental sync runs; it clears 3 days after the last failure, also when the request was resolved earlier (silence it then); see "Requesting a full MISP → Neo4j sync" |
| `EdgeGuardSyncPagedFetchIncomplete` | warning | `edgeguard_sync_events_paged_incomplete > 0` for 10m: the last MISP→Neo4j sync fetched an event in pages and received fewer attribute rows than the MISP index lists; the run is green; see "Large MISP events fetched in pages" |
| `EdgeGuardSyncReportRecordsRejected` | warning | `edgeguard_sync_report_records_rejected_total` rose for a source in the last 4 days (the longest gap between two sync runs), or appeared for the first time: the MISP→Neo4j sync did not take report rows into the graph (binding failed or the row could not be read; a row that no longer binds keeps the node an earlier run wrote); see "Report records in the MISP → Neo4j sync" |
| `EdgeGuardSyncReportErrors` | warning | `edgeguard_sync_report_errors > 0` for 10m: report steps of the last sync failed and the run failed, keeping `last_sync`; see "Report records in the MISP → Neo4j sync" |
| `EdgeGuardSyncRetractionFailed` | warning | `edgeguard_sync_record_retraction_errors > 0` for 10m: the last MISP→Neo4j sync did not take off the graph what MISP no longer holds (more entries than the limit, or a failed read or write); the run failed and kept `last_sync`; see "What MISP no longer holds" |
| `EdgeGuardSyncEventsIncomplete` | warning | more than 1% of the last sync's events brought fewer attributes than the MISP index counts, for 10m: what they no longer list is restricted, not removed; see "What MISP no longer holds" |
| `EdgeGuardSourceAccessDenied` | warning | `edgeguard_collector_skips_total{reason_class=~".+_auth_denied"}` rose in the last 25 h, or appeared for the first time. The provider refuses the source's requests (HTTP 401/403) and the task stays green while nothing is collected: run `python src/source_key_check.py`, renew the key, or check whether the provider blocks this host |
| `EdgeGuardAirflowSchedulerDown` | **critical** | `edgeguard_airflow_component_healthy{component="scheduler"} == 0` for 5m: Airflow reports its scheduler not healthy (also while the metadata database cannot be read); no task starts and runs shown as running do not progress; see "Airflow scheduler or triggerer stopped" (do not pause the DAG) |
| `EdgeGuardAirflowComponentUnhealthy` | warning | `edgeguard_airflow_component_healthy{component!="scheduler"} == 0` for 10m: the triggerer, the DAG processor or the metadata database (the alert's `component` label) is reported unhealthy; see "Airflow scheduler or triggerer stopped" |
| `EdgeGuardAirflowHealthUnreachable` | warning | `edgeguard_airflow_health_up == 0` for 10m: the metrics server has no answer from Airflow's health endpoint, so the scheduler state is unknown |
| `EdgeGuardOtxRetryPulsesWaiting` | warning | `edgeguard_otx_retry_pulses > 0` and `time() - edgeguard_otx_retry_oldest_failure_timestamp_seconds > 86400` for 30m: an OTX pulse whose items MISP did not store has waited on the retry list for more than a day; see "OTX retry backlog and given-up pulses" |
| `EdgeGuardOtxRetryPulsesGivenUp` | warning | `edgeguard_otx_retry_given_up_total` rose in the last 24 h, or appeared for the first time: OTX pulses were given up from the retry list and no scheduled run collects them; see "OTX retry backlog and given-up pulses" |
| `EdgeGuardReportPendingWaiting` | warning | `edgeguard_report_pending_records > 0` and the oldest record on the source's `report_pending` list first failed more than 24 h ago, for 30m; see "OTX report records waiting on report_pending" and "CISA ICS report records waiting on report_pending" |
| `EdgeGuardReportPendingGivenUp` | warning | `edgeguard_report_pending_given_up_total` rose for a source in the last 24 h, or appeared for the first time: report records were given up from `report_pending` |

Verify alerts load cleanly on baseline day:

```bash
promtool check rules prometheus/alerts.yml
```

---

## Top 8 failure modes

Each entry: symptom → detection signal → remediation.

### 1. MISP batch permanent failure (5xx exhaustion)

- **Symptom.** One or more push batches (500 attributes by default) failed after the retries. The
  attributes of such a batch that MISP does not hold are lost; all of them are lost when what MISP
  holds could not be looked up after the last answer. Post-baseline
  `MATCH (i:Indicator) WHERE 'alienvault_otx' IN i.source RETURN count(i)` is lower than the
  `edgeguard_indicators_collected_total{source="otx"}` counter value.
- **Prom alert.** `EdgeGuardMispBatchPermanentFailure` — critical.
- **Log probe.** `docker logs edgeguard_airflow 2>&1 | grep -F 'counted as failed and continuing' | tail -20`
  (each line, `Batch <n> for event <id> failed after retries (…) — N of M attribute(s) counted as
  failed and continuing`, gives how many attributes of the batch counted as failed).
- **Root cause.** MISPWriter's `@retry_with_backoff(max_retries=3)` gave
  up after four attempts (the first and three retries), or after fewer when the next wait would have
  reached the push's cap on failure time ([MISP push stopped](#misp-push-stopped-misp-kept-failing)).
  Typical triggers: MISP PHP memory_limit below
  event-size threshold, MySQL `innodb_buffer_pool_size` too small for
  working set, MISP worker OOM.
- **Remediation.**
  1. Check MISP container memory: `docker stats <your-misp-container> --no-stream`
  2. Check MISP logs for OOM/segfault:
     `docker logs <your-misp-container> 2>&1 | grep -iE "out of memory|segfault|killed"`
  3. Tune per `docs/MISP_TUNING.md § TL;DR — Apply these on the MISP container`
  4. No scripted batch-replay exists. For a scheduled run, trigger the DAG
     that runs the source: OTX `edgeguard_pipeline`; CISA and VirusTotal
     `edgeguard_medium_freq`; NVD `edgeguard_low_freq`; MITRE, CISA ICS,
     AbuseIPDB, ThreatFox, URLhaus, Feodo, SSL Blacklist and MalwareBazaar
     `edgeguard_daily` (for example
     `docker compose exec airflow airflow dags trigger edgeguard_daily`).
     MISP de-duplicates what it already holds. A scheduled DAG collects only
     its incremental window, not a baseline's days. For a baseline, clear the
     collector task in the baseline run, without downstream tasks. If the run
     has ended `success` and released the lock, clear `baseline_start` first
     and the collector after it has succeeded (§ 7a). The data then reaches
     Neo4j at the next sync, or at once with
     `docker compose exec airflow airflow dags trigger edgeguard_neo4j_sync --conf '{"force_sync": true}'`.

### 2. MISP sustained backoff (flap vs overload)

- **Symptom.** Ingest stalling in waves of about 5 minutes (a cooldown
  ends after its first 30 s step when MISP answers a light request);
  incremental runs taking longer than usual (`EdgeGuardPipelineDurationHigh`).
  When the failures go on, the push stops at its cap
  ([MISP push stopped](#misp-push-stopped-misp-kept-failing)).
- **Prom alert.** `EdgeGuardMispSustainedBackoff` — warning.
- **Log probe.** `docker logs edgeguard_airflow 2>&1 | grep -E '\[PUSH\] [0-9]+ consecutive 5xx failures' | tail -20`
- **Root cause.** MISP backend is sustained-degraded (not a transient
  flap — the adaptive backoff distinguishes them).
- **Remediation.** Same as (1) — this is usually the early-warning
  before (1) fires.
- **Not this failure mode.** `[STORED-AFTER-5XX]` warnings on every batch
  to one large event (the OTX event of a long baseline): MISP saved each
  batch and then ran out of PHP memory building its answer, which lists the
  whole event. The writer found the batch in the event and counted it as
  pushed, so nothing is lost and no cooldown follows. Raise MISP's
  `memory_limit` ([MISP_TUNING.md § Event size](MISP_TUNING.md#event-size)).
  Probe: `docker logs edgeguard_airflow 2>&1 | grep -F '[STORED-AFTER-5XX]' | tail -5`.

### 3. Honest-NULL violation (collector forging timestamps)

- **Symptom.** The indicator aging dates a report by the source's
  `last_seen` (capped at the MISP timestamp); a collector
  that stores the run's time there makes every indicator look newly
  reported — everything looks ~1 day old regardless of actual source
  age (`aging_basis = 'source_date'`, tier 0).
- **Prom alert.** `EdgeGuardMispHonestNullViolation` — warning (fires
  when a specific (source, field) pair exceeds 100 violations/hour).
- **Log probe.**
  ```bash
  docker logs edgeguard_airflow 2>&1 | grep "\[honest-NULL\]" | tail -50
  ```
  (the log prefix is literally `[honest-NULL]` — search
  `src/collectors/misp_writer.py` for `[honest-NULL]` to find the
  emit site; line numbers drift, the prefix doesn't.)
- **Root cause.** The honest-NULL validator caught a collector calling
  `datetime.now()` as a fallback when the source feed was silent on a
  timestamp. The violation log line names the source + field.
- **Remediation.**
  1. Identify the (source, field) pair from the log lines or from
     `edgeguard_misp_honest_null_violation_total{source=...,field=...}`
  2. Inspect the named collector's extraction path for
     `datetime.now()` / `datetime.utcnow()` fallbacks.
  3. Remove the fallback — pass `None` through (honest-NULL).
  4. Ship the fix as a hotfix; do NOT disable the validator.

### 4. Neo4j ineffective-batch (silent write failure)

- **Symptom.** Incremental sync task reports success, but post-run
  `MATCH (n:Label) RETURN count(n)` shows no growth for that label.
- **Prom alert.** `EdgeGuardNeo4jIneffectiveBatch` — critical.
- **Log probe.** `docker logs edgeguard_airflow 2>&1 | grep "\[MERGE-INEFFECTIVE\]" | tail -20`
- **Root cause.** Three common triggers:
  1. Source node missing (the SOURCED_FROM MATCH returns zero rows; the
     per-row edge MERGE silently never runs).
  2. Constraint violation on primary MERGE key.
  3. Schema drift (new MISP attribute type, stale Cypher).
- **Remediation.**
  1. Confirm Source node exists:
     ```bash
     docker compose exec neo4j cypher-shell \
       "MATCH (s:Source {source_id: '<source>'}) RETURN s"
     ```
     If empty, re-run `ensure_sources()` via the standalone CLI:
     ```bash
     docker compose exec airflow python src/neo4j_client.py --bootstrap-sources
     ```
     (`--bootstrap-sources` runs
     `ensure_sources() + create_constraints() + create_indexes()` as a
     one-shot. The invocation is `python src/neo4j_client.py …`,
     not `python -m src.neo4j_client …`, because the module form needs an
     `src/__init__.py`, which does not exist in the repository.)
  2. Tail Neo4j log for constraint violations:
     `docker logs edgeguard_neo4j 2>&1 | grep -i constraint | tail -20`
  3. For schema drift: diff the failing Cypher against
     `src/neo4j_client.py` MERGE site; add the missing property coalesce.

### 5. Neo4j batch PERMANENT failure (retry exhaustion)

- **Symptom.** A MERGE batch gave up after exponential-backoff retries
  or hit a non-retryable exception. Up to 1000 rows of the batch are not
  written, and the sync task fails with the count in its reason
  (merge/load errors). The alert fires within 5 minutes.
- **Prom alert.** `EdgeGuardNeo4jBatchPermanentFailure` — critical. Fires
  within 5m of the first occurrence; label includes `reason` = `retries_exhausted`
  or `non_retryable`.
- **Log probe.**
  ```bash
  docker logs edgeguard_airflow 2>&1 | grep "\[BATCH-PERMANENT-FAILURE\]" | tail -20
  docker logs edgeguard_airflow 2>&1 | grep "\[BATCH-RETRY\]" | tail -20  # see retry attempts preceding
  docker logs edgeguard_airflow 2>&1 | grep "\[CVE-BATCH-FALLBACK\]" | tail -20  # CVE batches written one at a time
  ```
- **Root cause by reason label.**
  - `retries_exhausted` → Neo4j overloaded. Three retries (2s→4s→8s) didn't recover. GC pause, lock contention, cluster failover.
  - `non_retryable` → schema / constraint / syntax error. Won't be fixed by retrying.
- **What reaches this path.** Also an error the server reports while it executes or
  commits a batch (deadlock, lock or transaction timeout, constraint violation, a value it cannot
  convert), which arrives with the statement's result. The batch MERGEs, the single-item merges and the other writes read
  their result where their retry and error handling see it: a deadlock is retried, a terminal error
  is counted or returned to the caller. The lines that name such a failure:
  - `[BATCH-PERMANENT-FAILURE]`: the batch (label, source, rows) and the server's error.
  - `[MERGE-RETURNED-FALSE]`: the sync's line naming the entity whose single-item merge failed with a
    terminal error by its MISP attribute uuid, never by a name, a CVE id or an ATT&CK id
    ([TLP_LEVELS.md](TLP_LEVELS.md#what-the-logs-name)). The client's line before it gives the error's class and code
    with the node's uuid and the source: `merge_node_with_source FAILED` when the node MERGE failed or the
    writer refused the node's record inputs, `SOURCED_FROM relationship error (terminal)` when its source
    link failed (a source timestamp the server cannot convert; a stored record or fact entry not of the
    entry form fails no write: the write skips it, "Link inputs on `SOURCED_FROM`" below). A failure line
    prints the server's message only for the errors that cannot quote a value (a syntax error, a deadlock, a memory
    limit); for the others look the node up by its uuid, or set `EDGEGUARD_LOG_FULL_ERRORS=true` for one run
    ([TLP_LEVELS.md](TLP_LEVELS.md#what-the-logs-name)).
  - `merge_node_with_source failed after 4 attempts`: a retryable error (a deadlock, a lost
    connection) that persisted through the retries; the sync then logs an `Error syncing ...` WARNING
    and counts the entity as an error.
  - The CVE sub-writes (the CVSS sub-nodes, the NVD-owned data, the CVE score, which
    `merge_cve` runs after the node MERGE) follow the same rule. A terminal error logs `Failed to merge
    <label> for CVE <node uuid> (terminal)`, `Failed to replace the NVD data of CVE <node uuid>
    (terminal)` or `Failed to set the CVSS score of CVE <node uuid> (terminal)` at ERROR with the class
    and code of the server's error; the other sub-writes
    still run (the score is derived last from the sub-nodes there are), `merge_cve` returns False and
    the sync logs `[MERGE-RETURNED-FALSE]` for the CVE and counts it as an error. A retryable error is
    retried; one that persists logs `_merge_cvss_node failed after 4 attempts` (or
    `_replace_nvd_owned_cve_data`, `_set_cve_score_from_cvss`), and the sync logs `merge_cve error
    (attribute=<uuid>)` (a CVE with CVSS) or `Error syncing plain CVE` and counts it as an error.
    A malformed CVSS payload in an attribute's `NVD_META` is not a write error: the sync checks each
    payload when it reads the attribute, reads one that is not a JSON object as absent and drops an
    entry that is not a property (a map or list value, a name with other characters than letters,
    digits and underscores, a name the writer keeps for itself: the sub-node's own properties such
    as `uuid`, `cve_id` and `tag`, and the arguments of the statement call, `query`, `parameters`,
    `timeout` and `self` (`CVSS_PAYLOAD_RESERVED_NAMES` in `src/neo4j_client.py`), a number that is
    not finite: `Infinity`, `-Infinity`, `NaN` or `1e309` in the JSON), reads a payload left without
    a base score as absent, and logs `[META] NVD_META.<payload> of attribute <uuid> ...` at
    WARNING with the CVSS score names it dropped and the number of the others;
    the CVE counts as synced. Correct the
    attribute's comment in MISP if the payload should be there.
  - The sync writes the CVEs of a chunk in batches of up to 500 (`merge_cves_batch`), each batch in one
    transaction. A batch whose transaction fails (a terminal error on one of its statements, often
    caused by one record of the batch, or a retryable error that persists through three retries) has
    written nothing, and its CVEs are then written one at a time by `merge_cve`, with the lines and the
    accounting above. The batch logs `_write_cve_batch failed with non-retryable error: <class> [<code>]`
    or `_write_cve_batch failed after 4 attempts` at ERROR, then `[CVE-BATCH-FALLBACK] The batched
    write of N CVEs failed (<class> [<code>]) — nothing of it was written; writing them one at a time` at
    WARNING; `[CVE-BATCH-FALLBACK] merge_cves_batch raised …` (WARNING) means the batch writer itself
    raised, and the CVEs of the list are written one at a time the same way. These lines alone lose
    nothing: a CVE that fails in `merge_cve` as well gets its own line (`[MERGE-RETURNED-FALSE]`,
    `merge_cve error`, `Error syncing plain CVE`) and counts as an error. The sync logs those lines
    after the writes of the whole list (the CVEs with CVSS, then the others), so match them to the
    client's lines by the CVE: the sync names the MISP attribute, the client the uuid of the `CVE` node.
    The run summary reports `CVE batches written one CVE at a time after a
    failed batched write: N (M CVEs; …)`, 0 when no batch fell back, and
    `edgeguard_neo4j_cve_batch_fallback_total{reason}` counts the batches (`retries_exhausted`,
    `non_retryable` or `batch_writer_error`; no alert reads it).
- **Remediation.**
  1. If `retries_exhausted`: pause the DAG, let Neo4j recover, manually
     re-trigger the sync task once load drops. Consider raising the Neo4j
     heap (`NEO4J_HEAP_MAX` in `.env`, which compose passes as
     `NEO4J_server_memory_heap_max__size`; recreate the neo4j service) and
     `innodb_buffer_pool_size` on MISP's MySQL.
  2. If `non_retryable`: the line gives the error's class and code. For its text set
     `EDGEGUARD_LOG_FULL_ERRORS=true` for one run, or check the Neo4j logs:
     `docker logs edgeguard_neo4j --tail=200 | grep -iE "error|exception"`.
     This is a code bug: file an issue and ship a hotfix.
  3. If CVE batches fall back on more than an occasional run (the run summary's count above 0, or
     `edgeguard_neo4j_cve_batch_fallback_total` rising): each such batch takes the per-CVE write
     time, so batches that keep falling back bring the sync back to that speed against its task limit
     (§ *Requesting a full MISP → Neo4j sync*, Duration). By the counter's `reason`:
     `retries_exhausted` → Neo4j is overloaded, as in 1. `non_retryable` → read the code of the server error in
     the `_write_cve_batch failed with non-retryable error` line. When a `[NEO4J-TIMEOUT] …
     [CVE-BATCH] batched write of N CVEs` line comes before it, the batch reached its transaction
     timeout (a timeout is not retried): see § *Neo4j statement timeouts* (Neo4j load or memory, or
     raise `EDGEGUARD_NEO4J_READ_TIMEOUT`). Otherwise, when a CVE of the batch then fails in
     `merge_cve` too, its own lines name it, and the record sends its whole batch to the per-CVE path
     at every sync that writes its attribute (every full sync, and an incremental sync when the
     attribute changed in its window) until its attribute is corrected in MISP or the cause is fixed;
     when none fails, the batch statement itself is at fault: file an issue with the logged error.
     `batch_writer_error` → a defect of the batch writer: file an issue with the logged exception.

### 6. Placeholder-name MERGE spike (feed regression or attack)

- **Symptom.** Growing volume of `[MERGE-REJECT]` WARN log lines OR
  `[MERGE-PLACEHOLDER-REJECTED]` INFO log lines (the latter is the
  sync loop's equivalent: per-event placeholder rejections that
  are counted and do not fail the sync — the graph is SAFE);
  Malware / ThreatActor node count flatlined despite sync activity.
- **Prom alert.** `EdgeGuardMergeRejectPlaceholderSpike` — warning
  (fires when `increase(edgeguard_merge_reject_placeholder_total[15m]) > 10` per (label, source)).
- **Log probe.**
  ```bash
  docker logs edgeguard_airflow 2>&1 | grep "\[MERGE-REJECT\]" | \
    sed -nE 's/.*\[MERGE-REJECT\] (Malware|ThreatActor) .*Source=([A-Za-z0-9_-]+).*/\1 \2/p' | \
    sort | uniq -c | sort -rn | head
  ```
  (counts per label and source, as the alert does; the Indicator and
  `mitre_id` rejects carry no source and are not counted).
- **Root cause.** A collector is emitting Malware / ThreatActor nodes
  with placeholder names (`unknown`, `N/A`, `generic`, `malware`, `apt`,
  `trojan`, …). Feed regression (upstream schema change) or, in the
  worst case, an adversary injecting malicious `Malware{name:"unknown"}`
  nodes to cause false-attribution storms via Q9 edges. See
  `src/node_identity.py:_REJECTED_PLACEHOLDER_NAMES` for the full
  blocklist.
- **Remediation.**
  1. Identify the offending collector from the `source` label on the
     alert / the log line source=... field.
  2. If feed regression: file an issue against the feed upstream;
     extend the collector's normalization to skip placeholder names
     before they reach `merge_malware()`.
  3. If suspected injection: freeze the source and inspect that MISP
     event's attributes.
  4. The merge-time reject blocks the new writes — the graph is safe.
     Focus on WHY the collector started emitting.

### 7. Baseline chain stopped after a failed step; postcheck

**7a. Collectors, `full_neo4j_sync`, `build_relationships` and `run_enrichment_jobs` refuse to run.**

- **Symptom.** The `tier1_core` / `tier2_feeds` collector tasks (a
  flag-guarded source that is switched off still skips) and
  `full_neo4j_sync` fail at start, without their retry, with `[BASELINE] <step>: baseline_start
  is <state> in this run — refusing to run after a failed baseline_clean /
  baseline_start` (or `... did not succeed (no XCom marker) ...`), or with
  `... no baseline holds the baseline lock ...` (the collectors and the three
  writers), or `... is held by <holder>, not by this run ...` (the three
  writers only: `full_neo4j_sync`, `build_relationships` and
  `run_enrichment_jobs`; the collectors stand down instead and succeed).
- **What it means.** `baseline_clean` or `baseline_start` did not succeed
  in this DAG run. The tier groups and `full_neo4j_sync` keep
  `trigger_rule=ALL_DONE`, so that one failed source does not stop the
  others; that rule also fires after an upstream failure, so without the
  guard every collector and the full sync would run on an un-wiped store.
  The guard reads the task states of this run from Airflow 3; only where
  Airflow reports none (Airflow 2, or a failed call) does it read the XCom
  marker that `baseline_start` returns on success. A marker left by an
  earlier success therefore does not count, and a `baseline_start` marked
  success by hand does.
- **Triage.** Read the `baseline_clean` log. The clean step's time limit is
  60 minutes (`execution_timeout`). It deletes Neo4j relationships
  in batches of 50,000 before the node batches (a single node batch holding
  hub nodes ran a 2 GB heap out of memory), and it waits up to
  `EDGEGUARD_MISP_DELETE_TIMEOUT_SEC` (default 900 s) for each MISP event
  delete, because MISP deletes an event's attributes inside the request
  (the OTX event of a 730-day baseline holds about 150,000 attributes;
  the writer splits other sources' events at `EDGEGUARD_MISP_EVENT_SPLIT_ABOVE`,
  20,000).
  Fix the cause, then clear `baseline_clean` together with its downstream
  tasks (it has `retries=0`); the run resumes under the baseline lock it
  still holds.
  A refusal before the wipe (`[BASELINE_CONF]` typo of `fresh_baseline`,
  invalid `wipe_scope`, `BASELINE_CLEAN refused` by the backup gate) wipes
  nothing and releases the lock, so the corrected trigger is
  not refused by it: trigger the baseline again with the corrected conf, or,
  after an environment fix (`EDGEGUARD_LAST_BACKUP_AT` set and the container
  recreated), clear `baseline_clean`, which takes the lock again before the
  wipe. Clear it rather than marking it success: a `baseline_clean` marked
  success skips the wipe. `baseline_start` takes the lock again in either
  case. A `baseline_start` marked success by hand takes nothing: the
  collectors, `full_neo4j_sync`, `build_relationships` and
  `run_enrichment_jobs` then refuse with `no baseline holds the baseline
  lock`; clear `baseline_start`, which takes it, then those tasks. While
  another baseline holds the lock (another DAG run), the collectors of this
  run stand down
  (`[BASELINE] <SOURCE> NOT collected — the baseline lock is held by another
  run`; the task succeeds), but `full_neo4j_sync`, `build_relationships` and
  `run_enrichment_jobs` run whatever the collectors' outcome, so they refuse
  unless the lock names this run: `the baseline lock (...) is held by
  <holder>, not by this run (...)`, so that `full_neo4j_sync` does not write
  a full MISP → Neo4j sync during the other baseline's wipe or refill. Let
  that baseline finish (remove the sentinel only if it is
  stale); to go on with this run, clear `baseline_start`, then those tasks.

**7b. Postcheck on Airflow 3 (the shipped image).**

- **Symptom.** `baseline_postcheck` fails with `[BASELINE-POSTCHECK]
  upstream task(s) did not succeed: {...}` (or `... (no XCom marker)`),
  after a warning that the upstream-state introspection failed.
- **What it means.** Airflow 3's task instance has no `get_dagrun()`, so
  the skip path of 7c does not run. The postcheck reads the states of
  `full_neo4j_sync`, `build_relationships` and `run_enrichment_jobs` in this
  run, or, where Airflow reports none, the XCom markers they return on
  success, and fails when one did not succeed. It fails rather than skips
  because Airflow derives the run state from the leaf tasks and a skipped
  leaf counts as success, so a skipped postcheck would let such a run end
  `success` with `run_enrichment_jobs` failed.
- **Triage and re-run.** Fix the cause the log of the failed task names, then clear
  that task with its downstream tasks. When `run_enrichment_jobs` failed, clear
  `build_relationships` with its downstream tasks instead: a merge the failed task
  committed may have closed links that only a build compiles, and a second
  enrichment run finds nothing to merge and succeeds with them closed.

**7c. Baseline postcheck skipped due to upstream failure — Airflow 2 only, not supported.**

- **Applies to.** Only an Airflow 2 deployment, whose task instance has
  `get_dagrun()`. EdgeGuard runs on Airflow 3 (`requirements.txt` pins
  `apache-airflow~=3.4.1`; the image, `Dockerfile.airflow`, runs 3.4.1), where
  this path cannot run: the postcheck fails the run as described in 7b.
- **Symptom.** Airflow `baseline_postcheck` task log contains a
  `[BASELINE-POSTCHECK-SKIPPED]` ERROR line; postcheck task state =
  `skipped` instead of `success` / `failed`.
- **What it means.** An upstream task in the baseline chain
  (`full_neo4j_sync`, `build_relationships`, or `run_enrichment_jobs`)
  failed (or itself was upstream_failed / skipped). The sentinel
  in `assert_baseline_postconditions` detected this state and raised
  `AirflowSkipException` — INTENTIONALLY abstaining from running
  invariants because they would trivially violate (Campaign=0,
  Indicator=0, Source=0) for upstream reasons, NOT a real data-integrity
  breach. The skip propagates to `baseline_complete` and to
  `baseline_release_lock`, the run's only leaf task; Airflow derives the
  run state from the leaf tasks and counts a skipped leaf as success, so
  the run ends `success`, not `failed` (7b states the
  same rule). No alert reports it: `EdgeGuardDAGRunFailures` counts
  failures of the scheduled collector and sync tasks only, never a baseline
  run, on Airflow 3 as well. The baseline lock is pruned once its liveness
  check reads the run state `success`. On this path the run state does not
  show the failure; the postcheck log does.
- **What it does NOT mean.** It does NOT mean an invariant violation.
  Don't investigate the invariants (INV-1 to INV-7, 7d) as the root cause.
- **Triage.**
  1. Read the upstream-state table in the same log line:
     `State table: {'full_neo4j_sync': 'failed', 'build_relationships':
     'upstream_failed', ...}` — the FAILED entry is the actual cause.
  2. Pull that task's log and triage from there.
  3. Placeholder rejections do not fail `full_neo4j_sync`: they surface as
     `[MERGE-PLACEHOLDER-REJECTED]` INFO lines (§ 6).

**7d. Postcheck invariant violated.**

- **Symptom.** `baseline_postcheck` fails with `Baseline post-check failed
  (N violations) — INV-4, INV-6. ... The baseline lock stays held
  (baseline_release_lock runs only after a successful run)`. The ERROR line
  above it, `[BASELINE-POSTCHECK] N invariant violation(s):`, gives one line
  per violation with its numbers and the recovery.
- **What it means.** `full_neo4j_sync`, `build_relationships` and
  `run_enrichment_jobs` succeeded, but the graph does not hold what the run
  collected or what the writers derive from it. The run is `failed`;
  `baseline_complete` and `baseline_release_lock` do not run, so the baseline
  lock stays held and the scheduled DAGs keep skipping. The same task log
  gives the numbers of each invariant on INFO lines (`INV-4 ATT&CK shape`,
  `INV-5 CVE score coverage`, `INV-6 delivery`, `INV-7 report records`, also
  on a run that passes)
  and one WARNING table of the collectors that delivered nothing in this run,
  each with its reason: `skipped (<skip_reason_class>)`, `failed (status
  success=false)`, `task <state>` (the task's Airflow state when it did not
  succeed, such as `failed`, `upstream_failed` or `skipped`), `task not run`
  (no state in this run, such as a task cleared and not yet run again) or
  `no status returned`. A collector in that
  table fails the run only when `EDGEGUARD_BASELINE_REQUIRED_SOURCES` names
  its source.
- **Invariants and recovery.** The run still holds the lock, so a cleared
  task runs under it (§ 7a). Clear a collector task alone (Airflow UI: the
  task in that DAG run → Clear, with downstream and upstream not selected),
  because its downstream tasks include the rest of its tier and the full sync.

  | Invariant | Fails when | Cause and recovery |
  |---|---|---|
  | INV-1 | actors qualify for a campaign (`campaign_evidence`, with the shared malware of `EDGEGUARD_CAMPAIGN_SHARED_MALWARE_ACTORS`) and the graph holds no `Campaign` | `build_campaign_nodes` failed: read the `run_enrichment_jobs` log; clear `run_enrichment_jobs` with its downstream tasks |
  | INV-2 | no `Indicator` | the sync wrote nothing: MISP allowlist (`EDGEGUARD_TRUSTED_MISP_ORG_UUIDS` lacks the organisation of `MISP_API_KEY`: `[FETCH] … not read: their creator organisation`) and `[MERGE-INEFFECTIVE]` lines in the `full_neo4j_sync` log; clear `full_neo4j_sync` with its downstream tasks |
  | INV-3 | no `Source` | `ensure_sources()` never ran: the sync creates the Source nodes when it connects, and does not start when it cannot; read the `full_neo4j_sync` log, then clear `full_neo4j_sync` with its downstream tasks |
  | INV-4 | on every run: a kill-chain phase whose `Tactic` exists has no `IN_TACTIC`, or a `uses_techniques` claim whose `Technique` exists has no `EMPLOYS_TECHNIQUE` (ThreatActor) or `IMPLEMENTS_TECHNIQUE` (Malware, Tool) with `match_type` `mitre_explicit`. On every run too: a technique pair an OTX report states through its report links has no `EMPLOYS_TECHNIQUE` / `IMPLEMENTS_TECHNIQUE` link (check 19a's count; a pair a partner's link of the type joins is the partner's and does not count; not judged while the graph holds no OTX report node). On an unlimited run (`collection_limit` 0) also: a technique's phases reach no `Tactic` (a phase whose `Tactic` is closed in MISP does not count), the open MITRE nodes of a label carry not one `uses_techniques` claim, or `collect_mitre` delivered and the graph holds no `Technique` | Missing links (`IN_TACTIC`, `EMPLOYS_TECHNIQUE`, `IMPLEMENTS_TECHNIQUE` lines): `build_relationships` did not write them; read its log (`IN_TACTIC` and a Tool's `IMPLEMENTS_TECHNIQUE`: its `[LINK-COMPILE]` lines, [Link compiler](#link-compiler-link-compile)), then clear `build_relationships` with its downstream tasks. Missing claims or techniques (`tactic claims`, `<label> claims`, `ATT&CK shape` lines): they were lost between `collect_mitre` and the graph; read the `collect_mitre` and `full_neo4j_sync` logs, then clear `tier1_core.collect_mitre` alone and, once it has succeeded, `full_neo4j_sync` with its downstream tasks. A limited run is judged on the links only: a collection limit cuts the ATT&CK actors and software. A missing `otx_pulse` link (`<type> (otx_pulse)` line): read the `[LINK-COMPILE]` lines of the kind in `build_relationships` (§ OTX technique links), then clear `build_relationships` with its downstream tasks |
  | INV-5 | `collect_nvd` delivered in this run, and fewer than half of NVD's open non-rejected CVEs (judged from 100) have a CVSS sub-node | the sync wrote the CVEs without their scores (`_write_cve_batch` and `[CVE-BATCH-FALLBACK]` lines in the `full_neo4j_sync` log, § 5) or NVD delivered no metrics (`collect_nvd` log); clear `full_neo4j_sync` with its downstream tasks |
  | INV-6 | a collector task that succeeded with a status of `success`, not `skipped`, and a count of N leaves fewer than 0.9 × N `SOURCED_FROM` edges of its items at its `Source` node (the report nodes' own edges, `(+R report)` in the INFO line, do not count); a source named in `EDGEGUARD_BASELINE_REQUIRED_SOURCES` that has a collector in the baseline DAG holds no `SOURCED_FROM` edge (`virustotal` has none and is not judged); a collector reports a source name `src/source_registry.py` does not know | Items lost between the collector and the graph: compare the collector's count (`Done. Returned value was` in its task log) with the attributes of the source's MISP events. When MISP holds them, clear `full_neo4j_sync` with its downstream tasks; when it lacks them, clear the collector task alone first (§ 1, § 2). A required source that delivered nothing: the WARNING table gives the reason (a missing or rejected key: `python src/source_key_check.py`; an outage: the collector's log); correct it, clear the collector task alone and, once it has succeeded, `full_neo4j_sync` with its downstream tasks |
  | INV-7 | the OTX or CISA ICS collector pushed report records in this run (`report_counts.records` above 0) and: the `full_neo4j_sync` XCom holds no `report_records`; the `ThreatReport` / `VulnerabilityAdvisory` nodes are not the records the sync wrote or found unchanged (a WARNING on an additive baseline); the sync rejected or found invalid a report row (fresh baseline; an item of MISP's answer that is no report row, and a row whose record another listed row also holds, are WARNINGs: neither is a row EdgeGuard wrote badly, and each record is one node); fewer nodes than the records the collector settled in MISP less the rejected rows; a record an item's `SOURCED_FROM` cites has no node and is on neither `report_pending` nor `report_not_in_misp` (a WARNING on an additive baseline); a report text is over its cap or raw text is stored; a restricted (amber, red) report holds text, a sector label or an edge with stated text | The sync did not read or write the records: `grep -F '[REPORT-SYNC'` in the `full_neo4j_sync` log gives the summary line and the failed step (listing, org, node write, reconcile; § "Report records in the MISP → Neo4j sync"). Rejected or invalid rows on a fresh baseline: `grep -F '[REPORT-SYNC-REJECTED]'` and `grep -F '[REPORT-SYNC-INVALID]'` name the reason and the uuids (their counts sum to the rows). An unreadable item: `grep -F '[REPORT-SYNC-ITEM]'` names the events; read the event's `/eventReports/index/event_id:<id>/context:all` answer in MISP, and clear `full_neo4j_sync` if it was a passing fault (a record the item hid shows as fewer nodes than the records settled, or as a cited ref without its node). A duplicate row: `grep -F '[REPORT-SYNC-DUPLICATE]'` names the record and its two events; MISP should hold the uuid in one of them. Then clear `full_neo4j_sync` with its downstream tasks. Text over its cap or on a restricted report is a writer defect: run the acceptance script (checks `report_text_within_cap`, `restricted_reports_carry_no_text`), which lists the nodes; do not accept the graph. The WARNING lines list the records still on `report_pending` and those given up (`edgeguard checkpoint status`), and the checks not exercised (no amber report, no cut description) |

  A clear of `full_neo4j_sync` reads every MISP event again (its limit is
  6 h by default, `EDGEGUARD_BASELINE_SYNC_TIMEOUT_HOURS`) and runs `build_relationships` and the enrichment again.
- **Accept the graph as it is.** When the violation is understood and the
  graph is to be kept (for example a source whose provider delivered less),
  mark `baseline_postcheck` success (the task → Mark state as → success) and
  clear `baseline_complete` with its downstream task; `baseline_release_lock`
  then releases the lock.
- **Abandon the run.** A failed run keeps the lock until the age cap
  (`EDGEGUARD_BASELINE_LOCK_MAX_AGE_SEC`, 48 h); remove it by hand as
  "Baseline launch path and the baseline lock" describes, then trigger a new
  baseline.

### 8. MISP fetch fallback (`_MispFallbackHardError`)

- **Symptom (alert path).** `EdgeGuardMispFetchFallbackHardError`
  fires (severity=critical), OR `EdgeGuardMispFetchFallbackActive`
  fires for >10 minutes (severity=warning), OR
  `MISPToNeo4jSync.run()` traceback shows
  `_MispFallbackHardError: MISP fallback ... on page N`.
- **Symptom (log path).** Grep `[MISP-FETCH-FALLBACK-ACTIVE]` —
  emitted when the primary `/events/index` path errors and the
  PyMISP / requests-restSearch fallback engages. Grep
  `[MISP-FETCH-FALLBACK]` for per-page activity / per-failure
  detail (the sentinel raise's log line is here).
- **What it means.** EdgeGuard's primary MISP `/events/index` path
  failed (auth, 5xx, schema drift, broken sync user). The fallback
  paginated through PyMISP / `restSearch` BUT hit one of four
  hard-failure modes:
  1. **errors-payload mid-pagination** — MISP returned HTTP 200 with
     `{"errors": ...}` (typical: ACL filter matched zero, broken
     sync user, malformed query).
  2. **unexpected payload type** — MISP returned a non-list, non-
     dict-with-response payload (typical: server-side schema bug or
     proxy injecting an HTML error page). A `restSearch` page that is
     not JSON at all raises `restSearch answered non-JSON on page N`.
  3. **non-200 mid-pagination** — `response.status_code != 200` on
     a page after the first (typical: MISP-PHP-FPM exhaustion partway
     through a 50-page walk). A `restSearch` request that fails with
     an error other than a timeout or a dropped connection (for
     example a redirect loop) counts the same way and raises
     `MISP fallback restSearch failed on page N (M events collected):
     <error>`. A timeout or a dropped connection re-runs the
     listing four times first and then fails the task with the
     `requests` error, without `hard_error`.
  4. **safety-cap hit** — fallback paginated through
     `_FALLBACK_MAX_PAGES = 200` (~100K events) without hitting a
     short-read terminator. MISP legitimately has more events than
     the cap allows.
- **What it does NOT mean.** It does NOT mean the data was silently
  truncated — that's exactly the failure mode the sentinel exists
  to prevent. The Airflow task is FAILED (the baseline's `full_neo4j_sync`
  has `retries=0`; the scheduled `run_neo4j_sync` fails after its two
  retries), no partial baseline was committed.
- **Triage.**
  1. Identify which branch raised — the alert label `branch` is
     `pymisp` or `rest_search`. Pipeline log line will reference the
     same. PyMISP-only failures often indicate library/version
     incompatibility; `rest_search` failures are pure HTTP/payload.
  2. Pull the surrounding `[MISP-FETCH-FALLBACK]` log lines for
     the page number + good-pages count + raw error payload.
  3. **For mode (1) errors-payload:** check MISP user permissions,
     ACL config, `EDGEGUARD_MISP_EVENT_SEARCH` env var (default
     "EdgeGuard", also used when the value is empty; a value that matches
     no EdgeGuard event title makes the fallback list nothing).
  4. **For mode (2) unexpected payload:** check upstream proxy
     (Cloudflare / nginx) is not interposing an HTML error page on
     5xx. Test directly: `curl -s -H "Authorization: $MISP_API_KEY"
     "$MISP_URL/events/restSearch" -d '{"limit":1,"metadata":true}' -H "Content-Type:
     application/json" | head`.
  5. **For mode (3) non-200 mid-pagination:** investigate MISP
     backend health (PHP-FPM workers, MariaDB connection pool,
     OOM). MISP-PHP-FPM exhaustion caused it on the baseline of
     2026-04-19; scale workers. `EDGEGUARD_MISP_PAGE_SIZE` (default 500) sizes only
     the primary `/events/index` pages; the fallback pages are fixed at
     500 (`_FALLBACK_PAGE_SIZE`). When you lower it, raise
     `EDGEGUARD_MISP_MAX_PAGES` so that the product still exceeds the
     number of MISP events.
  6. **For mode (4) safety-cap hit:** if MISP legitimately has >100K
     EdgeGuard events (on a MISP older than 2.4.177, >100K events of any
     kind: it ignores the fallback's `eventinfo` filter, and the
     EdgeGuard rows are then picked client-side), raise `_FALLBACK_MAX_PAGES` in
     `src/run_misp_to_neo4j.py` and redeploy. Otherwise (probably a
     loop bug or a misconfigured `EDGEGUARD_MISP_EVENT_SEARCH`),
     fix the root cause.
- **Re-run.** In `edgeguard_neo4j_sync`, Airflow retries
  `run_neo4j_sync` itself (`retries=2`). After the last attempt, fix the
  cause and let the next scheduled run sync, or trigger
  `docker compose exec airflow airflow dags trigger edgeguard_neo4j_sync --conf '{"force_sync": true}'`.
  In the baseline, `full_neo4j_sync` has `retries=0` and must be
  manually re-run: clear it with its downstream tasks in the same DAG
  run, which still holds the baseline lock (after the 48 h age cap,
  first clear `baseline_start` without its downstream tasks, § 7a). Do
  not trigger a new baseline run: its `baseline_acquire_lock` refuses
  while the failed run's sentinel stands, and a new `fresh_baseline` run
  would wipe again.
- **The primary listing fails the same way.** These
  messages come from the `/events/index` (or `/events`) listing or
  from outside the fallback branches, so no fallback alert fires; the
  sync task fails, keeps the state file (`last_sync`), and Airflow
  retries `run_neo4j_sync` (`full_neo4j_sync` has no retry). Grep
  `MISP index /events` for the first two:
  - `MISP index /events/index answered HTTP 5xx | a non-JSON answer |
    a dict that is not an event listing on page N after N-1 good
    page(s) (M rows): the listing is incomplete` — a page after the
    first failed. Triage as for mode (3).
  - `MISP index /events/index page N: <requests error>` — a page
    after the first failed with a request error that is not a
    timeout or a dropped connection (for example a redirect loop). A
    timeout or a dropped connection on such a page re-runs the
    listing four times first, then fails the task with the
    `requests` error itself (for example `ReadTimeout: …`).
  - `MISP event listing failed: <error>` — an unexpected error
    outside the index pages and the fallback branches (for example in
    the code that reads the listing). A request error inside the
    `restSearch` fallback is mode (3) above.
  - `MISP event index stopped at the page cap
    (EDGEGUARD_MISP_MAX_PAGES=… x EDGEGUARD_MISP_PAGE_SIZE=…)` — the
    listing filled every page up to the cap, so events beyond it
    were not listed (the reason ends `events beyond the cap were not
    synced`, or `with no EdgeGuard event listed: the listing is
    incomplete` when none of the listed rows was an EdgeGuard event).
    Raise `EDGEGUARD_MISP_MAX_PAGES` on the Airflow worker and clear
    the task. A MISP that ignores the query-string `limit` / `page`
    (MISP 2.5.45 answers the whole listing on every page) does not
    reach the cap: the listing stops at the first page with more rows
    than `limit` or with no new event id.
- **Why the sentinel exists.** A fallback that returned the rows read so
  far would truncate the listing silently, and the
  `EdgeGuardSyncCoverageGap` alert would compare a truncated processed
  count with a truncated index total and see no gap. The fallback
  therefore paginates and raises the sentinel on a hard failure, and the
  Prometheus counter `edgeguard_misp_fetch_fallback_active_total` makes
  each engagement and hard error visible to the operator.

---

## Large MISP events fetched in pages (`[PAGED-FETCH-INCOMPLETE]`)

- **What applies.** The sync fetches an event whose MISP index `attribute_count` is above `EDGEGUARD_MISP_PAGED_FETCH_ABOVE` (default 20000; `0` = off) as `/events/restSearch` metadata plus `/attributes/restSearch` pages of 5000 in attribute id order, instead of one `/events/view`. An event whose whole-event fetch still answers HTTP 5xx after its retries is fetched the same way, with the warning `Event <id>: whole-event fetch failed after retries (…) — fetching in pages`. Paging stops at an empty page or at a page that brings no attribute not already received ([COLLECTION_AND_SYNC_LIMITS.md](COLLECTION_AND_SYNC_LIMITS.md)).
- **An event fetched whole.** An event at or below the threshold is read as `/events/view/<id>/excludeGalaxy:1`, without the galaxy clusters MISP attaches to galaxy tags (on the ATT&CK event, 13.7 MB instead of 118 MB). `[MISP-VIEW-FALLBACK] Event <id>: /events/view/<id>/excludeGalaxy:1 answered HTTP <status>` (a 4xx, or `a body that is not an event`) means MISP refused that request; the event was then read once with its clusters (PyMISP `get_event`, then REST `/events/<id>`), a larger answer that a MISP short of PHP memory can answer with HTTP 500, after which the fetch is retried and falls back to pages as above. A 5xx of the request without clusters is retried as it is and never followed by the read with them; after the retries the event is fetched in pages. Check the MISP error log for the status.
- **Symptom.** Per event: `[PAGED-FETCH-INCOMPLETE] Event <id>: /attributes/restSearch returned <n> attribute rows (top-level and object), the MISP index lists <m>.` In the run summary: `Events fetched in pages with fewer attributes than the MISP index lists: <k>`. The rows received are synced, the event counts as processed and the task stays green. The run sets the gauge `edgeguard_sync_events_paged_incomplete` to the number of such events, and `EdgeGuardSyncPagedFetchIncomplete` (warning) fires while it is above 0 for 10 minutes; every later sync run that connects sets it again, so the next one clears the alert; the rows it missed stay out of Neo4j until a full sync.
- **Log probe.**
  ```bash
  docker logs edgeguard_airflow 2>&1 | grep "\[PAGED-FETCH-INCOMPLETE\]" | tail -20
  ```
- **Remediation.**
  - **The event changed after the index was read** (attributes deleted in between): nothing is missing.
  - **An Allowedlist entry (global, kept by a MISP site admin) or a default search filter of the sync account removed rows:** remove the entry or the filter in MISP, then request a full sync (§ *Requesting a full MISP → Neo4j sync*). An incremental sync writes only the attributes whose timestamp is in its window, so it does not write the rows it missed.
  - **MISP ignored `page`:** the line before the warning reads `Event <id>: fetched … (5000 rows with object attributes) in 2 request(s) of 5000`, so only the first page arrived. Set `EDGEGUARD_MISP_PAGED_FETCH_ABOVE=0` so events are fetched whole (the MISP server needs the limits of [MISP_TUNING.md](MISP_TUNING.md) for large events), recreate the Airflow containers, then request a full sync.

## Neo4j statement timeouts (`[NEO4J-TIMEOUT]`)

- **What applies.** Every pipeline statement carries a transaction timeout that the Neo4j server enforces. The limits are protection against a statement that hangs, set loose so that a slow statement on a large graph does not reach them:
  - `EDGEGUARD_NEO4J_READ_TIMEOUT` (default 3600 s) for the sync, relationship-build, enrichment and wipe statements;
  - 300 s for the REST API and STIX export queries.

  A driver opened directly by a CLI command or a script carries none.

  The actor alias merge and the Malware twin merge run each batch (the read of the report links it moves, the merge, the two uuid re-stamps and the list normalisation) in one transaction, so `EDGEGUARD_NEO4J_READ_TIMEOUT` limits the five statements together; at that limit the batch rolls back whole and the `[NEO4J-TIMEOUT]` line names it (`[ACTOR-ALIAS-MERGE] merge batch i/n …` or `[MALWARE-TWIN-MERGE] merge batch i/n …`).

  The sync's CVE batches (`merge_cves_batch`) run the read and the node, `SOURCED_FROM`, CVSS, NVD-data and score statements of up to 500 CVEs in one transaction, which `EDGEGUARD_NEO4J_READ_TIMEOUT` limits as a whole; at that limit the batch rolls back, the `[NEO4J-TIMEOUT]` line names it (`[CVE-BATCH] batched write of N CVEs …`), and its CVEs are written one at a time (§ 5).
- **Symptom.** A task fails with `[NEO4J-TIMEOUT] the server aborted a statement at its N s transaction timeout: <statement>`.
- **Log probe.**
  ```bash
  docker logs edgeguard_airflow 2>&1 | grep "\[NEO4J-TIMEOUT\]" | tail -20
  ```
- **Remediation.**
  - **The statement is expected to run longer on a large graph** (a baseline build step or an enrichment job): raise `EDGEGUARD_NEO4J_READ_TIMEOUT` in `.env`, recreate the Airflow containers and clear the failed task (after a failed `run_enrichment_jobs`, `build_relationships` with its downstream tasks, § 7b).
  - **The statement stalls without progress:** this points to lock contention or memory pressure; see § 5 above and the memory posture below.

## Airflow scheduler or triggerer stopped

- **What applies.** `airflow standalone` (the Compose `airflow` service, or a bare-metal install that runs it) runs the scheduler, triggerer, DAG processor and API server as subprocesses. When one of them dies, it is not restarted and standalone does not exit. A metadata database error that outlasts Airflow's retries (`[database] max_db_retries`, 3) stops the scheduler and the triggerer; with SQLite a lock held a few seconds is enough (the default busy wait is 5 seconds). The API server keeps answering, and `/api/v2/monitor/health` answers HTTP 200 with `"unhealthy"` in its JSON body only.
- **Symptom.** No new task starts. A DAG run in progress stays `running` without progressing, its next tasks stay `queued` or `scheduled`, and the Airflow UI still loads. A task that was already running goes on until it ends: with the LocalExecutor the stopping scheduler waits for its running tasks, and a task enforces its own `execution_timeout`. The scheduler alone enforces `dagrun_timeout` and the task heartbeat timeout, so nothing fails the run either.
- **Detection.**
  - `EdgeGuardAirflowSchedulerDown` (critical) after 5 minutes; `EdgeGuardAirflowComponentUnhealthy` (warning) for the triggerer, the DAG processor or the metadata database after 10 minutes; `EdgeGuardAirflowHealthUnreachable` (warning) when the metrics server has had no answer for 10 minutes ([PROMETHEUS_SETUP.md § Airflow Component Health](PROMETHEUS_SETUP.md#airflow-component-health)).
  - `docker compose ps` shows the `airflow` service `unhealthy`: its healthcheck reads the scheduler status, and five failed checks 30 seconds apart mark it. Docker does not restart an unhealthy container.
  - `edgeguard dag status` still lists the runs and exits 1 with "runs shown as running or queued are not progressing"; `edgeguard doctor` and `edgeguard preflight` count a scheduler or metadata database that is not healthy as an error and a triggerer or DAG processor reported unhealthy as a warning; check `[13]` of `scripts/preflight_baseline.sh` fails. A triggerer or DAG processor that Airflow lists without status runs no job of its own (Airflow 2 parses the DAG files inside the scheduler by default); it is reported as information and has no alert.
  - By hand: `docker compose exec airflow curl -s http://localhost:8082/api/v2/monitor/health` gives each component's `status` and last heartbeat; `docker compose exec airflow airflow jobs check --job-type SchedulerJob` exits non-zero when no scheduler is alive.
- **Log probe.** `airflow standalone` prefixes every line with the subprocess name (`scheduler`, `triggerer`, `dag-processor`, `api-server`); the cause is near the last scheduler heartbeat:
  ```bash
  docker compose logs --tail 5000 airflow 2>&1 | grep -E "scheduler +\||triggerer +\|" | grep -iE "error|exception|locked" | tail -20
  ```
- **Recovery.**
  1. **Metadata database first.** When the `metadatabase` component is unhealthy, the API server cannot read the metadata database, and the scheduler is reported unhealthy too. Restore the database first (`docker compose ps airflow_postgres`, `docker compose logs airflow_postgres`): `airflow standalone` initialises the database before it starts any component, so Airflow does not start while the database is down.
  2. **A task still running.** Check whether a task of the run is still running: the Airflow UI (Grid view), or `docker compose exec airflow airflow tasks states-for-dag-run <dag_id> <run_id>`. A restart stops it, and the new scheduler resets it, so it runs again from its start (for `full_neo4j_sync`, hours of the run's budget). When one is running and the run's time allows, let it end first.
  3. **Restart.** `docker compose restart airflow` (bare metal: stop and start `airflow standalone`). The new scheduler takes over the DAG runs in progress: tasks that finished are not run again (a baseline does not repeat `baseline_clean`), and the next tasks start. Do not trigger the DAG again and do not clear the run; `edgeguard baseline` and `edgeguard fresh-baseline` refuse to trigger while the scheduler is not healthy or an `edgeguard_baseline` run is queued or running. Do not pause the DAG either: the restarted scheduler starts no task of a paused DAG's run until the DAG is resumed. The alerts clear once the new scheduler heartbeats.
  4. **Triggerer or DAG processor alone** (`EdgeGuardAirflowComponentUnhealthy`, scheduler healthy): a run in progress continues without them, since no EdgeGuard DAG defers a task and the DAG files parsed before stay registered. Restart Airflow when no DAG run is in progress.
- **Time budget.** A restart does not move the run's start time, so the stalled time counts against its `dagrun_timeout` (32 hours for `edgeguard_baseline`); `edgeguard dag status` shows how long the run has been going.
- **Prevention.** The Compose stack keeps the metadata database in PostgreSQL (`airflow_postgres`). A bare-metal install should do the same ([AIRFLOW_DAGS.md § Scheduler or triggerer stopped](AIRFLOW_DAGS.md#scheduler-or-triggerer-stopped)); SQLite is for development only, and a SQLite setup should at least append `?timeout=60` to `AIRFLOW__DATABASE__SQL_ALCHEMY_CONN`, so that a lock waits 60 seconds instead of 5. Check `[13]` of `scripts/preflight_baseline.sh` warns on a SQLite metadata database. EdgeGuard restarts nothing by itself.

## MISP → Neo4j sync schedule

- **When it runs.** `edgeguard_neo4j_sync` runs daily at 03:00 UTC (the cron `0 3 * * *`), one hour after `edgeguard_daily` (02:00 UTC). The sync reads what MISP holds then; a record written later (a collector that ran long, OTX every 30 minutes) is read by the next day's run, whose window starts an hour before this run's sync started. A manual run does not move the schedule. A run that fell due while the DAG was paused or Airflow was down starts once, for the latest 03:00 UTC, when it resumes; missed days are not replayed. A run that outlasts the next 03:00 UTC makes that run start as soon as it ends (one run at a time). The Airflow UI shows the next run under *Next Run*.
- **The guard.** `check_sync_needed` skips a run only when the last successful sync started at or after the latest 02:00 UTC (the state file `state/edgeguard_last_neo4j_sync.json`): after a baseline's full sync or a `force_sync` run that started after that day's collection was due, or after a run that started late. A skipped run is green, with `run_neo4j_sync` and everything after it skipped, and logs `Skipping Neo4j sync - the last sync started at …, at or after the daily collection was due at …; records written after it started are read by the next 03:00 UTC run`. A forced sync in the afternoon does not skip the next 03:00 UTC run. A regular run is skipped when the previous run's successful attempt started at or after 02:00 UTC the next day (two failed attempts before it). For a run that started on time that needs a limit of `run_neo4j_sync` of 12 hours or more; a run that started late, behind a long run before it, needs less: at the default 8 hours, a start 6 h 18 min or more after its 03:00 UTC (more when its sync needed fewer attempts). The data then waits one more day. A `last_sync` later than now (a clock that moved back) is treated as an unreadable state file: a warning, a sync, and the fixed window of `EDGEGUARD_SYNC_INTERVAL_DAYS` plus one day.
- **Latency.** A record in MISP reaches the graph when the next 03:00 UTC run's sync ends: on a normal day within 24 hours plus the run. After one lost run it is within 48 hours plus the run, and `EdgeGuardNeo4jSyncRunFailed` reports the failed run the same day. The daily feeds reach the graph with that day's run when the daily collection ends before 03:00 UTC.
- **After a baseline.** The first daily sync comes at the next 03:00 UTC whose 02:00 UTC collection is later than the start of the baseline's full sync, which can be minutes after the baseline ends (a full sync that started before 02:00 UTC and a baseline that ended just before 03:00 UTC). When `edgeguard_neo4j_sync` is unpaused after the baseline (Baseline-day protocol, Option A) and a run fell due while it was paused, it starts at once and is skipped by the guard when the baseline's full sync started after that day's 02:00 UTC; the next sync follows at 03:00 UTC. A full sync that started before 02:00 UTC gets a catch-up run that syncs (the collectors were paused; one more `build_relationships`, accepted). The next sync reads the attributes changed since the incremental window overlap before the full sync's start (`EDGEGUARD_SYNC_WINDOW_OVERLAP_HOURS`, default 1 h). To check the baseline's own graph (acceptance, benchmarks), keep `edgeguard_neo4j_sync` paused and unpause it after the checks. To sync sooner, trigger a forced run: `docker compose exec airflow airflow dags trigger edgeguard_neo4j_sync --conf '{"force_sync": true}'`.
- **`EdgeGuardNeo4jSyncRunFailed`** (warning) fires when a task of a sync run failed on its last attempt in the last 26 hours (`edgeguard_pipeline_errors_total{source="edgeguard_neo4j_sync", error_type="task_failure"}`, counted by the failure callback once per task after its retries; a task that succeeds on a retry is not counted). That run did not complete; records collected since the last successful sync wait for a run that succeeds. Read the log of the failed task (`[ALERT] Task FAILED: edgeguard_neo4j_sync.<task>`), fix the cause and, to sync before 03:00 UTC, trigger a forced run. `run_enrichment_jobs` failing with `the link compile after a merge failed` (or `was cut short`) is not retried, since the merge is committed and a second run would compile nothing: the links it closed stay closed until a `build_relationships` compiles them. Fix the cause the `[LINK-COMPILE-FAILED]` or `[LINK-COMPILE-REFUSED]` lines name, then clear `build_relationships` of that run with its downstream tasks, or leave it to the next daily run's build; in a baseline, clear it in the failed run, which still holds its lock. The alert clears 26 hours after the last failure, also when a later run succeeded. At the default 8-hour limit of `run_neo4j_sync` a sync that keeps timing out fails again within 24 h 42 min and keeps it on; from a limit of 9 hours, or when a fast failure is followed by a run that times out, it can clear between two failures, and `EdgeGuardNeo4jSyncStale` reports a sync that keeps failing.
- **`EdgeGuardNeo4jSyncStale`** (warning) fires when no sync, scheduled or baseline, has completed in 57 hours at the default 8-hour limit of `run_neo4j_sync` (`EDGEGUARD_NEO4J_SYNC_TIMEOUT_HOURS`): the rest of a run after its sync with every task at its limit (31 h 15 min; the next run starts when it ends) plus the longest run of the next sync (32 min of `check_sync_needed` / `neo4j_health_check` attempts, three attempts of `run_neo4j_sync` at its limit and two 5-minute retry delays), with about an hour for the scheduler (`prometheus/alerts.yml`). One lost daily run does not reach it; two do. The threshold follows the limit: each attempt of `run_neo4j_sync` records its limit in `edgeguard_neo4j_sync_task_limit_seconds` when it starts, and each hour above 8 adds 3 hours, so a limit of N hours gives 57 + 3 × (N − 8) hours (69 hours at 12, 99 hours at the 22-hour cap). Until an attempt has recorded its limit, the alert uses the default 8 hours; a limit below 8 hours keeps 57 hours. `EdgeGuardCollectionStale{source="misp_to_neo4j"}` fires at 33 hours without a sync connecting, also when the sync DAG stays paused (Option A, the checks after a baseline) for that long after the last connect. When either fires, syncs have stopped: check that the DAG is not paused (`airflow dags list | grep edgeguard_neo4j_sync`), that the scheduler runs, and the log of the last `check_sync_needed` and `run_neo4j_sync` attempts; a baseline holding its lock also skips the sync (`Neo4j sync ShortCircuit: EdgeGuard baseline is running`).
- **Fixed settings.** The schedule and the guard are fixed in `dags/edgeguard_pipeline.py` (`DAILY_COLLECTION_HOUR_UTC`, `NEO4J_SYNC_HOUR_UTC`, `sync_needed_since`), because the alert thresholds are derived from them; no setting of the `airflow` service changes them, so the change of schedule recreates no container. The limit of one `run_neo4j_sync` attempt is configurable (`EDGEGUARD_NEO4J_SYNC_TIMEOUT_HOURS`, 8 hours by default): see *Duration* in § *Requesting a full MISP → Neo4j sync*. The Airflow Variable `NEO4J_SYNC_INTERVAL` and `EDGEGUARD_SYNC_INTERVAL_TOLERANCE_MIN` are not read.
- **Deploying the daily schedule.** The DAG processor computes the next run from the last run of the 72-hour schedule: the later of the latest 03:00 UTC at or before the pull and the first 03:00 UTC after that run. So a run starts within a minute of the pull whenever a 03:00 UTC has passed since the last 72-hour run, also for a pull between 00:00 and 03:00 UTC on the second or third night after it; only a pull before 03:00 UTC on the night right after that run waits for 03:00 UTC. The run syncs when no sync started since the latest 02:00 UTC, and on a graph whose state file lacks the `report_nodes` marker 3 it is a full sync. To start no run at the pull, pause `edgeguard_neo4j_sync` before it; when a wipe and baseline follow the deploy, pause the five scheduled DAGs (Option A) before the pull. Restart the `prometheus` container after the pull for the new `prometheus/alerts.yml` (it is mounted as a single file, so a reload reads the old one); a Prometheus that loads its own copy of the rules needs that copy updated.
- **Alerts at the deploy.** The new rules apply to the stamps of the last 72-hour sync: `EdgeGuardCollectionStale{source="misp_to_neo4j"}` (critical) fires when that sync connected more than 33 hours before, and `EdgeGuardNeo4jSyncStale` when it completed more than 57 hours before. While the DAGs stay paused nothing stamps them until the baseline's full sync connects and ends. Before you restart `prometheus`, silence both in Alertmanager until the next sync (the baseline's full sync when one follows) has completed, in its UI (`http://localhost:9093`, *New Silence*) or with `amtool`; 12 hours here, longer when the baseline takes longer:

  ```bash
  docker compose -f docker-compose.yml -f docker-compose.monitoring.yml --profile alerts exec alertmanager \
    amtool silence add alertname=EdgeGuardCollectionStale source=misp_to_neo4j \
    --duration=12h --comment="daily sync deploy" --alertmanager.url=http://localhost:9093
  docker compose -f docker-compose.yml -f docker-compose.monitoring.yml --profile alerts exec alertmanager \
    amtool silence add alertname=EdgeGuardNeo4jSyncStale \
    --duration=12h --comment="daily sync deploy" --alertmanager.url=http://localhost:9093
  ```

  Without Alertmanager (no `alerts` profile) the alerts show only in Prometheus.

## Requesting a full MISP → Neo4j sync (`NEO4J_FULL_SYNC`)

- **When.** An incremental sync writes only the attributes whose MISP `timestamp` moved, so a Neo4j restored from a dump older than MISP, an event deleted in MISP, a curated layer removed by hand, or a graph synced before a release that reads more of the attributes (the list-source facts of `TF_META`, § *List-source values not lifted*; the CVE source facts of `NVD_META`, the ATT&CK platforms, domains and tool aliases of the MITRE tags and the ATT&CK page URLs, and the description flags `description_truncated` and `description_length`) needs a full sync. So does a change of the report node rules (the zone tables and keywords, `EDGEGUARD_ZONE_DETECT_THRESHOLD`, the ICS sector and country tables, the text caps, the report schema): an incremental run writes again only the report records of the events it lists, and the run summary's `[REPORT-SYNC-RULES]` line counts the nodes still on another rule version. A state file without the `report_nodes` marker 3 (none, the 1 of a sync that wrote report nodes but no links, or the 2 of a sync that linked the threat reports but no advisory) makes `run_neo4j_sync` run in full (`Sync mode: FULL — the state file predates report nodes or report links`), and the successful run stamps the marker. That full run writes every record and links every record in one run; an incremental run would link only the records of the events it lists and at most `EDGEGUARD_REPORT_RELINK_MAX` (500) of the others per run ([Report records in the MISP → Neo4j sync](#report-records-in-the-misp--neo4j-sync)). If the state file is lost, request a full sync for the same reason. A full sync also takes off the graph what MISP no longer holds ([What MISP no longer holds](#what-misp-no-longer-holds)). Of a record MISP still holds it only adds and updates: it removes nothing an earlier write left, such as the `raw_data` of an edge other than a CVE's, which is the record that created the edge; a Neo4j rebuild (Neo4j cleared, MISP kept) removes them. A CVE's edge holds the source's latest record, replaced on every write, so there a full sync also drops what an earlier write kept in `raw_data` and the current one leaves out.
- **How.** Set the Airflow Variable and let the next scheduled run pick it up, or trigger one now:
  ```bash
  docker compose exec airflow airflow variables set NEO4J_FULL_SYNC true
  docker compose exec airflow airflow dags trigger edgeguard_neo4j_sync --conf '{"force_sync": true}'
  ```
  `force_sync` only bypasses the skip guard (`check_sync_needed`); without the Variable the triggered run is incremental.
  In the Airflow page, *Admin → Variables* sets it too. A run of a paused DAG does not start. The page's trigger dialog then offers three choices: **Drain** runs this one run and leaves the DAG paused, *Unpause* (preselected) switches the daily schedule back on, and *Keep paused* leaves the run waiting.
- **What the log shows.** `run_neo4j_sync` states the mode, the reason and the attempt at the start: `Sync mode: FULL — requested by the Airflow Variable NEO4J_FULL_SYNC=true … (attempt N), task limit H h`, where H is the limit in force for the attempt.
- **Failure and retry.** The Variable is cleared only after the full sync succeeded (`NEO4J_FULL_SYNC cleared after the requested full sync succeeded`). A failed or timed-out attempt leaves it set, and the retries (`retries=2`) run in full again. If clearing the Variable fails after a successful sync, a warning names it and the next scheduled run is a full sync again; set it to `false` by hand to avoid that.
- **While the request stands, no incremental sync runs.** Every scheduled run is a full sync until one succeeds. A request that cannot succeed (a full sync longer than the task's limit, or one that reports a single merge or fetch error) therefore fails all three attempts of every run, back to back, each run about a day at the default limit (`EDGEGUARD_NEO4J_SYNC_TIMEOUT_HOURS`, 8 hours per attempt: the run due at 03:00 UTC starts as soon as the failing one ends), with the load of a full sync on MISP and Neo4j until it is resolved, skips `build_relationships` and `run_enrichment_jobs` (decay included), and keeps new MISP data out of Neo4j. After the last failed attempt the task's failure callback logs `[ALERT] NEO4J_FULL_SYNC is still true after the requested full sync failed on its last attempt …` at ERROR, sends it to Slack when enabled and counts `edgeguard_pipeline_errors_total{task="run_neo4j_sync", error_type="full_sync_request_pending"}`, which the Prometheus alert `EdgeGuardNeo4jFullSyncRequestPending` (warning) reads: it fires when the counter rose in the last 3 days, or appeared for the first time, so each failed run of a request that keeps failing is reported again. It follows the counter, not the Variable: it clears 3 days after the last failure, and keeps firing until then after the request was cleared or a later run succeeded, so silence it once the request is resolved (Recovery, below).
- **Recovery.** Find the cause in the `run_neo4j_sync` log of the failed attempts (timeout, `_last_sync_failure_reason`) and fix it, then let the next run repeat the full sync. To resume incremental syncs first, clear the request; the repair it asked for is then not done:
  ```bash
  docker compose exec airflow airflow variables set NEO4J_FULL_SYNC false
  ```
- **Duration.** A full sync of a 730-day MISP has to fit the limit of the baseline DAG's `full_neo4j_sync`: 6 hours by default, `EDGEGUARD_BASELINE_SYNC_TIMEOUT_HOURS` in whole hours up to 12 (a larger value uses 12, an invalid one 6, both with a warning). A baseline whose full sync reached that limit fails there, without a retry: raise it, recreate the airflow container (`docker compose up -d airflow`) and clear `full_neo4j_sync` with its downstream tasks; at 8 hours or more raise the scheduled sync's limit too. The sync writes CVEs in batches (§ 5); its `Duration:` line gives the duration of each run, and every batch written one CVE at a time (the run summary's `CVE batches written one CVE at a time` line) adds the per-CVE write time. The scheduled task's limit is `EDGEGUARD_NEO4J_SYNC_TIMEOUT_HOURS`, 8 hours by default: the 6 hours plus a third, because a limit at the duration of a full sync could fail every attempt of a request, and a request stands until it succeeds; a limit below the duration of a full sync makes a requested full sync fail every attempt of every run. It takes whole hours up to 22 (a larger value uses 22, an invalid one 8, both with a warning). When a remote Neo4j with many changed events needs more, raise it in `.env` and recreate the airflow container between runs (`docker compose up -d airflow`). The DAG run's limit of 68 hours covers every task of the chain failing on all three attempts, plus 20%, as for the other DAGs, and is sized for the default limit; the threshold of `EdgeGuardNeo4jSyncStale` follows the limit (§ *MISP → Neo4j sync schedule*).

## List-source values not lifted (`[FEED-FACT]`)

- **Symptom.** The sync's run summary has a WARNING `List-source values not lifted into the graph: N (<source>|<property>|<reason> ×k, …; grep -F '[FEED-FACT]'; MISP keeps them; not counted as errors)`, and the task log one WARNING per event: `[FEED-FACT] event <id>: <n> value(s) not lifted (<source>.<property> <reason> ×k, …; first uuids …); MISP keeps them`. The counter `edgeguard_sync_feed_fact_values_dropped_total{source,reason}` rises (no alert).
- **What it means.** A value of a list source's `TF_META` comment did not have the kind, range or length its fact declares (`src/feed_facts.py`), or came from a source outside the fact's sources, so the sync left it out of the graph; MISP keeps it whole, and the run's verdict is unchanged. An event counts its values once its writes have returned: an event that fails counts none (it is counted as a failed event), and one retried in the same run counts them once. Reasons: `type` (another kind, outside its range, or a pattern miss), `over_cap` (longer than its cap: skipped, never cut), `list_capped` (entries beyond 50), `unexpected_source`, `inconsistent` (VirusTotal: more malicious verdicts than verdicts). The caps sit above every value the sources gave on 2026-11-28, so a drop means the source changed its data or a writer wrote a key the registry does not expect.
- **Log probe.**
  ```bash
  docker logs edgeguard_airflow 2>&1 | grep -F '[FEED-FACT]' | tail -20
  ```
  The line names the MISP attribute uuids; read the attribute's comment in MISP to see the value.
- **Remediation.** None for the run. When a source's data changed for good, change the fact's cap or kind in `src/feed_facts.py` (with a test on the new value) and run a full sync (§ *Requesting a full MISP → Neo4j sync*) to lift the stored values.

## AbuseIPDB daily blacklist quota (429)

- **Symptom.** `collect_abuseipdb` is red in `edgeguard_daily` or `edgeguard_baseline`. The task log shows `AbuseIPDB: daily blacklist quota exhausted (429) — no cached blacklist available`, and the task's error reads `HTTPError: AbuseIPDB daily blacklist quota exhausted (429)`. The task failure signals (Slack, `edgeguard_pipeline_errors_total`, source health) fire as for any failed collector.
- **Cause.** The free plan allows 5 `GET /blacklist` requests per UTC day, counted per key: every blacklist request made with the same key that day counts, from this deployment or elsewhere. The source key check uses the `check` endpoint and spends none.
- **What the task does.** The blacklist request returns the 429 at once, without the rate-limit backoff; 502, 503 and 504 are still retried. The task's own retries (2 in the daily DAG, 1 in the baseline DAG, 5 minutes apart) send one request each and get the 429 again, because the quota is spent until 00:00 UTC; the task therefore ends red within minutes, so a spent quota is never reported as an empty list. Nothing is pushed to MISP. The rest of the run continues: the tier-2 group and `full_neo4j_sync` of the baseline and `log_summary` of the daily DAG use `ALL_DONE`, and a failed collector does not stop the baseline postcheck (a failed critical-chain task does): the postcheck lists `collect_abuseipdb` in its WARNING table of the collectors that delivered nothing. The baseline run then ends `success` and the baseline lock is released, unless `EDGEGUARD_BASELINE_REQUIRED_SOURCES` names `abuseipdb` and the graph holds no AbuseIPDB data (a fresh baseline): then `baseline_postcheck` fails the run (INV-6, § 7d) and the lock stays held.
- **Remediation.** After 00:00 UTC, clear only the failed `collect_abuseipdb` task instance, without its downstream tasks (Airflow UI: the task in that DAG run → Clear, with downstream and upstream not selected); in the baseline run, clearing downstream tasks would repeat the full sync and the build steps. When `abuseipdb` is required and `baseline_postcheck` failed the run (INV-6), recover as § 7d gives it for a required source that delivered nothing: the run still holds the lock, so clear `collect_abuseipdb` alone and, once it has succeeded, `full_neo4j_sync` with its downstream tasks; the postcheck then runs again. Once the baseline run has ended `success`, `baseline_release_lock` has removed the lock, and a cleared collector refuses with `no baseline holds the baseline lock` (§ 7a). In that case, first clear `baseline_start` without downstream tasks; it takes the lock again for this run. Once it has succeeded, clear `collect_abuseipdb`. A collector cleared at the same time as `baseline_start` refuses while `baseline_start` is not yet `success`. When the run is `success` again, the lock's liveness check prunes the sentinel. If it is still there, remove it (`docker compose exec airflow rm /opt/airflow/checkpoints/baseline_in_progress.lock`), because every scheduled DAG skips while it stands. While the baseline run still holds the lock (it is in progress, or it failed and kept the lock), clearing `collect_abuseipdb` alone is enough. The cleared task sends one new request, or none when a run with the same parameters fetched an answer earlier that UTC day (by default the daily and the baseline runs share one cache key; see "The cached answer"). In the daily DAG clearing is optional: the next scheduled run (02:00 UTC) sends its own request (or, when the task was cleared after 00:00 UTC and succeeded, reuses that answer; see "The cached answer"), and the blacklist is a current list rather than a history, so the failed run's addresses that are still listed come with it. For a baseline, the data reaches MISP when the cleared task succeeds and Neo4j at the next `edgeguard_neo4j_sync` run, because the baseline's full sync has already run; to move it into Neo4j at once, trigger a sync:
  ```bash
  docker compose exec airflow airflow dags trigger edgeguard_neo4j_sync --conf '{"force_sync": true}'
  ```
- **The cached answer.** A successful, non-empty answer is written to `state/abuseipdb_blacklist_cache.json` (`/opt/airflow/state` in the container; the directory named by `EDGEGUARD_STATE_DIR` when it is set) with its request parameters and fetch time. A run reuses it and sends no request when it asks for the same parameters (`confidenceMinimum`, `limit`), the file was written on the current UTC day and it is at most `EDGEGUARD_ABUSEIPDB_BLACKLIST_CACHE_HOURS` old (default 20; `0` turns the cache off). This covers the task's own retries after a MISP push failure, a cleared task, and a baseline or daily run with the same parameters on the same UTC day. The task log then shows `AbuseIPDB: reusing the blacklist fetched <time> (<age>h old, same UTC quota day, …)`. The daily and the baseline runs share one cache key: with the default settings both ask for `{confidenceMinimum: 90, limit: 10000}` (`limit` is `EDGEGUARD_ABUSEIPDB_MAX_PER_RUN`, the same in both DAGs), so a baseline whose `collect_abuseipdb` runs later on the UTC day of a daily run, within the maximum age, reuses that run's answer and sends no request, and the daily run reuses a baseline's answer fetched after 00:00 UTC that day. Only a lower `limit` gives a run its own request: `EDGEGUARD_MAX_ENTRIES` below 10,000 (daily runs) or a baseline `BASELINE_COLLECTION_LIMIT` below 10,000. An answer from an earlier UTC day is never reused, so the 02:00 UTC daily run never works from the previous day's answer; it reuses one only when a run with the same parameters fetched it after 00:00 UTC that day (for example a failed daily task cleared after midnight, as under Remediation), and otherwise sends a request. A run with other parameters sends its own request and replaces the file (it holds the latest answer only). An empty answer is not kept.
- **Forcing a fresh request.** Delete the file, and the next run or cleared task sends a request (one of the day's 5):
  ```bash
  docker compose exec airflow rm -f /opt/airflow/state/abuseipdb_blacklist_cache.json
  ```
  To turn the cache off, set `EDGEGUARD_ABUSEIPDB_BLACKLIST_CACHE_HOURS=0` in `.env` and recreate the Airflow containers.
- **One state directory.** The cache assumes that every task process reads the same state directory, as on the Compose deployment (one Airflow container with the LocalExecutor and the `./state` bind mount, § "Shared state directories"). Workers on separate hosts without a shared directory each miss the cache: no data is lost, but a retry spends another request.

## MISP push stopped (MISP kept failing)

- **Symptom.** `EdgeGuardMispPushStopped` (critical) fires for a source, and its collector's task log has an ERROR `[MISP-PUSH-STOPPED] MISP push <source>: MISP kept failing for N s (EDGEGUARD_MISP_PUSH_MAX_FAILING_SEC=900), so the push stopped before batch B of T: K batch(es) with A attribute(s) not sent, counted as failed; the push ends and the run goes on`. The push summary ends with `stopped after N s of MISP failing, A attribute(s) not sent ([MISP-PUSH-STOPPED])`. The task usually ends red: the attributes not sent count as failed, so the run falls below `EDGEGUARD_MISP_MIN_SUCCESS_RATE` unless it stored 95% or more first.
- **What the writer did.** A push stops once MISP has kept failing for `EDGEGUARD_MISP_PUSH_MAX_FAILING_SEC` (900 s), but the cap never cuts a request short (a batch request has 30 s to connect and a 300 s read timeout for each wait for data), the event and part lookups and a new part's creation stop retrying at the cap but keep their full timeouts, and the listings and the refresh of re-reported indicators are not limited by it, so a MISP that answers slowly can keep a push going longer, most of all on a large NVD day split into parts; the baseline's writer takes `EDGEGUARD_MISP_PUSH_MAX_FAILING_SEC_BASELINE` (3600 s), at most until 10 minutes before its task's `execution_timeout` ends, and at least 60 s; the writers of the scheduled `collect_otx` and `collect_cisa_ics` keep 900 s, also at most until 10 minutes before their task's end. The time is the wall time from the start of the first request that failed (a batch answered HTTP 429 or 5xx, a timeout or a connection error, a failed event lookup) and includes the lookups after a 5xx, the back-off (10, 20 and 40 s between a batch's four attempts), the `Retry-After` waits, the throttle pauses and the cooldowns; a batch MISP answered (stored, refused with HTTP 4xx, partly stored) ends it, and so does the day's event lookup when it returns; the next failure starts it again. A batch's retries stop when the next wait would reach the cap, a `Retry-After` wait is cut to the time left, the lookups after a 5xx get timeouts of at most the time left, and before a batch the push stops when the batch would start at or after the cap: the failing time has reached it, or the throttle pause and the cooldown due before the batch would pass it. A cooldown's light requests count toward the cooldown, so they never make it longer than `EDGEGUARD_MISP_BACKOFF_COOLDOWN_SEC` (the baseline's parent-DAG liveness checks are not counted). Nothing more is sent and no event part is created; the refresh of re-reported indicators is left for a later run (`[REFRESH] … left for a later run (the push stopped: MISP kept failing)`); the back-off counters are reset, so the next push on the writer starts without a cooldown. A timeout or a connection error after a batch's retries still raises out of the push, as before, sooner with the cap: the task fails with the `requests` error (for URLhaus, MalwareBazaar, AbuseIPDB, Feodo, SSL Blacklist, CISA ICS and VirusTotal a green transient skip).
- **Where the items go.** No collector moves its state past an item not sent. OTX: the cursor stops below the oldest window pulse with an item not sent (it stays when an OTX row has no id), those pulses go on no retry list, the pulses of the list that an item not sent names keep their entries (no attempt), and the list's push does not run after a stopped window push; when the push of the list's pulses stopped, the pulses whose items were not sent keep their entries and go first at the next run (`[OTX-RETRY] … stopped because MISP kept failing …`). NVD: the cursor stays (it moves only after a run without a failed write), and the run's planned edits of stored CVEs are not attempted, counted as not written (`NVD incremental: the MISP push stopped …`). CISA ICS (cursor), MITRE ATT&CK (ETag) and VirusTotal (lookup ledger) move only after a push without failures. CISA KEV compares the whole catalogue on every run; its edits keep their own stop rule (`EDGEGUARD_MISP_REFRESH_MAX_SECONDS`, five failed edits in a row). The other sources keep no state and read their feed again. A baseline changes no cursor: a red collector task is listed in the postcheck's WARNING table.
- **Log probe.**
  ```bash
  docker logs edgeguard_airflow 2>&1 | grep -F '[MISP-PUSH-STOPPED]' | tail -5
  docker logs edgeguard_airflow 2>&1 | grep -E 'No retry: MISP has kept failing|counted as failed and continuing' | tail -20
  ```
  The lines before the stop give the cause: HTTP 5xx on batches to a large event (failure mode 1, [MISP_TUNING.md § Event size](MISP_TUNING.md#event-size)), HTTP 429 with `Retry-After`, timeouts, or a failed event lookup.
- **Remediation.** Fix MISP as for failure modes 1 and 2 (memory, workers, database), then let the next scheduled runs send the items: they hold their state below them. For a baseline, a red collector task is retried once by Airflow, 5 minutes later, with a fresh cap; when that try fails too, clear the collector task without its downstream tasks once MISP answers again (§ 7a when the run has ended and released the lock); MISP de-duplicates what it already holds. To let a push wait longer for a MISP that recovers slowly, raise the cap in `.env` (at most 86400; `0` turns it off, which lets a failing push run until the task's `execution_timeout` kills it and saves nothing) and recreate the airflow container (`docker compose up -d airflow`). The alert clears an hour after the last stop.

## OTX retry backlog and given-up pulses

A scheduled OTX run (`collect_otx`, every 30 minutes) whose MISP push leaves items unstored in batches MISP answered with an error moves its cursor on and puts the pulses of the unstored items on a retry list in its incremental state ([COLLECTORS.md § Scheduled runs: the retry list](COLLECTORS.md#scheduled-runs-the-retry-list)). Each later run fetches up to `EDGEGUARD_OTX_RETRY_PER_RUN` (50) of them by id and, after its window's push, pushes each in batches of its own, so a value MISP refuses fails only its own pulse, within `EDGEGUARD_OTX_RETRY_MAX_SECONDS` (600 s, a sixth of the task's limit of one hour; the pulses not pushed in time keep their entries and go first at the next run); a pulse leaves the list when its failed items are stored, or when OTX answers HTTP 404 (deleted or no longer subscribed). A pulse still failing `EDGEGUARD_OTX_RETRY_MAX_DAYS` (7) days after its first failure is given up once a run has pushed its items past that deadline, and beyond `EDGEGUARD_OTX_RETRY_MAX_PULSES` (1000) on the list the pulses that first failed longest ago are given up. Only a push of a pulse's items is a try: a fetch by id that failed, a pulse the time budget left unpushed, a pulse whose items a push that stopped because MISP kept failing did not send ([MISP push stopped](#misp-push-stopped-misp-kept-failing)) and a run whose push failed at the MISP event change no attempt and no `last_tried_at`. A window's push that stopped so holds the cursor below the oldest pulse with an item not sent and puts those pulses on no list, as a failure at the event does. A push whose unstored items all failed at their MISP event (MISP becoming unreachable after the `misp_health_check` task, which runs first, or the lookup or creation of the day's event failing) puts nothing on the list, leaves the entries as they were and gives up no pulse by age: the cursor stays below the pulses and the next run reads them again. The cursor and the pulses the window's push put on the list are written before the list's pulses are pushed, within the cap, so a run that fails or is killed during that push keeps them. A pulse whose batch MISP does not answer on any run (the run fails with `Timeout: …` during the push of the list's pulses) records no try, so it is not given up by age; the list written before that push marks the pulse it begins with (`last_push_started_at`), which goes behind the others at the next run, so such a pulse keeps no other pulse from being pushed, but every run that pushes it fails. When every pulse of the list fits in one run's push, every run pushes it and fails before it settles the list: the other pulses' items reach MISP, but those pulses stay on the list (no try, no recovery) and `EdgeGuardOtxRetryPulsesWaiting` keeps firing until that pulse leaves. Check that pulse's values against MISP's logs; it leaves the list at the cap, or with the rest of the incremental state at a fresh baseline.

- **What the alerts mean.** `EdgeGuardOtxRetryPulsesWaiting` (warning): a pulse has waited on the list for more than 24 hours, failing up to one retry per run (more when Airflow retries a red run), so the cause persists; nothing is lost yet, and the other pulses keep reaching MISP. `EdgeGuardOtxRetryPulsesGivenUp` (warning): pulses were given up in the last 24 hours, after 7 days of failures or because the list overflowed `EDGEGUARD_OTX_RETRY_MAX_PULSES`; their failed items are not in MISP and no scheduled run collects them.
- **Two more alerts with the same cause.** While a pulse of the list keeps failing, a run with no new item to store (most runs: OTX adds a few pulses a day) stores nothing and goes red, and its two Airflow retries fetch and push the same pulse again. `EdgeGuardDAGRunFailures` (more than 3 failed `edgeguard_pipeline` runs in an hour) and `EdgeGuardSourceUnhealthy` for `otx` then fire beside `EdgeGuardOtxRetryPulsesWaiting`. Read the `[OTX-RETRY]` lines first: when they name the pulse and the run's MISP error is its batch, the red runs are this backlog, not a new failure. A run that stores the items of new pulses passes when their share reaches `EDGEGUARD_MISP_MIN_SUCCESS_RATE`.
- **Where to look.** The `collect_otx` task log. Each run with a pulse on the list logs `[OTX-RETRY] OTX: P pulse(s) on the retry list after the run …`; the run that put a pulse on it names it (`[OTX-RETRY] OTX: N pulse(s) put on the retry list …`); a given-up pulse is named with its `modified`, attempts, first failure and last reason at ERROR:
  ```bash
  docker logs edgeguard_airflow 2>&1 | grep -F '[OTX-RETRY' | tail -20
  ```
  The cause is in the MISP push lines of the same run: a batch MISP refused (`Failed to add attributes: 400 …`, with MISP's validation error when every attribute of the batch is open), a batch that kept answering HTTP 5xx (failure mode 1), or a `[CONVERT]` ERROR (a payload the collector no longer reads). An event lookup that failed (`Event lookup/creation for source 'alienvault_otx' failed after retries`) holds the cursor instead, with nothing put on the list. An entry's `last_reason` gives the counts of its last failed push, or the error of its last fetch by id (with `last_fetch_failed_at`), and `failed_items` references to the items that failed (the item's type and 16 hex digits of a hash; the values are in the push's MISP lines). A pulse whose fetch by id keeps failing (`last_reason` `fetch by id failed …` on every run, an HTTP 403 for a pulse no longer shared, for example) is never pushed, so it is not given up by age and keeps `EdgeGuardOtxRetryPulsesWaiting` firing: check the pulse on OTX; it leaves the list at the cap, or with the rest of the incremental state at a fresh baseline. A WARNING `[OTX-RETRY] OTX: the push of the retry list's pulses reached its time budget …` says that pulses waited for the next run: frequent on a day when the batches answer HTTP 5xx (about three such pulses fit a run) or go into an event of 100,000 attributes or more (about 15 a run); the pulses take turns, and `EDGEGUARD_OTX_RETRY_MAX_SECONDS` can be raised while room remains under the task's limit. The list itself, with each pulse's `first_failed_at`, `attempts` and `last_reason`:
  ```bash
  docker compose exec airflow python -c "import json; print(json.dumps(json.load(open('/opt/airflow/checkpoints/baseline_checkpoint.json'))['otx']['incremental'].get('otx_retry_pulses', []), indent=1))"
  ```
- **How to recover.** Fix the cause: the MISP validation error or MISP's capacity (failure modes 1 and 2), or the collector for a `[CONVERT]` drop. The pulses then leave the list at the next runs that fetch them, up to `EDGEGUARD_OTX_RETRY_PER_RUN` per run; `EdgeGuardOtxRetryPulsesWaiting` clears once no pulse on the list has waited a day. Pulses given up are recovered by a baseline whose window reaches their `modified`, which each `[OTX-RETRY-GAVE-UP]` line gives with the pulse id (the entry is gone from the list). An additive baseline is enough, since it pushes what MISP lacks and skips what it holds: follow the [Baseline-day protocol](#baseline-day-protocol) and trigger it with `docker compose exec airflow airflow dags trigger edgeguard_baseline --conf '{"baseline_days": N}'`, N the days from the oldest `modified` named to the day of the run, with a day to spare. Clearing the list by hand is not needed: pulses that store leave it, the others are given up on their own, and a fresh baseline removes it with the rest of the incremental state. Its wipe also sets the gauges to an empty list, so `EdgeGuardOtxRetryPulsesWaiting` does not fire for the removed list while the scheduled DAGs are paused; an additive baseline keeps the list and its gauges until the next scheduled OTX run.
- **The run's state.** The retry list does not change the run's status: a push with failures fails `collect_otx` when it stored nothing or falls below `EDGEGUARD_MISP_MIN_SUCCESS_RATE` (two Airflow retries, 5 minutes apart, each a run of its own that counts an attempt), as before. Nothing waits on it: `log_summary`, the only task after it in `edgeguard_pipeline`, is marked `upstream_failed`, the next run starts at its next 30-minute slot once this one has ended (one run at a time), and the MISP → Neo4j sync is a DAG of its own.

## CISA KEV revisions

Every `collect_cisa` run (`edgeguard_medium_freq`, every 4 hours, and the baseline) compares the whole KEV catalogue with EdgeGuard's `source:CISA-KEV` copies in MISP: a CVE MISP lacks is added, a copy of an entry CISA revised (ransomware use, due date, required action, name, description, notes, CWE ids, forensic-triage flag) is edited in place, at most `EDGEGUARD_KEV_MAX_EDITS_PER_RUN` (500) per run ([COLLECTORS.md § 3](COLLECTORS.md#revisions-every-run-compares-the-catalogue-with-misp)). The incremental MISP → Neo4j sync then re-reads the edited attributes. To spread the edits over more runs, lower `EDGEGUARD_KEV_MAX_EDITS_PER_RUN`; `EDGEGUARD_KEV_UPDATE_EXISTING=false` stops editing (new entries are still added).

- **What the logs show.** One summary line per run:
  ```bash
  docker logs edgeguard_airflow 2>&1 | grep -E 'CISA KEV: catalogue|\[KEV-UPDATE\]|CISA KEV: .*(only in events|no longer in the catalogue|could not be listed|left for the next run)'
  # CISA KEV: catalogue 2026.10.16 (2026-10-16T17:15:48.8752Z) of 1748 entries, 1748 in scope; 9 added, 2 updated,
  #   1737 unchanged, 0 stored and not updated, 0 only in other events, 0 deferred, 0 failed; 0 stored and no longer in the catalogue
  # [KEV-UPDATE] CVE-2026-63077 attribute <uuid> event <id>: known_ransomware_use; tags +ransomware:known
  ```
  - `[KEV-UPDATE] … MISP did not confirm the edit (planned: …)` (WARNING), next to the writer's `[UPDATE-FAILED]` or `[UNCONFIRMED-EDIT]` line for the same attribute: the edit counts as failed, the run fails when its writes fall below `EDGEGUARD_MISP_MIN_SUCCESS_RATE`, and the next run plans the edit again.
  - `… left for the next run (edit cap 500 …)`: the cap or a stop rule (`EDGEGUARD_MISP_REFRESH_MAX_SECONDS` spent, 5 failed edits in a row) deferred edits; not a failure.
  - `… only in events EdgeGuard did not create (…)` (WARNING): those CVEs are neither added nor edited. When its count is close to the catalogue size, MISP's attribute listing does not return each row's `Event` (`info`), and no copy is edited; check the MISP version before anything else.
  - `… no longer in the catalogue (attributes …)` (WARNING): CISA removed entries, named by the uuids of their MISP attributes; their MISP copies and node fields are kept.
  - `MISP: the source:CISA-KEV attributes could not be listed (…)` (ERROR): nothing was written and the task fails; the next run compares again.
  - The task's return value holds `kev_update` (`added`, `updated`, `unchanged`, `deferred`, `failed`, `not_written`, `changed_keys`, `foreign_only`, `stored_not_in_catalogue`, `stop_reasons`); Airflow shows it as the task's XCom `return_value`.
- **Acceptance after a wipe and a new baseline.** The first `collect_cisa` run after the baseline logs `0 updated`, `unchanged` close to the catalogue size, `0 only in other events` and `0 failed`.
- **Live check after deploy (once).** That an edit moves the MISP event's timestamp, which the incremental sync selects events by, rests on MISP 2.5's code, not on a test against MISP. Check it on the first edit: the first natural revision (about 5 a month).
  1. Take a CVE from a `[KEV-UPDATE]` line and the time of that line.
  2. MISP holds the new copy, and its event's timestamp is not earlier than the edit:
     ```bash
     curl -s -H "Authorization: $MISP_API_KEY" -H "Accept: application/json" -H "Content-Type: application/json" \
          -d '{"returnFormat": "json", "type": "vulnerability", "value": "CVE-2026-63077", "tags": ["source:CISA-KEV"], "includeAllTags": true}' \
          "$MISP_URL/attributes/restSearch" | jq '.response.Attribute[] | {uuid, event_id, timestamp, tags: [.Tag[].name]}'
     curl -s -H "Authorization: $MISP_API_KEY" -H "Accept: application/json" "$MISP_URL/events/view/<event_id>" | jq '.Event | {id, info, timestamp}'
     ```
     Both timestamps are epoch seconds after the edit's time. An event timestamp before it means MISP did not move it: the sync would miss every KEV and NVD edit, so stop and report it.
  3. After the next incremental sync (`edgeguard_neo4j_sync`), the node and its KEV edge hold the new record:
     ```cypher
     MATCH (c:CVE {cve_id: 'CVE-2026-63077'})-[r:SOURCED_FROM]->(:Source {source_id: 'cisa_kev'})
     RETURN c.known_ransomware_use, c.cisa_action_due, c.last_updated, r.updated_at, r.raw_data;
     ```

## CISA ICS report records waiting on report_pending

Every `collect_cisa_ics` run (`edgeguard_daily`, 02:00, and the baseline) writes one MISP Event Report per advisory it reads in its window, an advisory without a CVE included, after its CVE items ([COLLECTORS.md § Advisory report records](COLLECTORS.md#advisory-report-records)). Records whose push failed or was not tried, records that could not be built, and the record of an advisory in the window that could not be fetched go on the `report_pending` list of the `cisa_ics` incremental state, on baselines too. Each later run that pushes reads the advisories of up to 100 records on the list, those tried longest ago first, for their records only. A record still failing `EDGEGUARD_REPORT_PENDING_MAX_DAYS` (7) days after its first failure is given up once a run has tried it past that deadline. A record failure never fails the task and does not hold the cursor.

- **Signals.** `edgeguard_report_pending_records{source="cisa_ics"}`, `edgeguard_report_pending_oldest_failure_timestamp_seconds{source="cisa_ics"}` and `edgeguard_report_pending_given_up_total{source="cisa_ics"}` ([PROMETHEUS_SETUP.md](PROMETHEUS_SETUP.md)); `EdgeGuardReportPendingWaiting` fires when the oldest record has waited more than a day, `EdgeGuardReportPendingGivenUp` when records are given up (warning). The run's WARNING `[REPORTS] CISA ICS: …` line (failed, not tried, on the list, given up), and `report_counts` in the task's return value (`pending_saved` among them).
- **Where to look.** The `collect_cisa_ics` task log:
  ```bash
  docker logs edgeguard_airflow 2>&1 | grep -E '\[REPORTS\] CISA ICS|\[REPORT-PENDING\] CISA ICS|\[REPORT-GAVE-UP\] cisa_ics' | tail -20
  ```
  - `[REPORT-PENDING] CISA ICS: N of M record(s) on report_pending: …` (INFO): what the run read for the list.
  - `[REPORT-PENDING] CISA ICS: the listing does not name the advisory of N record(s) …` (WARNING): the advisories named are not in `changes.csv` or `index.txt` (withdrawn or renamed by CISA); each run counts a failed try until the record is given up.
  - `[REPORT-PENDING] CISA ICS: the listing gave no advisory …` (WARNING): `changes.csv` gave no row the collector reads (empty, or a changed layout); the list is left untouched. When it repeats, check the file on GitHub against the `"YYYY/<file>.json","<timestamp>"` form.
  - `[REPORT-GAVE-UP] cisa_ics: …` (ERROR): the records named are not in MISP as their advisory says; a run that reads the advisory again (it changes, or a baseline whose window reaches it) writes them.
  - `[REPORTS] CISA ICS <record_ref>: the record keeps K of the N <list> (its cap)` (WARNING): an advisory gave more entries than the record holds; the record keeps the first in sort order. `<list>` names the CVE of its entry for an open advisory only.

  The list, with each record's `first_failed_at`, `attempts` and `last_reason`:
  ```bash
  docker compose exec airflow python -c "import json; print(json.dumps(json.load(open('/opt/airflow/checkpoints/baseline_checkpoint.json'))['cisa_ics']['incremental'].get('report_pending', []), indent=1))"
  ```
- **A list that cannot be saved.** ERROR `[REPORT-PENDING] CISA ICS: report_pending could not be saved (…)` means the checkpoint file could not be written. The run pushes no later batch of records, `pending_saved` is `false`, and the cursor does not pass the advisories whose records are neither in MISP nor on the list, so the next run reads them again. Check that `checkpoints/baseline_checkpoint.json` is writable and the disk has room; nothing else needs to be done.
- **How to recover.** Fix the cause the push lines give (MISP's capacity or a refused report, failure modes 1 and 2); the records then leave the list at the next runs. Records given up come back with a baseline whose window reaches their advisories; a fresh baseline's wipe removes the list with the rest of the incremental state.

## Bravo-ops: memory posture for the next baseline

The memory settings and alerts below guard a 32-hour baseline run (the
baseline DAG's `dagrun_timeout`) against an out-of-memory kill (exit 137)
of `build_relationships` and against a `build_relationships` subprocess
that dies silently.

### Memory ceilings (reconcile BEFORE kickoff)

For the 730-day baseline ([MEMORY_TUNING.md § 730-day baseline profile](MEMORY_TUNING.md#730-day-baseline-profile)):

| Knob | Value | Why |
|---|---|---|
| `AIRFLOW_MEMORY_LIMIT` | `12g` | Allow headroom above the ~8 GB working set that MISP-to-Neo4j sync consumes on 100K+ event baselines |
| `NEO4J_HEAP_MAX` | `12g` (= `NEO4J_HEAP_INITIAL`) | Heap for the 730-day graph and build_relationships; INITIAL = MAX avoids resize pauses |
| `NEO4J_TX_MEMORY_MAX` | `8g` | Cap of all running transactions together (`dbms.memory.transaction.total.max`, not a per-transaction limit). At 4g build_relationships hit `MemoryLimitExceededException` on the baseline of 2026-04-19; do not go below 8g for a baseline (docs/DOCKER_SETUP_GUIDE.md). The compose default is 4g, so set it in `.env`. |
| `NEO4J_PAGECACHE` | `8g` | Off-heap store cache |
| `NEO4J_CONTAINER_MEMORY_LIMIT` | `32g` | Above heap + pagecache + ~5g overhead |

Worker resident set: baseline should peak around 6 GB. **If
`docker stats edgeguard_airflow` shows RSS > 6 GB before the
baseline even kicks off, raise `AIRFLOW_MEMORY_LIMIT` first or the
baseline will OOM mid-run.**

### Two `build_relationships` Prometheus alerts

Both read counters that `build_relationships` emits:

| Alert | Fires when | Severity | What to do |
|---|---|---|---|
| `EdgeGuardBuildRelationshipsSilentDeath` | a MISP→Neo4j sync completed between 15 h 25 min and 36 h ago (`edgeguard_neo4j_sync_last_success_timestamp`) and `edgeguard_build_relationships_last_completion_timestamp` is older, while no `edgeguard_baseline` run is in progress (build_relationships runs after the sync; 5 h per attempt, two retries in the scheduled DAG) | critical | subprocess died silently (exit 137 OOM, SIGKILL, TX memory exhausted). Check docker stats + Neo4j logs for `MemoryLimit`. Raise memory ceilings, re-trigger. First check the sync DAG run's `build_relationships`: it skips while a baseline holds the baseline lock (log line `build_relationships skipped: EdgeGuard baseline is running`, state `skipped`), and a sync that started before the lock is then followed by no completion. The rule is silent while the baseline runs and fires after a baseline that ended before its own full sync and build_relationships (a failed run); nothing died, and the next build_relationships that completes builds the relationships. |
| `EdgeGuardApocBatchPartial` | any `apoc.periodic.iterate` in build_relationships returned non-empty `errorMessages` in last 15m | warning | partial data loss in that step. Grep `[PARTIAL]` in worker logs for the step identifier and the kind of error; re-run the task (there is no per-step run) or accept partial and move on. |

Verify both load cleanly on baseline day:

```bash
promtool check rules prometheus/alerts.yml
curl -s localhost:9090/api/v1/rules | \
  jq '.data.groups[] | select(.name=="edgeguard_pipeline_observability") | .rules[].name' | \
  grep -E 'BuildRelationshipsSilentDeath|ApocBatchPartial'
```

### APOC partial-batch response playbook

When `EdgeGuardApocBatchPartial` fires:

1. Find the step and first few error messages:
   ```bash
   docker logs edgeguard_airflow 2>&1 | grep -E '\[PARTIAL\]' | tail -5
   ```
2. Classify the root cause from the logged `errorMessages`:
   - `MemoryLimitExceededException` → Neo4j TX memory cap hit. Raise `NEO4J_TX_MEMORY_MAX` (8g is the baseline value) and keep `NEO4J_CONTAINER_MEMORY_LIMIT` above heap + pagecache + overhead, or lower the batch size of that step.
   - `DeadlockDetected` → transient, re-run the step.
   - Schema / constraint error → code bug, file an issue, do NOT re-run blindly.
   - `not shown, it may quote a value of the graph` → the server's text can hold a restricted value, so the log gives the exception class only. Set `EDGEGUARD_LOG_FULL_ERRORS=true` in `.env`, recreate the Airflow container (`docker compose up -d airflow`) and run the task once more to read it in full; do it only where every reader of the log may see restricted records, and take the setting out afterwards ([TLP_LEVELS.md](TLP_LEVELS.md#what-the-logs-name)).
3. Option A — re-trigger the whole `edgeguard_baseline` DAG from `build_relationships` task in Airflow UI (Graph view → click `build_relationships` → "Clear" → confirm). It runs step 1c (the OTX node lists) and step 2d (the 22 kinds of the link compiler) again; both write only what differs, so a finished kind writes nothing and the failed one is completed. There is no per-step CLI flag: `src/build_relationships.py` runs both steps as one Python program, so the full-task re-run is the supported path.
4. Option B — accept the partial step. In the baseline run, mark `build_relationships` as success (Airflow UI: the task → Mark state as → success). Then clear `run_enrichment_jobs` with its downstream tasks. The failed run still holds the baseline lock, so the enrichment, the postcheck and `baseline_release_lock` run. A cleared `run_enrichment_jobs` alone turns `upstream_failed` again while `build_relationships` is failed. If the failed run is left as it is, it keeps the baseline lock for up to 48 h (`EDGEGUARD_BASELINE_LOCK_MAX_AGE_SEC`), and every scheduled DAG skips meanwhile, the MISP → Neo4j sync included. The edges of the failed step are created by the next `build_relationships` that completes. Flag for follow-up.

### Post-run summary grep

A successful baseline should always emit this line:

```bash
docker logs edgeguard_airflow 2>&1 | grep -E '\[BUILD_RELATIONSHIPS SUMMARY\]'
# expected: relationships_created=N outer_rows=M failures=0/22 per_query=[...] (per step: outer rows/relationships created)
```

Absence of this line = silent subprocess death (the exact scenario the
`EdgeGuardBuildRelationshipsSilentDeath` alert guards against).

`relationships_created` adds up the relationships the steps' statements created
(APOC's `updateStatistics`); a scheduled re-run that finds its links in place
creates few. `outer_rows` adds up the input rows the link steps processed: it is
not a number of edges (one indicator row can create many links). In `per_query`, `-` is a created
count APOC did not report, and `[PARTIAL]` marks a step whose created count
includes rolled-back batches (a WARNING line names those steps). Each `[SKIP]`
line counts the input rows of its step without a target node; for the technique
steps these are ids the graph holds no technique for (ATT&CK tactic ids, ATT&CK
Mobile ids, a revoked id whose successor is missing), after the revoked-id
translation. A `[SKIP]` count that fails is logged at WARNING and the step's
`[SKIP]` line is then missing.

`build_relationships.py` runs as a child process; the task log shows each of its
lines with the prefix `[build_relationships] ` at the child's own level (a
child WARNING or ERROR is a WARNING or ERROR in the task log), and `print`
output and traceback lines at INFO. A notice Neo4j returns with a statement is
such a WARNING too (logger `neo4j.notifications`, e.g.
`UnknownPropertyKeyWarning` for a statement that reads a property key the
database does not hold).

The enrichment task logs one summary line:

```bash
docker logs edgeguard_airflow 2>&1 | grep -F '[ENRICHMENT SUMMARY]'
# expected: actor_alias_merged=N malware_twins_merged=N campaigns_built=N \
#           campaign_links=N decay_changed=N epss_cves_updated=N
```

`campaigns_built` counts every campaign the run built, new or existing. A job
whose result counts errors adds `<job>_errors=N` when N is not 0.

Before it builds, the campaign job logs the malware many actors share, whose
indicators count for a campaign only through a link that a record reporting them
cites (`EDGEGUARD_CAMPAIGN_SHARED_MALWARE_ACTORS`, default 7;
[KNOWLEDGE_GRAPH.md](KNOWLEDGE_GRAPH.md), `Campaign`). The actors are counted over
open links between open nodes only (no `tlp`, white, clear or green). Every spelling
of a shared malware is shared, linked or not. The link counts are over every link:

```bash
docker logs edgeguard_airflow 2>&1 | grep -F '[CAMPAIGN] shared malware'
# expected: [CAMPAIGN] shared malware: N with 7 or more actors on open links (EDGEGUARD_CAMPAIGN_SHARED_MALWARE_ACTORS;
#           M names with their spellings); S of L actor links are to one and count only for the indicators of their
#           own records (...); most shared: cobalt strike/cobaltstrike (64), ...
# with the setting 0: [CAMPAIGN] shared malware: rule off (EDGEGUARD_CAMPAIGN_SHARED_MALWARE_ACTORS=0): ...
```

A campaign whose actor has evidence but no active indicator that counts gets
`indicator_count` 0 and no zone (`[CAMPAIGN] N campaigns with campaign evidence and
no active indicator that counts now have indicator_count 0 and no zone`), and the
campaigns record the rule the run judged with (`shared_malware_actors`,
`shared_malware`), which the acceptance checks judge them with.

Every enrichment run rebuilds the campaigns from the current links and records: their
level, members, counts, zones and dates. When the list of shared malware changed since
the last build (a new actor link, another setting), the checks
`campaign_malware_has_evidence`, `campaigns_have_evidence` and
`campaign_indicators_have_evidence` judge each campaign with the list its build recorded,
and their detail names the difference under `shared_since_build` until the next run. A
campaign left without an indicator that counts stays, inactive, where a build from empty
creates none.

Every collector run also emits one grep-able push summary:

```bash
docker logs edgeguard_airflow 2>&1 | grep "COLLECTOR_SUMMARY"
# expected per source: COLLECTOR_SUMMARY source=nvd items=N pushed=S failed=F \
#                      attempted=A success_rate=R min_success_rate=T
```

A `success_rate` below `EDGEGUARD_MISP_MIN_SUCCESS_RATE` (default **0.95**,
`0` disables) marks the collector run **failed** — the Airflow task goes
RED with the rate in the error, so a run in which, say, one attribute out of
92,000 reached MISP is never green. Rate is computed over
**attempted** pushes only — deduplicated re-runs are unaffected. Remediation
for a tripped gate = failure mode 1 above (MISP batch permanent failure);
the re-trigger is dedup-safe. The writer logs the items no
MISP attribute could be built from (an unknown item type, an empty value, CVE
id, name or ATT&CK id), which MISP never saw, in one `[CONVERT] N item(s)
could not be converted …` line per push: per source, how many of its items,
the reasons and whether they count as failed. They count as failed only when
they are all or at least half of a source's items in the push
(`CONVERT_FAILED_MIN_SHARE` in `src/collectors/misp_writer.py`), and the error
then names both causes. A red task whose `[CONVERT]` line is an ERROR, with
`item(s), counted as failed` for a source, means that source's payload
stopped converting: the fix is in the collector or the source's payload, not
in MISP, and a re-trigger fails the same way. OTX puts the pulses of these
items (`last_push_unstored_items`) on its retry list and fetches them again
until the collector is fixed or they are given up ("OTX retry backlog and
given-up pulses"); a baseline collects those given up. The exception is a line that
reads `1 of 1` or `1 of 2` for the source: one bad record in a small window,
which clears once a window holds three or more of the source's items. A
`[CONVERT]` WARNING (every source `item(s), not counted as failed`) is a few
bad records; the run goes on, the source's cursor is not held by these items,
and the line repeats while the source keeps sending them. The line names each
source by its tag (`alienvault_otx`, `threatfox`, …).

---

## Shared state directories

`./state` and `./checkpoints` are bind-mounted into the Airflow container (`/opt/airflow/state`, `/opt/airflow/checkpoints`), so `edgeguard doctor`, `monitor`, `stats` and `checkpoint status` on the host read the files the DAGs wrote (sync state, collector checkpoints, `baseline_in_progress.lock`). The `airflow-init` service creates the directories owned by uid 50000 before Airflow starts. Host-side deletes (`edgeguard checkpoint clear`, `edgeguard clear neo4j`, which removes the sync state file so the next scheduled sync runs in full, removing a stale sentinel) go through `docker compose exec airflow …` unless the host user owns the directories; `clear neo4j` exits 1 when it cannot remove the file.

## Baseline-day protocol

### ⚠️ Baseline launch path and the baseline lock

The 730-day baseline runs for ~32h (matches the baseline DAG's
`dagrun_timeout`). Over that window the 5 scheduled DAGs check the
`checkpoints/baseline_in_progress.lock` sentinel at task start and skip
while the `edgeguard_baseline` DAG holds it (`baseline_acquire_lock`,
taken before the destructive `baseline_clean` step; released by
`baseline_release_lock` after a successful run); a collector task skipped
this way succeeds with `skipped: true` (a green task, reason
`baseline_in_progress`). In `edgeguard_neo4j_sync`
every task that writes checks it, not only the first task
`check_sync_needed`: `run_neo4j_sync` (and its retries), `build_relationships`
and `run_enrichment_jobs` skip at their start too. The
baseline's own collector tasks and its `build_relationships` are not skipped
by the lock of their own run; a log line
`[BASELINE] <SOURCE> NOT collected — the baseline lock is held by another
run` means a second baseline was started. A failed run keeps the
lock so that clearing the failed task resumes under the mutex, except
after a refusal of `baseline_clean` before the wipe (a misspelt
`fresh_baseline` key, an invalid `wipe_scope`, the backup gate), which
releases it so that the corrected trigger is not refused (§ 7a). The
sentinel is reaped once the holder's run state is `success`; an
abandoned run's sentinel is reaped at the age cap, or remove it by hand:
`docker compose exec airflow rm /opt/airflow/checkpoints/baseline_in_progress.lock`.
A collector, `full_neo4j_sync`, `build_relationships` or
`run_enrichment_jobs` of a run that no longer holds the lock (released,
reaped or removed) refuses while no baseline holds it, with `no baseline
holds the baseline lock`; clear `baseline_start` first, which takes it again.
While another baseline holds it, the collectors of that run
stand down and `full_neo4j_sync`, `build_relationships` and
`run_enrichment_jobs` refuse with `is held by <holder>, not by this run`
(§ 7a). The lock keeps the scheduled DAGs from writing to MISP during a
baseline, because concurrent writers exhaust MISP's PHP-FPM workers (the
baseline of 2026-04-19 lost 14.7% of its NVD attributes that way). The
holder's liveness is the DAG-run state read through the Airflow REST
API, with the sentinel age as fallback (`EDGEGUARD_BASELINE_LOCK_MAX_AGE_SEC`,
default 48 h). `tests/test_tier1_sequential_robustness.py` pins the
DAG-side acquisition. The lock is read when a task starts: a scheduled
task that is already running when the lock is taken keeps running to its
end, and a `run_neo4j_sync` attempt can last up to
`EDGEGUARD_NEO4J_SYNC_TIMEOUT_HOURS`. Before a destructive `fresh-baseline`,
pause the scheduled DAGs and mark each run they still have failed (Airflow UI
or `edgeguard dag kill --dag-id <dag>`) until none of them has a running run
(Option A).

**A baseline runs through the DAG on every install**, with Docker or
without it: triggered from the Airflow UI, the API, `airflow dags trigger`
or the CLI wrappers, the DAG takes the lock. `python src/run_pipeline.py`
runs no baseline: it runs the collectors into MISP only and refuses
`--baseline`
([AIRFLOW_DAGS.md § One baseline path](AIRFLOW_DAGS.md#one-baseline-path)).
Pausing the scheduled DAGs stops new tasks and retries only; a task that
is already running keeps running.

> **Note:** the `baseline_in_progress.lock` sentinel is written by the
> baseline DAG itself (`baseline_acquire_lock`). The
> `edgeguard baseline` / `edgeguard fresh-baseline` wrappers trigger the
> DAG and add safety UX; they do not pause anything.

#### Option A — DAG trigger, optionally pre-pausing the 5 scheduled DAGs (recommended)

Whether you trigger via the Airflow UI, the API, or the CLI wrappers,
the baseline DAG holds the lock and the scheduled DAGs skip at task
start. Pausing them stops new tasks and retries only: a task that is
already running keeps running, and a `run_neo4j_sync` attempt can last up
to `EDGEGUARD_NEO4J_SYNC_TIMEOUT_HOURS`. Before a destructive
fresh-baseline, pause the 5 DAGs (this includes `edgeguard_neo4j_sync`: a
full MISP→Neo4j sync running during the baseline is the same
concurrent-writer hazard) and check with the `list-runs` command below.
A paused DAG's run stays `running` while tasks of it are left, because the
scheduler starts none of them, so waiting does not end it: mark each run
the command lists failed in the Airflow UI (`edgeguard dag kill --dag-id
<dag>` does the same through the REST API). Airflow fails a task of it that
is still running and stops it. Wait until the task log shows that the task
has stopped and each of the 5 DAGs prints `[]`. The commands are for the
Compose install; without Docker, run the same `airflow` commands in the
environment of your Airflow install, without `docker compose exec [-T] airflow`.

`edgeguard_neo4j_sync` runs every day at 03:00 UTC (about 30 minutes on the
test instance; longer on a larger graph). Before any baseline, additive ones
too, check that it has no running run (its `list-runs` line below prints
`[]`), by hand on an install without Docker, where preflight check `[5]` only
warns. Do not start a baseline between 03:00 UTC and the end of that run: a
sync task that is running when the baseline takes the lock keeps running and
writes during the baseline. After the baseline, unpause `edgeguard_neo4j_sync`
last, once the checks on the baseline's graph (acceptance, benchmarks) are
done: its first daily run comes at the next 03:00 UTC, which can be minutes
after the baseline ends. Kept
paused for more than 33 hours after the baseline's full sync connected, it
raises `EdgeGuardCollectionStale{source="misp_to_neo4j"}`.


```bash
docker compose exec airflow airflow dags pause edgeguard_daily
docker compose exec airflow airflow dags pause edgeguard_medium_freq
docker compose exec airflow airflow dags pause edgeguard_pipeline
docker compose exec airflow airflow dags pause edgeguard_low_freq
docker compose exec airflow airflow dags pause edgeguard_neo4j_sync

# no running run: each of the 5 must print []
for dag in edgeguard_daily edgeguard_medium_freq edgeguard_pipeline edgeguard_low_freq edgeguard_neo4j_sync; do
  docker compose exec -T airflow airflow dags list-runs "$dag" --state running -o json
done

# trigger the baseline
# additive (no wipe):
docker compose exec airflow airflow dags trigger edgeguard_baseline
# wipe + new baseline (needs EDGEGUARD_LAST_BACKUP_AT set in .env and the container
# recreated, unless Neo4j and MISP are empty; or use `edgeguard fresh-baseline`):
docker compose exec airflow airflow dags trigger edgeguard_baseline --conf '{"fresh_baseline": true}'

# AFTER baseline + enrichment complete (watch the baseline_complete task).
# edgeguard_neo4j_sync last, after the checks on the baseline's graph: a run that fell due
# while paused starts at once and is skipped when the baseline's full sync started after
# that day's 02:00 UTC; the next sync follows at 03:00 UTC ("MISP → Neo4j sync schedule").
docker compose exec airflow airflow dags unpause edgeguard_daily
docker compose exec airflow airflow dags unpause edgeguard_medium_freq
docker compose exec airflow airflow dags unpause edgeguard_pipeline
docker compose exec airflow airflow dags unpause edgeguard_low_freq
docker compose exec airflow airflow dags unpause edgeguard_neo4j_sync
```

Alternatively, run the preflight helper. It checks that the MISP and
Neo4j endpoints respond and that the env-var prerequisites are met, and
it reports the pause state of the 5 DAGs and fails while one of them has
a running run (the `list-runs` command above). A DAG that is unpaused, or
whose pause state or running runs cannot be queried, is only a warning, so
exit 0 does not mean they are paused. With `--strict` (or `EDGEGUARD_PREFLIGHT_STRICT=1`),
every warning is a failure:

```bash
./scripts/preflight_baseline.sh --launch-path=dag --strict
```

Exit non-zero = do NOT launch. Exit zero + green summary = safe to trigger.

#### What about the CLI commands?

`edgeguard baseline --days N` (additive) and `edgeguard fresh-baseline`
(destructive — typed confirmation + backup-timestamp gate) trigger the
same `edgeguard_baseline` DAG; they add safety UX, not a mutex of their
own. They trigger through `docker compose exec` when the Compose `airflow`
service runs in the current directory, and through the Airflow REST API
otherwise (bare metal, or inside the `airflow` container). Before the
probes, the backup gate and the typed confirmation, and for
`fresh-baseline` again just before the trigger, they read Airflow's
health answer and the queued or running `edgeguard_baseline` runs
through the REST API. On the Compose host, run from the directory of
`docker-compose.yml`, they need no API credentials: a reading the REST
API does not give (no `AIRFLOW_API_PASSWORD` in the shell, or no API
server) is taken in the running `airflow` container with
`airflow dags list-runs edgeguard_baseline -o json` and
`airflow jobs check --job-type SchedulerJob`. They exit 2 without
triggering:

- while the scheduler or the metadata database is not reported healthy,
  or `airflow jobs check` in the container finds no alive scheduler
  (the run would stay queued and start, with its wipe, whenever the
  scheduler returns; recover as in "Airflow scheduler or triggerer
  stopped" first);
- while an `edgeguard_baseline` run is queued or running: the DAG has
  `max_active_runs=1`, so Airflow queues a second trigger, and a second
  fresh baseline starts when the first run ends and wipes the graph it
  built. Follow the run with `edgeguard dag status --dag-id
  edgeguard_baseline`; to replace it, mark it failed first
  (`edgeguard dag kill --dag-id edgeguard_baseline`);
- when Airflow's health answer or its run list can be read neither
  through the REST API (Airflow not reachable at `AIRFLOW_WEBSERVER_URL`,
  or no `AIRFLOW_API_PASSWORD` in the shell) nor in a running Compose
  `airflow` service. After checking the Airflow UI,
  `--skip-airflow-check` triggers anyway; it never overrides an
  unhealthy scheduler or a pending run.

A trigger that timed out is not repeated: the run may exist, so check
`edgeguard dag status --dag-id edgeguard_baseline` before triggering
again. The `baseline_in_progress.lock` sentinel is held by the DAG
(`baseline_acquire_lock`).

---

### Before a 730d baseline run

1. **Launch path decided.** Per Option A above — trigger the
   `edgeguard_baseline` DAG (`airflow dags trigger edgeguard_baseline`, the
   Airflow UI, or the `edgeguard baseline` / `edgeguard fresh-baseline`
   wrappers, which trigger the same DAG), preferably after pausing the 5
   scheduled DAGs and marking their remaining runs failed until none of them
   has a running run.
2. **Preflight green.** `./scripts/preflight_baseline.sh --launch-path=dag` returns exit 0
   (add `--strict` to make an unpaused DAG, like every other warning, a failure).
   Check `[5]` fails while one of the 5 scheduled DAGs has a running run.
   Check `[12]` asks every provider whether it accepts the configured API
   key; a rejected key means that source is skipped for the whole baseline
   (a rejected NVD key stops it). The baseline DAG repeats the check in its
   `source_key_check` task, before the lock and the wipe, and also stops there
   without the canonical threat-actor reference. Check `[13]` fails
   while Airflow does not report its scheduler healthy, and warns on a SQLite
   metadata database.
3. **Smoke test.** Run a 7-day window first:
   `docker compose exec airflow airflow dags trigger edgeguard_baseline --conf '{"baseline_days": 7}'`
   (add `"fresh_baseline": true` for a wiped store). Success criteria: no ERROR lines, all
   6 pre-baseline alerts green, spot-check 10 random Indicators via
   Neo4j Browser or `graphql_api`.
4. **Prometheus rules loaded.** Verify that the `edgeguard_pipeline_observability`
   group lists its 10 rules: the MISP batch, stopped-push, backoff and honest-NULL alerts, the
   Neo4j ineffective-batch and permanent-failure alerts, the placeholder,
   event-truncation, build_relationships silent-death and APOC-partial alerts.
   Also verify that `edgeguard_sync_integrity` lists the two MISP fetch fallback
   alerts. Check `[7]` of `scripts/preflight_baseline.sh` requires at least 11
   alert rules in the whole `prometheus/alerts.yml`:
   ```bash
   promtool check rules prometheus/alerts.yml
   curl -s localhost:9090/api/v1/rules | \
     jq '.data.groups[] | select(.name=="edgeguard_pipeline_observability" or .name=="edgeguard_sync_integrity") | .rules[].name'
   ```
5. **Alert paging destinations confirmed.** Test that every receiver
   actually reaches the on-call pager/inbox. Send test alerts straight to
   Alertmanager (started with `--profile alerts`). The route follows the
   labels (`prometheus/alertmanager.yml`): this alert (`severity=critical`,
   no `component`) reaches only the `critical` receiver (e-mail to
   `oncall@edgeguard.local`, Slack `#edgeguard-alerts`):
   `curl -X POST localhost:9093/api/v2/alerts -H 'Content-Type: application/json' -d '[{"labels":{"alertname":"EdgeGuardPagingTest","severity":"critical"}}]'`
   Send it again with `"component":"circuit-breaker"` added (also the
   PagerDuty receiver `on-call`), with `"component":"collector"` added
   (also the Slack receiver `team-platform`, `#edgeguard-platform`), and
   once with neither `severity` nor `component` (the `default` e-mail
   receiver, `admin@edgeguard.local`).
6. **Memory of the `airflow` container.** `AIRFLOW_MEMORY_LIMIT` (default
   `12g`) covers the NVD baseline and the sync; what they need is in
   [MEMORY_TUNING.md § 730-day baseline profile](MEMORY_TUNING.md#730-day-baseline-profile).
   The limit in force, in bytes:
   `docker inspect edgeguard_airflow --format '{{.HostConfig.Memory}}'`.
7. **Kill-switches staged.** Decide in advance what signal would make
   you set each:
   - `EDGEGUARD_DISABLE_MERGE_COUNTER_INSPECTION=1` → if `_record_batch_counters` raises persistently in logs.
   - `EDGEGUARD_EARLIEST_IOC_DATE=1970-01-01` → if ingesting historical corpora and seeing `before earliest-allowed` WARNs.
8. **Collector pool present.** `docker compose exec airflow airflow pools list`
   lists `edgeguard_collectors` with the configured slots
   (`EDGEGUARD_COLLECTOR_POOL_SLOTS`, default 4).
   `docker compose logs airflow | grep 'collector pool'` shows
   `[edgeguard] collector pool edgeguard_collectors set to <n> slots`. Without
   the pool, no collector task is scheduled
   ([AIRFLOW_DAGS.md § Collector pool: setup and resizing](AIRFLOW_DAGS.md#collector-pool-setup-and-resizing)).
9. **Report writer key checked.** The read-only check of the writer key for report records:
   ```bash
   docker compose exec airflow python -c "from collectors.misp_writer import MISPWriter; r = MISPWriter().report_preflight(); print('ok' if r.ok else '\n'.join(r.problems))"
   ```
   prints `ok` and writes nothing to MISP. Otherwise it prints one line for each problem: the role lacks `perm_tagger` or has `perm_sync_authoritative`, tags the writer sets are missing and the role lacks `perm_tag_editor`, or the role or the tags could not be read. Before the run, fix the role or create the missing tags in MISP ([MISP_SOURCES.md § Report records](MISP_SOURCES.md#report-records-event-reports)). The command's own log lines carry the same result as `[REPORT-PREFLIGHT]`; no task runs the check.

### During the run

- Monitor the `edgeguard_pipeline_observability` and `edgeguard_sync_integrity`
  rule groups continuously. The two MISP fetch fallback alerts (in
  `edgeguard_sync_integrity`: `EdgeGuardMispFetchFallbackActive`,
  `EdgeGuardMispFetchFallbackHardError`) should be SILENT for the entire
  run if everything is healthy.
- Any **critical** alert → pause the DAG, triage, then resume. Do NOT let
  it continue silently. `EdgeGuardAirflowSchedulerDown` is the exception:
  do not pause, because after the restart the run of a paused DAG does not
  continue until the DAG is resumed; follow "Airflow scheduler or triggerer
  stopped".
- Any **warning** alert → investigate, continue unless you see compounding.
- Heartbeat log: `docker logs edgeguard_airflow 2>&1 --follow | grep -vE 'DEBUG|INFO'`

### After the run

Run these post-run validation queries (each via
`docker compose exec neo4j cypher-shell -u neo4j -p $NEO4J_PASSWORD`):

```cypher
// 1. Orphan Indicators (silent-write signal) — expect 0.
MATCH (i:Indicator)
WHERE NOT EXISTS { (i)-[:SOURCED_FROM]->(:Source) }
RETURN count(i) AS orphans;

// 2. Clamp check: CVSS and confidence values out of range — expect 0.
MATCH (n)
WHERE n.cvss_score > 10 OR n.cvss_score < 0
RETURN count(n) AS cvss_out_of_range;
MATCH ()-[r]->()
WHERE r.confidence_score > 1 OR r.confidence_score < 0
RETURN count(r) AS confidence_out_of_range;

// 3. Aliases type integrity — expect 0.
MATCH (n) WHERE n.aliases IS NOT NULL
AND NOT (n.aliases IS :: LIST<ANY>)
RETURN count(n) AS aliases_scalar_corruption;

// 4. Node count by label — diff vs. expected baseline scale.
CALL db.labels() YIELD label
CALL { WITH label MATCH (n) WHERE label IN labels(n) RETURN count(n) AS c }
RETURN label, c ORDER BY c DESC;
```

Any non-zero on #1–#3 = regression; file issue.

Then check the report records. The OTX collector, and the CISA ICS collector when `EDGEGUARD_ENABLE_CISA_ICS` is true, logs one report-records line per run. A record that fails never fails the task, so a run whose records all failed still ends green; `EdgeGuardReportPendingWaiting` fires only after a day:

```bash
docker logs edgeguard_airflow 2>&1 | grep -E '\[REPORTS\] (OTX|CISA ICS):'
# expected: [REPORTS] OTX: N pulse record(s) this run: … 0 failed, 0 not tried; 0 record(s) on report_pending after the run, 0 given up
#           [REPORTS] CISA ICS: N advisory record(s) this run: … 0 failed, 0 not tried; 0 record(s) on report_pending after the run, 0 given up
curl -s localhost:9090/api/v1/query --data-urlencode 'query=edgeguard_report_pending_records' | \
  jq '.data.result[] | {source: .metric.source, value: .value[1]}'
# expected: 0 for alienvault_otx and cisa_ics
```

A line at WARNING, a count above 0 or a line that is missing has its own section: [OTX report records waiting on report_pending](#otx-report-records-waiting-on-report_pending) and [CISA ICS report records waiting on report_pending](#cisa-ics-report-records-waiting-on-report_pending). Records given up are counted by `edgeguard_report_pending_given_up_total`.

Then run the acceptance script, `python scripts/verify_fresh_baseline.py`
([BASELINE_LAUNCH_CHECKLIST.md](BASELINE_LAUNCH_CHECKLIST.md) § "Fresh-baseline
acceptance"). It reads the Compose Neo4j at `http://127.0.0.1:7474` with
`NEO4J_USER` and `NEO4J_PASSWORD`; for another instance set `NEO4J_HTTP_URL`
(or `NEO4J_HTTP`) to its HTTP address
([CONFIGURATION.md](CONFIGURATION.md#neo4j-connection-and-memory)). Among its
checks, it fails when a relationship built from the sources names no source
(`relationships_name_their_source`) or when a provenance list is stored as a
plain string (`provenance_lists_are_lists`).

It also checks the sector evidence, the description sources and the indicator aging properties:

| Check | Fails when | Not judged |
|---|---|---|
| `sector_links_name_only_feeds_that_gave_the_sector` | a link to a `Sector` names a feed whose `SOURCED_FROM.zones` do not hold that sector (a `Vulnerability`'s link: the edges of its `CVE`; a feed whose edge holds a sector tag's fact is not judged) | no `SOURCED_FROM` edge has `zones`, or no EdgeGuard link reaches a `Sector` |
| `advisory_sector_only_where_cisa_stated` | `advisory_sector` sits on anything but an `AFFECTS` link from a CVE or its `Vulnerability` to a sector the CVE's `cisa_ics` edge lists in `stated_zones` | no link carries the label |
| `cisa_stated_sectors_linked_as_advisory_sector` | a sector CISA stated is not linked as `advisory_sector`; with `--require-cisa-ics`, also when no sector is stated although the `cisa_ics` edges carry `zones` | no stated sector, when `--require-cisa-ics` is not given or no `cisa_ics` edge carries `zones` |
| `sector_links_cite_only_records_that_gave_the_sector` | a sector link cites a CISA ICS advisory whose sector note does not name its sector (the `cisa_ics` edge records the advisories per sector in `stated_refs`) | no `cisa_ics` edge has `stated_refs`, or no EdgeGuard link reaches a `Sector` (judged only for the feeds whose records state every zone they give: an OTX record also gives zones by keyword, for which it records no reference) |
| `otx_industries_only_where_otx_stated` | `otx_industries` sits on anything but a `TARGETS` link from an Indicator, ThreatActor or Malware to a sector the `alienvault_otx` edge lists in `stated_zones` (an `AFFECTS` link with it fails; `examples`), or such a link cites none of the pulses the edge records for its sector in `stated_refs` (`citing_examples`) | no link carries the label |
| `otx_stated_sectors_linked_as_otx_industries` | a sector an OTX record stated (the `alienvault_otx` edge's `stated_zones` on an Indicator, ThreatActor or Malware) has no `TARGETS` link, or one labelled `zone_classification` (a label outside the table is not judged); with `--require-otx-industries`, also when no sector is stated although the `alienvault_otx` edges give a sector (`otx_records_with_a_sector`) | no OTX record states a sector, when `--require-otx-industries` is not given or no `alienvault_otx` edge gives a sector |
| `sector_confidence_follows_label` | a sector link's confidence is not the label table's value (`src/sector_evidence.py`; a label outside the table is not judged) | no sector link |
| `descriptions_name_their_source` | a node with a ranked description (CVE, Malware, ThreatActor, Technique, Tactic, Tool) has no `description_source` | no description |
| `indicators_have_aging_basis` | an Indicator has no `aging_basis` or no `source_confidence` | no Indicator |

It also reports, without judging, the sector links by type and label (`sector_links_by_evidence_label`)
and by type, start label, sector and label (`sector_evidence_breakdown`), what CISA ICS adds per sector (`cisa_ics_contribution`: stated, by CISA
alone, also inferred, and the CISA records whose advisory named no tracked sector) and the node sectors no
feed gave and the nodes holding `global` next to a sector (`node_sectors_without_a_feed`). After the
730-day baseline with CISA ICS on (the default; `EDGEGUARD_ENABLE_CISA_ICS=false` turns it off), run it with `--require-cisa-ics`, and after a
baseline that collected OTX with `--require-otx-industries` (a run that lost the pulses' industries on the
way to the sync otherwise looks like a graph without OTX statements, which the OTX checks do not judge).

**Measuring CISA ICS and ATT&CK for ICS.** Count CISA's sector statements by label (`advisory_sector` on
`AFFECTS`) or through the `cisa_ics` `SOURCED_FROM` edge's `stated_zones`; count ATT&CK for ICS through
the links into `Technique {attack_domain: 'ics'}` (actors and software carry no domain). The queries are in
[NEO4J_SAMPLE_QUERIES.md](NEO4J_SAMPLE_QUERIES.md), "Measuring CISA ICS and ATT&CK for ICS".

---

## Importing a curated package

A curated package (JSON, e.g. `YYYY-MM-DD_EdgeGuard_curated_package.json`) adds claims about existing actors and malware as one MISP event; the next MISP→Neo4j sync turns them into relationships (see `docs/KNOWLEDGE_GRAPH.md`, "Curated packages"). Import it after the baseline, whose wipe deletes the EdgeGuard events. Its claims link only nodes that exist; the sync writes them after every other event of its run, so a full sync into an empty graph (Neo4j rebuilt from MISP) attaches them to the nodes that run creates.

```bash
python scripts/import_curated_package.py PACKAGE.json                 # validate: summary, warnings, errors
python scripts/import_curated_package.py PACKAGE.json --check-graph   # + per predicate, claims that would not attach
python scripts/import_curated_package.py PACKAGE.json --push          # create the MISP event (MISP_URL / MISP_API_KEY)
```

The validation refuses the package (errors block `--push`) when its `source` is not a registered curated source (`source_type="curated"` in `src/source_registry.py`) or when it has no `tlp`. It rejects a single claim — listed as a warning, counted under `claims_skipped_by_reason` in the summary, never written to MISP — when the claim's source is not a registered curated source, its object id is malformed (technique `T1234` / `T1234.123`, tool `S1234`, CVE `CVE-YYYY-NNNN`), its predicate does not fit its subject, or it has no object. The package's TLP level is tagged on the event and on every attribute; it is each claim's level on its link (`claim_tlps`). The link's `tlp` is the least level of all its assertions (null for white or clear), and the STIX relationship exported from it is marked by the most restrictive of that `tlp` and its two ends.

`--check-graph` only reads Neo4j (`NEO4J_URI` / `NEO4J_USER` / `NEO4J_PASSWORD`, optionally `NEO4J_DATABASE`). For each predicate it reports how many valid claims find both ends by the exact name or id the sync matches on, how many lack their subject or their object, and a sample of the missing names, so the package can be aligned with the graph before `--push`. A name an enrichment merge folded into another node is reported as missing too; the sync follows the merge and links its claims to the node that took the name in.

**Importing a package again.** Delete its event in MISP, then push it under the same name: each entity keeps its attribute uuid, so the next sync replaces its claims and their level. An entity the package no longer names keeps its claims until the layer is removed (below).

The event is unpublished and visible to the creating organisation only. A fresh baseline removes it with the other EdgeGuard events: import it again afterwards.

**After the sync.** Each claim is stored as a fact on its subject, and the link compiler writes its link at the end of the run when both ends exist by exact canonical name or id. A claim has the package's curated label (`curated_other` for a source without one) at 0.85; a link takes the label of its open assertion with the highest confidence (a claim outranks an OTX report's 0.6, not ATT&CK's 0.95). An open claim (white, clear, green) goes to `sources` / `source_refs`, a claim at amber, amber+strict or red to `restricted_refs`; each claim's level is in `claim_tlps`, and the link's `tlp` is the least level of its assertions ([KNOWLEDGE_GRAPH.md § Relationship provenance](KNOWLEDGE_GRAPH.md#relationship-provenance-who-asserts-a-link)). A run that read a package logs once, after the links are compiled, `[CURATED] <n> of <m> curated claim(s) have their link` (WARNING when some do not, with how many lack their subject and a sample of the missing objects: an ATT&CK or CVE id by its id, a malware by its label only; an object that only restricted claims name is counted, not named), and the run summary adds `Curated package claims: <n> attached, <m> not attached`. A claim without a link is not an error; `scripts/import_curated_package.py --check-graph` lists the ones whose ends are not in the graph. Facts that could not be written fail the run (`[CURATED-FACTS]`, WARNING; `curated_facts_failed` in the stats) and the next run writes them. A run that lists a package event logs `[EVENT-ORDER] <n> curated package event(s) (<event ids>) are synced after the run's <m> other event(s), whose nodes their claims link`. A package event whose row in the MISP event listing carries no registered curated source tag is synced among the other events instead, in their size order: it logs `[CURATED-ORDER] event <id> holds <n> curated claim(s), <k> of them of a subject not in the graph, without being held back to the end of the run: …` (WARNING) and the run summary adds `Curated package claims of events not held back to the end of the run: <n>, <k> of them of a subject not in the graph`. Check the event's tags in MISP (the importer tags the event with the package source's `source:*` tag): without it, a rebuild of Neo4j from MISP can read the claims before their subjects exist. When `<k>` is above 0, request a full sync, which writes the claims whose subject now exists.

**The curated claim edge.** Each claim is also a fact on its subject's `SOURCED_FROM` edge to its curated `Source` ([KNOWLEDGE_GRAPH.md § Curated packages](KNOWLEDGE_GRAPH.md#curated-packages)), at the strictest `tlp:` tag of the package attribute and its event. Every run reads every package event again in full after the feed events and logs `[CURATED-REREAD] <n> curated package event(s) outside the window are re-read in full (<first 5 event ids>); listing took <s> s` (one more event listing per incremental run); `[CURATED-FACTS]` logs the claims under an unregistered curated source (WARNING; nothing written for them), the claims whose subject is not in the graph (INFO; they land in the run that finds the subject) and the attributes of a curated source that carry no claims (WARNING with their record keys; no node is written for them, `curated_source_items_skipped`: such an attribute was made or edited by hand, so check it in MISP). A re-read listing that stops at the page cap or fails logs `[CURATED-REREAD]` at WARNING and counts `curated_reread_incomplete`; the run still succeeds and moves its cursor (its window was complete), and the curated events it missed are read at a later run. The run's stats also hold `curated_events_reread`, the number of curated events re-read outside the window. The run's `[LINK-FACTS]` line counts them with the tool sector tags not stored: `curated claims under an unregistered source (no fact): <n>; curated claims whose subject is not in the graph: <m>; tool sector tag rows not stored: <k>; curated source attributes without claims (no node): <s>; tags of a sector without a node (no link): <u>` (WARNING when `<n>` or `<s>` is above 0: fix the claim's `src` in the package and import it again, or remove the attribute without claims from the package event). These lines print counts and event ids only.

**Removing a package.** Delete its event in MISP, request a full sync ([Requesting a full MISP → Neo4j sync](#requesting-a-full-misp--neo4j-sync-neo4j_full_sync)) and let the enrichment run after it. The sync takes the package's claims off the graph and compiles the links again from what remains; the enrichment does the same for the campaigns. The graph is then the one a baseline without the package gives. A package of more entries than `EDGEGUARD_RECORD_RETRACTION_MAX` needs one run with a higher limit (`[RECORD-RETRACT-REFUSED]`), and a kind that would lose more than `EDGEGUARD_LINK_REMOVAL_MAX_SHARE` of its links is closed and not deleted (`[LINK-COMPILE-REFUSED]`, [Link compiler](#link-compiler-link-compile)). To leave the layer out of a shared dataset without removing it, filter on `r.sources`, not on `r.match_type` (`docs/KNOWLEDGE_GRAPH.md`, "Curated packages").

A claim may name a technique id ATT&CK revoked (`T1086`): the validation accepts it, lists it under `revoked_technique_ids` with its successor and warns, the claim goes to MISP as written, and the sync links it to the successor (see "Rebuilding the ATT&CK revoked-id map" below).

In Neo4j the claims are relationships like any other: the API routes that traverse relationships (for example `GET /actors/{name}/summary` and `/graph/explore`) and the STIX bundles expose them (a STIX relationship names an open claim's curated source in `x_edgeguard_sources`; a claim at amber, amber+strict or red is not named there, and the relationship is marked by the most restrictive of the link's `tlp` and its two ends, so a link that a white claim also asserts is exported white without the restricted claim; `x_edgeguard_match_type` shows the curated label only on an open link the package created, or on a technique link where its claim is the strongest open assertion). No export filter by source exists, so import a package only on an instance whose API consumers may receive its claims.

## Canonical threat-actor reference

The actor alias merge (`merge_alias_duplicate_actors`) reads `src/reference/canonical_threat_actors.json`. The committed reference is version `2026.11.06`: 1,177 actors (191 ATT&CK groups; 36 created by override decisions), 4,528 synonyms, 82 ambiguous names and 39 names listed as no actors, built from the MISP galaxies of 2026-11-05 (MISP 2.5.50) and the graph of the 730-day baseline of 2026-11-03. At each run it logs `[ACTOR-ALIAS-MERGE] canonical reference <version>: <n> actors`. The warning `canonical reference unavailable (<reason>); merging by MITRE aliases only` means the file is missing, unreadable, larger than 16 MB, of another `schema_version` or inconsistent, or that its data could not be applied to the graph's names. The merge then runs on ATT&CK aliases alone; restore the file (or `EDGEGUARD_CANONICAL_THREAT_ACTORS`) and the next run uses it again.

The job's other warnings name pairs it did not merge:

- `(ambiguous)`: the name is an ATT&CK alias of several groups;
- `(conflict)`: the ATT&CK aliases and the reference name different canonical actors, or the reference keeps the name as an actor of its own;
- `(blocked)`: the name is an ATT&CK alias of a group, but the reference marks it ambiguous or never_merge;
- `(chain)`: the node is also a canonical in the same run.

They name a node by its name only when it is open. A node that only restricted records give is written as `restricted node <uuid>`; look it up in Neo4j: `MATCH (n {uuid: '<uuid>'}) RETURN n.name`.

The final line, `[ACTOR-ALIAS-MERGE] complete — …`, counts each kind.

Each batch of pairs is one transaction. A committed batch logs `[ACTOR-ALIAS-MERGE] batch i/n: merged … duplicate(s) into … canonical actor(s); report links: L link(s) of R report(s) given the names stated for the folded nodes, K restricted report(s) given none`: L report links whose `cited_names` the merge set to the record's plan after the merge, the R distinct reports they start at, and the K distinct reports of which a link to a merged group got no names because the report or one of its links of the type to the group is not white, clear or green (counts only, never a name; a report that links duplicates of two canonicals of one batch counts once per kind). A line `batch i/n FAILED (k pairs rolled back)` means that none of its pairs merged, `errors` counts the batch, and the next run merges its pairs again. The Malware twin merge runs its batches the same way.

A conflict or a blocked pair after an ATT&CK release usually means the reference predates the release: rebuild it (below).

**Attribution from a source report.** The OTX collector, the MISP→Neo4j sync, the link compiler's `ATTRIBUTED_TO` Malware → ThreatActor kind (the sync's settle and build step 2d) and the acceptance check `attribution_from_single_actor_reports` read the same reference to decide whether a pulse's actors are one actor. Without it no baseline and no sync starts: the baseline's `source_key_check` fails before the lock and the wipe, and `run_neo4j_sync` and `full_neo4j_sync` fail before they read MISP or write to Neo4j (`[REPORT-SYNC-FAILED] stage=actor_reference …`); restore the file, or correct `EDGEGUARD_CANONICAL_THREAT_ACTORS` and recreate the airflow container. The acceptance check reports it in its detail. The collector logs `[ATTRIBUTION] canonical reference unavailable (<reason>)` once and goes on: it counts every name as an actor, so the aliases of one actor count as several and the pulse attributes nothing (it writes such a pulse into `several_actor_pulses_by_name`, `OTX_META.sapn` / `MITRE_USES_TECHNIQUES.sapn`, never stored on a node; the pulse's pairs come when it is collected again with the reference, as new IOCs carry them); the compiler cannot plan the kind (`[LINK-COMPILE-FAILED] ATTRIBUTED_TO:Malware->ThreatActor stage=plan <n> nodes: ReferenceUnavailable`, see "Link compiler" below), so it writes and deletes nothing: every build fails, and when the file goes missing while a sync runs, its settle closes the kind's visit set and the run fails; a settle that touches an `ATTRIBUTED_TO` input closes nearly every public malware → actor attribution (amber: without the pair table it closes every own link with an OTX assertion), until the reference is back and a build runs; the acceptance check is informational. The link compiler (`ATTRIBUTED_TO` Malware → ThreatActor, at the sync's settle and in build step 2d) and the acceptance check read a pulse's actors from its OTX report's EdgeGuard `REPORTS_ACTOR` links, at any level, and from the actors' OTX `SOURCED_FROM` edges (the pulses MISP stored each actor from); the report links follow the pulse's record when it is revised. An actor whose last record MISP no longer holds stays in the graph, closed; it counts only as the other actors that its name, or a name the report states for it, leads to (an actor of that name, its canonical actor, or the one the name was folded into), and not at all when there is none. They also take the pulses the collector marked in the indicators' OTX records (the `sa` entries of `SOURCED_FROM.record_tlps`) as naming several actors, as the collector judged them with the reference, whether or not the compiler has it; an indicator OTX edge holding a `record_tlps` or `link_facts` entry not of the entry form (`link_records.has_entry_form`, whether or not it parses; see `[LINK-ENTRIES-MALFORMED]` below) may hide a mark, so the compiler reads each of its pulses that nothing readable shows to name several actors as doubtful: it gives no attribution of its own, and in an attribution another pulse states it stays, its ref read red. The check judges by the marks the readable records hold. A pulse that names several actors gives no attribution from any source: the compiler leaves it out of the report join, the pair table and the tag facts alike, a hand-added `threat-actor` tag fact that cites it included. The compiler logs `[LINK-COMPILE] ATTRIBUTED_TO: <n> pulse(s) name several actors (<m> marked on <k> indicator(s)), …` (below), and a failed read fails its plan. A pulse edited to name several actors after MISP stored its IOCs gets its mark only through its new IOCs: the MISP writer adds no mark to a stored copy (MISP keeps what the sources said), so a pulse whose IOCs MISP already holds and which brings no new IOC is not marked; its report links still show its actors. A mark leaves the records when the indicator's record is written again without it; the node list `Indicator.several_actor_pulses` keeps every mark it ever held and no link writer or check reads it.

**Adversary names that are also the pulse's malware family.** The OTX collector also reads the reference to decide whether an adversary name the same pulse lists as a malware family is an actor: only when the reference resolves it (`Kimsuky`, `Akira`); otherwise (`Lumma Stealer`, `AsyncRAT`) the name is not taken as an actor and stays the pulse's malware item. A name the reference lists as ambiguous or never_merge does not resolve, so it counts as unknown here: `winnti` (ambiguous between `apt41` and `winnti group`), `golden chickens`, `lumma stealer`. The run logs `[ACTOR-NAMES] OTX: N distinct adversary name(s) in M pulse(s), which the same pulse lists as a malware family and the canonical threat-actor reference does not know, not taken as actors (they stay malware): <names>`, with every distinct name, alphabetically. This line and the two below name what an open pulse states; names that only restricted pulses state are a number with the pulse ids (`K not named, of restricted pulses only: <ids>`). When a listed name is a real actor, add it to the overrides file and rebuild (below): a `merge` decision into a key no actor has creates that actor, and a `merge` into an actor's key gives that actor a name the reference lists as ambiguous; a name marked never_merge (`lumma stealer`) needs its never_merge decision removed as well, since never_merge is applied after merge. Without the reference the collector keeps such names as actors; its one `[ATTRIBUTION] canonical reference unavailable` warning says so.

**Names that are no actors.** OTX reports also give a technique, malware, a kit, a hosting network, a forum, a company or a campaign as their adversary. The overrides file's `not_actor` decisions list such names, each with its reason, and the build copies them into the reference's `not_actors` (version `2026.11.06`: 39 names in 19 decisions. 38 names in 18 decisions come from a review of the 730-day baseline of 2026-11-03, among them `ClickFix`, a technique; `Agent Tesla`, `Lumma`, `Shai-Hulud` and `SocGholish`, malware; `Darcula`, a phishing kit; `Proton66`, a hosting network; `BreachForums`, a forum; `Stryker`, a victim company; `Videostrong Technology Co.`, a company; `TAOTH`, a campaign. The 19th decision lists that company's full name, `Videostrong Technology Co., Ltd.`, as an OTX report gives it: the actor-name hygiene keeps a legal form with its name, so a company is listed under the name the hygiene keeps, legal form included). The OTX collector drops a listed name from a pulse's adversary field before it builds the actor items, the `family::adversary::pulse` pairs and the one-actor-or-several decision, whatever families the pulse lists, and logs the distinct names it dropped this way once per run: `[ACTOR-NAMES] OTX: N distinct adversary name(s) in M pulse(s) that the canonical threat-actor reference lists as no actors, dropped from the adversary field: <name> (<k> pulse(s): <ids>); …`, alphabetically, with up to three pulse ids per name. A listed name the same pulse also gives as a malware family appears on this line only, not on the malware-family line. The MISP→Neo4j sync skips a threat-actor attribute of a listed name, whatever its source, as it skips a name the hygiene drops, and logs `Skipping threat-actor attribute <uuid>: the canonical threat-actor reference lists its name as no actor`: an attribute MISP holds from before the name was listed (read by a scheduled sync or after an additive baseline) creates no node either. Where a report's actors are counted (the sync, `build_relationships` step 2d, the acceptance check `attribution_from_single_actor_reports`), a listed name counts as no actor, so a node of that name that the graph still holds does not make its report name several actors. Without the reference the collector drops nothing (its one `[ATTRIBUTION] canonical reference unavailable` warning says so) and no sync starts.

To add a name, add an entry to `not_actor` in the overrides file, `{"names": [...], "reason": "...", "date": "YYYY-MM-DD", "status": "proposed"}`, one decision per name or per small group of the same kind, and rebuild (below). The reason states what the name is, with the galaxy record or ATT&CK id that shows it and what the graph holds for it. The build refuses a listed name that the reference gives a place (an actor key, a synonym or an ambiguous name: the galaxies make it an actor name), a name another decision names, a name listed twice, and a name the actor-name hygiene drops or rewrites (such a name never reaches the check; a state agency or a `"-speaking"` description is dropped by the hygiene already). When a galaxy update later gives a listed name to an actor, the rebuild fails with `override not_actor '<name>': it is a synonym of '<actor>'` (or the key of an actor, or ambiguous): review the decision and remove it. When the galaxy is wrong, a `never_merge` with that actor keeps the name away from it, and the name then counts as itself, not as no actor. A name the list should not hold is taken out by removing it from its decision. A change acts from the first collection and sync after the rebuilt reference is deployed: a `ThreatActor` node of a newly listed name that the graph already holds stays, with its relationships, until the next fresh baseline wipes MISP and Neo4j.

**Groups named after a country.** Country and state names, nationality adjectives and state intelligence and security agencies (`MOIS`, `GRU`, `FSB`, `SVR`, `MSS` and their spelled-out names, `Russian intelligence services`) are never actor names, with or without the reference (`actor_name_hygiene`, `docs/KNOWLEDGE_GRAPH.md` "Threat-actor names"), and no name is taken out of the hygiene's lists for an actor. A group whose common name is a country (the Cuba ransomware operation) is written under a qualified name that passes the hygiene (`Cuba Ransomware Gang`). That name counts as itself until the reference gives it to an actor, through a galaxy synonym or a `merge` decision in the overrides file (rebuild, below); the decision states the evidence that the galaxies name that actor as the group. `Cuba Ransomware Gang` has no decision and counts as itself: the ransomware galaxy's Cuba entry cites reports on UNC2596, a Storm-0671 synonym, and on Tropical Scorpius, which the reference lists as ambiguous between Storm-0671 and Void Rabisu, and the threat-actor galaxy records that Void Rabisu uses Cuba ransomware; no galaxy names one actor as its operator. A bare country name or agency in an OTX adversary field is dropped, and the collector logs the distinct names it dropped this way once per run: `[ACTOR-NAMES] OTX: N distinct country, state, nationality or state-agency name(s) in M pulse(s), dropped from the adversary field by the actor-name hygiene (never actor names; a group named after a country or an agency needs a qualified name): <name> (<k> pulse(s): <ids>); …`, alphabetically, with up to three pulse ids per name. A group is written with its unit or its own name (`GRU Unit 26165`, `APT28`), which the hygiene keeps. A fragment that yields a name is not listed (`North Korea (APT37)` is `APT37`); a country followed by a parenthetical that yields no name is (`Cuba (Ransomware)` lists `cuba`). When a listed name is a group's own name, the listed OTX pulses name no actor for it: EdgeGuard does not rename an OTX adversary, and the hygiene drops the name before the reference is read. The group's qualified name reaches the graph only from a source in which a curator writes it (an entity of a curated package, [Importing a curated package](#importing-a-curated-package), or a hand-typed MISP threat-actor attribute), and a `merge` decision on that qualified name, when the galaxies name its actor, gives it to that actor for those sources only.

**Ransomware operations named after their ransomware.** An OTX report often names such an operation as the adversary and its ransomware as the family (`Rhysida`, `BlackSuit`, `Trigona`). The reference holds 33 of them in version `2026.11.05`: 28 as actors of their own (status `proposed`), each through a `merge` into its own key and a `canonical_name` for its display name, 4 as names of their operator, each through a `merge` into the operator's key (`Qilin`, with its earlier name `Agenda`, status `accepted`; the others `proposed`), and `Global Group` as a name of BlackLock, whose threat-actor galaxy record lists GLOBAL GROUP, Mamona and El Dorado among its synonyms (the decision that made Global Group an actor of its own was removed when the galaxies gave it). A name the `[ACTOR-NAMES]` malware-family line lists (adversary names the same pulse lists as a malware family) is added as an actor of its own when all three checks hold, and its decision states the evidence:

- the MISP ransomware galaxy lists the name: as written, without a trailing `ransomware`, with or without a trailing `group` or `team`, ignoring spaces, hyphens, dots and underscores, or as a malpedia synonym of an entry it lists (`global group`: malpedia `Global`, synonym `GLOBAL GROUP`);
- no MISP galaxy names an actor the reference holds as its developer or operator. A group the galaxies describe as deploying several ransomware brands, as an affiliate or a distributor, is not the operator (Storm-0501 and `Embargo`, Larva-26002 and `Trigona`, UNC2447 and `HelloKitty`), and neither is the actor whose ransomware code an operation took (the leaked LockBit 3.0 builder for `Brain Cipher`, a DragonForce build for `DEVMAN`, INC Ransom's source code for `Lynx`). Operation and actor names are searched in the galaxy texts in every spelling (`Hello Kitty`, `INC ransomware`), and the decision names each actor of the reference that the galaxies link to the operation in these ways;
- the galaxies give the name to no stealer, loader, RAT, botnet, banking trojan or backdoor, also with the type word added (`Anubis`, `Kraken`, `Osiris`, `Chaos`; `Nitrogen` and `Morpheus`: malpedia `Nitrogen Loader`, `Morpheus Loader`).

A name that fails only the second check is merged into the key of the actor the galaxies name as its developer or operator, so it counts as that actor and the actor alias merge folds its node into the operator's node when the graph holds one: `Conti` into Wizard Spider (the ransomware galaxy: developed by the TrickBot group; the threat-actor galaxy: Wizard Spider operates the TrickBot malware; ATT&CK: Wizard Spider uses Conti), `LockBit` into BITWISE SPIDER (the threat-actor galaxy: BITWISE SPIDER uses LockBit, estimated as likely, and its leak site posts the victims of LockBit 2.0), `Nefilim` into GOLD MANSARD (the threat-actor galaxy: Nefilim followed GOLD MANSARD's Nemty, without an affiliate model; it names TRAVELING SPIDER as the developer of Nemty, not of Nefilim), `Qilin` and `Agenda` into Water Galura (ATT&CK: Water Galura (G1050) are the operators of the Qilin Ransomware-as-a-Service; Agenda is an ATT&CK alias of Qilin (S1242) and its earlier name; Moonstone Sleet only uses Qilin). A name that fails the first or third check stays malware only.

**Rebuilding.** The inputs are:

- the threat-actor entities export of the MISP galaxies;
- the raw mitre-intrusion-set galaxy dump it was built from (ATT&CK revocations);
- an export of the graph's `ThreatActor` nodes, which is read-only and is kept outside the repository. Its ATT&CK-sourced nodes are the ATT&CK version EdgeGuard loaded. Their aliases are read from the record MITRE delivered (the node's `SOURCED_FROM` edge to the ATT&CK source), not from the node: the node's `aliases` also hold every name the merge folded in, which are no ATT&CK claims. An export that lacks these aliases is refused;
- `src/reference/canonical_threat_actor_overrides.json`.

The export reads the graph over the HTTP API like the acceptance script: the Compose Neo4j at `http://127.0.0.1:7474`, or the instance `NEO4J_HTTP_URL` (or `NEO4J_HTTP`) names, with `NEO4J_USER` and `NEO4J_PASSWORD`.

```bash
python scripts/build_canonical_threat_actors.py --export-graph-actors /tmp/graph_threat_actors.json
python scripts/build_canonical_threat_actors.py --galaxy galaxy_threat_actors_<date>.json \
    --attack-galaxy-raw misp_galaxy_mitre-intrusion-set_<date>.json \
    --graph-actors /tmp/graph_threat_actors.json --unresolved-out /tmp/unresolved_actors.json
```

The version defaults to the build date. The same inputs and version give a byte-identical file. Review the printed report before committing:

- the revoked folds and the ATT&CK groups anchored from the loaded version;
- the 360net-threat-actor records left out because they join no ATT&CK actor;
- the duplicate groups the merge would fold, and the ATT&CK aliases the reference resolves elsewhere (the merge skips those pairs as conflicts or blocked);
- the spelling variants, the spellings of one name that two actors held (made ambiguous), and the suffix-rule short forms, including those another actor held by a galaxy synonym. A record joined by a spacing variant stays listed when a never_merge with that actor keeps its names away (`'Cold River' -> star blizzard`): the decision takes the names, and the record stays among the actor's `records`;
- every override decision with its effect, and the names listed as no actors with the graph names among them (`listed as no actors: N names (R relationships)`).

Add or change decisions only in the overrides file, with a reason, a date and `"status": "proposed"` until reviewed. A rebuild keeps them. `tests/test_canonical_threat_actors.py` fails when the overrides file changed after the last build.

**At each ATT&CK release.** A scheduled MITRE run adds the release's new techniques, groups and software, and a renamed object as a new MISP attribute under its new name; an object MISP already holds keeps its stored description, relationships and deprecation (MISPWriter skips it), which reach the graph with the next fresh baseline. After the release is loaded, export the graph again and rebuild. In the report's canonical-key check, every ATT&CK node must be either a canonical key or a revoked group that resolves to its successor. Then look at:

- groups the new release renamed, which take the loaded name;
- new groups, anchored by name;
- ATT&CK aliases that now resolve elsewhere.

When the release revokes groups, take a new MISP galaxy dump as well, so that the revocations are folded.

## Rebuilding the ATT&CK revoked-id map

`src/reference/attack_revoked_ids.json` maps every revoked ATT&CK technique, group and software id to its successor. The MITRE collector skips revoked objects; the feeds still cite their ids, and `build_relationships`, the sync (MISP technique tags and curated claims) and the STIX export translate a revoked technique id with this map (`docs/KNOWLEDGE_GRAPH.md`, "Revoked and deprecated ATT&CK objects"). ATT&CK revokes objects in every release. When the map is older than the bundle the collector reads, the collector keeps each revoked technique the map does not list and logs `[ATTACK-REVOKED] N technique(s) the bundle revokes are not in the revoked-id map (<ids>); kept, so the links that cite them are not lost`. Those links stay on the old ids until the map is rebuilt; the next run then skips the techniques and links their ids to the successors.

**When.** At each ATT&CK release (twice a year, usually April and October; the release notes list the revoked objects), after MISP's galaxies carry that release.

**How.**

1. Update the galaxies on the MISP instance (Administration → Galaxies → Update all galaxies, or `POST /galaxies/update`) and check that the `mitre-attack-pattern` galaxy version moved.
2. Capture the answer of `POST /galaxy_clusters/restSearch` for each of `mitre-attack-pattern`, `mitre-intrusion-set`, `mitre-malware`, `mitre-tool` (and `mitre-ics-groups` / `mitre-ics-software`) into one folder, as `misp_galaxy_<galaxy>_<YYYYMMDD>.json`: `{"captured_at", "request": {"galaxy": {...}, "misp_version"}, "payload": {"response": [...]}}`. The 2026.10.15 map was built from the open-data captures of 2026-10-13. A folder inside a `restricted` tree is refused.
3. Build, with the date of the build as the version:

   ```bash
   python scripts/build_attack_revoked_ids.py RAW_DIR --version 2026.10.15
   ```

   It prints the counts and every id it left out (`excluded`: a looping `revoked-by` chain, a successor missing from the inputs or of another kind, an id that a cluster that is not revoked also carries). An excluded id is not translated; look it up in the ATT&CK release notes before committing.
4. Review the diff of the file (new entries, changed successors), run `pytest tests/test_attack_revoked_map.py tests/test_attack_revoked_translation.py`, and commit the file with the script's output in the message.

**Taking effect.** Each process reads the map once: `build_relationships`, the sync and the collectors are separate runs and pick up the new file at their next run; restart the API service (`edgeguard_api`) for the STIX export. Links that were not built while an id was untranslated are built by the next `build_relationships` run, and so are the nodes' `revoked_ids`: that run sets them from the new map and removes them where an id is no successor any more (`[ATTACK-REVOKED-IDS] set N, removed M (map <version>)`; its summary line ends in `revoked_ids=ok|failed|skipped`).

**When the map is missing or unreadable.** Every reader logs once `[ATT&CK] revoked-id map <path> not used (<reason>): revoked ATT&CK ids are not translated in this run` and carries on with the ids as given, except the link compiler: its three kinds that read ATT&CK's technique lists fail (`IMPLEMENTS_TECHNIQUE` from a Tool and from a Malware, `EMPLOYS_TECHNIQUE` from a ThreatActor; one ERROR each, `[ATTACK-REVOKED-MAP] <path> cannot be read (<reason>): the <start label> -> Technique links are not compiled, none is deleted`), because without the map a link that rests on a revoked id has no record that states it. So the sync run fails at its settle, after it wrote the nodes (`last_sync` stays), and `build_relationships` fails; the other kinds and steps still run. The settle closes those kinds' links of the nodes it visited (restricted, at least amber); the build changes none of them. While the map is missing the MITRE collector keeps every revoked technique (`[ATTACK-REVOKED]`). `build_relationships` leaves the nodes' `revoked_ids` as they are (`revoked_ids=skipped`). The acceptance script fails its revoked-object checks (`no_revoked_attack_techniques`, `no_revoked_attack_groups`, `no_revoked_attack_software`, `attack_revoked_ids_match_map`) with the same reason. Restore the file from the release and run the sync again: its settle, and the build after it, write the links in full.

**Checking a graph.** `python scripts/verify_fresh_baseline.py` fails when a Technique node carries an id the map lists, a ThreatActor node from MITRE is a revoked group, or a Malware / Tool node from MITRE is revoked software, and warns (`revoked_group_names_folded`) when an actor from another source still bears a revoked group's name: the actor alias merge (enrichment, `[ACTOR-ALIAS-MERGE]` lines) folds such a node into the successor, whose aliases carry the name.

## Rebuilding the CWE name list

`src/reference/cwe_names.json` gives the names of the CWE ids NVD and CISA KEV name. The NVD and KEV collectors write them into each CVE record's `NVD_META` (`cwe_names`, with `cwe_names_version`), so the names MISP holds are those of the list version current at collection ([COLLECTORS.md](COLLECTORS.md#cwe-names)). The sync reads the same list for a CISA ICS record, whose `NVD_META` holds ids only, and for a partner write through `merge_resilmesh_cve`: those names are of the list the sync runs with, so after a rebuild of the list a CVE only CISA ICS names takes the new names at the next full sync.

**When.** Only before a fresh baseline (wipe and re-collect), never between baselines: KEV edits every stored copy whose names changed (at most `EDGEGUARD_KEV_MAX_EDITS_PER_RUN` per run), but an NVD copy changes only when NVD sends the record again, so MISP would hold names of two CWE versions. MITRE publishes a CWE version a few times a year.

**How.**

1. Download `https://cwe.mitre.org/data/xml/cwec_latest.xml.zip` into a folder of its own (not inside a `restricted` tree, which the script refuses).
2. Build, with the download day:

   ```bash
   python scripts/build_cwe_names.py /path/to/cwec_latest.xml.zip --captured-at 2026-11-07
   ```

   It prints the CWE version, its date and the number of names. Check that the copyright designation and the licence in `notices.cwe` still match the CWE Terms of Use (<https://cwe.mitre.org/about/termsofuse.html>) and the footer of cwe.mitre.org (the year range), and update `CWE_COPYRIGHT` / `CWE_LICENSE` in the script when they changed.
3. Review the diff of the file (renamed and new entries), run `pytest tests/test_cve_source_text.py`, and commit the file with the script's output in the message.

**When the list is missing or unreadable.** The collectors and the sync log once `CWE name list <path> could not be read (<reason>): records get no CWE names`; the collectors write the records without `cwe_names`, and the sync gives a CISA ICS record none (its CVE then has no `cwe_names`); no run fails.

## Malware ATT&CK-id twin merge

OTX names malware families as the MISP ATT&CK galaxy does (`"Cobalt Strike - S0154"`). The collectors and the sync name the node by the base name, so that a family's indicators do not split between two nodes. The enrichment job `merge_malware_attack_twins` folds the twins a graph holds into the ATT&CK node (for software without a MITRE `Malware` node, into the node of the base name once one exists) at each `run_enrichment_jobs` (`docs/KNOWLEDGE_GRAPH.md`, "Malware named after an ATT&CK software id").

**What it logs.** `[MALWARE-TWIN-MERGE] batch i/n: merged … duplicate(s) into … target Malware node(s); report links: L link(s) of R report(s) given the names stated for the folded nodes, K restricted report(s) given none` per batch (the report link counts as in the actor alias merge, [Canonical threat-actor reference](#canonical-threat-actor-reference)) and a final `[MALWARE-TWIN-MERGE] complete — candidates=… merged=… base_name_targets=… no_target=… skipped_ambiguous=… errors=… restamped_edges=…`. Most twins whose ATT&CK id no MITRE `Malware` node has are ATT&CK tools (Mimikatz `S0002`), which are `Tool` nodes and never merge targets. Once a later pulse has created the node of the base name (`mimikatz`, as the collector names it), such a twin folds into it, so indicators written before do not link two nodes; `base_name_targets` counts these, with a sample in the log. `no_target` counts the twins with neither target; they stay as they are, with a sample in the log. A `(ambiguous)` warning names a twin whose id and base name lead to more than one MITRE node (its id to one and its base name to another, or two MITRE nodes of one id): the job skips it on every run, so decide by hand which node it is. These lines, too, write a node that only restricted records give as `restricted node <uuid>`. `EDGEGUARD_ENABLE_MALWARE_TWIN_MERGE=false` turns the job into a dry run that logs the pairs (`DRY RUN … Sample (target node, twin)`). A `batch i/n FAILED (k pairs rolled back)` line is a batch that changed nothing; its twins fold on the next run (one transaction per batch, as in the actor alias merge).

**Checking a graph.** `python scripts/verify_fresh_baseline.py` fails `malware_attack_twins_folded` while a twin the job folds, or an ambiguous one, is still a node, and lists the twins without a target; it applies the job's own rule, so its figures are exact. A quick, approximate count on the graph (read-only; names only, with single spaces around the hyphen, so twins that state their id only through an alias, or with other whitespace, are not counted):

```cypher
MATCH (m:Malware)
WHERE NOT 'mitre_attck' IN coalesce(m.source, []) AND m.name =~ '(?i).* - s[0-9]{4}'
RETURN count(m) AS twins, collect(m.name)[..20] AS sample
```

After the job, the twins that remain are the `no_target` ones and the ambiguous ones (a `(ambiguous)` warning each), and those of a batch that failed (`errors`, logged); the count above therefore need not match the `no_target` figure. The folded names are on the node they were folded into (`n.merged_from`, and in `n.aliases`), and `build_relationships` steps 9b / 2d resolve the names in `n.merged_from` to that node: a later pulse that names a folded family (a MISP cross-event duplicate, so no new node) still links its indicators.

## Indicator aging

Every `Indicator` ages by one rule, whoever supplied it ([KNOWLEDGE_GRAPH.md](KNOWLEDGE_GRAPH.md#indicator-aging)): from the latest report of any source (the source's own `last_seen` capped at the MISP timestamp; `first_imported_at` when no report dated it), the confidence is ×0.85 / ×0.70 / ×0.55 of the source's from 90 / 180 / 365 days, and the indicator is retired (`active = false`, `retired_by = 'decay'`) from 730 days. No other label ages. The sync's indicator writes and the aging job of `run_enrichment_jobs` evaluate the rule.

- **MISP timestamps.** The MISP the sync reads must keep the timestamps MISP gave the attributes when they were collected: a copy that re-stamps them makes every undated indicator look new, so wipe MISP and Neo4j together.
- **STIX `modified`.** An indicator's STIX `modified` is the latest of `created`, its latest MISP record and the time its aging state last changed.
- **Measure before confirming the 730 days.** Per source: the Indicators per tier, those retired, the shares by basis (a source date, the MISP time, the import time) and those with no time at all (expected 0). A baseline loads some indicators already retired, Feodo Tracker's history entries whose `last_online` is more than 730 days old among them; how many is what this measures. Read-only:
  ```cypher
  MATCH (i:Indicator)
  RETURN coalesce(i.last_reported_source, '(no report)') AS source, i.aging_basis AS basis, i.aging_tier AS tier,
         sum(CASE WHEN i.retired_by = 'decay' THEN 1 ELSE 0 END) AS retired, count(*) AS indicators
  ORDER BY source, basis, tier
  ```
  ```cypher
  MATCH (i:Indicator) WHERE i.last_reported_at IS NULL AND i.first_imported_at IS NULL
  RETURN count(i) AS no_time
  ```
- **What the job logs.** `[AGING] at the database's current time: N Indicator(s) changed; tier 0 (from 0 d, x1.00): …, tier 3 (from 365 d, x0.55): …; retired (from 730 d): …`, then `[AGING] by basis: first_imported=…, misp_recorded=…, source_date=…`, and a warning when Indicators have neither `last_reported_at` nor `first_imported_at` (left untouched). The job writes only the nodes whose values change: a second run right after the first logs 0 changed, unless a node reached a tier day in between. The enrichment summary line's `decay=` is that number.
- **Clearing a failed enrichment task or sync (the aging time).** The aging needs no check first (after a failed `run_enrichment_jobs`, clear `build_relationships` with its downstream tasks for the links, § 7b). Every evaluation, a write or the aging job, applies the rule at the database's current time, lifted to the node's `aging_evaluated_at` (the time at which its aging values were last written) when that is later; no DAG run passes a time. A cleared `run_enrichment_jobs` or sync therefore evaluates at the time it runs, no earlier than the node's stored time, and moves nothing backwards: no retired indicator becomes active again, no tier falls, no `aging_since` or STIX `modified` moves back. The same holds for a baseline that overlaps a scheduled sync, in either order, and the aging job locks each node it changes before it reads it, so a write that commits before the job takes that lock is what the job evaluates. One case leaves a node behind the latest evaluation for a while, without moving it backwards: the database reads the time once per statement, when it starts, and an aging job that changes nothing on a node neither locks it nor stores a time, so a write whose statement started before such a job and which commits a newer report after it evaluates that report at its statement's start, earlier than the job's time. The next write or aging job evaluates the node at its own time; the gap lasts as long as that write's statement ran, lock waits included. To see the time of a node: `MATCH (n:Indicator {value: $v}) RETURN n.aging_evaluated_at, n.aging_tier, n.active`; a job run that changes nothing leaves `aging_evaluated_at` as it was. A stored time later than the database's current time holds the node at that time's state until the clock passes it: a database clock set back keeps the later states this way, and only a hand-made call of `decay_ioc_confidence` with a future `as_of` (a parameter for tests) can store a time in the future.
- **Changing the rule.** `EDGEGUARD_AGING_TIER_DAYS` (`90,180,365`), `EDGEGUARD_AGING_FACTORS` (`0.85,0.70,0.55`) and `EDGEGUARD_AGING_RETIRE_DAYS` (`730`), forwarded by `docker-compose.yml`. A value that fails validation (days not strictly ascending, a factor outside (0, 1], one factor per tier day, retirement not above the last tier day) stops the sync's indicator writes and the job with an error naming the variable. The next `run_enrichment_jobs` recomputes every Indicator under a new setting; no full sync is needed, the values are recomputed from `source_confidence` and the basis.
- **Re-reported indicators.** The collectors' refresh of a stored copy (`EDGEGUARD_MISP_REFRESH_LAST_SEEN_DAYS`, [COLLECTORS.md](COLLECTORS.md#re-reported-indicators)) makes an indicator younger only when the source's `last_seen` moved, or, for a source without a date, to the time of the edit; one re-reported within the 30-day interval keeps its older date until the interval has passed (the first tier starts at 90 days).
- **Known limit.** The alert path (no subscriber is deployed) records no report: what it creates ages from `first_imported_at`. The alert's time is to be designed with the ResilMesh alert integration.

## Descriptions and dates of CVEs and entities

A `CVE`, `Malware`, `ThreatActor`, `Tool`, `Technique` or `Tactic` node holds one description, chosen by a fixed source ranking, and names the source of its text in `description_source` ([KNOWLEDGE_GRAPH.md](KNOWLEDGE_GRAPH.md), "Descriptions and their source"). A record sets the description when its source ranks at least as high as the source of the stored text, so the result does not depend on the order in which the sync merges the records. A stored description without `description_source` counts as the top-ranked source's (NVD for a CVE, MITRE ATT&CK for the other labels): only that source's record replaces it, and any other record fills only an empty description.

**CVE.**

- **Ranking.** NVD > CISA KEV > CISA ICS > any other source. A CVE without an NVD record shows the KEV's text when the KEV lists it, else CISA ICS's, else another source's, whatever the order of the events.
- **Revised records.** The KEV text is the catalogue's latest: every KEV run edits the stored copy of an entry CISA revised ([CISA KEV revisions](#cisa-kev-revisions)), and the sync's rule, under which a source's revised record replaces its own text, carries it to the node. The CISA ICS text is that of the first record MISP stored: MISPWriter skips a CISA ICS attribute its source already holds, so a revised ICS advisory does not change the CVE's attribute or the graph. Its report record (one MISP Event Report per advisory) is revised in place ([MISP_SOURCES.md § Report records](MISP_SOURCES.md#report-records-event-reports)).
- **What is no description.** For a CVE, the sync never takes as its description a comment that is a metadata block (`OTX_META:{...}`, `NVD_META:{...}` or any other `*_META:`; only the block's own `description` field) or a comment that only says where the CVE was seen (the pulse reference "Referenced in OTX pulse: <name>", the comment of a `cve_references` attribute written without an `OTX_META` block; MISPWriter's placeholder "CVE from <source>") ([KNOWLEDGE_GRAPH.md](KNOWLEDGE_GRAPH.md), "Evidence labels, report provenance, TLP").
- **Dates.** A CVE's `published` and `last_modified` come from NVD's record: a record from any other source (CISA KEV, CISA ICS, an OTX pulse, a partner write) fills them only where the node has none. Without an NVD record the dates are the CISA ICS record's (the advisory's release dates), the only other record in MISP that gives dates: MISP holds one CISA ICS attribute per CVE, from the first advisory that named it (MISPWriter skips the CVE in later advisories), so the dates do not depend on the order either. They stay outside the ranking, since they are the advisory's dates rather than the CVE's, and NVD's record replaces them.
- **CVSS sub-nodes and list properties.** NVD's record also comes first for a CVE's CVSS sub-nodes and its lists (`cwe`, `ref_tags`, `cpe_type`, `result_impacts`, `reference_urls`, `affected_products`): a sub-node NVD has asserted keeps NVD's payload and a CISA ICS payload only fills a property it lacks, and NVD's record sets the lists while any other record only fills a list the node does not have ([KNOWLEDGE_GRAPH.md](KNOWLEDGE_GRAPH.md), the `CVE` properties). `affected_products` holds NVD's CPE strings only: no other record writes it. The CISA ICS collector sends no impact and exploitability sub-scores, which a CSAF advisory does not give. When NVD's record drops a CVSS version CISA ICS also gives, NVD leaves `sources` and its event leaves `misp_event_ids` of that sub-node's edges, and CISA ICS's next record (at the latest the next full sync) sets its values and the CVE's score; until then the sub-node keeps NVD's values, and its impact and exploitability sub-scores, which CSAF does not give, keep NVD's on a graph that is kept.

**Malware, ThreatActor, Tool, Technique and Tactic.**

- **Ranking.** MITRE ATT&CK > a curated source (Core Ideas, then MISP Galaxy) > any other source, so a `Malware`, `ThreatActor` or `Tool` description is ATT&CK's wherever MITRE ATT&CK describes the entity.
- **What is no description.** The OTX collector gives its malware-family and adversary items no description (the pulse's text describes the report, not the family or actor), so an entity only OTX describes shows none. The sync takes no description from an OTX malware or actor attribute, from a metadata block (`MITRE_USES_TECHNIQUES:{...}` or any other; also a block that does not parse or follows other text) or from MISPWriter's placeholder for an item without text ("Malware from <source>", "Threat actor from <source>", "MITRE ATT&CK tool: <name>", "MITRE ATT&CK technique from <source>", "MITRE ATT&CK tactic") ([KNOWLEDGE_GRAPH.md](KNOWLEDGE_GRAPH.md), "Evidence labels, report provenance, TLP").
- **Where the text comes from.** A MITRE attribute's comment holds ATT&CK's text after the block. The MITRE collector gives tactics their description. MISPWriter skips every attribute its source already has in MISP ([COLLECTORS.md](COLLECTORS.md), "Duplicate avoidance"), and an unchanged ATT&CK release is not downloaded (the bundle's ETag answers 304).

## Retrieving raw MISP data from a Neo4j node

Three complementary retrieval paths exist for every MISP-sourced node
(Indicator, CVE, Malware, ThreatActor, Technique, Tactic,
Tool). Use whichever fits your consumer.

### ⚠️ `n.uuid` is NOT the MISP link

`n.uuid` is a **deterministic UUIDv5** computed from `(label, natural_key)`
(`src/node_identity.py:compute_node_uuid`). It's stable across
environments (local vs cloud Neo4j produce the same `n.uuid` for the
same logical entity) and has **STIX parity** (the UUID portion of a
STIX SDO id equals `n.uuid`). It is NOT a foreign key into MISP.

### Path 1 — MISP attribute UUID (most granular)

Every MISP-sourced node carries `n.misp_attribute_ids[]` — the real
MISP attribute UUID(s) captured at ingest
(written by `parse_attribute` in `src/run_misp_to_neo4j.py` — search
for `misp_attribute_id` to find the emit sites).

```cypher
MATCH (i:Indicator) WHERE i.value = '203.0.113.5'
RETURN i.misp_attribute_ids;
// returns e.g. ['5f8d-abcd-...', '61b2-efgh-...']
```

Fetch raw attribute JSON from MISP:

```bash
curl -H "Authorization: $MISP_API_KEY" \
     -H "Accept: application/json" \
     "$MISP_URL/attributes/5f8d-abcd-..."
```

The id is the attribute's uuid in lower case. An attribute without a canonical uuid (MISP sends one for every attribute) is listed as `<event id>/<attribute id>` and counted (`records_without_uuid`, "Link inputs on `SOURCED_FROM`" below): fetch it by the numeric attribute id after the `/`.

### Path 2 — MISP event ID (coarser, per-event context)

`n.misp_event_ids[]` carries stringified MISP event IDs.

```cypher
MATCH (i:Indicator) WHERE i.value = '203.0.113.5'
RETURN i.misp_event_ids;
// returns e.g. ['12345', '12678']

MATCH ()-[r:INDICATES]->(:Malware {name: 'cobalt strike'})
RETURN r.misp_event_ids LIMIT 10;
```

Fetch the event (contains all related attributes):

```bash
curl -H "Authorization: $MISP_API_KEY" \
     "$MISP_URL/events/12345"
```

### Path 3 — Parsed source record on the SOURCED_FROM edge (no network call)

Every per-source ingest stores the record EdgeGuard parsed from the MISP
attribute (its properties minus the node's key, as a JSON string) in
`r.raw_data` on the `SOURCED_FROM` edge
(`src/neo4j_client.py:_upsert_sourced_relationship`). Useful when you
need the source's record without a round-trip to MISP. On a `CVE` the
edge holds the source's latest record, replaced on every write from a MISP
attribute; on other labels, the record that created the edge. The
`description` of a CVE, Malware, ThreatActor, Tool, Technique or
Tactic record is capped as the node's (1,000 or 500 characters,
`src/text_caps.py`); MISP keeps the text the collector sent.
A curated claim edge (a node's `SOURCED_FROM` edge to a curated `Source`,
[KNOWLEDGE_GRAPH.md § Curated packages](KNOWLEDGE_GRAPH.md#curated-packages))
has no node record: no `raw_data`, no `record_tlps` entry and no text, only
its claims' facts (`link_facts`) and their level (`tlp`). The claims
themselves are in the package attribute's `CURATED_CLAIMS:` comment in MISP.

```cypher
MATCH (i:Indicator)-[r:SOURCED_FROM]->(:Source {source_id: 'alienvault_otx'})
WHERE i.value = '203.0.113.5'
RETURN r.raw_data, r.misp_event_ids, r.source_refs LIMIT 1;
```

### Who asserts a link, what the source said, and an indicator's age

| Question | Field | Where to read it |
|---|---|---|
| Who asserts a relationship | `r.sources[]`, `r.source_refs[]`, `r.misp_event_ids[]` | Every relationship built from the sources |
| What the source cited | `r.cited_ids[]`, `n.merged_from[]`, `r.evidence_types[]` | Technique links, merged nodes, campaign links |
| Why an indicator has its age | `n.last_reported_at`, `n.last_reported_ref`, `n.aging_basis` | `Indicator` nodes |
| Ready-made MISP links | `mispAttributeUrls[]`, `mispEventUrls[]` | GraphQL `Indicator` |
| A report's MISP page (only with `EDGEGUARD_MISP_PUBLIC_URL`) | `misp_report_url`, `mispReportUrl`, the external reference `misp` | REST report views, GraphQL `ThreatReport` / `VulnerabilityAdvisory`, STIX `report` |

- `r.sources[]` names the asserting sources (`mitre_attck`, `alienvault_otx`, `threatfox`, …), `r.source_refs[]` their own record ids (`alienvault_otx:<pulse id>`, `threatfox:<IOC id>`, `mitre_attck:G0016`) and `r.misp_event_ids[]` the MISP events ([KNOWLEDGE_GRAPH.md](KNOWLEDGE_GRAPH.md), "Relationship provenance").
- `r.cited_ids[]` holds the ATT&CK ids a source cited before ATT&CK revoked them into the link's technique (`["T1562"]` on a link to `T1685`); `n.merged_from[]` the duplicate actor nodes folded into a canonical one (`["cl0p"]` on `clop`) or the ATT&CK-id twins folded into a malware node (`["cobalt strike - s0154"]` on `cobalt strike`); `r.evidence_types[]` the relationship types a campaign link rests on (`["ATTRIBUTED_TO", "USES_MALWARE"]`).
- An indicator ages from its latest report: `n.last_reported_at`, `n.last_reported_source` and `n.last_reported_ref`, the MISP attribute uuid of that report (`GET /attributes/<uuid>` shows the source's record and its `last_seen`). `n.last_reported_basis` (`source_date` or `misp_recorded`) gives the kind of date and derives `n.aging_basis`; `n.aging_tier`, `n.source_confidence` and `n.aging_evaluated_at`, the time the aging values were last written, complete the record ([KNOWLEDGE_GRAPH.md § Indicator aging](KNOWLEDGE_GRAPH.md#indicator-aging)). REST, GraphQL (`lastReportedRef` …) and STIX (`x_edgeguard_last_reported_ref` …) expose the same fields.
- `<base>/attributes/view/<uuid>` names the one attribute behind the indicator, and `<base>/events/view/<id>` opens the whole source event (100,000 or more attributes for OTX or NVD). A client sending a MISP API key gets the attribute as JSON; a browser needs a MISP login. The base is `EDGEGUARD_MISP_PUBLIC_URL` when it is set, else the API container's `MISP_URL`, which must then be an address the reader can reach; the links are null when neither is set ([CONFIGURATION.md § REST and GraphQL APIs](CONFIGURATION.md#rest-and-graphql-apis)).

### Whose text a description is, and every source's text

A `CVE`, `Malware`, `ThreatActor`, `Tool`, `Technique` or `Tactic` node holds one description: the text of the highest-ranked source whose record gave one (CVE: NVD > CISA KEV > CISA ICS > any other source; the other labels: MITRE ATT&CK > a curated source > any other source; [KNOWLEDGE_GRAPH.md](KNOWLEDGE_GRAPH.md), "Descriptions and their source"). `n.description_source` names that source; it is null on a node without a description. Every source that named the node has its own `SOURCED_FROM` edge, with the MISP events that hold its attribute and its own record ids:

```cypher
MATCH (c:CVE {cve_id: 'CVE-2025-21042'})-[r:SOURCED_FROM]->(s:Source)
RETURN s.source_id AS source, s.source_id = c.description_source AS gave_the_description,
       r.misp_event_ids AS misp_events, r.source_refs AS record_ids
ORDER BY gave_the_description DESC, source;
```

Each source's text is the comment of its attribute in those events (`n.misp_attribute_ids[]` lists the attributes of every source, and each attribute's `source:` tag names its source). One source's attribute, by value and source tag:

```bash
curl -s -H "Authorization: $MISP_API_KEY" -H "Accept: application/json" -H "Content-Type: application/json" \
     -d '{"returnFormat": "json", "type": "vulnerability", "value": "CVE-2025-21042", "tags": ["source:CISA-KEV"]}' \
     "$MISP_URL/attributes/restSearch"
```

For a CVE the comment is the record's `NVD_META:{...}` block, whose `description` field is the source's text (NVD, CISA KEV, CISA ICS), or a plain text; for a `Malware` (`malware-type`), `ThreatActor` (`threat-actor`), `Tool`, `Technique` or `Tactic` (`text`) attribute it is the text MISPWriter wrote after the `MITRE_*` block's line. MISP holds the text MISPWriter wrote, cut to the length [COLLECTORS.md](COLLECTORS.md) gives per kind. The node holds that text without its markup (a markdown link keeps its name; `(Citation: …)` markers and `<code>` tags are removed, and from a `Malware`, `ThreatActor`, `Tool`, `Technique` or `Tactic` text markdown bold `**` and the tags `<b>`, `<strong>`, `<i>` and `<em>` outside backtick code spans), capped by the sync at 1,000 characters on a `CVE` or `Vulnerability` and 500 on a `Malware`, `ThreatActor`, `Tool`, `Technique` or `Tactic` and cut at a sentence or word end ([KNOWLEDGE_GRAPH.md](KNOWLEDGE_GRAPH.md#descriptions-and-their-source)); the source's own record is named in `r.source_refs[]` where the feed has record ids (`mitre_attck:G0016`). The `source:` tag of each source is its `misp_tag` in `src/source_registry.py` (`source:NVD`, `source:CISA-KEV`, `source:CISA-ICS`, `source:AlienVault-OTX`, `source:MITRE-ATT&CK`, …). A description whose source is not a MISP source (`resilmesh` for a ResilMesh-native write, `stix_import` or another name an external STIX bundle gave) is not in MISP.

### Coverage

| Node label | Attribute UUID | Event IDs | Raw JSON on edge |
|---|:-:|:-:|:-:|
| Indicator | ✅ | ✅ | ✅ |
| CVE | ✅ | ✅ | ✅ |
| Malware | ✅ | ✅ | ✅ |
| ThreatActor | ✅ | ✅ | ✅ |
| Technique / Tactic / Tool | ✅ | ✅ | ✅ |
| Campaign | via inbound edges only | via inbound edges only | — |
| Sector | — (fixed vocab) | — | — |

---

## OTX report records waiting on report_pending

Every OTX run writes one MISP Event Report per pulse, after the pulse's items, 100 at a time ([COLLECTORS.md § Report records](COLLECTORS.md#report-records)). A record whose push failed, or that a push did not try (the task's end came within 10 minutes, MISP kept failing, the day event could not be looked up), goes on the `report_pending` list in the OTX incremental state, beside the cursor and apart from the retry list. Each later run that pushes fetches up to `EDGEGUARD_OTX_RETRY_PER_RUN` (50) of those pulses by id and pushes their records again; a pulse whose fetch fails goes behind the others. A record still failing `EDGEGUARD_REPORT_PENDING_MAX_DAYS` (7) days after its first failure is given up by the next push that tries it, and so is one whose pulse has failed to be fetched by id for longer than that.

- **Signals.** `edgeguard_report_pending_records{source="alienvault_otx"}` and `edgeguard_report_pending_oldest_failure_timestamp_seconds` follow the list; `edgeguard_report_pending_given_up_total` counts the records given up; `EdgeGuardReportPendingWaiting` and `EdgeGuardReportPendingGivenUp` (warning) read them. The run's line `[REPORTS] OTX: N pulse record(s) this run: …` gives the run's counts and the list after it, and the status of `collect_otx` carries them as `report_counts`. Records never fail the task: its status follows its items.
- **Where to look.** The `collect_otx` task log: the writer's `[REPORTS] alienvault_otx: …` lines give each batch's outcome and, at WARNING, why records were not pushed; `[REPORT-PENDING]` lines name the pulses fetched for their records and those that answered HTTP 404; ERROR `[REPORT-GAVE-UP] alienvault_otx: …` names the records given up, with their attempts, first failure and last reason. The list itself:
  ```bash
  docker compose exec airflow python -c "import json; print(json.dumps(json.load(open('/opt/airflow/checkpoints/baseline_checkpoint.json'))['otx']['incremental'].get('report_pending', []), indent=1))"
  ```
- **A list that cannot be saved.** ERROR `[REPORT-PENDING] OTX: report_pending could not be saved …` means the state file could not be written (a full or read-only disk, for example). For the window's records, the line ends `the cursor passes none of these pulses`: the window's later batches of records are not pushed, and the cursor stops below the oldest pulse of the window whose record is neither in MISP nor on the list, so the next run reads those pulses again (WARNING `[REPORT-PENDING] OTX: the report records of N pulse(s) of the window are neither in MISP nor saved on report_pending; …`). For the retry list's pulses, it ends `those of them still on the retry list keep their entries …`: they stay on the retry list, and the next run fetches them by id and writes their records. The records of the pulses fetched for `report_pending` are still pushed; their entries stay as last saved. The run's `[REPORTS] OTX: …` line then counts the list as last saved (`… record(s) on report_pending as last saved (the list could not be saved)`), and `report_counts.pending_saved` is false. Fix the disk. A pulse given up beyond `EDGEGUARD_OTX_RETRY_MAX_PULSES` in the same run (ERROR `[OTX-RETRY-GAVE-UP]`) and named on such a line has no record in MISP until OTX modifies it again or a baseline reads it.
- **How to recover.** Fix the cause in the writer's lines (MISP's capacity or reachability, failure modes 1 and 2, or a report MISP refuses); the records leave the list at the next runs. A record given up is written again when a run reads its pulse: a scheduled run once OTX modifies the pulse, or an additive baseline whose window reaches the pulse's `modified` ([Baseline-day protocol](#baseline-day-protocol)). A fresh baseline's wipe removes the list with the rest of the incremental state and sets its gauges to an empty list.

---

## Report records in the MISP → Neo4j sync

The sync reads every event's Event Reports right after the event's fetch (the event view's `EventReport` list; for an event fetched in pages or answered without the list, `GET /eventReports/index/event_id:<id>/context:all`) and, once all events are processed, writes one node per report record: `ThreatReport` for an OTX pulse, `VulnerabilityAdvisory` for a CISA ICS advisory. A row becomes a node only when it binds to its event: a canonical uuid and a readable `deleted` flag, the row's `event_id` equal to the event's, a valid record block, an event name the record's source writes (`EdgeGuard-<source>-<date>[-reports]`), the event's creator organisation equal to the writer's (`GET /users/view/me`; also on `EDGEGUARD_TRUSTED_MISP_ORG_UUIDS` / `_NAMES` when set) and the record's uuid equal to the row's. A full or sector sync writes every record; an incremental run writes a record of the events it lists whose node is absent or whose report timestamp, digest, TLP, report-tag TLP, events or node rule version changed (the nodes of the other events keep their values: `[REPORT-SYNC-RULES]` counts those on another node rule version, which a full sync rewrites). What a node holds, and what an amber or red record leaves out: [KNOWLEDGE_GRAPH.md § Report nodes](KNOWLEDGE_GRAPH.md#report-nodes).

- **Links.** After the node writes the sync links each `ThreatReport` to the graph's nodes of the members its record states (`REPORTS_INDICATOR`, `REPORTS_CVE`, `REPORTS_MALWARE`, `REPORTS_ACTOR`, `REPORTS_TECHNIQUE`, `STATES_TARGETED_SECTOR`) and each `VulnerabilityAdvisory` to the CVEs its record names and the sectors its products are deployed in (`ADVISES_ON_CVE`, `STATES_DEPLOYMENT_SECTOR`; the nodes: [KNOWLEDGE_GRAPH.md § Report nodes](KNOWLEDGE_GRAPH.md#report-nodes)), once, after every event loop, so that the targets the run wrote exist. A link never creates a node: a member whose node is not in the graph is unresolved (counted, no error). A full sync rebuilds every link type of every record; another run rebuilds, of the records it reads, the types of a new node or of a node whose links are pending (its content changed, or an earlier link write failed), the types whose rule or members changed (`link_versions`), and the types with unresolved members once their retry time has passed: 2, 4, 8, 16 and then every 30 days after the write that left them unresolved. A record no event of the run lists is read again from MISP when its node is due (links pending, link rules changed, or the retry time passed): at most `EDGEGUARD_REPORT_RELINK_MAX` (500) per run, up to `EDGEGUARD_REPORT_RELINK_VIEW_MAX` (200) of them one by one (`/eventReports/view/<uuid>`) and more per event (its reports index); the rest wait for the next run (WARNING `[REPORT-RELINK] <n> report record(s) are due for re-linking …`, `report_relink_deferred`). A record of an event the run listed completely is not read again, unless that listing held an item that is no report row or a row without a canonical uuid (the record may be that item, which the reconcile keeps, `[REPORT-SYNC-RECONCILE]`): such a record is read again too. Such a record is bound and its node written as a listed row is (it counts among the run's rows), and an item of an event's reports index that is no report row counts among the unreadable items as for a listed event (`[REPORT-SYNC-ITEM]`; an event the run listed counts its items once); a record whose row read again no longer binds, or is soft-deleted in MISP (WARNING `[REPORT-RELINK] <n> record(s) read again for their links are soft-deleted in MISP …`; the reconcile of its event deletes the node), is counted once and its node held out of the pass (`relink_held_at`) until its event is listed again or a full sync writes it; one that cannot be read (a view answer that is no report row included) is tried again next run: each failed read logs a WARNING `[REPORT-RELINK] uuid=<u> stage=report_view <HTTP n or error type>` (or `event=<id> stage=listing …` / `stage=event_meta …`), which is no report error, and one WARNING names the uuids. After 3 requests in a row that failed for MISP as a whole (a server error, timeout or connection error, each after its retries) the pass sends no further request that run (WARNING `[REPORT-RELINK] MISP failed 3 requests in a row …`); the records not read stay due. A run that lists no event does not reach the link pass (with the default `EDGEGUARD_SYNC_MIN_EVENTS=1` it fails; with `0` it ends before the report phase), so due records wait for the next run that lists an event. A new actor reference release with other decisions, a revoked ATT&CK map update or a changed industry table makes every `ThreatReport`'s links due, and a change of the text caps (`text_caps.TEXT_CAPS_VERSION`, the `ADVISES_ON_CVE` rule) or of the ICS sector tables (`ics_sectors.ICS_SECTOR_TABLE_VERSION`, the `STATES_DEPLOYMENT_SECTOR` rule) every `VulnerabilityAdvisory`'s; the records of events a run does not list are then re-linked at up to `EDGEGUARD_REPORT_RELINK_MAX` per run (above `EDGEGUARD_REPORT_RELINK_VIEW_MAX`, each run reads the whole index of their events), so request a full sync after such an update to relink every record at once. A capped OTX record (more indicators than it lists) also links the indicators that cite it beyond its list (`otx_pulse_attribute`); a run that does not rebuild it links those synced since, once every member it lists is linked (until then its unresolved retry rebuilds it). A restricted (amber, red) report keeps its links, marked with its TLP and without the names, industries, sectors and advisory text its record states (an `ADVISES_ON_CVE` link keeps its product count); the node write re-stamps them in its own statement when the record is restricted or its TLP changes, and a node restricted in place gets the same on its links, so a link is never looser than its report even when that run's link write fails.
- **Signals.** The run summary line `[REPORT-SYNC] mode=<m>: <n> report rows in <e> events (alienvault_otx <n>, cisa_ics <n>); <w> written, <u> unchanged, <p> duplicates, <d> deleted in MISP, <r> rejected, <i> invalid, <x> not records, <f> failed; <t> unreadable items; <k> deletions refused; links: <c> created, <d> deleted, <u> unresolved; <x> re-links deferred` (WARNING when rows were duplicate, rejected, invalid or failed, an item was unreadable, or deletions were refused), then `[REPORT-LINK] <n> link rows written, <b> links beyond a capped list; unresolved members: <type> <n>, …` and `[REPORT-RELINK] <n> record(s) due for re-linking that no event of the run held: …` (WARNING when some could not be read or wait). The link writer logs one line per link type (`[REPORT-LINK] <type>: N rows, M linked, K unresolved`) and a WARNING naming up to 10 records with unresolved members. Each row has one outcome, and they sum to the rows: `written` and `unchanged` count the accepted records, one node each; `duplicate` counts a row whose record another listed row of the run also holds (MISP keeps one row per uuid, so only a change in MISP while the sync reads gives one): the row with the newer report timestamp, else the later event's, is bound, and WARNING `[REPORT-SYNC-DUPLICATE] <record_ref> is listed in events <a> and <b>; the row of event <x> is kept` names the pair. An item of MISP's answer that is no report row (not an object) is no row: it is counted apart (`unreadable items`; WARNING `[REPORT-SYNC-ITEM] event=<id>: <n> item(s) of the report answer are no report rows`) and in the counter as `invalid/item`. The CISA ICS remediation categories of the advisories whose `ADVISES_ON_CVE` links the run wrote are counted in the run's stats: `ics_remediation_categories_unknown` (outside CSAF's list; INFO `[ICS-REMEDIATION-CATEGORY] <n> remediation categories outside CSAF's list (kept on a public advisory's links) in <a> advisories: <refs>`; a restricted advisory's categories are counted too, so that a change of CSAF's list shows, while its links withhold them) and `ics_remediation_categories_dropped` (not of the form `^[a-z_]{1,64}$`, left out; WARNING, the same form). A CVE entry of an advisory that names no CVE of the record's `cve_ids` gives no link and is counted (`ics_entries_outside_cve_ids`, WARNING `[ICS-ENTRY-OUTSIDE-CVES] <n> CVE entries naming no CVE of the advisory's cve_ids (no link) in <a> advisories: <refs>`; none is expected, since the collector builds `cve_ids` from the entries). The lines name record refs only. A deployment sector value `src/ics_sectors.py` does not know is logged once per run (`[ICS-SECTOR-UNKNOWN]`, `ics_sector_values_unknown`) and kept on the node as given, for a public advisory; a restricted advisory's sector values are neither logged, counted nor stored. The report phase logs ids, counts and error types only; raising the `neo4j` driver's logger to DEBUG makes the driver print every statement's parameters into the task log (a public report's names and texts, and the item values of every event, amber ones included; a restricted report's node and link rows hold no text), so do not raise it on an instance that holds restricted data. The gauges `edgeguard_sync_report_records{source,outcome}`, `edgeguard_sync_report_nodes_deleted{source,reason}`, `edgeguard_sync_report_errors` and `edgeguard_sync_report_members_unresolved{source,kind}`, the counter `edgeguard_sync_report_records_rejected_total{source,reason}`, and the alerts `EdgeGuardSyncReportRecordsRejected` and `EdgeGuardSyncReportErrors` (warning). The task's XCom (`run_neo4j_sync`, the baseline's `full_neo4j_sync`) carries `report_records` and `report_items_unreadable`.
- **Rows that do not bind never fail the run.** ERROR `[REPORT-SYNC-REJECTED] event=<id> <reason>=<n> … first uuids: …` (event_id, event_name, org, org_untrusted, uuid) and `[REPORT-SYNC-INVALID] event=<id> …` (uuid, shape, schema, block) name the rows by uuid; no line holds report text or a MISP answer. A record whose description was edited in MISP is accepted (INFO `[REPORT-SYNC-EDITED] uuid=… record_ref=…`). A row that no longer binds keeps the node an earlier run wrote, unchanged but for its re-link hold (WARNING `[REPORT-SYNC-UNBOUND] event=<id>: <n> row(s) … <uuid>=<record_ref>`; `relink_held_at`: the re-link pass does not read the record again until its event is listed again or a full sync writes the node, so the row is not counted again on every run), except that a stricter TLP MISP now gives it (an event or report `tlp:` tag) restricts the node in place (WARNING `[REPORT-SYNC-TLP-TIGHTENED]`; the title, summary and stated text go, the TLP is never loosened); fix the row in MISP, or delete the record there to remove the node. The exception: a systematic organisation mismatch (`[REPORT-BINDING-ORG]`), which means the sync's key reads another organisation than the writer's: a source with rows rejected for their organisation and no accepted record; on an incremental run only when one of those rows is a record EdgeGuard wrote, since the window may hold only another organisation's copy (then a WARNING `[REPORT-BINDING-ORG]` and the run stays green).
- **Report steps that fail the run.** Each counts in `report_errors` and the run fails:
  - the country table or another report node rule table that could not be loaded at the run's start (`stage=country_table`; nothing is read or written);
  - the canonical threat-actor reference that could not be loaded at the run's start (`stage=actor_reference`; nothing is read or written);
  - a listing that failed after its retries (`stage=listing`);
  - the writer's organisation that could not be read (`stage=org`; nothing is written or deleted then);
  - the node state read (`stage=node_states`);
  - a record whose node row could not be built (`stage=node_row`);
  - a node write (`stage=node_write`), the rewrite of a node restricted in place (`stage=restrict`), and the re-link hold of a node whose row does not bind (`stage=relink_hold`; the node stays due and is read again next run);
  - the link pass: the link context read (`[REPORT-LINK-FAILED] stage=context`, then `stage=links the link context could not be read`; nothing is linked), a record whose plan could not be made (`stage=links <record_ref>: <type>`), a link transaction that failed after its retries (`[REPORT-LINK-FAILED] stage=write`, one report error per record; the record keeps its old links and stays pending, so the next run links it), and the capped join outside a rebuild (`[REPORT-LINK-FAILED] stage=capped_join`);
  - an event that could not be confirmed gone (`stage=reconcile … could not confirm`, after `stage=event_meta`; its nodes are kept), or a delete statement that failed (`stage=reconcile … a delete statement failed`);
  - Neo4j unavailable at the start of the phase (`stage=phase Neo4j unavailable`), or an exception that stopped the phase (`stage=phase … the report phase stopped`).
  - the report phase result that could not be stored (`stage=result`, below).

  These log ERROR `[REPORT-SYNC-FAILED] stage=<stage> …`. The re-link pass's reads of records no listed event holds use the same stages (`report_view`, `listing`, `event_meta`) under WARNING `[REPORT-RELINK]` and fail nothing. Two more causes log under their own tags: the deletion refusal below (`[REPORT-SYNC-RECONCILE-REFUSED]`) and a systematic organisation mismatch (`[REPORT-BINDING-ORG]`). A failed run keeps `last_sync`: the next scheduled run reads the window again, and the baseline's `full_neo4j_sync` fails by design. Nothing is added to the run's merge errors or failed events.
- **The phase result per feed.** At the end of the phase the sync stores, on the `Source` node of each report feed, `report_phase_failed_at`: the time when the phase failed for that feed, null when it succeeded (INFO `[REPORT-SYNC] phase result: failed for <feeds>; succeeded for <feeds>`). A listing of the feed's events, its records' organisation (`[REPORT-BINDING-ORG]`) or a write of its records fails that feed only; any other report error fails every report feed. The link compiler reads it as the feed's input health: while a feed's phase failed, a compile pass closes the stale links that cite that feed instead of deleting them. The settle of the same run reads the run's own result, `build_relationships` the stored one. A store that fails counts one more report error (`stage=result`). Check it with `MATCH (s:Source) WHERE s.report_phase_failed_at IS NOT NULL RETURN s.source_id, s.report_phase_failed_at`.
- **Deletions.** A node is deleted (with its relationships; only nodes EdgeGuard created) when its row is soft-deleted in its own event in MISP (`row_deleted`) or missing from a complete listing of its event (`absent_in_event`), unless the uuid is listed live in another event of the run; a full sync with a complete index and no failed event or report error also deletes nodes whose event is confirmed gone (`event_gone`). Each delete writes a `report_node_delete` line in `logs/destructive_ops.jsonl` and `[REPORT-SYNC-DELETED] <label> <n>: <refs>`. A row that cannot be read or bound counts as present and is never deleted for it, and an event whose listing holds an item the sync cannot read (an item that is no report row, or a row without a canonical uuid) deletes no node as absent (WARNING `[REPORT-SYNC-RECONCILE] event=<id>: <n> item(s) that are no report rows and <m> row(s) without a canonical uuid; no report node of this event deleted as absent`).
- **The deletion cap.** When more than `EDGEGUARD_REPORT_SYNC_MAX_DELETIONS` (100) nodes would go in one run, none is deleted: ERROR `[REPORT-SYNC-RECONCILE-REFUSED] <per-event> + <global> nodes would be deleted, limit <L>`, and the run fails; `0` disables deletion. The variable is read when the run reaches the reconcile, so a one-off value works as for the kill switches ([Quick reference — kill-switches](#quick-reference--kill-switches)). After an intended mass deletion:
  - records deleted in MISP (the per-event count): one run with the higher value, with no recreate; the refused run kept `last_sync`, so this run reads the same window again:
    ```bash
    docker compose exec -e EDGEGUARD_REPORT_SYNC_MAX_DELETIONS=<n> airflow airflow tasks test edgeguard_neo4j_sync run_neo4j_sync
    ```
  - the nodes of events gone from MISP (`edgeguard clear misp` without a Neo4j wipe; the global count): only a full sync deletes them, so request one ([Requesting a full MISP → Neo4j sync](#requesting-a-full-misp--neo4j-sync-neo4j_full_sync)) and set the value in `.env` for it, recreating the airflow container between runs (`docker compose up -d airflow`, never during a baseline), then revert it the same way; or wipe Neo4j.
- **Report tags not read.** An event read in pages (above `EDGEGUARD_MISP_PAGED_FETCH_ABOVE` attributes) or whose view failed lists its reports through the reports index, which carries no tags (nor does `/eventReports/view` on MISP 2.5.50). Its records are gated by their block, the event's tags and the report-tag level the node stored from an earlier view read; a record with no stored level is counted (`report_tags_unread`) and named per event (WARNING `[REPORT-TAGS-UNREAD] event=<id>: <n> record(s)`, with a run total in the summary): a `tlp:` tag set on such a report itself applies only once the event is read through its view. The writer puts new records in the `-reports` companion event before the day event reaches the paged size (`EDGEGUARD_MISP_EVENT_SPLIT_ABOVE`), so this is rare.
- **Link knobs.** `EDGEGUARD_REPORT_LINK_BATCH_ROWS` (20,000 rows per link transaction; a record is never split, a capped record counts its members beyond the list toward the bound, so a large capped pulse has a transaction of its own, and a batch also stays under 16 MiB of rows; a batch holds the reports of one label; the largest live capped pulse, about 28,000 members beyond its list, needs up to 512 MiB of transaction memory when its links are first written and up to 768 MiB when a later full sync re-stamps them, and the batch of all 1,030 advisories up to 512 MiB at such a re-stamp: with no per-transaction cap (the compose file sets none; heap 2 GB) both pass, while a `db.memory.transaction.max` below 1 GiB, a smaller heap or a much larger pulse can make every full sync fail on that transaction (`MemoryPoolOutOfMemoryError` after its retries, `[REPORT-LINK-FAILED] stage=write`), so leave the cap unset or at 1 GiB or more), `EDGEGUARD_REPORT_RELINK_MAX` (500 records no listed event holds re-linked per run; `0` re-links none and defers them all) and `EDGEGUARD_REPORT_RELINK_VIEW_MAX` (200: up to this many are read one by one, more per event; `0` always reads per event) ([CONFIGURATION.md](CONFIGURATION.md)). They are read when the run reaches the link pass, so a one-off value works as for the deletion cap: to work off a long `report_relink_deferred` backlog without a full sync, run the sync once with a higher `EDGEGUARD_REPORT_RELINK_MAX`.
- **Unresolved members.** A member no node stands for is no error: the report counts it (`unresolved_<kind>`, `unresolved_total`), the gauge `edgeguard_sync_report_members_unresolved{source,kind}` counts those the run's link writes left, and the WARNING names up to 10 records. Expected causes: an item batch that failed in the push or the sync (the indicators of the pulses on the OTX item retry list), an ATT&CK Mobile technique id (no Mobile technique is in the graph), a family or adversary no source made a node of, a sector no item made a `Sector` node of, and a value MISP stored in another case because the same event already held it (MISP drops a case duplicate within an event). The record is tried again 2, 4, 8, 16 and then every 30 days, and at once when its record changes, its rules change or a full sync runs. The acceptance checks count them (17m: CVE members must resolve at 90%, indicators warn; 17n warns with record refs), and `scripts/verify_report_links.py --record <ref>` lists a record's missing, extra and unresolved members per type (the unresolved count is the node's `unresolved_<kind>` read from the links; a member whose pair a partner's edge of the type already joins is unresolved, since the link writer leaves that pair to the partner, and its target counts as `partner_edge`, not as missing), with the case-duplicate diagnostic ([CLI.md § Operator scripts](CLI.md#operator-scripts)).
- **Checking the links.** After a sync, the acceptance script judges the links (17i: the links follow the report's counters and none is pending; 17j: every link names its record and states its evidence; 17k: stated sectors and `STATES_TARGETED_SECTOR` both ways, an advisory's deployment zones and `STATES_DEPLOYMENT_SECTOR` both ways and against the zones its CVE items record; 17l: no advisory has a `zone` or a sector label; 17q: an advisory links or counts each CVE of its record, an unresolved CVE failing with `--require-cisa-ics`; 17r: every advisory a CVE item cites links that CVE, one direction only, since the CVE side lags; a revised advisory's missing link is a warning, read as a CVE its revised record no longer lists, which the graph cannot tell apart, so 17p and `scripts/verify_report_links.py` compare its links with its record; 17s: deployment sectors are CISA's names; 17t: `CVE.affected_products` holds CPE strings only) and, with `--misp`, compares MISP's records with the nodes and a sample of each label's records with their links (17o, 17p: a `ThreatReport`'s and a `VulnerabilityAdvisory`'s alike) ([BASELINE_LAUNCH_CHECKLIST.md § Fresh-baseline acceptance](BASELINE_LAUNCH_CHECKLIST.md#fresh-baseline-acceptance)). A report whose links stay pending after a successful run is one the re-link pass deferred (`report_relink_deferred`, `EDGEGUARD_REPORT_RELINK_MAX`) or could not read again (`[REPORT-RELINK] … could not be read`), or one whose record no longer binds (`[REPORT-SYNC-UNBOUND]`; its node holds `relink_held_at` and waits for its event to be listed again or a full sync); a link write that failed (`[REPORT-LINK-FAILED]`) fails the run. A node restricted in place keeps its link state: its links are re-stamped in the same statement. A full sync rebuilds every link of every record it reads. Run 17p after a DAG run's enrichment task has finished: between the sync and the actor alias merge or the Malware twin merge, a name whose node a source re-created resolves to that node in 17p's plan while its link still points at the node the merge had folded it into (a missing and an extra link); the merge folds it again. 17p and `scripts/verify_report_links.py` also compare the names a malware family or actor link cites (`cited_names`) with the plan, and count per type the links whose names they compared (`cited_names_compared`: the plan or the link cites a name). A `cited_names` of 0 with a `cited_names_compared` of 0 means no name was compared, not that the names match: read 17p's count at the start of its detail and the script's line `cited_names compared on links`; a restricted report's plan cites no name. The merges set the names on the links they move, so a difference on a record whose links are written is a link a merge moved without them (a graph merged before that rule; the record's next rebuild, when its record or rules change or at a full sync and the enrichment after it, writes them). An advisory's links (`ADVISES_ON_CVE`, `STATES_DEPLOYMENT_SECTOR`) point at CVE and Sector nodes, which no enrichment merge folds, so none of these causes applies to them; 17p's hint names the causes of the label whose links differ. An advisory's difference is a CVE or sector whose node appeared after the advisory's last link write (linked when its unresolved members are tried again, or at a full sync), links of another `link_version` (`stale_versions`: a rule change the record's next rebuild applies), a record MISP changed after the last sync (17o; `--sync-state` leaves it out), or else a defect of the link write. Both also count each type's unresolved members, informational, as the sync counts the node's `unresolved_<kind>`: per stated member, so a family named with its ATT&CK software id (its name and its base name are looked up) is resolved when one of the two is linked, and a placeholder family or an actor name no node has is unresolved. On links as the last sync wrote them the count equals the node's counter (17n reports those of the malware, actors and techniques); a member whose node has no link is unresolved and also missing.
- **A kept graph.** This release needs a Neo4j wipe and a fresh baseline; a graph kept from an earlier release is not supported (its malware → actor and indicator links were written by the old writers, and the link compiler's removal guard refuses the run that would rewrite them, [Link compiler](#link-compiler-link-compile)). A `clear --label` of a target label (`Indicator`, `Malware`, ...) deletes the report links to those nodes without moving the reports' `links_updated_at`; the next full sync rebuilds them.
- **Reading them.** REST `GET /reports` (newest first; `?linked=false&limit=1` gives in `total` the reports with no link to an EdgeGuard node), `GET /reports/{identifier}` and `GET /vulnerabilities/{cve_id}/advisories`; the full-text `GET /search` needs the indexes `report_text` and `entity_text` (a missing one is named in `unavailable` and logged as WARNING `Full-text search: index <name> does not exist`); GraphQL `threatReports` / `vulnerabilityAdvisories`; STIX `/stix/export/report/{identifier}`. In REST and GraphQL a report below green shows its ids, dates and counts but no text and no link names; in STIX it keeps its `object_refs` under its TLP marking ([TECHNICAL_SPEC.md § API Endpoints](TECHNICAL_SPEC.md#api-endpoints)). A report with no linked EdgeGuard node exports as the empty bundle with `X-EdgeGuard-Report-Unlinked: true` and the api log line `[stix-export] report <record_ref>: no linked exported object; not exported`. The APIs' access log shows each request path without its query string, so a search text or filter value never reaches it; an `EDGEGUARD_MISP_PUBLIC_URL` that is no http(s) address with a host (or holds credentials, a query string or a fragment) gives no report links and is logged once per process as WARNING `EDGEGUARD_MISP_PUBLIC_URL is not an http(s) address ...`, without the value.
- **Where to look.**
  ```bash
  docker logs edgeguard_airflow 2>&1 | grep -F -e '[REPORT-SYNC' -e '[REPORT-BINDING-ORG]' -e '[REPORT-NODE' -e '[REPORT-TAGS-UNREAD]' -e '[REPORT-LINK' -e '[REPORT-RELINK]' -e '[ICS-REMEDIATION-CATEGORY]' -e '[ICS-ENTRY-OUTSIDE-CVES]' -e '[ICS-SECTOR-UNKNOWN]' | tail -40
  ```
- **DEBUG logging.** A DEBUG root level does not open the `pymisp` logger: PyMISP's DEBUG lines hold whole MISP answers (Event Report contents, amber records) and the request headers (the API key), so EdgeGuard pins it to WARNING. `EDGEGUARD_PYMISP_DEBUG=1` lifts it for a debug session whose logs stay private.

## What MISP no longer holds

MISP is the source of truth: an attribute deleted there, edited to another value or moved to another feed leaves the graph at the next sync that reads its event, and so do the links only it stated. After the event writes and before the settle of the links, the sync compares the entries on the `SOURCED_FROM` edges (`record_tlps`, `link_facts`: one per MISP attribute, [KNOWLEDGE_GRAPH.md](KNOWLEDGE_GRAPH.md)) with the attributes it read:

| In MISP | In the graph |
|---|---|
| The attribute is not among those of its event | Its entries go |
| The attribute now writes another node or another feed's edge | The old entries go, once the new one is found in the graph; until then they stay (`moved but not found where written`) |
| The attribute was edited to a name the graph never takes (a placeholder such as `unknown`) | Its entries go |
| The event brought fewer attributes than the MISP index counts, or changed while its pages were read | Nothing is removed. Entries it does not list are closed: they stay, restricted (at least amber), until the event is read completely |
| A write of the event failed | Its entries stay; the run fails and the next one reads the event again |
| The event is gone | On a full sync only, once MISP confirms it: its entries go. An event that cannot be confirmed keeps them |
| The event's creator organisation is not in the allowlist (`EDGEGUARD_TRUSTED_MISP_ORG_UUIDS` / `_NAMES`) any more | On a full sync: as a gone event. The limit below holds for an allowlist set wrong |

An edge left without an entry is deleted; the node stays. A node whose last record went is closed at the settle: a node EdgeGuard created loses the values its records gave and is at least amber, so no API serves it; a partner's node gets its creator's own `source`, `tags`, `tag`, `zone` and `tlp` back once its links are settled, and is at least amber until then; its `edgeguard_enriched` is `false`, so no API serves it until it has an open record again. A sync limited to one sector removes nothing.

What the retraction does not undo: one event can hold a value from two sources; the sync writes the record of one of them ([MISP_SOURCES.md](MISP_SOURCES.md)). When that attribute is deleted, the other is written by the next full sync, or when it changes. EdgeGuard's own events hold one source each.

The enrichment folds an actor's alias or a malware twin into one node, with its entries. A full sync writes the duplicate again, takes those entries off the merged node and counts them apart (`back on a duplicate the enrichment had merged`); the limit does not count them, and the enrichment after the sync brings them back.

- **Signals.** `[RECORD-RETRACT] <n> record(s), <n> fact(s) retracted over <n> event(s) (<n> deleted, <n> moved, <n> of gone events); <n> back on a duplicate …; <n> closed; …`; the gauges `edgeguard_sync_record_entries{outcome}`, `edgeguard_sync_record_retraction_errors` and `edgeguard_sync_events_incomplete`.
- **The limit.** When more than `EDGEGUARD_RECORD_RETRACTION_MAX` (1000) entries would go in one run, none is removed: they are closed, ERROR `[RECORD-RETRACT-REFUSED]` names the count per feed, and the run fails and keeps `last_sync`. Then:
  - the deletion was intended: run once with a higher limit;
    ```bash
    docker compose exec -e EDGEGUARD_RECORD_RETRACTION_MAX=<n> airflow airflow tasks test edgeguard_neo4j_sync run_neo4j_sync
    ```
  - it was not: restore the attributes in MISP, then request a full sync ([Requesting a full MISP → Neo4j sync](#requesting-a-full-misp--neo4j-sync-neo4j_full_sync)), which opens the closed entries again.
- **`0` as the limit** removes nothing and closes instead; the run goes on. After raising it again, a full sync removes what was closed in the meantime.
- **`[RECORD-RETRACT-FAILED]`.** A read or a write failed: the run fails, and the next one finds what is left.
- **`[RECORD-RETRACT-INCOMPLETE]`.** More than 1% of the events brought fewer attributes than the index counts, or changed while their pages were read (WARNING `Event <id> changed in MISP while its pages were read`, which needs nothing). Look for an Allowedlist entry or a default filter of the sync account in MISP, or for `[PAGED-FETCH-INCOMPLETE]` ("Large MISP events fetched in pages"). An event read incompletely is read in full the next time MISP lists it, also when the run failed: its tag digest leaves the state file before the run writes anything of it (`src/sync_state.py`).
- **`<n> event(s) with entries in the graph were not read by this full sync and are not confirmed gone`.** The event index no longer lists them, but MISP still answers for them (renamed or untagged events), or could not be asked. Their entries are kept.

## OTX technique links (the report pairs)

A ThreatActor (`EMPLOYS_TECHNIQUE`) or a Malware (`IMPLEMENTS_TECHNIQUE`) is linked to a Technique when one OTX report states both through its report links, beside what ATT&CK lists, a curated package claims or a technique tag says ([KNOWLEDGE_GRAPH.md § OTX technique links](KNOWLEDGE_GRAPH.md#relationship-provenance-who-asserts-a-link)). The link compiler writes these links from all of them, at the sync's settle and in build step 2d, so their log lines, failures and removal guard are the compiler's ("Link compiler" below; the kinds are `EMPLOYS_TECHNIQUE:ThreatActor->Technique` and `IMPLEMENTS_TECHNIQUE:Malware->Technique`). A pair a partner's link of the type already joins (no `edgeguard_managed`) is left to the partner: never changed or removed, and no EdgeGuard link is written for it (check 19a shows it as `pairs_with_partner_link`). Before step 1 the build reads the levels map once; without it no link step runs.

- **Signals.** INFO `[LINK-TLP] levels map: <n> report ref(s) above white; <m> ref(s) without a report node; feeds without report nodes: <feeds>` before step 1, and the two `[LINK-COMPILE]` lines of step 2d. On a fresh baseline expect 0 deleted and 0 closed. Lines hold counts, refs and uuids only.
- **`[LINK-TLP] levels not readable (<error type>): no link step runs`** (ERROR, the build fails before step 1). Check that Neo4j is up; clear `build_relationships`.
- **A link that went.** A technique link is there as long as an input states it: when OTX revises a pulse and drops the technique or the malware, or MISP deletes the record, a link only that report stated is deleted at the same run's settle, whatever the state of the node's other pulses. A link ATT&CK, a package or a tag also states stays, without the report.
- **Many links lost at once.** ERROR `[LINK-COMPILE-REFUSED]` for one of the two kinds points at lost report links (a report phase that failed, a link pass that did not run) or at a lost ATT&CK input: read the `[REPORT-SYNC]` and `[REPORT-LINK]` lines of the last sync before anything else. The step fails and nothing is deleted. The setting for one larger removal you have checked is `EDGEGUARD_LINK_REMOVAL_MAX_SHARE` ("Link compiler", *Settings*).
- **The checks.** 19a (`otx_technique_links_complete`: every pair a report states has its link), 19b (`otx_technique_links_supported`: every link that names OTX has a report or a fact that states it), 18c (`feed_link_levels_follow_records`: the level its lists give) and 18e (every compiled link equals its records), [BASELINE_LAUNCH_CHECKLIST.md](BASELINE_LAUNCH_CHECKLIST.md).
- **Where to look.**
  ```bash
  docker logs edgeguard_airflow 2>&1 | grep -F -e '[LINK-COMPILE' -e 'levels map' | grep -e '->Technique' -e 'levels map' | tail -20
  ```

---

## OTX node lists (build step 1c)

Step 1c of `build_relationships` runs before step 2d. It sets a `Malware`'s or `ThreatActor`'s `pulse_ids` and `reported_techniques` from the report links: the ids of the open OTX reports (white, clear or green) that name the node through an EdgeGuard `REPORTS_MALWARE` or `REPORTS_ACTOR`, and the technique ids those reports state, without tactic ids ([KNOWLEDGE_GRAPH.md § Evidence labels, report provenance, TLP](KNOWLEDGE_GRAPH.md#evidence-labels-report-provenance-tlp)). The sync no longer writes either list. The step writes every node an OTX report or edge names, also one whose edge names a pulse without a report node, and only when its lists change, with `last_updated`. While the OTX feed has no report node, the step writes no list: every node keeps the lists it has, since a missing report node then means no deleted record (the feed's refs keep their write level). It writes no link: `failures=<n>/22` counts the kinds of step 2d only.

- **Signals.** INFO `[OTX-NODE-LISTS] <label>: <n> node(s) judged; <s> take new lists from the report links`, once per label. The first build after a wipe writes the lists of every node an OTX report names; later builds write only the nodes whose reports changed. The build's summary line names the step: `node_lists=ok|failed`. Lines hold counts and node uuids only, never a pulse.
- **A pulse not in the graph.** A pulse on the node's OTX edge may have no report node (its record was deleted in MISP), pending report links, or a report that does not link the node. The lists still follow the report links: a pulse whose record was deleted in MISP or that turned amber leaves them in the same build.
- **`[OTX-NODE-LISTS] <label>: <k> node(s) keep their lists: the OTX feed has no report node: <uuids>`** (WARNING, the run does not fail; up to 5 node uuids). No `ThreatReport` exists, so the step judged no list and wrote none. The same run's `[LINK-TLP]` line names `alienvault_otx` among the feeds without report nodes. After a fresh baseline the report nodes come first (INV-7, checks 17h and 17c): look at the `[REPORT-SYNC]` line of the sync, fix that, then clear `build_relationships`. The acceptance check `otx_node_lists_kept` warns while this lasts.
- **`[OTX-NODE-LISTS] <label>: lists not judged (<error type>): the stored lists stay`** (ERROR). The count failed. Nothing of that label is written, every link step still runs, and the build fails (`node_lists=failed`). A failed write of the step (its `[PARTIAL]` or `[FAIL]` line) fails the build the same way. Check that Neo4j is up, then clear `build_relationships`; the next run writes the lists.
- **Check 19c.** The acceptance check `otx_node_report_lists` reads the statement step 1c counts with. After a build it passes; between an actor alias merge and the next build a merged node's list may hold the same ids in another order (`order_only`, no defect). While the OTX feed has no report node it judges no node (informational).
- **Cloud copies.** The node delta merges with `+=`, so a list the build sets to none (a node whose only open pulse turned amber) stays on a cloud copy ([CLOUD_SYNC.md](CLOUD_SYNC.md)). Rebuild the copy from a fresh baseline.
- **Where to look.**
  ```bash
  docker logs edgeguard_airflow 2>&1 | grep -F -e '[OTX-NODE-LISTS]' | tail -10
  ```

---

## Feed-link levels (the settler)

A link built from records keeps its open and restricted records apart ([KNOWLEDGE_GRAPH.md § Relationship provenance](KNOWLEDGE_GRAPH.md#relationship-provenance-who-asserts-a-link)). After the report phase, each sync runs the settler: it reads the levels map (the report nodes above white, and the refs whose report node is missing, which count as amber: those on the items' `SOURCED_FROM` edges, in their record entries and R facts, and those the OTX technique links cite), visits every feed and campaign link with a restricted report entry or a ref of a report node whose level changed since the last settle (or of a missing node), except the link compiler's kinds, which its settle compiles next ("Link compiler" below), moves each report ref between `source_refs` and `restricted_refs` by its node's level, recomputes `tlp`, and stamps those report nodes (`link_tlp_settled`). Full and incremental runs work the same way.

- **Signals.** After the report phase, INFO `[LINK-TLP] settled <n> link(s) over <k> kinds; <v> nodes visited; <r> ref(s) restricted; <o> opened; <m> missing ref(s) by feed (alienvault_otx <n>, cisa_ics <n>); <u> link(s) without a stating report (fail closed); <k> report-feed row(s) without a ref (attribute level); touched read <t> s; settle <s> s`. The two times are the touched read's and the whole settle's seconds (stats `link_compile_touched_seconds` and `link_tlp_settle_seconds`). The count before them is the links an attribute of OTX or CISA ICS states without naming a record of its feed (expected 0); such a statement keeps its attribute's level. The gauges `edgeguard_sync_link_tlp_*` and `edgeguard_sync_link_rows_report_feed_without_ref` hold the same counts ([PROMETHEUS_SETUP.md](PROMETHEUS_SETUP.md)). Lines hold counts, refs, uuids and error types only, never a title, a description or a node name.
- **`[LINK-TLP-FAILED] stage=<run_start|levels|visit|stamp|touched|node_view|values|compile> <error type>`** (ERROR; a visit names its link type, `rel_type=<type>`; `values` a node label, "Node fields" below). The step counts in `link_tlp_errors` and the run fails: `last_sync` stays, no report node is stamped, and the next run settles every link again. A `BatchFailed` visit is an `apoc.periodic.iterate` batch that failed (the error text stays out of the log; Neo4j's own log has it). Check that Neo4j is up and has heap to spare, then let the next scheduled run retry. `stage=run_start` ends the run before it fetches any event. `stage=levels` names a failed read of the levels map, of the report nodes whose level changed, or of a report feed's refs: each is read apart from the others and counts once, and the report nodes whose level changed are read once more first (WARNING `[LINK-TLP] the unsettled report nodes could not be read: <error type>; reading them once more`). After such a failure the feed and campaign links keep their levels until the next settle, and the compiled kinds still settle with what was read: without the levels map each puts the own links of its visit set (which holds those citing a report whose level changed) into the closed form (no ref of that report in `source_refs`, `tlp` amber at least: a report tightened to red leaves its links at amber until the next settle); with the levels map but without the report nodes whose level changed, every report above white stands in for them, so the kinds compile every own link citing a report at green or above against the map. Two faults in one settle: when a compiled kind also fails in such a settle (`[LINK-TLP-FAILED] stage=compile`, below), the own links it closes (its whole visit set when its plan fails) can be those of reports whose level did not change, as the visit set then holds every own link of the kind citing a report at green or above. The next clean settle visits only the report nodes whose level changed and the touched nodes, so it leaves them closed; the next settle that visits them, or the next `build_relationships` (its step 2d compiles every start node; in the same DAG run once a retry of the sync succeeds), writes them again. They are never more open than a fresh build.
- **`[LINK-TLP-NO-REPORT-NODES] <feed>: its refs keep their write level`** (ERROR, the run does not fail). The feed has refs on the items' `SOURCED_FROM` edges but no report node, so a missing node cannot mean a deleted record: its links take the levels of the item records that carry its refs. A corrupt record or fact entry on such a feed's edges (`[LINK-ENTRIES-MALFORMED]`, "Link compiler" below) forces none of the feed's refs red either: the levels map reads a report feed's entries only while the feed has report nodes, so those refs read at the levels of the records that carry them and no `levels map` line counts the entries (the kinds' reads and check 18f still skip and count them). After a fresh baseline every report feed must have report nodes first (INV-7, checks 17h and 17c); look at the `[REPORT-SYNC]` line of the same run for rows that did not bind, and fix that.
- **A record deleted in MISP** loses its report node in the report phase; its ref stays on the items' `SOURCED_FROM` edges or on the OTX technique links that cite it, so the settler of the same run names it `amber|<ref>` on every link, and a link with no other assertion turns amber. It stays so until the next wipe and fresh baseline. A link that still holds a restricted entry for the record when none of those name its ref any more keeps the entry at its level (amber at least): before the settler opens an entry it looks up the record's report node, and a failed lookup is a failed visit (`stage=visit`).
- **Where to look.**
  ```bash
  docker logs edgeguard_airflow 2>&1 | grep -F -e '[LINK-TLP' | tail -20
  ```

---

## Link inputs on `SOURCED_FROM` (`[LINK-INPUTS]`)

Each node write of the MISP → Neo4j sync stores the inputs of the node's links on its `SOURCED_FROM` edge to the item's feed: one record entry per MISP attribute (`record_tlps`: the attribute's key, event, level, refs, zones and first and last seen dates) and one fact per tag row of the attribute (`link_facts`); each curated claim is a fact on its curated claim edge ("Importing a curated package" above). An edge with entries takes its events, refs, zones and `tlp` from them, so its `tlp` follows a re-tag in both directions and a ref a record drops leaves `source_refs`. An entry not of the entry form (`[LINK-ENTRIES-MALFORMED]` below) is skipped: its edge keeps every event, ref and zone it held and those of the record the write carries, besides those of its other entries (so the refs of a record whose own entry is not of the form, one holding a text of more than 10,000,000 characters or escapes, still reach `source_refs`, where the levels map reads them red), its `tlp` is red (a curated claim edge holding such a fact is red too), and the write goes ahead. The next write of that attribute replaces the entry only when it still starts with the attribute's key (`{"a":"<key>",`); `[LINK-ENTRIES-MALFORMED]` below says what clears the others. Each write replaces the entries and facts of the attributes it carries on every `SOURCED_FROM` edge of the node: a record whose `source:` tag moved it to another feed leaves the old feed's edge, and an edge left with no entry and no fact is deleted. Both lists are internal: no exit returns them, and no log line or acceptance check prints an entry ([KNOWLEDGE_GRAPH.md § SOURCED_FROM edge schema](KNOWLEDGE_GRAPH.md#sourced_from-edge-schema)).

- **Signals.** One line per run, INFO, or WARNING when a count is above 0: `[LINK-INPUTS] records without a canonical attribute uuid: <n>; record dates not parsed: <d>; SOURCED_FROM lists above 512 entries: <l>; records of copies of another source not stored: <c>` (the stats keys `records_without_uuid`, `record_dates_unparsed`, `link_inputs_large` and `records_other_source_copy_dropped`; the last does not raise the level: a copy of a value from another feed in the same event writes no edge of its own, an open design point), followed by the `[LINK-FACTS]` line of the curated claims, the tool sector tags and the curated-source attributes without claims (`curated_claims_unregistered_source`, `curated_claims_subject_missing`, `tool_sector_tag_rows_dropped`, `curated_source_items_skipped`; `sector_tags_untracked` counts the `sector:` and `target-sector:` tags of a partner's indicator or CVE that name another sector than energy, finance or healthcare: the tag is kept as a fact and gives no link; "Importing a curated package" above). Per write: WARNING `[RECORD-KEY] <n> record(s) without a canonical attribute uuid, keyed <event id>/<attribute id> (first: <keys>)`; WARNING `[LINK-INPUTS-LARGE] SOURCED_FROM of node <uuid> to source <uuid>: <list> holds <n> entries (above 512)`; ERROR `[LINK-INPUTS-OVERSIZE] SOURCED_FROM of node <uuid> to source <uuid>: <list> holds <n> entries, <b> bytes (largest entry <e> bytes), above its bound; stored whole, check 18f fails` above 4,096 entries, 1 MiB of text or an entry above 16 KiB, which also counts in `edgeguard_link_inputs_oversize_total{list}` (alert `EdgeGuardLinkInputsOversize`, [PROMETHEUS_SETUP.md](PROMETHEUS_SETUP.md)). Each edge and list is logged and counted once per run, however many writes of the run touch it. The lines hold counts, record keys and uuids only.
- **`records_without_uuid` above 0.** MISP gives every attribute a uuid, so the attribute's uuid in MISP is not a canonical uuid (or was lost on the way). Its record is still written, keyed `<event id>/<attribute id>`; open the attribute by that id and check its uuid. If it later gets a canonical uuid, the entry under the old key stays on the edge until the next fresh baseline.
- **`record_dates_unparsed` above 0.** A date the item carries (first seen, last seen, reported or recorded) does not parse as ISO 8601. The entry leaves that date out and keeps its other values; the edge's own date fields are written as before ([TIMESTAMPS.md](TIMESTAMPS.md)). Look for the collector that wrote the date (Invariant 2).
- **A list above its bound.** The list is stored whole, never cut, and neither the write nor the run fails; check 18f fails the acceptance run on an oversized list ([BASELINE_LAUNCH_CHECKLIST.md](BASELINE_LAUNCH_CHECKLIST.md)). An entry's length alone never takes it out of the entry form: an entry above 16 KiB (the record of an OTX indicator that very many pulses list: their families, pairs and refs fold into it) is an `oversized` defect of 18f only: it stays of the entry form, every read takes it at its record's level, and `[LINK-ENTRIES-MALFORMED]` does not count it. A list of many entries means one feed gave the node that many attributes: look at the node's edges by the logged uuid (counts only; a fact names its end node, which may be restricted, so do not paste entries into a ticket):
  ```cypher
  MATCH (n {uuid: $uuid})-[r:SOURCED_FROM]->(s:Source)
  RETURN s.source_id AS source, size(coalesce(r.record_tlps, [])) AS records,
         size(coalesce(r.link_facts, [])) AS facts, r.tlp AS tlp
  ORDER BY records DESC;
  ```
- **Where to look.**
  ```bash
  docker logs edgeguard_airflow 2>&1 | grep -F -e '[LINK-INPUTS' -e '[RECORD-KEY]' -e '[LINK-FACTS]' | tail -20
  ```

---

## Node fields (`[NODE-VIEW]`)

A node's public fields are computed from its open records ([KNOWLEDGE_GRAPH.md](KNOWLEDGE_GRAPH.md), "The open view of a node"): at the sync's settle for the nodes the run touched, in `build_relationships` for every node before the links, and after each enrichment merge.

- **Signals.** One INFO line per label: `[NODE-VIEW] <label>: <nodes> nodes; <written> written; <restricted> restricted-only[; <closed> closed]`. The summary line of `build_relationships` says `node_view=ok` or `node_view=failed`. On a graph whose records did not change a second build writes 0.
- **`[NODE-VIEW-RETRY] <label>: <n> nodes, <error type>; retrying the batch once`** (WARNING). In this and the lines below `<error type>` is the error's class with the code of the Neo4j server or the place in EdgeGuard's code (`RuntimeError at node_view.py:812`). Nothing to do unless the next line follows.
- **`[NODE-VIEW-FAILED] <label> stage=batch|close <n> nodes: <error type>`**, **`stage=read|levels <error type>`** (ERROR, the run fails). A batch that failed twice is closed: its nodes take `tlp` amber at least and are served by no surface until the next run computes them. With `stage=levels` the report levels could not be read, and the nodes the run touched are closed; run the sync again before `build_relationships`, which would open them with the values they hold. With `stage=close` the nodes keep what they held. Check that Neo4j is up and run the task again.
- **`[OPEN-VALUES] <n> node(s) with a record that closed, opened again or is gone (<label> <n>, …): values from <r> open record(s) of MISP; <m> more not found there; <c> node(s) closed; <s> s`** (INFO; WARNING when a record was not found or the rebuild failed). Before the compile the sync gives these nodes the values of their open records only: it takes the values off and reads those records from MISP again, by a search for their uuids, and from their event when the search leaves one out (an Allowedlist entry, a search filter of the sync account). A record that was not found was deleted or edited after the sync read its event, and the next sync that reads the event corrects the node; or its whole event was deleted, and a full sync removes the record ([What MISP no longer holds](#what-misp-no-longer-holds)). Until then its values are not on the node, every sync asks MISP for it again (the line comes with each) and 18g below names the node. A record without an attribute uuid counts as not found too. No line when there is no such node: a node whose records stay as they are is not rebuilt again.
- **`[LINK-TLP-FAILED] stage=values <error type> rel_type=<label>`** (ERROR, the run fails). MISP or Neo4j did not answer during that step. When MISP did not, the nodes stay open without the values of their records, and without the links that rest on those values (an alias, an ATT&CK list); when Neo4j did not, the nodes that could not be judged are closed (`<c>` above) and no surface serves them. The next run finds both by their mark `values_stale` and makes up for it. When Neo4j is down altogether nothing can be closed or marked: the nodes keep what they held. The next run makes up for that too: a failed run keeps `last_sync` and marks no report level as settled, and every node names the records whose values it leaves out (`values_left_out`), which each run compares with the levels. Check that MISP and Neo4j are up and run the sync again.
- **`[OPEN-VALUES] the records a node leaves out could not be read: <error type>; reading them once more`** (WARNING, at the start of the run). A second failure ends the run before any event is fetched, as an unreadable run start does (`stage=run_start`, [below](#link-compiler-link-compile)): the run would put values of closed records on open nodes. Check that Neo4j is up.
- **Check.** 18g `nodes_show_open_records_only` of the acceptance script compares every computed field with the node's records, and fails when an open node names a feed or a record that is not one of its open ones, when a merged name is on the public list and on the restricted one, when an open node's `values_left_out` does not name exactly its records that are not open (one that is open again among them, or a closed one missing; an open record MISP did not give, above, counts), or when a node still carries `values_stale` (a build that ran after a sync that ended early sets it: run the sync).

## Link compiler (`[LINK-COMPILE]`)

The link compiler writes a link kind's own links (`edgeguard_managed: true`) from the records that state them, in two passes: `settle` (the MISP → Neo4j sync, after the report phase, over the nodes it visited) and `build` (`build_relationships`, over every start node of the kind). It is the only writer of the kinds in `link_tlp.COMPILED_KINDS` (`src/link_kinds.py`): `ATTRIBUTED_TO:Malware->ThreatActor`, `INDICATES:Indicator->Malware`, `INDICATES:Indicator->CVE`, `IN_TACTIC:Technique->Tactic`, `SUBTECHNIQUE_OF:Technique->Technique`, `IMPLEMENTS_TECHNIQUE:Tool->Technique`, `EMPLOYS_TECHNIQUE:ThreatActor->Technique`, `IMPLEMENTS_TECHNIQUE:Malware->Technique`, `USES_TECHNIQUE:Indicator->Technique`, `USES_MALWARE:ThreatActor->Malware`, `USES_TOOL:ThreatActor->Tool`, `EXPLOITS:ThreatActor->CVE`, `EXPLOITS:Malware->CVE`, `EXPLOITS:Indicator->Vulnerability`, `EXPLOITS:Indicator->CVE`, `TARGETS:Indicator->Sector`, `TARGETS:ThreatActor->Sector`, `TARGETS:Malware->Sector`, `AFFECTS:CVE->Sector`, `AFFECTS:Vulnerability->Sector`, `REFERS_TO:Vulnerability->CVE` and `REFERS_TO:CVE->Vulnerability`. The sync stores their records and facts on `SOURCED_FROM` and writes no such link itself, so a link appears when the settle at the end of the run that wrote its record compiles it, and build step 2d compiles every start node again ([KNOWLEDGE_GRAPH.md § Relationship provenance](KNOWLEDGE_GRAPH.md#relationship-provenance-who-asserts-a-link)). The lines hold counts, kinds (`<type>:<start>-><end>`), feeds, stages and error types only, never a title, a description, an entry or a node name.

- **Signals.** One INFO line per kind and pass: `[LINK-COMPILE] <kind> <pass>: <nodes> nodes; <pairs> pairs; <written> written; <unchanged> unchanged; <deleted> deleted; <closed> closed; <partner> left to a partner; <yielded> yielded to a partner; <restricted> with restricted refs; <unjoined> unjoined; <seconds> s (plan <plan_seconds> s)`, and the gauge `edgeguard_link_compile_seconds{kind,pass}`. `deleted` and `closed` count the yielded links among them; `unjoined` counts the pairs of a report-join kind whose cited reports above white state none (fail closed). In the build line of `REFERS_TO:Vulnerability->CVE`, `nodes` minus `pairs` is the number of findings whose CVE is not in the graph (not loaded, or its id spelled another way). The build adds the stats key `compile_<type>_<start>_<end>` to its summary.
- **The run start.** Before it fetches any event the sync reads its run start from Neo4j's clock (the settle visits what the run wrote after it) and notes on the graph that a settle is due (`Source {source_id: 'misp'}.settle_due_since`; a settle that succeeds takes it off). When it is there already, an earlier run was stopped or failed before its settle succeeded, and this run's settle starts from that run's start: it visits more nodes and takes longer, once. A run that finds no event and succeeds (`EDGEGUARD_SYNC_MIN_EVENTS=0`) makes such a settle too. Then it reads the records whose values their nodes leave out ("Node fields"). A failed read is read once more (WARNING `[LINK-TLP] the run start could not be read from Neo4j: <error type>; reading it once more`); a second failure ends the run before any event is fetched: ERROR `[LINK-TLP-FAILED] stage=run_start <error type>`, the run fails (`last_sync` stays) and Airflow retries it. Check that Neo4j is up.
- **What the settle visits.** The start nodes the run touched: those whose `SOURCED_FROM` edge it wrote, those whose `SOURCED_FROM` edge a write deleted (a record moved to another feed by a `source:` tag edit, a curated claim withdrawn: the write stamps the node's `sourced_removed_at`, which a node of another system keeps until its links are settled), those citing a changed or missing report ref, the ends of the reports whose links it wrote or deleted, and what each kind's lookups reach from them ([KNOWLEDGE_GRAPH.md § Relationship provenance](KNOWLEDGE_GRAPH.md#relationship-provenance-who-asserts-a-link)).
- **The settle in the sync log.** WARNING `[LINK-COMPILE-RETRY] touched nodes: <error type>; retrying the read once`, then on a second failure ERROR `[LINK-TLP-FAILED] stage=touched <error type>`: the run fails and nothing is compiled or closed. When neither the levels map nor the report nodes whose level changed can be read (`stage=levels`, above), the visit sets miss the own links citing such a report that nothing else touched: like the links of a failed touched read, they keep their level until the next settle (not guaranteed before it), the run fails and those report nodes are not stamped, so the next settle reads them again. A kind whose visit read fails (a lookup that needs the per-run values, or the per-run read itself) closes the superset its lookups read without those values (for `ATTRIBUTED_TO` every own link that cites an OTX record, for `INDICATES` Indicator → Malware the links to the malware the run created; `INDICATES` Indicator → CVE needs none: every link that rests on a changed report cites it), or the touched start nodes alone when that read fails too. WARNING `[LINK-TLP] this run's report phase result could not be read (<error type>): the compiled kinds' input health reads the stored one` when the run's report phase gave no result. The compiler's reads and statements disable the driver's deprecation and unrecognized-name notifications, so no statement text reaches the log. A kind that fails logs `[LINK-TLP-FAILED] stage=compile <failure> rel_type=<kind>` after its own lines: the run fails, `last_sync` stays and the report nodes are not stamped, so the next run settles them again; the next kinds still run. The build reads the report phase's result that the last sync stored (`Source.report_phase_failed_at`, now when it failed, null when it succeeded).
- **`ATTRIBUTED_TO` settles the whole kind.** A sync run that touched an input of `ATTRIBUTED_TO:Malware->ThreatActor` from OTX compiles every start node of the kind at its settle, as the build does: the pair table and the pulses that name several actors are whole-graph values one record, one actor or one pulse can change for any malware (a pair dropped from a pulse its malware does not cite, an actor moved off a pulse). Such an input is an indicator, actor or malware with an OTX `SOURCED_FROM` edge (created ones included); an indicator, actor or malware whose `SOURCED_FROM` edge a write deleted in the run (a `source:` tag edit that moved its record off the OTX edge; the deleted edge's feed is not kept, so any deleted edge counts); or an OTX report ref the settle is given, which includes every OTX ref without a report node and every OTX ref an own link holds red above its report: both are named on every run, so while the graph holds one (`link_tlp_missing_refs`, `[LINK-TLP] settled … missing ref(s) by feed`) every sync run settles the whole kind, an NVD-only run and a run while the OTX collector is paused included. A run that touched no such input keeps the narrow visit set, and so does the compile after the merges, except a settle that could not read the report nodes whose level changed (`stage=levels`, above): every report above white then stands in for them, so it settles the whole kind whenever an OTX report is above white. Every daily run that writes OTX records settles the whole kind; its seconds are in the `[LINK-COMPILE] ATTRIBUTED_TO:Malware->ThreatActor settle` line. Its plan pass counts the lost links over the whole kind, so the share guard judges them as a build would, and a refused removal fails the settle and so the sync run (below). The visit set is also what a failing kind closes: in such a settle a levels map that cannot be read, or a plan pass that fails (a plan batch that fails twice included), puts every own `ATTRIBUTED_TO` link of the graph into the closed form (nothing is exposed; the attributions stay closed until the next good settle or build writes them again), and the sync run fails. The two `INDICATES` kinds keep their visit sets.
- **`[LINK-COMPILE-REFUSED] <kind>: <lost> of <own> links lost every record (above max(<share> × own, <min_links>)): closed, not deleted`** (ERROR). More of the kind's own links lost every record than the guard allows (never for a kind with a `Vulnerability` end: the scanner decides how many of its findings change their CVE at once): they take the closed form (every record moved to the restricted side, `tlp` at least amber), the pass fails, and `edgeguard_link_removal_refused_total{kind}` rises (alert `EdgeGuardLinkRemovalRefused`). In the settle a refusal fails `run_neo4j_sync`, which Airflow retries twice, 5 minutes apart; until it is resolved `build_relationships` and the enrichment jobs are `upstream_failed` (not run) on every DAG run and `last_sync` stays put. Find why the records went (a feed that stopped, a MISP event deleted, a tag changed). On a graph the old code built (kept, not wiped) the cause is the kept graph: wipe Neo4j and run a fresh baseline, not share 1. When the removal is right: check the other kinds' `[LINK-COMPILE]` lost counts first (share 1 lifts the guard for every compiled kind in that run), then set `EDGEGUARD_LINK_REMOVAL_MAX_SHARE=1` (no cap) in `.env`, recreate the airflow container (the setting is read at run time from its environment), trigger one sync (or one `build_relationships` for a refusal in the build), and revert the setting and recreate the container again. A triggered `edgeguard_neo4j_sync` DAG run runs `build_relationships` and the enrichment jobs after the sync, in the same environment: build step 2d and the compiles after the merges then also run at share 1, over every start node of every compiled kind, and delete every link they find lost graph-wide. Their lost counts cannot be checked first (the build has not run since the refusal; the settle's lines cover only its visit sets), so read the last good build's `[LINK-COMPILE] … build` lines and expect the deletions that followed the refusal's cause. Revert only after that whole DAG run has ended (`check_neo4j_quality` done). The next pass that states a closed link again writes it in full.
- **`[LINK-COMPILE-INPUT] <kind>: <feed> <reason>: <n> stale link(s) closed, not deleted`** (ERROR when `<n>` is above 0, WARNING at 0). A report feed the kind reads is unhealthy: `report_phase_failed` (its report phase failed in this run, or in the last sync for the build, `Source.report_phase_failed_at`) or `no_report_nodes` (it has refs on item edges and no report node). The lost links that cite the feed are closed and the pass fails; with 0 such links the pass goes on. Fix the report phase ("Report records in the MISP → Neo4j sync" above); the next healthy pass deletes what is still stale.
- **`[LINK-COMPILE-YIELD] <kind>: <yielded> of <own> links yielded to partner links`** (WARNING). More own links than the share were removed because a partner link of the kind now joins their pairs. Nothing fails: a partner's link wins, whether or not EdgeGuard's records still state the pair, and EdgeGuard never writes, marks or deletes a partner's link (check that the partner's writer is meant to state these pairs).
- **`[LINK-ENTRIES-MALFORMED] <read>[ <feed>]: <n> record or fact entries skipped (not of the entry form)[; <m> ref(s) of their edges read as red]`** (WARNING, counts only; `edgeguard_link_entries_malformed_total{read,kind}`; `<read>` is `levels map <feed>` or the kind that read, such as `INDICATES:Indicator->CVE`; the refs clause only on the `levels map <feed>` line, the read that forces those refs red). A `record_tlps` or `link_facts` entry is not of the entry form (`link_records.has_entry_form`: one JSON object that holds the keys of its list's format and no other, the required ones present and none repeated, each value of the type the writers give its key: a text, a list of texts or, for a fact's confidence `c`, a number; a record's `x` may hold any text, number, `true`, `false`, `null` or list of those. A text has at most 10,000,000 characters or escapes and a number at most 18 integer digits, 32 fraction digits and an exponent of at most 290, within the limits of APOC's parser). Length alone never makes an entry corrupt: one above 16 KiB is an `oversized` defect of 18f only (*A list above its bound* above). Every read skips such an entry, in every pass and whatever else the read meets (the levels map, the per-pass reads, the generators, checks 13b and 18f `not_entry_form`), and counts it (a count of 0 logs nothing): the levels map once per report feed that has report nodes, each whole-graph read of a kind once, and a kind's batches once per pass (one line with the sum: a compile's plan batches, a debug read, a check), so a count is per read and pass, not of distinct entries (check 18f counts each once and names the edges by node uuid; the lookup under *A list above its bound* above shows a node's edges, read only, counts only).
  - **What reads red.** What a skipped entry stated is unknown, so its edge reads red. On an edge to a report feed that has report nodes, every ref of that feed the edge holds in `source_refs` reads red in the levels map, graph-wide: at its next pass every link citing those reports carries the ref as a red restricted assertion, and the link is restricted (`tlp` red) when it has no other open assertion. The edge also reads as holding one more record, closed and red: a malware → actor link without a pulse id whose malware or actor holds such an OTX edge reads red (`red|alienvault_otx`). Every other key a record or a fact of the entry form on the edge states is asserted once more, red: a ref the levels map does not force (a ThreatFox id, a curated claim's, the pulse of a pair, `pp`, that the MISP writer cut from its record's ids) reads red; the feed's own key reads red unless an entry of the form asserts it open. On an indicator's OTX edge the entry may also hide a several-actor mark: no attribution rests on the edge's pulses alone, and one that another pulse states keeps their refs, red.
  - **What does not.** A key that no entry of the form on the edge states: it reads at the level of its other statements (a pair without a pulse id: another indicator's OTX record), which may be less strict than the lost one, and its link goes only when nothing else states it. On a report feed without report nodes the levels map forces none of the feed's refs red (`[LINK-TLP-NO-REPORT-NODES]`, "Feed-link levels" above). A ref without a report node that no such edge carries stays amber.
  - **What clears it.** A write replaces only the entries of the records it carries, each found by its start `{"a":"<key>",`, so the next write of a record replaces a corrupt entry that still starts with that record's key. An incremental sync writes a record only when its MISP `timestamp` moved, so that write may not come; a full sync ([Requesting a full MISP → Neo4j sync](#requesting-a-full-misp--neo4j-sync-neo4j_full_sync)) writes every record MISP holds again and so replaces each such entry. The settle of the run that replaces it also compiles the other links that still hold a ref of its edge at red, so they read at the report's level again (WARNING `[LINK-COMPILE] the refs no longer read red could not be read: <error type>` when it cannot find them: they stay red, and the next settle or build looks again). No write replaces the others, and their edges keep reading red: an entry that lost that start (cut at its start, edited by hand) and the entry of an attribute deleted in MISP (never written again). Their remedy is a wipe and a fresh baseline. A record whose own entry holds a text of more than 10,000,000 characters or escapes (no value MISP gives an entry is that long in practice) is written so again by every write, a full sync's and a fresh baseline's too: its edge reads red until the attribute no longer holds such a text.
- **After the merges.** The actor alias merge and the Malware twin merge close the canonical node's own links of these kinds and delete the duplicate's before the merge, then compile them (`[LINK-COMPILE] <kind> settle` lines) over the merged nodes and the start nodes of their former links, through each kind's narrow lookups (not the whole `ATTRIBUTED_TO` kind of the sync's settle). The merged node's edge carries the refs of all the folded nodes' edges, so a corrupt entry on one of them (`[LINK-ENTRIES-MALFORMED]` above) reads those refs red too: while a corrupt entry reads refs red, every compiled kind compiles, also over the start nodes of the own links that cite one. A canonical node's own link that a partner link would join after the merge (it yields), or that is a second own link of its pair, is deleted before the merge whatever `EDGEGUARD_LINK_REMOVAL_MAX_SHARE` says (the partner's link keeps the pair; `mergeNodes` would combine two own links): the job's INFO line counts them (`of them the canonical's: <n>`), `link_canonical_deleted` holds the count, and WARNING `[<merge tag>] <n> own link(s) of the canonical node(s) deleted before the merge …` says so. ERROR `[<merge tag>] the compile after the merge failed for <n> kind(s) (<kinds>); their links stay closed and the merged nodes compile at the next build` counts in the job's `link_compile_failed` and `errors`; the next build writes them in full.
- **`[LINK-COMPILE-HOLD] <kind>: EDGEGUARD_LINK_REMOVAL_MAX_SHARE=0: <n> stale link(s) closed, not deleted`** (WARNING). Share 0 holds every stale link in the closed form; the pass does not fail.
- **`[LINK-COMPILE-RETRY] <kind> <pass>: <n> nodes, <error type>; retrying the batch once`** (WARNING), then on a second failure **`[LINK-COMPILE-FAILED] <kind> stage=batch <n> nodes: <error type>`** (ERROR): the batch's start nodes keep their own links in the closed form, the next batches still run, and the pass fails. `stage=plan` (ERROR): the plan read failed, also a plan batch that failed twice after its `[LINK-COMPILE-RETRY]` (a generator that raises on a node's data): nothing is compiled (the settle closes its visit set: for `ATTRIBUTED_TO` in a run that touched an OTX input, every own link of the kind, above), since the share guard cannot judge the other batches without that batch's lost links; the next pass plans again. `stage=close`: the closed form itself failed; the links stay as they were. Check that Neo4j is up and has heap to spare; the next pass compiles the nodes again.
- **`[LINK-COMPILE] ATTRIBUTED_TO: <n> pulse(s) name several actors (<m> marked on <k> indicator(s)), <d> may (a corrupt entry); pair table <rows> row(s) over <malware> malware`** (INFO), once per pass: the per-run read of `ATTRIBUTED_TO` (the several-actor set and step 2d's pair table). `<d>` counts the pulses of the indicators' OTX edges that hold a corrupt entry, which may hide a mark (`[LINK-ENTRIES-MALFORMED]` above): they give no attribution alone. A failed read is `stage=plan`: nothing of the kind is compiled. A canonical threat-actor reference that cannot be read is such a failure (`[LINK-COMPILE-FAILED] ATTRIBUTED_TO:Malware->ThreatActor stage=plan <n> nodes: ReferenceUnavailable`): without it the aliases of one actor would count as several, so the kind compiles and removes nothing; restore the reference file (`EDGEGUARD_CANONICAL_THREAT_ACTORS`).
- **`[LINK-COMPILE] INDICATES Indicator->Malware: <n> record family label(s), <m> name a Malware node (<a> ambiguous, <p> placeholder(s)); <r> report node(s)`** (INFO), once per pass: the per-run read of `INDICATES:Indicator->Malware` (the family labels of the indicators' record entries resolved by step 9's rules, and the events of the report nodes). A label that names no node, or several, gives no link. A failed read is `stage=plan`: nothing of the kind is compiled. Check 18e (`links_match_their_records`, `scripts/verify_fresh_baseline.py`) runs the same per-run reads and the debug entry read only; it prints no line here, its counts and uuid examples are in the report. After a fresh baseline it reports 0 defects for each kind; a `stale` or `differs` link right after a refused or failed pass is the closed form the next good pass replaces, any other defect is a link the compiler did not write as its records state (look at the pair with the debug entry below). One exception: a finding the scanner wrote, or gave another CVE id, after the last build waits for the next one, so the kinds with a `Vulnerability` end then report `missing` or `stale` (the row's `note` says so): run `build_relationships`, then check again.
- **`[LINK-COMPILE] INDICATES Indicator->CVE: <n> indicator(s) cite <m> OTX report(s) that name a CVE and do not list them`** (INFO), once per pass: the per-run read of `INDICATES:Indicator->CVE`; `INDICATES:Indicator->Malware` and `USES_TECHNIQUE:Indicator->Technique` log the same line for the reports that name a Malware or a Technique. In the collected reports an IPv4 address goes off a report's list about 30 days after publication, so `<n>` grows with the age of the reports; the links of these indicators to the reports' CVEs, malware and techniques stay (`match_type` `otx_pulse`, `otx_attack_ids`), at the level the report and the records that cite it give. A sudden rise means that reports lost their `REPORTS_INDICATOR` links: look at the report phase ("Report records in the MISP → Neo4j sync" above). A failed read is `stage=plan`: nothing of the kind is compiled.
- **Settings.** `EDGEGUARD_LINK_REMOVAL_MAX_SHARE` (0.05; 0 = close, never delete; 1 = no cap; `EDGEGUARD_OTX_TECHNIQUE_REMOVAL_MAX_SHARE` is read while it is unset) and `EDGEGUARD_LINK_REMOVAL_MIN_LINKS` (50), [CONFIGURATION.md](CONFIGURATION.md#relationship-build).
- **What a pair gets (no write).** `link_compiler.debug_kind(client, kind, params, ids)` returns, per pair of the given start nodes, the assertions the generators read and the derived fields, without writing; its rows may name restricted records, so keep them out of tickets.
- **Where to look.**
  ```bash
  docker logs edgeguard_airflow 2>&1 | grep -F -e '[LINK-COMPILE' | tail -20
  ```

---

## Report text in MISP's logs

MISP logs every Event Report that `MISPWriter.push_reports` adds or edits with its full content: an add with the whole content, an edit with the old and the new content ([MISP_SOURCES.md § Report records](MISP_SOURCES.md#report-records-event-reports)). Amber and red records are included: distribution 0 keeps a report to the writer's organisation, not out of MISP's logs, and MISP's site administrators can read those entries. EdgeGuard's own logs carry no report text.

- **Treat the MISP log tables as holding report text.** Do not share MISP log exports outside the operating organisation.
- **Size.** Each fresh baseline adds about the size of its reports to the log tables.
- **Removal.** Removing the entries is a MISP administration task (log retention or clean-up on the MISP host); EdgeGuard does not do it.

---

## See also

- `docs/MISP_TUNING.md` — backend tuning for failure modes 1-2
- `docs/KNOWLEDGE_GRAPH.md` — schema reference
- `docs/VERSIONING.md` — CalVer release cadence
- `prometheus/alerts.yml` — alert rule source of truth
- `src/neo4j_client.py:_record_batch_counters` — ineffective-batch detector
- `src/neo4j_client.py:_execute_batch_with_retry` — batch retry helper
- `src/neo4j_client.py:_is_retryable_neo4j_error` — exception classifier
- `src/collectors/nvd_collector.py:NvdBatchFetchError` — NVD silent-window-drop guard
- `src/node_identity.py:_REJECTED_PLACEHOLDER_NAMES` — placeholder blocklist
- `src/run_misp_to_neo4j.py:_MispFallbackHardError` — sentinel exception raised by the paginated MISP fetch fallback on any of 4 hard-failure modes (errors-payload, unexpected-shape, non-200, cap-hit; see § 8 above) and by the primary event listing (a failed later index page, any other listing error)

---

_Last updated: 2026-12-29_

## History

- 2026-12-29 — Before a baseline: the memory of the `airflow` container is checked against [MEMORY_TUNING.md](MEMORY_TUNING.md); the text named 4 GB, less than the NVD baseline used then.
- 2026-12-27 — A partner's node whose last record is gone is not served until it has an open one again (`edgeguard_enriched = false`).
- 2026-12-27 — A failed batch's line gives the number of nodes first and the error last, with its code or place.
- 2026-12-27 — Log lines name a record by its MISP attribute, node or report id and a database error by its class and code: the failure lines of the CVE and single-item writes, `[META]`, the KEV removals, the `[REPORTS]` cap line, the `[ACTOR-NAMES]` lines of restricted pulses, and `[PARTIAL]`, which gives the exception class where the server's text may quote a value.
- 2026-12-27 — `[CURATED]` names a missing object only when an open claim names it; the restricted claims without a link are a number.
- 2026-12-26 — Failure mode 7d: INV-4 and INV-5 leave out the nodes and tactics whose records are closed in MISP.
- 2026-12-26 — "Node fields": the sync rebuilds the values of an open node from its open records when a record beside them is closed or deleted (`[OPEN-VALUES]`, `stage=values`); a deleted record's values no longer stay. `values_left_out` names the records a node leaves out; a run that cannot read it at its start ends (`stage=run_start`).
- 2026-12-25 — Full sync: it removes what MISP no longer holds, and how to run it while the DAG is paused.
- 2026-12-25 — Attribution from a source report: an actor left without a source no longer counts among the actors a pulse names, unless one of its names leads to another actor of the graph.
- 2026-12-24 — 7c: Airflow 3.4.1.
- 2026-12-24 — The sync's run summary has no relationship lines any more, and the 600 s statement limit of its relationship batches is gone: the link compiler writes the links (`[LINK-COMPILE]`).
- 2026-12-24 — Removing a curated package: delete its event and run a full sync; the statements to run by hand are gone.
- 2026-12-24 — The log lines of the actor and malware merges name open nodes only; a restricted one is written by its uuid.
- 2026-12-24 — Merge batch lines: a partner's link no longer restricts the names of a report's links, because the merge leaves the pair to the partner.
- 2026-12-24 — Campaigns: every enrichment run rebuilds level, members, counts, zones and dates from the current records; the notes on graphs built under earlier rules are gone.
- 2026-12-24 — Node fields: the `[NODE-VIEW]` lines, what a failed batch leaves and what to do.
- 2026-12-24 — `build_relationships` named as it runs: step 1c (the OTX node lists) and step 2d (the 22 kinds of the link compiler).
- 2026-12-24 — "Importing a curated package": importing a package again, and what `--check-graph` says about a merged name.
- 2026-12-24 — Link compiler: the removal share does not guard the kinds with a `Vulnerability` end; how to count the findings without a CVE node; what check 18e says about a finding that waits for the next build.
- 2026-12-24 — New section "What MISP no longer holds": the sync removes the entries of deleted and moved attributes and, on a full sync, of deleted events; its limit, signals, what it does not undo, and two alerts (`EdgeGuardSyncRetractionFailed`, `EdgeGuardSyncEventsIncomplete`). An edit of event-level tags no longer needs a full sync.
- 2026-12-23 — The build logs one `[LINK] 2d <kind> (link compiler, <n> of 22)` line per kind; the lines of the former link steps are gone.
- 2026-12-23 — `[ENRICHMENT SUMMARY]`: no `bridge_linked`; the link compiler writes `REFERS_TO`.
- 2026-12-23 — Link compiler: the links to the sectors (`TARGETS`, `AFFECTS`) are compiled kinds; build steps 7a–7d only log.
- 2026-12-23 — Link compiler: `EXPLOITS` from an Indicator (to a `Vulnerability` and to a `CVE`) is a compiled kind.
- 2026-12-23 — Curated packages: the link compiler writes every claim's link, and `[CURATED]` is one line per run, after the compile, over every claim (technique claims included; it was one line per write, without them). `[CURATED-ORDER]` counts the claims whose subject was not in the graph yet. `USES_MALWARE`, `USES_TOOL` and `EXPLOITS` from an actor or a malware are compiled kinds.
- 2026-12-23 — Link compiler: the per-run read line also for `INDICATES Indicator->Malware`.
- 2026-12-23 — Link compiler: `USES_TECHNIQUE` from an Indicator is a compiled kind, with a per-run read line of its own (indicators whose record cites an OTX report that no longer lists them).
- 2026-12-23 — OTX technique links: the links of an actor or a malware are the link compiler's, so the `[OTX-TECHNIQUE-LINKS]` lines, the held nodes and the build's own removal guard are gone (`[LINK-COMPILE]` per kind, `EDGEGUARD_LINK_REMOVAL_MAX_SHARE`); `[OTX-NODE-LISTS]` counts no held node; without the revoked-id map all three kinds that read ATT&CK's technique lists fail.
- 2026-12-23 — Link compiler: `IN_TACTIC`, `SUBTECHNIQUE_OF` and `IMPLEMENTS_TECHNIQUE` from a Tool are compiled kinds. A missing or unreadable revoked-id map fails the Tool kind, and with it the sync run and the build, instead of dropping links (`[ATTACK-REVOKED-MAP]`; no run failed).
- 2026-12-22 — Link levels: a deleted record's restricted entry that nothing else names stays closed ("Feed-link levels"; the settler opened it), and the links a corrupt entry had turned red follow its replacement at the same run's settle (*What clears it*; they waited for the next build).
- 2026-12-22 — Link compiler: the per-run read line of `INDICATES Indicator->CVE` (indicators whose record cites an OTX report that no longer lists them keep their CVE links); the kind's settle can fail on that read, which closes its visit set.
- 2026-12-21 — `EDGEGUARD_BASELINE_SYNC_TIMEOUT_HOURS` sets the limit of the baseline's `full_neo4j_sync`. Without the canonical threat-actor reference no baseline and no sync starts (`stage=actor_reference`; a sync went on and failed at its settle, after closing the attributions). `run_enrichment_jobs` ends FAILED without a retry when the link compile after a merge failed (it succeeded, so nothing alerted), and what to clear then.
- 2026-12-21 — Link compiler: an entry with a value of another type than the writers give its key, a key its format does not name or a required key absent is not of the entry form (skipped, red); it was read, and failed the sync write, the merge batch or the compiler read that met it, so *An entry of the form with a value of another type* is gone. A skipped entry of either list keeps red every key the edge's other records and facts state, a ThreatFox id, a curated claim's and a pair's pulse the writer cut from the record's ids too (only a skipped record did, and only for keys without a ref). `[LINK-ENTRIES-MALFORMED]` names the kind that read (`INDICATES:Indicator->CVE`), as the metric's label `kind` does; it named the relationship type, which two kinds share. The pulses of an indicator's OTX edge that holds a corrupt entry attribute nothing alone and keep an attribution another pulse states red (they counted as naming several actors, which dropped a red statement and could open that attribution); `[LINK-COMPILE] ATTRIBUTED_TO` counts them (`<d> may`), and check 13b judges by the readable marks only. The compile after the merges visits, for all three kinds, the own links citing a ref a corrupt entry reads red (a merge that joined such an entry to more refs left the links citing them open until the next build).
- 2026-12-20 — Link compiler (S2c follow-up): `stage=levels` says what two faults in one settle do (the changed report nodes unreadable and a compiled kind failing: the links of unchanged reports stay closed until a settle visits them or the next build); the `ATTRIBUTED_TO` paragraph says that a settle without the changed report nodes settles the whole kind whenever an OTX report is above white. A skipped record entry on the malware's or the actor's own OTX edge reads a pair without a pulse id red; an entry is corrupt exactly when it is not of the entry form, in every read (a nested object, a repeated key and a number, key or text past the parser's limits too), and `[LINK-ENTRIES-MALFORMED]` logs only a count above 0; a kept graph is not supported, so the sections *Empty rule lists on a graph kept across 2026-11-28* and *Kept graph: CVE.affected_products holds CPE strings only* are gone, with the kept-graph wording of *Requesting a full MISP → Neo4j sync* (acceptance checks 17t and 17y(f) point at the wipe and fresh baseline); a levels map that cannot be read closes the own links citing a report whose level changed only when the changed refs were read. An entry with a key of more than 25,000 characters or escapes, or a text of more than 10,000,000, is not of the entry form either (APOC's parser counts the UTF-16 units of a key and of a text, so a key of 25,001 emoji failed every read that met it; it is accepted that an ASCII text of more than 10 million and at most 20 million characters makes its entry corrupt (red) although the parser reads it, as the key bound does for an ASCII key above 25,000 characters that the parser still reads); length alone never makes an entry corrupt, and *A list above its bound* says that an entry above 16 KiB is an 18f `oversized` defect only. The sync's and the merges' fold of an edge's values from its entries skips an entry not of the entry form as well: the edge keeps its stored events, refs and zones besides those of its other entries, its `tlp` is red (a curated claim edge's too), and the write goes ahead (an entry that did not parse failed the whole sync batch, and a repeated `"l":"white"` loosened the edge to white). `[LINK-ENTRIES-MALFORMED]` of a kind's batches is one line per pass with their sum, counted by the plan batches of a compile (it was a line after every plan and compile batch, so a compile counted each entry twice), and only the levels-map line names the refs read red (a kind's line printed `0 ref(s)`). An edge holding a skipped entry also keeps the refs, event and zones of the record a write carries, so a record whose own entry is not of the form (one holding a text of more than 10,000,000 characters or escapes) still has its refs in `source_refs`, read red. What clears a corrupt entry: the next write of its record replaces it only when it still starts with the record's key, and a full sync writes every record again (an incremental sync writes a record only when its MISP `timestamp` moved); one that lost that start and one of an attribute deleted in MISP stay until the wipe and fresh baseline (it said the next write of the node replaced its entries); a record whose own entry holds a text past 10,000,000 is written so again by every write, a fresh baseline's too. `[LINK-ENTRIES-MALFORMED]` says that only the refs of a report feed that has report nodes are forced red (it said every ref on the edge). A stored entry that does not parse is no longer a cause of `SOURCED_FROM relationship error (terminal)` (the write skips it). `[LINK-ENTRIES-MALFORMED]` says which refs read red (those the edge holds, which earlier writes stored and each write carries; a ref only the corrupt entry names, as a hand-added one may, is not forced), that a corrupt entry on a report feed without report nodes forces none of the feed's refs red (`[LINK-TLP-NO-REPORT-NODES]` says so too), and that a skipped record entry on an edge of a feed that is not a report feed (ThreatFox, MalwareBazaar, Feodo Tracker) asserts one red family-label assertion keyed by the feed for each family the edge's other records name. The same holds on any feed for every key without a ref the edge's records of the entry form state: on an OTX edge the family labels and pulse families of its records that carry no ref, and each pair without a pulse id (one more red pair-table row), so a red record that became corrupt no longer lets such a key fall to amber; the paragraph names what stays uncovered (a ThreatFox id the skipped entry shares with another record, the keys of a skipped `link_facts` entry, and a key no record of the entry form on the skipped entry's edge states, which reads at the level of its other statements, such as another indicator's OTX record or a tag fact on the same edge: amber where the lost record was red; it said such a key got no link), and says that the shared ThreatFox id gets no red assertion, so its key reads at the level of its other statements (the other record and any fact that states it), and that the keys a skipped `link_facts` entry leaves to its sibling facts (the feed's key, a curated claim's key, a ref that is not a report ref) can fall from red to amber. The new *An entry of the form with a value of another type* (under "Link inputs on `SOURCED_FROM`") says that an entry of the form whose value has another type than its key's (a list `e`, `l`, `a` or `mf`, a number among the texts of `r`, `z`, `sz` or `sr`; 18f `wrong_type`) is read, not skipped, and that a statement that reads a list value of it as text, or sorts a number, `true`, `false` or `null` of it with texts, fails (the sync write and the merge batch that fold its edge's records, the statement that writes curated claims to a curated claim edge whose fact has a list `l`, which does not fail the sync run, and the link compiler's reads named there, among them the generators and the derive given a ref that is a number, `true` or `false`, or a fact's `f` that is not text, `m` that is neither text nor null or `c` that is neither a number nor null, and the settle's lookups for a Malware or a ThreatActor the run created, which read a fact's `k` as text); only a wipe and a fresh baseline clear it when no write of its record replaces it (*A list above its bound* said every read takes an entry above 16 KiB at its record's level); section 5 and `stage=plan` name it as a cause.
- 2026-12-19 — Link compiler (S2c): `ATTRIBUTED_TO` settles the whole kind when the sync run touched an OTX input (a deleted edge and every OTX ref without a report node count, so a graph with such a ref settles it on every run; the merges keep the narrow visit), a failing kind there closes every own link of the kind, and a refused removal there fails the sync (what to do, share 1 for one run, which the build and enrichment of that DAG run also use; `upstream_failed`); the settle visits a node whose `SOURCED_FROM` edge a write deleted (`sourced_removed_at`); a malformed entry's ref is a red restricted assertion, not the closed form; the run start is read before any event, once more on a failure, and a second failure ends the run (`stage=run_start`); the settled line ends with the touched read's and the settle's seconds; a malformed entry reads its edge's refs red and its OTX pulses as naming several actors; a pulse naming several actors gives no attribution from a tag fact either; without the canonical reference the first settle touching attribution inputs closes nearly every public attribution; a kept graph is not supported (wipe and fresh baseline). The settled line counts the kinds and the visited nodes; a kind whose visit read fails closes the superset its lookups read without the per-run values; the merges delete a canonical's own link that yields whatever the share setting says, counted (`link_canonical_deleted`) and logged at WARNING; the attribution paragraph names the compiler, its failure without the reference (every sync run and build fail) and the records' marks (the node list is no longer read; the sync's removed `[ATTRIBUTION] report … names several actors` line is gone); no driver notification from the compiler's reads. The settle in the sync and build step 2d now compile `ATTRIBUTED_TO:Malware->ThreatActor` and both `INDICATES` kinds (their only writer; links appear at the settle). New: the settle's lines (`[LINK-COMPILE-RETRY] touched nodes`, `[LINK-TLP-FAILED] stage=touched` and `stage=compile`), `[LINK-ENTRIES-MALFORMED]`, the compile after the merges (`link_compile_failed`), 18e expected at 0 after a fresh baseline; the build reads `Source.report_phase_failed_at`; a partner's link wins (`[LINK-COMPILE-YIELD]`). At the settle the levels map, the report nodes whose level changed (read once more on a failure) and the report feeds' refs are read apart: a levels map that cannot be read closes the own links citing a report whose level changed, a failed read of the others keeps the map for the compiled kinds (`[LINK-TLP] the unsettled report nodes could not be read`), and without the changed report nodes every report above white stands in for them.
- 2026-12-19 — Link compiler (S2b): `ATTRIBUTED_TO:Malware->ThreatActor`, `INDICATES:Indicator->Malware` and `INDICATES:Indicator->CVE` registered, not yet called by a pass; the per-run read lines of `ATTRIBUTED_TO` (a reference that cannot be read fails its plan) and `INDICATES Indicator->Malware`; check 18e reads the same.
- 2026-12-19 — Link compiler (S2a): new section "Link compiler" (`[LINK-COMPILE]`, `-REFUSED`, `-INPUT`, `-YIELD`, `-HOLD`, `-RETRY`, `-FAILED`, the metrics, the two removal settings; no kind compiled yet). The report phase stores its result per report feed (`Source.report_phase_failed_at`, `[REPORT-SYNC] phase result`, `stage=result`); the levels map also reads the refs of the record entries and R facts; `EdgeGuardLinkInputsOversize` reads `edgeguard_link_inputs_oversize_total`. A plan batch that fails twice is `stage=plan`; an invalid `EDGEGUARD_LINK_REMOVAL_MIN_LINKS` logs a WARNING.
- 2026-12-19 — Link facts (S1b): the curated claim edge; every run reads the package events again (`[CURATED-REREAD]`); `[CURATED-FACTS]` and `[LINK-FACTS]`; `[CURATED]` names a missing actor or malware by its label only. Link inputs (S1b): new section "Link inputs on `SOURCED_FROM`" (`[LINK-INPUTS]`, `[RECORD-KEY]`, `[LINK-INPUTS-LARGE]`, `[LINK-INPUTS-OVERSIZE]` and `edgeguard_link_inputs_oversize_total`; `records_without_uuid`, `record_dates_unparsed`, `link_inputs_large`); a curated claim edge has no node record and no text; an attribute without a canonical uuid is listed as `<event id>/<attribute id>`; removing the curated layer deletes the curated claim edges too (step 3). The failure lines of a node write (`merge_node_with_source FAILED`, `SOURCED_FROM relationship error (terminal)`, the sync's `[MERGE-RETURNED-FALSE]` for Malware, ThreatActor and Tool, `[ITEM-UNROUTABLE]`) give uuids, record keys and the error's class, never a name, value or server message; `[LINK-INPUTS]` counts the records of copies of another source not stored; `[LINK-FACTS]` counts the curated-source attributes without claims (no node); `[LINK-INPUTS-LARGE]` / `[LINK-INPUTS-OVERSIZE]` name the source's uuid and count each edge once per run; a curated re-read listing that is truncated or fails no longer fails the run (`curated_reread_incomplete`).
- 2026-12-03 — Bind mounts: `edgeguard clear neo4j` removes the sync state file (so the next scheduled sync runs in full) and is a host-side delete like `checkpoint clear`.
- 2026-11-30 — OTX node lists: new section "OTX node lists (build step 1c)" (`[OTX-NODE-LISTS]` per label, held nodes counted and written too, no list written while the OTX feed has no report node (a WARNING), a count that cannot be read fails the build, the summary's `node_lists=ok|failed`, check 19c, a list set to none stays on a cloud copy); step 2d also reads a pulse's actors from their OTX edges.
- 2026-11-30 — OTX technique links: new section "OTX technique links (the report pairs)" (`[OTX-TECHNIQUE-LINKS]`, held nodes, the share guard `EDGEGUARD_OTX_TECHNIQUE_REMOVAL_MAX_SHARE` and how to allow one larger removal, the metric `edgeguard_otx_technique_link_removal_refused_total`, `[LINK-TLP] levels not readable`, the package labels of the strip). Failure mode 7d: INV-4 also fails on a technique pair an OTX report states without its link (a pair a partner's link joins excepted). The levels map also counts a missing ref an OTX technique link cites.
- 2026-11-30 — Removing the curated layer: step 2 removes a restricted event list it leaves empty (it stored `[]`, which 18a fails), and a link whose only open assertion was a package claim and that keeps another source's restricted record takes the least level of those records (it kept a null `tlp`, so the API listed it as open until the full sync).
- 2026-11-29 — Feed-link levels: new section "Feed-link levels (the settler)" (`[LINK-TLP]`, with the report-feed rows without a ref, `[LINK-TLP-FAILED]`, `[LINK-TLP-NO-REPORT-NODES]`). Importing a curated package: a claim at amber, amber+strict or red goes to `restricted_refs`, and the STIX relationship is marked by the link's least level (it was at least the package's level); removing the layer also drops the curated entries of `restricted_refs` and `claim_tlps`, keeps `tlp`, and a full sync computes it again.
- 2026-11-29 — Checking the links: 17p and `verify_report_links.py` count per type the malware family and actor links whose names they compared (`cited_names_compared`).
- 2026-11-28 — Descriptions and raw MISP data: `Vulnerability` is not among the labels with a ranked description or MISP provenance; the check `descriptions_name_their_source` judges CVE, Malware, ThreatActor, Technique, Tactic and Tool, and `vulnerability_schema` judges the label.
- 2026-11-28 — MISP → Neo4j sync schedule: daily at 03:00 UTC, one hour after the daily collection (was every 72 hours); the guard skips a run only when the last sync started at or after the latest 02:00 UTC (was within 24 hours of the last sync start); a `last_sync` later than now is treated as an unreadable state file; latency, deploy and alert text for the daily schedule; `EdgeGuardNeo4jSyncStale` 57 hours (was 122), `misp_to_neo4j` 33 hours (was 98) and the new `EdgeGuardNeo4jSyncRunFailed` for a failed task of a run. Baseline-day protocol: no baseline while a sync run is running, and the sync DAG is unpaused after the checks on the baseline's graph. Requesting a full sync: a request that cannot succeed fails its runs back to back.
- 2026-11-28 — Unresolved members: a member whose pair a partner's edge joins stays unresolved, and 17p and `verify_report_links.py` count its target as `partner_edge`, not as missing.
- 2026-11-28 — Checking the links: 17p and `verify_report_links.py` count unresolved members per stated member, as the sync counts the node's `unresolved_<kind>`.
- 2026-11-28 — Shared malware: the campaign job counts the actors over open links only (no `tlp` or white, clear, green, or asserted by ATT&CK or a feed beside a curated claim; the `[CAMPAIGN] shared malware:` line says so), and every spelling of a shared malware is shared; a campaign whose `tlp` falls from a restricted level takes the dates of the indicators it counts now; what the acceptance checks show on a graph built while every link counted, until the next enrichment run rebuilds the campaigns.
- 2026-11-28 — Report records, reading them: the access log keeps paths without query strings; an unusable `EDGEGUARD_MISP_PUBLIC_URL` gives no report links and one WARNING.
- 2026-11-28 — Report records: how to read them through REST, GraphQL, STIX and the full-text search, and how to count the reports with no link; a report's MISP page as a ready-made link.
- 2026-11-28 — Ready-made MISP links: built from `EDGEGUARD_MISP_PUBLIC_URL` when it is set, else from `MISP_URL`.
- 2026-11-28 — Importing a curated package: the sync writes a package's claims after every other event of its run, so a Neo4j rebuild from MISP attaches them; the `[EVENT-ORDER]` line, and `[CURATED-ORDER]` with its run-summary line for a package event without its source tag.
- 2026-11-28 — Merge batch lines: the actor alias and Malware twin merge batch lines with their report link counts (links, distinct reports, distinct restricted reports); the batch transaction holds five statements; a `cited_names` difference can be a partner's link the merge collapsed with EdgeGuard's.
- 2026-11-28 — Report links through the merges: the actor alias merge and the Malware twin merge set the `cited_names` of the report links they move; what a `cited_names` difference in 17p or `verify_report_links.py` means.
- 2026-11-28 — Report rows, review: of a record two listed rows hold, the row not bound counts `duplicate` (it counted `unchanged`, so the written and unchanged rows exceeded the nodes and a fresh baseline failed INV-7); an item of MISP's answer that is no report row is no row (`unreadable items`, `[REPORT-SYNC-ITEM]`, still `invalid/item` in the counter; it counted listed and invalid, so a fresh baseline failed INV-7 as if EdgeGuard had written a bad record); INV-7 gives both a WARNING; the reconcile guard line is `[REPORT-SYNC-RECONCILE]`.
- 2026-11-28 — Revoked map and CWE list: `revoked_ids` follow the map at the next `build_relationships`; the sync names a CISA ICS record's CWE ids from the pinned list.
- 2026-11-28 — New section *List-source values not lifted (`[FEED-FACT]`)*: the run-summary line, the per-event warning, the counter, the reasons and the grep hint; an event counts its values once its writes have returned; a full sync also lifts the list-source facts into a graph synced before them, and removes nothing an earlier release wrote but on a CVE's edge, whose `raw_data` it replaces. Requesting a full sync: a graph synced before 2026-11-28 also misses the CVE source facts, the ATT&CK properties and the description flags. New section *Empty rule lists on a graph kept across 2026-11-28*: why 17y(f) fails after a full sync, the one-off statement, and when (e) clears.
- 2026-11-28 — Report records in the MISP → Neo4j sync, review: every report step that fails the run, with its token; how to raise the deletion cap for one run (and why the nodes of events gone from MISP need a full sync); rows that no longer bind keep their node and are restricted when MISP gives a stricter TLP; an unreadable listing item deletes nothing as absent; report tags not read through the index; the organisation rule of incremental runs; `EdgeGuardSyncReportRecordsRejected` reads 4 days; the `pymisp` logger stays at WARNING under a DEBUG root level. Requesting a full sync: after a change of the report node rules, and the first sync after deploying report nodes onto a kept graph (automatic: the state file's `report_nodes` marker).
- 2026-11-28 — § 7d: invariant INV-7 (report records reached the graph as report nodes) with its recovery; INV-6 counts the edges of a source's items, the report nodes' own edges apart (`(+R report)` in its INFO line).
- 2026-11-28 — New section "Report records in the MISP → Neo4j sync": the sync writes report nodes from the records it binds, its summary line, gauges, counter and log tokens, which report steps fail the run (and keep `last_sync`), deletions and the cap `EDGEGUARD_REPORT_SYNC_MAX_DELETIONS`. The alerts `EdgeGuardReportPendingWaiting`, `EdgeGuardReportPendingGivenUp`, `EdgeGuardSyncReportRecordsRejected` and `EdgeGuardSyncReportErrors` (warning) in the severity table and the report_pending sections.
- 2026-11-28 — Report links, re-link hold: a node whose row does not bind (a listed row, or one the re-link pass reads again, a soft-deleted one included) is held out of the re-link pass (`relink_held_at`) until its event is listed again or a full sync writes it, so the row is not read and counted again on every run (a hold that cannot be written fails the run, `stage=relink_hold`); a due record of a listed event whose listing holds an item that is no report row or a row without a canonical uuid is read again (the reconcile keeps its node), and the items of an event the run listed count once.
- 2026-11-28 — Report links, unreadable items: an item of an event's reports index that the re-link pass reads and that is no report row counts among the run's unreadable items (`report_items_unreadable`, `invalid/item`, `[REPORT-SYNC-ITEM]`), as for a listed event; a view answer that is no report row is a failed read of its record.
- 2026-11-28 — Report links, review: re-link read failures log WARNING `[REPORT-RELINK]` (not `[REPORT-SYNC-FAILED]`) and stop after 3 requests in a row that fail for MISP as a whole; a run that lists no event does not reach the link pass; a rule version change makes every `ThreatReport` due (request a full sync); the join outside a rebuild waits while a capped report has unresolved listed members; a capped record counts its members beyond the list toward the batch bound (transaction memory); the node write re-stamps a restricted report's links; why links stay pending after a successful run; run 17p after the enrichment merges; the `neo4j` driver logger at DEBUG prints report text.
- 2026-11-28 — Report links, operations: the link knobs (`EDGEGUARD_REPORT_LINK_BATCH_ROWS`, `EDGEGUARD_REPORT_RELINK_MAX`, `EDGEGUARD_REPORT_RELINK_VIEW_MAX`) and how to work off a re-link backlog, what unresolved members mean and when they are tried again, checking the links (acceptance checks 17i-17p, `scripts/verify_report_links.py`), the upgrade of a kept graph and the `clear --label` residual.
- 2026-11-28 — Report links in the MISP → Neo4j sync: the link pass after the node writes (what each run rebuilds, the retry wait of unresolved members), the re-link pass for records no listed event holds (`EDGEGUARD_REPORT_RELINK_MAX`, `EDGEGUARD_REPORT_RELINK_VIEW_MAX`, `[REPORT-RELINK]`), the capped join, restricted links; the summary lines and log tokens (`[REPORT-LINK]`, `[REPORT-LINK-FAILED]`); the link failures that fail the run. Requesting a full sync: the `report_nodes` marker is 2, so the first sync after deploying the links onto a kept graph is full and links every record in that run.
- 2026-11-28 — Advisory links, 17p hint: an advisory's differing links have their own causes (no enrichment merge folds a CVE or Sector node); 17p's hint gives the merge causes only when a `ThreatReport` link differs.
- 2026-11-28 — Advisory links, review: a text-cap or ICS sector-table change makes every advisory's links due; the remediation category line counts a restricted advisory too (its links withhold the categories); a CVE entry outside the record's `cve_ids` is counted (`ics_entries_outside_cve_ids`, `[ICS-ENTRY-OUTSIDE-CVES]`); a restricted advisory's unknown sector values are neither logged nor counted; what the `neo4j` DEBUG logger prints; a link batch holds one label, and the measured transaction memory of a full sync's re-stamp (768 MiB for the largest capped pulse, 512 MiB for the advisories); 17p compares advisories' links too and follows up 17r's revised-advisory warning; the kept-graph upgrade runs the `affected_products` clean-up, which now covers the CVEs EdgeGuard enriched as well as those it created.
- 2026-11-28 — Advisory links, operations: the sync links each `VulnerabilityAdvisory` (`ADVISES_ON_CVE`, `STATES_DEPLOYMENT_SECTOR`); the remediation category counts and `[ICS-REMEDIATION-CATEGORY]` lines; checking the links (17k for advisories, 17l, 17q-17t); new section "Kept graph: CVE.affected_products holds CPE strings only" with the one-off clean-up that 17t points at.
- 2026-11-28 — Advisory links: requesting a full sync: the `report_nodes` marker is 3, so the first sync after deploying the `VulnerabilityAdvisory` links onto a kept graph is full and links every advisory in that run.
- 2026-11-08 — Descriptions and their MISP text: an entity description also loses markdown bold and the inline HTML emphasis tags outside backtick code spans.
- 2026-11-08 — Large MISP events: an event fetched whole is read without its galaxy clusters (`/events/view/<id>/excludeGalaxy:1`); what `[MISP-VIEW-FALLBACK]` means.
- 2026-11-08 — Acceptance: CISA ICS is on by default, so the script runs with `--require-cisa-ics` after every 730-day baseline that kept it on. Before a 730d baseline run: item 9 runs the read-only check of the report writer key (`MISPWriter.report_preflight`) and says what to fix. After the run: check the report records, using the `[REPORTS] OTX` and `[REPORTS] CISA ICS` lines and `edgeguard_report_pending_records`, because a record that fails never fails the task and no alert reads the gauges.
- 2026-11-07 — New section "Rebuilding the CWE name list": the pinned MITRE CWE list the NVD and KEV collectors name CWE ids from, rebuilt only before a fresh baseline. CISA KEV revisions: a change to an entry's notes, CWE ids or forensic-triage flag is an edit too.
- 2026-11-07 — MISP push stopped: the writer of the scheduled `collect_cisa_ics` also stops a failing streak 10 minutes before its task's end.
- 2026-11-07 — New section "CISA ICS report records waiting on report_pending": the list, its signals and log lines, a list that cannot be saved, and how to recover.
- 2026-11-07 — CVE descriptions: a revised CISA ICS advisory revises its report record in MISP; the CVE's attribute keeps the first advisory's text.
- 2026-11-07 — New section "OTX report records waiting on report_pending": the OTX collector writes a record per pulse and keeps the records whose push failed on `report_pending`, on every run; a pulse whose fetch by id fails goes behind the others and is given up once it has failed for `EDGEGUARD_REPORT_PENDING_MAX_DAYS`; signals, where to look, a list that cannot be saved (the cursor holds, and a pulse of the retry list keeps its entry) and how to recover.
- 2026-11-07 — MISP push stopped: the writer of the scheduled `collect_otx` also stops a failing streak 10 minutes before its task's end.
- 2026-11-07 — Descriptions: a node's description and the description in `r.raw_data` hold MISP's text without markup, capped at 1,000 (`CVE`, `Vulnerability`) or 500 (`Malware`, `ThreatActor`, `Tool`, `Technique`, `Tactic`) characters; MISP keeps the text the collector sent.
- 2026-11-07 — New section "Report text in MISP's logs": MISP logs the full content of every Event Report add and edit, amber and red records included; MISP's site administrators can read it.
- 2026-11-06 — 7c: `requirements.txt` pins `apache-airflow~=3.3.2` (`~=3.3` admitted 3.4).
- 2026-11-06 — Canonical threat-actor reference: version `2026.11.06` lists `Videostrong Technology Co., Ltd.` as no actor beside `Videostrong Technology Co.` (39 names in 19 decisions). The actor-name hygiene no longer splits inside parentheses or before a legal form, so that OTX adversary field is one name, which the 2026-11-05 decision did not cover; built from the same galaxies and graph export, the reference is otherwise unchanged.
- 2026-11-06 — INV-1 counts the qualifying actors with the shared malware of `EDGEGUARD_CAMPAIGN_SHARED_MALWARE_ACTORS`; the campaign job's `[CAMPAIGN] shared malware:` line (also with the rule off), the campaigns without an indicator that counts, and how to bring a graph built without the rule to a build with it; removing a curated layer: a campaign is deleted when its actor has no campaign evidence left.
- 2026-11-05 — Canonical threat-actor reference: version `2026.11.05` and its counts, built from the MISP galaxies of 2026-11-05 (MISP 2.5.50; 12 new threat-actor records, among them BlackLock and TA419) and the graph of the 730-day baseline of 2026-11-03. Thirteen decisions on the names that baseline left unresolved: eleven merges (`Static Tundra` into Dragonfly and `INC` into INC Ransom from ATT&CK, `Tomiris` into Storm-0473, `KongTuke` into TAG-124, `LapDogs` into UAT-7810, `APT-C-01` into GreenSpot, `DONOT` into VICEROY TIGER, `ARMORY CASTLE` into UTA0178 and `CL-STA-0954` into UNC5820 from galaxy synonyms, two from the upstream threat-actor galaxy v359; `Calypso APT` and `UNG002` as spelling variants) and two never_merges (`Fire Ant`, which the galaxies give to two actors, and a string joining the names of Scattered Lapsus Hunters and ShinyHunters). The decision that made `Global Group` an actor of its own was removed: the galaxies give it to BlackLock. The overrides file gains `not_actor` decisions, copied into the reference's `not_actors`: 38 OTX adversary names of that baseline that a review found to be no actors (a technique, malware, kits and tools, hosting networks, a forum, companies, campaign names), which the OTX collector drops from adversary fields with an `[ACTOR-NAMES]` line of its own, the MISP→Neo4j sync skips as threat-actor attributes (also those MISP holds from before), and step 2d and the acceptance check count as no actors; state intelligence and security agencies on their own are dropped by the hygiene and listed on the country line.
- 2026-11-03 — New section "MISP push stopped (MISP kept failing)" and the alert `EdgeGuardMispPushStopped` (critical): a MISP push stops once MISP has kept failing for `EDGEGUARD_MISP_PUSH_MAX_FAILING_SEC` (900 s; the baseline's writer `EDGEGUARD_MISP_PUSH_MAX_FAILING_SEC_BASELINE`, 3600 s, at most until 10 minutes before its task's end), counts the items not sent as failed and lets the run go on; what each collector does with them, where to look, what to do. Nothing stopped a push before: every failed batch cost five attempts (10, 20, 40 and 80 s of back-off) and a 300 s cooldown followed every three, so a push against a failing MISP ran until Airflow's `execution_timeout` killed the task, which saved nothing. Failure mode 1: a batch gives up after four attempts (the first and three retries; it made five). Failure mode 2: a cooldown ends early when MISP answers a light request. OTX retry backlog: the pulses a stopped push did not send record no try. The observability group holds 10 rules.
- 2026-11-02 — New section "OTX retry backlog and given-up pulses" and the alerts `EdgeGuardOtxRetryPulsesWaiting` and `EdgeGuardOtxRetryPulsesGivenUp` (warning): a scheduled OTX run whose push left items unstored in batches MISP answered moves its cursor on and retries their pulses by id, each in batches of its own, after the window's push and within `EDGEGUARD_OTX_RETRY_MAX_SECONDS`; only a push of a pulse's items is a try for the give-up rule, so a pulse whose fetch by id keeps failing stays and keeps the waiting alert firing; what the alerts mean, the two alerts the same cause fires (`EdgeGuardDAGRunFailures`, `EdgeGuardSourceUnhealthy`), where to look (`[OTX-RETRY]` and `[OTX-RETRY-GAVE-UP]` lines, the MISP push errors of the run, the list in the incremental state) and how to recover (fix the cause; an additive baseline with `baseline_days` reaching the `modified` of the pulses given up collects them). The `[CONVERT]` paragraph of the post-run summary: OTX retries the pulses of a systemic drop instead of holding its cursor below them. A pulse whose batch MISP does not answer on any run fails every run that pushes it but no longer keeps the other pulses of the list from being pushed (the pulse a push that raised began with goes behind the others), and the list stays within `EDGEGUARD_OTX_RETRY_MAX_PULSES` when that push raises.
- 2026-11-02 — Checked against the code: the `airflow` container runs the scheduler, triggerer, DAG processor and API server of `airflow standalone` as subprocesses under the LocalExecutor (it named a webserver and a worker); the log probe of failure mode 1 greps the line that gives how many attributes of a failed batch counted as failed, and only the attributes MISP does not hold are lost (it grepped a phrase no code logs and called every such batch lost); the dropped `NVD_META` payload names include the names the writer keeps for itself and are logged quoted; the WARNING table of 7d gives every reason a collector delivered nothing (it named skipped and failed only); the post-run summary describes the sync's `Relationship rows written` and `Relationships created` lines and the `[ENRICHMENT SUMMARY]` line; two sector checks are also not judged when no EdgeGuard link reaches a `Sector`, and the not-judged cells and `description_source` no longer refer to graphs of earlier versions; the full-sync duration is the sync's `Duration:` line (it named a measurement still to be made); `EdgeGuardAirflowHealthUnreachable` names the metrics server (it named the Compose metrics service).
- 2026-11-02 — Failure mode 7d: the baseline postcheck fails the run on three more invariants, read with the acceptance script's statements: INV-4 (the `IN_TACTIC` and `mitre_explicit` technique links of the claims on the nodes, and on an unlimited run the claims themselves), INV-5 (CVE score coverage after an NVD delivery) and INV-6 (each collector's delivery reaches its `Source` node, and the sources named in `EDGEGUARD_BASELINE_REQUIRED_SOURCES` hold data); a WARNING table lists the collectors that delivered nothing. INV-3 holds whenever the sync connects, so a run that lost a relationship family or a whole source had passed the postcheck. On the 730-day graph of 2026-11-01 with that run's collector counts the postcheck passes in about 3 s: 1,024 tactic phases, 4,854 / 10,895 / 869 technique claims, 0 links missing; 142,236 of 146,858 CVEs scored (0.969); lowest delivery share ThreatFox 9,774 of 10,000 (0.977). It fails the same graph read without `IN_TACTIC`, the technique links and the CVSS sub-nodes, and with the OTX `SOURCED_FROM` edges read as 0 or as 0.85 of their number. Recovery per invariant, acceptance of a graph, abandonment of a run. AbuseIPDB daily blacklist quota (429): a failed `collect_abuseipdb` is listed in the postcheck's WARNING table, and fails the run with the lock held when `EDGEGUARD_BASELINE_REQUIRED_SOURCES` names `abuseipdb` and the graph holds no AbuseIPDB data; the remediation for that case is § 7d's.
- 2026-11-02 — Post-run summary grep: the `[BUILD_RELATIONSHIPS SUMMARY]` line reports `relationships_created` and `outer_rows` (it reported the outer rows as `total_edges`), `per_query` gives both per step and marks `[PARTIAL]` steps; the technique steps' `[SKIP]` counts are taken after the revoked-id translation (they counted a revoked id whose successor exists, 44,268 instead of 21,207 for step 8 on the 730-day baseline); a failed `[SKIP]` count is a WARNING; child lines keep their level in the task log; step 2 runs no query; step 2d no longer reads the dropped relationship property `report_ids` (the 730-day baseline of 2026-11-01 logged 8 `UnknownPropertyKeyWarning` notices for it). On the 730-day baseline of 2026-11-01, step 8 processed 130,419 indicator rows and created 1,565,094 links.
- 2026-11-02 — Baseline launch path: `run_pipeline.py` runs the collectors into MISP only and refuses `--baseline`; the in-process baseline, which took the baseline lock and built a reduced graph, is retired. Aging, CVE dates and `r.raw_data` no longer name the command-line STIX import or VirusTotal re-enrichment (both removed). Scheduler or triggerer stopped: check `[13]` of the preflight script fails (it named the DAG launch path, now the only one).
- 2026-11-02 — Baseline launch path: the `edgeguard baseline` / `fresh-baseline` wrappers refuse to trigger while the scheduler or metadata database is not healthy, while an `edgeguard_baseline` run is queued or running (a second fresh run would wipe the first one's graph), or when Airflow cannot be read (`--skip-airflow-check`), and trigger through the Airflow REST API without a running Compose `airflow` service (they needed Compose); a timed-out trigger is not repeated. On the Compose host they read in the `airflow` container what the REST API does not give, so they need no API credentials there. Scheduler recovery step 3 names the refusal.
- 2026-11-02 — Failure mode 2: `[STORED-AFTER-5XX]` warnings (a batch MISP stored although it answered HTTP 5xx) are no loss; raise MISP's `memory_limit`.
- 2026-11-01 — Failure mode 5: the sync's CVE batches (`merge_cves_batch`) and their lines: `_write_cve_batch` at ERROR and `[CVE-BATCH-FALLBACK]` at WARNING (it was an ERROR when the batch writer itself raised), the run summary's count of batches written one CVE at a time, the counter `edgeguard_neo4j_cve_batch_fallback_total{reason}`, a log probe for `[CVE-BATCH-FALLBACK]` and what to do when batches keep falling back (a batch at its transaction timeout counts as `non_retryable` and is handled as in § Neo4j statement timeouts). Neo4j statement timeouts: a CVE batch is one transaction and its `[NEO4J-TIMEOUT]` line names it (a batch at its timeout had logged only the `_write_cve_batch` error).
- 2026-11-01 — Requesting a full sync, Duration: a full sync of a 730-day MISP has to fit the 6 h of `full_neo4j_sync`, and its duration with batched CVE writes is to be measured on the next 730-day run. The section had given it as about 6 hours, the estimate for one `merge_cve` call per CVE: about 8 NVD CVEs per second in the 7-day baseline of 2026-11-01 on the test instance put a 730-day MISP at about 5.7 h, about 5.2 h of it CVEs.
- 2026-11-01 — New section "Airflow scheduler or triggerer stopped": `airflow standalone` keeps the API server up when the scheduler dies, so the run stays `running`; detection through `EdgeGuardAirflowSchedulerDown`, `EdgeGuardAirflowComponentUnhealthy` and `EdgeGuardAirflowHealthUnreachable`, the `airflow` service healthcheck, `edgeguard dag status` / `doctor` / `preflight` and check `[13]` of `scripts/preflight_baseline.sh`; recovery: restore the metadata database first when it is unhealthy, let a running task end when the time allows (a restart runs it again from its start), restart Airflow and do not pause the DAG; a triggerer or DAG processor alone waits until no run is in progress.
- 2026-11-01 — Baseline launch path: a baseline runs through the DAG on every install (`airflow dags trigger` without Docker; the `edgeguard` wrappers need Compose); the in-process `run_pipeline.py --baseline` still takes the lock but is a development path that builds a reduced graph (the section listed it among the launch paths).
- 2026-10-25 — Baseline-day protocol: the short procedures mark the runs of the paused DAGs failed too; the paged-fetch gauge is set again by every later sync run that connects (the missed rows need a full sync).
- 2026-10-25 — Baseline-day protocol: pausing the scheduled DAGs stops new tasks and retries only, and a task that is already running keeps running (a `run_neo4j_sync` attempt up to `EDGEGUARD_NEO4J_SYNC_TIMEOUT_HOURS`); before a fresh baseline, wait until `airflow dags list-runs <dag> --state running -o json` prints `[]` for each of the 5 DAGs, and preflight check `[5]` fails while one has a running run.
- 2026-10-25 — Fresh-baseline wipe: the OTX event of a 730-day baseline is the one of about 150,000 attributes; other sources' events hold at most `EDGEGUARD_MISP_EVENT_SPLIT_ABOVE` (20,000) each (the text said the NVD event too).
- 2026-10-25 — MISP → Neo4j sync schedule and Requesting a full MISP → Neo4j sync: the limit of `run_neo4j_sync` is `EDGEGUARD_NEO4J_SYNC_TIMEOUT_HOURS` (default 8 hours, at most 22; raised in `.env` with a recreate of the airflow container), the 68-hour DAG-run limit is sized for the default, the threshold of `EdgeGuardNeo4jSyncStale` (122 hours at the default) follows the limit through `edgeguard_neo4j_sync_task_limit_seconds`, which each attempt sets when it starts, so a larger limit needs no change of `prometheus/alerts.yml`, and the mode line of the task log ends with the limit of the attempt.
- 2026-10-25 — New section on large MISP events fetched in pages (`[PAGED-FETCH-INCOMPLETE]`, its run-summary line, the gauge `edgeguard_sync_events_paged_incomplete` and the warning `EdgeGuardSyncPagedFetchIncomplete`, the whole-event fallback warning, remediation); Baseline-day protocol item 5 sends one test alert per receiver (a `severity=critical` alert alone reaches only the `critical` receiver).
- 2026-10-23 — The acceptance script and the graph export of the threat-actor rebuild read the Compose Neo4j at `http://127.0.0.1:7474` unless `NEO4J_HTTP_URL` (or `NEO4J_HTTP`) names another instance; they no longer fall back to a built-in remote address.
- 2026-10-23 — The baseline launch path section is titled for the lock that every launch path takes (it offered a choice of paths); it names the green `skipped: true` collector task, the refusals that release the lock and its reaping. Raw MISP data: a section on who asserts a link, what the source cited, an indicator's age and the GraphQL MISP links, which the README carried. The STIX import of `run_pipeline.py` is always on in that CLI; the memory pointer names MEMORY_TUNING.md; the MISP backoff symptom no longer cites a one-hour service-level objective, which is defined nowhere.
- 2026-10-22 — "Importing a curated package" is written for any registered curated source; the removal queries keep the registered sources and labels.
- 2026-10-22 — Canonical threat-actor reference: version `2026.10.22` and its counts (merges of spelling variants and designations, `Qilin` and `Agenda` into Water Galura, the never_merge of `Cold River` with Star Blizzard); a group named after a country is written under a qualified name, which counts as itself until the reference gives it to an actor, and a bare country name, also one followed by a parenthetical that yields no name, is dropped and listed by the new `[ACTOR-NAMES]` country line of the OTX collector, whose pulses name no actor for it; a never_merge with an actor leaves the record joined.
- 2026-10-21 — A campaign and its `RUNS` / `PART_OF_CAMPAIGN` links carry the most restrictive TLP of the links they rest on (`build_campaign_nodes`): a campaign built on a curated-package claim was exported at the deployment default (TLP:WHITE) while its links named the package's source, claim ids and MISP event. Removing the curated layer is followed by an enrichment run, which rebuilds the campaign links and levels.
- 2026-10-20 — Canonical threat-actor reference: the committed version and its counts, and the review of a ransomware operation named after its own ransomware before it is added as an actor (listed by the MISP ransomware galaxy, no actor the reference holds named as its developer or operator, not also a stealer, loader, RAT, botnet, banking trojan or backdoor), and the merge of an operation into the key of the actor the galaxies name as its operator (`Conti`, `LockBit`, `Nefilim`).
- 2026-10-19 — The pulse reference "Referenced in OTX pulse: <name>" that gives a CVE no description is named as the comment of a `cve_references` attribute written without an `OTX_META` block.
- 2026-10-18 — Acceptance: `otx_industries_only_where_otx_stated`, `otx_stated_sectors_linked_as_otx_industries` (`--require-otx-industries`) and the report `sector_links_by_evidence_label`; the per-sector reference check judges CISA ICS only.
- 2026-10-18 — Canonical threat-actor reference: the OTX collector also reads it to decide whether an adversary the pulse lists as a malware family is an actor (an ambiguous or never_merge name counts as unknown; `[ACTOR-NAMES]` log line with every distinct name; kept without the reference), and how to add an actor the reference lacks.
- 2026-10-18 — "At each ATT&CK release": a scheduled run adds the release's new and renamed objects; changes to objects already in MISP arrive with the next fresh baseline.
- 2026-10-18 — The acceptance script has no `--legacy-graph` option, so the description-source and aging checks are judged whenever the graph holds such nodes; the unicode-bypass audit script was removed. The kill switch `EDGEGUARD_RESPECT_CALIBRATOR`, the relationship-write guard it controlled and the post-run query for calibrated edges were removed with the co-occurrence calibration job, which was the only writer of `r.calibrated_at`.
- 2026-10-18 — Removed the procedures for data written by earlier versions (the project re-baselines after larger changes).
- 2026-10-17 — Restructured as a guide to current behaviour: the change history moved to this section and the repairs of data written by earlier versions to the appendix.
- 2026-10-17 — Post-run summary grep: OTX keeps its cursor below the pulses of the items a systemic conversion drop leaves unstored, so they are read again once the collector is fixed.
- 2026-10-17 — Failure mode 5: the CVE sub-writes (CVSS sub-nodes, NVD-owned data, CVE score) retry a retryable error and make `merge_cve` return False on a terminal one, so the sync counts the CVE as an error where it had logged a WARNING and counted it as synced.
- 2026-10-17 — Kill-switches and failure modes corrected against the code: a new value needs a recreated container, a one-off run uses `airflow tasks test` (Airflow 3 has no `tasks run`), the calibrator switch affects only the sync's relationship writes, the log probes grep lines that are logged, MISP pushes make five attempts, and a failed baseline `full_neo4j_sync` is re-run by clearing it in its own run.
- 2026-10-17 — Memory posture gives the 730-day values (heap 12g, transaction cap 8g, page cache 8g, container 32g); it had advised a transaction cap of at most 4g, at which build_relationships ran out of transaction memory.
- 2026-10-17 — Baseline-day protocol: the destructive trigger conf, the preflight's pause-state warning and `--strict`, the `baseline_days` smoke-test key, the rule counts, the Alertmanager paging test and the collector-pool item; APOC partial Option B and the AbuseIPDB lock re-take after a successful run.
- 2026-10-16 — Every Neo4j write reads its result where its retry and error handling see a server error, where such an error had been logged only as a driver WARNING, the rows counted as written and a relationship group's error charged to the next group; `EDGEGUARD_DISABLE_MERGE_COUNTER_INSPECTION` stops only the zero-write check.
- 2026-10-16 — The primary MISP event listing and the `restSearch` fallback fail the sync task on a failed later page, a listing cut at the page cap, a non-JSON page or any other listing error, where the sync had gone on with the rows read so far and stamped the state file.
- 2026-10-16 — Baseline lock: the sync DAG's writing tasks skip while a baseline holds it, a refusal of `baseline_clean` before the wipe releases it, and the collectors and the three writers refuse without it, the writers also while another baseline holds it (`full_neo4j_sync` had written a full sync during another baseline's wipe or refill).
- 2026-10-16 — Failure mode 7c corrected: a skipped Airflow 2 postcheck lets the run end `success`, not `failed`, and no alert reports it; `EdgeGuardBuildRelationshipsSilentDeath` is silent while a baseline runs.
- 2026-10-16 — The actor alias merge and the Malware twin merge run each batch in one transaction, where a failed batch had kept its merge and moved relationships could keep the folded node's uuid in `src_uuid` / `trg_uuid`.
- 2026-10-16 — Descriptions follow a fixed source ranking with `description_source`, and NVD's record comes first for a CVE's CVSS sub-nodes and lists, where the record merged last had set them; the repairs remove descriptions without a source before the full sync.
- 2026-10-16 — CISA KEV revisions: every `collect_cisa` run compares the whole catalogue with MISP and edits the copies of revised entries, which had reached neither MISP nor the graph; a CVE's `SOURCED_FROM.raw_data` holds the source's latest record, which the STIX import never replaces.
- 2026-10-16 — Indicator aging: one rule for every Indicator, evaluated at the database's current time and never moved backwards, with the rollout, the measurement, the job's log lines and the settings.
- 2026-10-16 — An indicator's STIX `modified` is the latest of `created`, its latest MISP record and the time its aging state last changed, where it had been the time of its last database write (`last_updated`).
- 2026-10-16 — The acceptance script checks the sector evidence, the description sources and the aging properties, with `--legacy-graph` and `--require-cisa-ics`.
- 2026-10-16 — The MISP writer reports the items it cannot convert in a `[CONVERT]` line and counts them as failed only when they are at least half of a source's items.
- 2026-10-16 — AbuseIPDB: a quota 429 fails the task at once, where it had produced an empty list and a green task after up to 3 × 10 minutes of backoff, and a cached blacklist shared by the daily and baseline runs is reused within its UTC day.
- 2026-10-16 — MISP → Neo4j sync schedule: every 72 hours (the cron `0 3 */3 * *` had run 24 h apart at month ends), a 24-hour skip guard in place of the 71-hour guard of `NEO4J_SYNC_INTERVAL` and `EDGEGUARD_SYNC_INTERVAL_TOLERANCE_MIN`, `EdgeGuardNeo4jSyncStale` at 122 h (was 145 h) and an incremental window overlap of 1 h (was one day).
- 2026-10-16 — `EdgeGuardNeo4jFullSyncRequestPending` reports a requested full sync that failed on its last attempt.
- 2026-10-16 — Attribution: the MISP writer adds no several-actor mark to a stored copy (the `[MARK]` comment edits were removed), and step 2d and the acceptance check read the marks on indicators.
- 2026-10-16 — Fallback triage: the `restSearch` probe asks for event headers only, and the safety cap on a MISP older than 2.4.177 counts events of any kind.
- 2026-10-15 — `EdgeGuardBuildRelationshipsSilentDeath` compares the last successful sync with the last build_relationships completion, so it does not fire during a baseline's collection phase or while a retry may still complete.
- 2026-10-15 — New sections on requesting a full sync (`NEO4J_FULL_SYNC` is cleared only after success, where a failed attempt had retried as an incremental run; task limit 8 h, was 4 h) and on Neo4j statement timeouts.
- 2026-10-15 — New sections on the canonical threat-actor reference (an export of the graph's actors without the aliases MITRE delivered is refused), the ATT&CK revoked-id map and the Malware ATT&CK-id twin merge, where OTX's `"Name - S0154"` malware names had become nodes of their own.
- 2026-10-15 — New repair sections for CVE descriptions and dates and for Malware, ThreatActor and Tool descriptions, which the record merged last had written.
- 2026-10-15 — Failure mode 7: the collectors and `full_neo4j_sync` refuse after a failed `baseline_clean` / `baseline_start`, where they had run on an un-wiped store; the clean step's 60-minute limit and batched relationship deletion; the postcheck fails on Airflow 3.
- 2026-10-15 — Curated packages are exposed by the API and the STIX export with the package's TLP marking; OTX examples use the source id `alienvault_otx`; `build_relationships` has 20 steps.
- 2026-10-14 — New section on importing a curated package.
- 2026-10-12 — The baseline DAG holds the baseline lock for the whole run (`baseline_acquire_lock`), so the scheduled DAGs skip during any baseline (root cause in `docs/flow_audits/01_baseline_sequence.md`, Finding 1); state and checkpoints are bind-mounted to the host.
- 2026-06-12 — A collector run whose MISP push success rate falls below `EDGEGUARD_MISP_MIN_SUCCESS_RATE` fails; one successful attribute out of 92,000 had made a run green, which is how the 2026-04-19 baseline lost 14.7% of its NVD attributes.
- 2026-06-11 — The `edgeguard baseline` / `fresh-baseline` wrappers trigger the baseline DAG without a mutex of their own, and the pause procedure covers all five scheduled DAGs including `edgeguard_neo4j_sync`.
- 2026-04-28 — Container names follow `docker-compose.yml` and MISP is outside the stack; the CLI baseline path `python -m edgeguard baseline --days 730` was removed because the subcommand did not exist then; `--bootstrap-sources` runs as `python src/neo4j_client.py`; line-number references became grep targets.
- 2026-04-26 — The paging table lists the two MISP fetch fallback alerts, the rule count reads at least 11 and the baseline window 32 h.
- 2026-04-25 — Failure mode 8 documents the `_MispFallbackHardError` triage and the fallback counter and alerts.
- 2026-04-24 — The MISP fetch fallback paginates and raises `_MispFallbackHardError` where it had truncated silently at `limit=1000`; failure mode 7 documents the `[BASELINE-POSTCHECK-SKIPPED]` postcheck skip; placeholder rejections in the sync loop are counted and do not fail the sync.
- 2026-04-22 — The build_relationships counters, the two alerts and the memory posture follow the 2026-04-04 baseline, OOM-killed during build_relationships, and the 2026-04-22 baseline, which returned Campaign = 0 through a swallowed enrichment error; the APOC partial-batch recovery is a full-task re-run because no per-step `--step N` flag exists.
- 2026-04-22 — The CVE date backfill script for CVEs whose dates the MISP-sourced `merge_cve` path had dropped before that path was fixed.
- 2026-04-22 — The runbook was rewritten against the code (real log prefixes and paths, `--bootstrap-sources`, three kill-switches, the Prometheus alert → paging severity table), with the baseline launch path and the raw-MISP retrieval paths.
- 2026-04-21 — First version: the top five failure modes, two kill-switches and the baseline-day protocol.
