# EdgeGuard Prometheus + Grafana Monitoring Setup

This guide covers the complete setup of Prometheus and Grafana monitoring for the EdgeGuard threat intelligence pipeline.

## Overview

The monitoring stack includes:
- **Prometheus** - Metrics collection and alerting
- **Grafana** - Visualization dashboards
- **Node Exporter** - Host system metrics (Linux only)
- **cAdvisor** - Container metrics (Linux only)
- **AlertManager** - Alert routing (optional)

## Architecture

```
┌─────────────────────────────────────────────────────────────────────────┐
│                        EdgeGuard Monitoring Stack                        │
├─────────────────────────────────────────────────────────────────────────┤
│                                                                         │
│  ┌──────────────┐    ┌──────────────┐    ┌──────────────┐              │
│  │   Airflow    │───▶│   Metrics    │───▶│  Prometheus  │              │
│  │     DAGs     │    │   Server     │    │   (9090)     │              │
│  └──────────────┘    │   (:8001)    │    └──────┬───────┘              │
│  ┌──────────────┐    └──────────────┘           │                       │
│  │  Collectors  │───────────────────────────────┤                       │
│  │  (resilience │         Scrapes /metrics      │                       │
│  │    metrics)  │                               ▼                       │
│  └──────────────┘                      ┌──────────────┐                │
│                                        │    Grafana   │                │
│                                        │   (3000)     │                │
│                                        └──────────────┘                │
│                                                                         │
└─────────────────────────────────────────────────────────────────────────┘
```

## Quick Start

### 1. Start the Metrics Server

The metrics server exposes all Prometheus metrics on port **8001** (port 8000 is reserved for the FastAPI query API).

**Option A: Standalone (bare-metal, with `PROMETHEUS_MULTIPROC_DIR`)**

Set `PROMETHEUS_MULTIPROC_DIR` to a directory shared by every Airflow task process and by this
server; `python src/metrics_server.py` or `python -m src.metrics_exporter` then serves the
aggregate, and both serve Airflow's component health, read from Airflow's health endpoint at every
scrape (`AIRFLOW_WEBSERVER_URL`, [Airflow Component Health](#airflow-component-health)). Without
the directory, the server exposes only its own process and none of the pipeline's metrics, because
each Airflow task process keeps its metrics in its own memory (Method 0 below).

```bash
# From the EdgeGuard directory
python src/metrics_server.py --port 8001

# Or with test metrics: only without PROMETHEUS_MULTIPROC_DIR, since with it the fake values
# are written to the shared directory and served as real ones
python src/metrics_server.py --port 8001 --test-metrics
```

**Option B: Docker Compose (the default)**

The `metrics` compose service serves the aggregate of every Airflow task process on
`127.0.0.1:8001` from the shared `PROMETHEUS_MULTIPROC_DIR` (Method 0 below). Nothing has to be
triggered.

**Option C: Via Dedicated Airflow DAG (bare-metal installs without `PROMETHEUS_MULTIPROC_DIR`)**

The metrics server runs as a long-lived task in the `edgeguard_metrics_server` DAG; in the Compose
deployment this DAG exits immediately because the multi-process mode is active. This avoids side effects during DAG parsing — never start the HTTP server at module level. Without `PROMETHEUS_MULTIPROC_DIR` the task serves only its own process's registry, so it exposes none of the pipeline's metrics (see *Methods 1 and 2* below); it does serve Airflow's component health, which it reads at every scrape.

```bash
# Trigger the metrics server DAG
airflow dags trigger edgeguard_metrics_server
```

> **Important:** Do not call `start_http_server()` at DAG module level. Airflow re-parses DAG files frequently, which would attempt to bind the port repeatedly. Always start the metrics server inside a task function.

### 2. Start Prometheus + Grafana

Start the monitoring stack together with the application stack, as one Compose project:

```bash
# Start the monitoring stack (both files in one command), with make or with Compose directly
make monitoring
# or
docker compose -f docker-compose.yml -f docker-compose.monitoring.yml up -d

# With host monitoring (Linux only)
docker compose -f docker-compose.yml -f docker-compose.monitoring.yml --profile host-monitoring up -d

# With alerts enabled (Alertmanager, see "Alertmanager notifications" below)
docker compose -f docker-compose.yml -f docker-compose.monitoring.yml --profile alerts up -d
```

Prometheus is attached to the application network `edgeguard_net` and scrapes the `metrics` service
by name (`metrics:8001`). The network is declared only in `docker-compose.yml`, so the monitoring
file on its own (`docker compose -f docker-compose.monitoring.yml up -d`) is rejected by Compose
before any container starts: the service "prometheus" refers to the undefined network
`edgeguard_net`. The Compose deployment does not scrape `host.docker.internal:8001`, because on
Linux that name resolves to the docker0 bridge address while the metrics port is published on
`127.0.0.1` only, so such a scrape is refused everywhere but on Docker Desktop. The `127.0.0.1:8001`
publish is for local access (`curl http://localhost:8001/metrics`).

### 3. Access the Dashboards

- **Prometheus**: http://localhost:9090
- **Grafana**: http://localhost:3000 (default login: admin / set via `GRAFANA_ADMIN_PASSWORD`)
- **Metrics Endpoint**: http://localhost:8001/metrics

## Configuration

### Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `EDGEGUARD_METRICS_PORT` | Metrics server port | `8001` |
| `EDGEGUARD_METRICS_HOST` | Metrics server bind host | `127.0.0.1` |
| `EDGEGUARD_ENABLE_METRICS` | Enables Prometheus metrics in the DAG on a single-process install. Ignored when `PROMETHEUS_MULTIPROC_DIR` is set (the Compose deployment), where metrics are always on | `false` |
| `EDGEGUARD_METRICS_AIRFLOW_HEALTH` | The metrics servers (`src/metrics_exporter.py`, `src/metrics_server.py`) read Airflow's health endpoint at every scrape and serve the Airflow component health ([Airflow Component Health](#airflow-component-health)); `false`, `0`, `no` or `off` turns it off | `true` |
| `AIRFLOW_WEBSERVER_URL` | Airflow API server the metrics servers ask; the `metrics` compose service has `http://airflow:8082` | `http://localhost:8082` |
| `EDGEGUARD_VERSION` | App version label | `1.0.0` |
| `EDGEGUARD_ENV` | Environment label | `development` |
| `GRAFANA_ADMIN_USER` | Grafana admin username | `admin` |
| `GRAFANA_ADMIN_PASSWORD` | Grafana admin password | **required** — no default in production |
| `GRAFANA_ROOT_URL` | Grafana root URL | `http://localhost:3000` |

### Prometheus Configuration

Edit `prometheus/prometheus.yml` to customize scrape targets:

```yaml
scrape_configs:
  - job_name: 'edgeguard'
    static_configs:
      - targets: ['metrics:8001']   # the `metrics` compose service, over edgeguard_net
    metrics_path: /metrics
    scrape_interval: 30s
```

Bare-metal install (metrics server on the host, Prometheus in Docker): replace the target with
`host.docker.internal:8001`. On Linux, bind the metrics server to an address the docker0 bridge
reaches (`EDGEGUARD_METRICS_HOST`); a `127.0.0.1` bind is not reachable from a container there.

### Grafana Dashboards

The EdgeGuard dashboard is automatically provisioned at:
- **Dashboards** → **EdgeGuard** → **EdgeGuard Overview**

To import manually:
1. Go to **Dashboards** → **Import**
2. Upload `grafana/dashboards/edgeguard-overview.json`
3. Select the Prometheus datasource

## Available Metrics

### Source label values

A `source` label names a source in one of two ways. Both come from `src/source_registry.py`, and every value maps to one registered source; the table of sources and their variants is in [KNOWLEDGE_GRAPH.md](KNOWLEDGE_GRAPH.md), "Source nodes".

| Metrics | `source` value | Values |
|---------|----------------|--------|
| Collector and job metrics: `edgeguard_indicators_collected_total`, `edgeguard_collector_last_run_outcome`, `edgeguard_collection_failures_total`, `edgeguard_collection_duration_seconds`, `edgeguard_last_success_timestamp`, `edgeguard_collector_skips_total`, `edgeguard_source_health`, `edgeguard_pipeline_errors_total`, `edgeguard_misp_events_total`, `edgeguard_misp_push_duration_seconds` | The collector's name, which is the source's CLI name (`cli_id`); for a job that is not a collector, the job's name | `otx`, `nvd`, `cisa`, `mitre`, `virustotal`, `abuseipdb`, `urlhaus`, `threatfox`, `feodo`, `sslbl`, `cisa_ics`, `malwarebazaar`; jobs: `misp_to_neo4j` (the MISP → Neo4j sync), `neo4j` (the sync's Neo4j connection failure) |
| Writer and report metrics: `edgeguard_misp_push_permanent_failure_total`, `edgeguard_misp_push_backoff_triggered_total`, `edgeguard_misp_honest_null_violation_total`, `edgeguard_neo4j_merge_ineffective_batch_total`, `edgeguard_neo4j_batch_permanent_failure_total`, `edgeguard_merge_reject_placeholder_total`, `edgeguard_report_pending_records`, `edgeguard_report_pending_oldest_failure_timestamp_seconds`, `edgeguard_report_pending_given_up_total` | The source's canonical id, the key of its `Source` node | `alienvault_otx`, `nvd`, `cisa_kev`, `mitre_attck`, `feodo_tracker`, `ssl_blacklist`, …; the report_pending metrics carry only the report sources `alienvault_otx` and `cisa_ics` |

So one source can appear as `otx` in one panel and as `alienvault_otx` in another. No alert or Grafana panel joins the two kinds of metric on `source`, and the Grafana panels group by `source` without filtering on a value. `edgeguard_misp_event_attributes_truncated_total` (the command-line MISP collector) carries the source the MISP event's tags name, or the collector's tag; `edgeguard_misp_attributes_total` and `edgeguard_source_latency_seconds` are defined but written by no code path. The `source_id` label of the source-truthful counters is described under "Source-truthful Timestamp Pipeline" below.

**Guard.** `tests/test_monitoring_wiring.py` checks that every collector name the DAG module schedules, every name a collector stamps itself (`self.source_name`) and every name in the recording rule `edgeguard:collector_max_stale_seconds` is a registered source's CLI name or one of the jobs above, and that the rule names only collectors or jobs that are scheduled. A renamed or removed source therefore fails the test instead of lingering in the rule. A new source scheduled under its CLI name needs no change to the test; until it is added to the recording rule, `EdgeGuardCollectionStaleUnmappedSource` watches it with a daily limit.

### Collection Metrics

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `edgeguard_indicators_collected_total` | Counter | `source`, `zone`, `status` | Total indicators collected. One increment per collector run, under `zone="global"` (no collector's status names a zone). `status`: `success`, `not_modified` (HTTP 304), `skipped`, `failed`. The `success` series of every collector exists at 0 from the start of the first collector task, before a run adds to it ([Counter series start at 0](#counter-series-start-at-0)) |
| `edgeguard_collector_last_run_outcome` | Gauge | `source`, `outcome` | Outcome of the source's most recent run, `1` for that outcome and `0` for the others: `collected`, `empty` (success, nothing collected), `not_modified` (HTTP 304), `skipped`, `failed` |
| `edgeguard_collection_failures_total` | Counter | `source` | Collection failures |
| `edgeguard_collection_duration_seconds` | Histogram | `source`, `zone` | Collection time |
| `edgeguard_last_success_timestamp` | Gauge | `source` | Last successful collection; also `source="misp_to_neo4j"`, stamped by the MISP→Neo4j sync |
| `edgeguard_collector_skips_total` | Counter | `source`, `reason_class` | A collector run that was skipped and succeeded: a missing key (`missing_*_key`), a provider that refused access (`*_auth_denied`), `baseline_in_progress`, `collector_disabled_by_config`, `transient_external_error`, … (read by `EdgeGuardSourceAccessDenied`) |
| `edgeguard_source_health` | Gauge | `source`, `zone` | `1` after a collector run that did not fail, `0` after a failed run or a transient-error skip (read by `EdgeGuardNoIndicatorsCollected` and `EdgeGuardSourceUnhealthy`) |
| `edgeguard_otx_retry_pulses` | Gauge | - | OTX pulses on the retry list after the latest scheduled OTX run that pushed: pulses whose items MISP did not store in batches it answered, which later runs fetch by id ([COLLECTORS.md](COLLECTORS.md#scheduled-runs-the-retry-list)); set to 0 by a fresh baseline's wipe (read by `EdgeGuardOtxRetryPulsesWaiting`) |
| `edgeguard_otx_retry_oldest_failure_timestamp_seconds` | Gauge | - | First failure (Unix time) of the pulse that has waited longest on the OTX retry list after that run; `0` when the list is empty (read by `EdgeGuardOtxRetryPulsesWaiting`) |
| `edgeguard_otx_retry_given_up_total` | Counter | - | OTX pulses given up from the retry list (`[OTX-RETRY-GAVE-UP]`): still failing `EDGEGUARD_OTX_RETRY_MAX_DAYS` after their first failure and tried since, or beyond `EDGEGUARD_OTX_RETRY_MAX_PULSES` (read by `EdgeGuardOtxRetryPulsesGivenUp`) |
| `edgeguard_report_pending_records` | Gauge | `source` | Report records on the source's `report_pending` list (`alienvault_otx`, `cisa_ics`), set whenever the list is written: records whose MISP Event Report push failed or was not tried, which later pushes write again ([MISP_SOURCES.md](MISP_SOURCES.md#report-records-event-reports)); set to 0 by a fresh baseline's wipe. For `alienvault_otx` every OTX run that pushes sets it, after each batch of 100 records and once in a run without records ([COLLECTORS.md](COLLECTORS.md#report-records)); the CISA ICS collector sets it (`source="cisa_ics"`) on every run that pushes. Read by `EdgeGuardReportPendingWaiting` |
| `edgeguard_report_pending_oldest_failure_timestamp_seconds` | Gauge | `source` | First failure (Unix time) of the record that has waited longest on the source's `report_pending` list; `0` when the list is empty |
| `edgeguard_report_pending_given_up_total` | Counter | `source` | Report records given up from the source's `report_pending` list (`[REPORT-GAVE-UP]`): still failing `EDGEGUARD_REPORT_PENDING_MAX_DAYS` after their first failure and tried since, or their source record failing to be fetched for that long. Both series exist at 0 from the start of the first collector task ([Counter series start at 0](#counter-series-start-at-0)), so a panel or `increase()` shows 0 before the first give-up. Read by `EdgeGuardReportPendingGivenUp` |

### MISP Metrics

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `edgeguard_misp_events_total` | Counter | `source`, `zone` | The collector result's `event_count` (1 when the result has none; no collector sets it), added after every collector run that did not fail, skipped and not-modified runs included (not after a skip while a baseline holds the baseline lock or a transient-error skip). It counts collector runs, not MISP events created |
| `edgeguard_misp_attributes_total` | Counter | `type`, `source` | Defined, but written by no code path (always absent) |
| `edgeguard_misp_push_duration_seconds` | Histogram | `source` | MISP push time |
| `edgeguard_misp_health` | Gauge | `check_type` | MISP health status |
| `edgeguard_misp_push_permanent_failure_total` | Counter | `source` | MISP batch pushes that failed after the retries (read by `EdgeGuardMispBatchPermanentFailure`). Of such a batch, the attributes MISP does not hold are lost: all of them unless the last answer was an HTTP 5xx after which MISP listed what it holds. A batch MISP stored in full despite a 5xx counts as pushed, not here |
| `edgeguard_misp_push_backoff_triggered_total` | Counter | `source` | Times `MISPWriter` entered its extended cooldown after consecutive HTTP 5xx batch failures (`EDGEGUARD_MISP_BACKOFF_THRESHOLD`; read by `EdgeGuardMispSustainedBackoff`) |
| `edgeguard_misp_push_stopped_total` | Counter | `source` | MISP pushes that stopped because MISP kept failing for longer than the push's cap (`EDGEGUARD_MISP_PUSH_MAX_FAILING_SEC`, or `EDGEGUARD_MISP_PUSH_MAX_FAILING_SEC_BASELINE` for the baseline's writer; `[MISP-PUSH-STOPPED]`), one per stop (read by `EdgeGuardMispPushStopped`). The items a stopped push did not send count as failed, not in `edgeguard_misp_push_permanent_failure_total` |
| `edgeguard_misp_honest_null_violation_total` | Counter | `source`, `field` | Items whose `first_seen` / `last_seen` lies within 5 minutes of the current time, a sign that the collector substituted the current time for a missing value (read by `EdgeGuardMispHonestNullViolation`) |
| `edgeguard_misp_fetch_fallback_active_total` | Counter | `branch`, `outcome` | The sync's event listing fell back to PyMISP or restSearch (`branch` = `pymisp` / `rest_search`; `outcome` = `engaged` / `hard_error`; read by `EdgeGuardMispFetchFallbackActive` and `EdgeGuardMispFetchFallbackHardError`) |
| `edgeguard_misp_event_attributes_truncated_total` | Counter | `source` | Events `MISPCollector.collect` sliced to 500 attributes (read by `EdgeGuardMispEventAttributesTruncated`). No pipeline path runs `MISPCollector`: `src/run_pipeline.py` leaves it out of its collectors and no DAG uses it, so only a manual `python src/collectors/misp_collector.py` writes the counter (always absent otherwise) |
| `edgeguard_misp_attributes_dropped_total` | Counter | `reason` | MISP attributes the sync dropped while parsing or de-duplicating them, by reason: `missing_cve_id`, `missing_key`, `attack_id_invalid` (a `text` value that starts like an ATT&CK id but holds no valid one, such as a value a MISP Import Regexp rule rewrote; logged as `[ATTACK-VALUE]`) (no alert) |
| `edgeguard_misp_unmapped_attribute_types_total` | Counter | `attr_type` | MISP attribute types outside EdgeGuard's mapping (no alert) |
| `edgeguard_sync_feed_fact_values_dropped_total` | Counter | `source`, `reason` | List-source values of a MISP attribute's `TF_META` comment the MISP → Neo4j sync did not lift into the graph (`src/feed_facts.py`), by source and reason: `type`, `over_cap`, `list_capped`, `unexpected_source`, `inconsistent`; logged as `[FEED-FACT]` per event and in the run summary; MISP keeps the values (no alert, so no zero start) |
| `edgeguard_misp_unmapped_source_tags_total` | Counter | `source_tag` | MISP `source:*` tags outside EdgeGuard's source mapping (no alert). A tag of a restricted attribute counts under `<restricted>` |
| `edgeguard_link_inputs_oversize_total` | Counter | `list` | `SOURCED_FROM` record or fact lists (`list` = `record_tlps` or `link_facts`) that a write of the MISP → Neo4j sync left above their bound: 4,096 entries, 1 MiB of text or one entry above 16 KiB; each edge and list counts once per run, however many writes touch it; the list is stored whole and the write succeeds; logged as `[LINK-INPUTS-OVERSIZE]` with the node's and the source's uuids (read by `EdgeGuardLinkInputsOversize`). A list above 512 entries is logged as `[LINK-INPUTS-LARGE]` and counted in the run summary (`link_inputs_large`) |

### Neo4j Metrics

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `edgeguard_neo4j_nodes` | Gauge | `label`, `zone` | Node count of each label EdgeGuard writes, with `zone="all"`, read from the graph by one read-only query (`Neo4jClient.count_nodes_by_label`) after every successful scheduled sync, after the enrichment of the sync DAG, and after the baseline's enrichment (not after its full sync: before the enrichment a fresh baseline has no Campaign nodes). A label without nodes is recorded as `0`. A failed count logs a warning and keeps the previous values. The per-label panels read `zone="all"` only |
| `edgeguard_neo4j_relationships` | Gauge | `rel_type` | The input rows (APOC outer rows) each `build_relationships` step processed in its last completed run, one per step key (a kind of the link compiler in step 2d has `compile_<type>_<start>_<end>`, e.g. `compile_in_tactic_technique_tactic`; also the `attributed_to_several_actor_pulses_removed` / `_trimmed` rows of step 2d). Not a number of relationships, neither created nor in the graph: one input row can create many links. The relationships each step created are in the `[BUILD_RELATIONSHIPS SUMMARY]` log line |
| `edgeguard_neo4j_sync_duration_seconds` | Histogram | - | Neo4j sync duration (one observation per sync) |
| `edgeguard_neo4j_sync_last_success_timestamp` | Gauge | - | End of the last successful MISP→Neo4j sync, scheduled or baseline (`EdgeGuardNeo4jSyncStale`) |
| `edgeguard_neo4j_sync_task_limit_seconds` | Gauge | - | Limit of the latest `run_neo4j_sync` attempt in seconds (its `execution_timeout`, `EDGEGUARD_NEO4J_SYNC_TIMEOUT_HOURS`), set when the attempt starts; the threshold of `EdgeGuardNeo4jSyncStale` follows it |
| `edgeguard_neo4j_queries_total` | Counter | `query_type`, `status` | Query count |
| `edgeguard_neo4j_query_duration_seconds` | Histogram | `query_type` | Neo4j query time (read by `EdgeGuardNeo4jQuerySlow`) |
| `edgeguard_neo4j_merge_ineffective_batch_total` | Counter | `label`, `source` | Non-empty MERGE batches that wrote nothing Neo4j counts (read by `EdgeGuardNeo4jIneffectiveBatch`) |
| `edgeguard_neo4j_batch_permanent_failure_total` | Counter | `label`, `source`, `reason` | MERGE batches lost after the retries (`retries_exhausted`) or to an error that is not retried (`non_retryable`) (read by `EdgeGuardNeo4jBatchPermanentFailure`) |
| `edgeguard_neo4j_cve_batch_fallback_total` | Counter | `reason` | Batches of the MISP→Neo4j sync's CVE writes (`merge_cves_batch`, up to 500 CVEs) whose transaction failed, so that their CVEs were written one at a time (`[CVE-BATCH-FALLBACK]`): nothing is lost, but each takes the per-CVE write time. `reason`: `retries_exhausted`, `non_retryable` (a batch at its transaction timeout included) or `batch_writer_error` (the batch writer itself raised); the sync's run summary reports the same count (no alert; [RUNBOOK.md](RUNBOOK.md), failure mode 5) |
| `edgeguard_merge_reject_placeholder_total` | Counter | `label`, `source` | Malware or ThreatActor MERGEs refused because the name is a placeholder (`unknown`, `N/A`, …) (read by `EdgeGuardMergeRejectPlaceholderSpike`) |
| `edgeguard_build_relationships_last_completion_timestamp` | Gauge | - | Time of the last `build_relationships` run that reached its summary line (read by `EdgeGuardBuildRelationshipsSilentDeath`) |
| `edgeguard_build_relationships_completions_total` | Counter | - | `build_relationships` runs that reached their summary line (no alert) |
| `edgeguard_apoc_batch_partial_total` | Counter | `step` | `apoc.periodic.iterate` batches of a `build_relationships` step that reported errors (read by `EdgeGuardApocBatchPartial`) |
| `edgeguard_otx_technique_link_removal_refused_total` | Counter | `rel_type` | Former name of `edgeguard_link_removal_refused_total` for the technique links of actors and malware (`EMPLOYS_TECHNIQUE`, `IMPLEMENTS_TECHNIQUE`), counted beside it for one release. No alert of its own |
| `edgeguard_link_removal_refused_total` | Counter | `kind` | Compile passes of the link compiler (the sync's settle or `build_relationships`) that closed a kind's stale links instead of deleting them: more links lost every record than `max(EDGEGUARD_LINK_REMOVAL_MAX_SHARE × own links, EDGEGUARD_LINK_REMOVAL_MIN_LINKS)`, or a report feed the kind reads was unhealthy (`[LINK-COMPILE-REFUSED]`, `[LINK-COMPILE-INPUT]`); the step fails. `kind` is `<type>:<start>-><end>`, one per compiled kind: `ATTRIBUTED_TO:Malware->ThreatActor`, `INDICATES:Indicator->Malware`, `INDICATES:Indicator->CVE`, `IN_TACTIC:Technique->Tactic`, `SUBTECHNIQUE_OF:Technique->Technique`, `IMPLEMENTS_TECHNIQUE:Tool->Technique`, `EMPLOYS_TECHNIQUE:ThreatActor->Technique` and `IMPLEMENTS_TECHNIQUE:Malware->Technique` (read by `EdgeGuardLinkRemovalRefused`) |
| `edgeguard_link_compile_seconds` | Gauge | `kind`, `pass` | Seconds the last compile pass of a link kind took, plan included; `pass` is `settle` (the sync, and the compile after the alias and twin merges) or `build` (`build_relationships` step 2d) (no alert) |
| `edgeguard_link_entries_malformed_total` | Counter | `read`, `kind` | `SOURCED_FROM` record or fact entries a read of the link compiler skipped because they are not of the entry form (`link_records.has_entry_form`, whether or not they parse as JSON; `[LINK-ENTRIES-MALFORMED]`, only when a read skipped one); `read` is `levels map` (their edges' refs then read red; a ref without a report node that no such edge carries stays amber; it reads only the report feeds that have report nodes, so a corrupt entry on a report feed without them forces none of the feed's refs red) or the relationship type of a compiled kind (`ATTRIBUTED_TO`, `IN_TACTIC`; a kind's reads: its whole-graph reads of the pass, each counting the entries it skips, and its batches, which count the entries on their start nodes once per pass: a compile's plan batches, a debug read, a check). A count is per read and pass, not of distinct entries: an entry several reads meet counts in each, and in every pass (check 18f counts each corrupt entry once). `kind` names the kind that read (`INDICATES:Indicator->CVE`; empty for `levels map`), so the two kinds of `INDICATES` are told apart; `sum by (read)` gives the total per type. Check 18f names the edges (no alert) |
| `edgeguard_destructive_ops_total` | Counter | `operation`, `target` | Destructive operations on a store (node deletes, wipes, the CVSS duplicate removal) (no alert) |
| `edgeguard_neo4j_list_dedup_size` | Histogram | `label_or_type`, `prop` | Defined; `scrape_list_dedup_sizes` writes it, but no task calls it (always absent) |

### Circuit Breaker Metrics (from resilience.py)

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `edgeguard_circuit_breaker_state` | Gauge | `service` | 0=closed, 1=half-open, 2=open |
| `edgeguard_consecutive_failures` | Gauge | `service` | Failure count |
| `edgeguard_service_up` | Gauge | `service` | 1=up, 0=down |
| `edgeguard_health_check_duration_seconds` | Histogram | `service` | Health check latency |
| `edgeguard_circuit_open` | Gauge | `service` | Defined in `dags/edgeguard_pipeline.py`, written by no code path (always absent); the breaker state is `edgeguard_circuit_breaker_state` |

### Pipeline Metrics

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `edgeguard_pipeline_duration_seconds` | Histogram | `pipeline_type` | Total pipeline time |
| `edgeguard_pipeline_errors_total` | Counter | `task`, `error_type`, `source` | Error count |
| `edgeguard_dag_runs_total` | Counter | `dag_id`, `status`, `run_type` | Outcomes of collector task attempts and of `run_neo4j_sync`, not of DAG runs: one increment when a collector attempt ends (`failure` when it fails, `success` otherwise, a transient-error skip and a skip while a baseline holds the lock included) and one when `run_neo4j_sync` completes (`success`) or the sync reports failure (`failure`; an attempt that ends in another exception, and a baseline collector refused by the chain's checks, record nothing). `dag_id` is always `edgeguard_pipeline` and `run_type` always `scheduled`, whatever DAG ran the task |
| `edgeguard_dag_run_duration_seconds` | Histogram | `dag_id` | Defined, but written by no code path (always absent) |
| `edgeguard_enrichment_duration_seconds` | Histogram | `enricher_type` | Duration of each enrichment job of `run_enrichment_jobs` (`actor_alias_merge`, `malware_twin_merge`, `decay`, `campaigns`, `epss`) (no alert) |
| `edgeguard_indicators_processed_total` | Counter | `operation`, `status` | Defined, but written by no code path (always absent) |
| `edgeguard_pipeline_stage` | Gauge | `stage` | Defined, but written by no code path (always absent) |
| `edgeguard_dag_run_in_progress_start_timestamp` | Gauge | `dag_id` | Start time of the DAG run in progress, `0` when no run is in progress. Written by the Airflow listener plugin `plugins/edgeguard_dag_run_state.py` (see [DAG run in progress](#dag-run-in-progress)): the scheduler sets the run's start when it starts a run, and sets `0` (or the start of the DAG's other run still in progress) when it ends one (also at the `dagrun_timeout`); the API server does the same when a run is marked failed or successful by hand |
| `edgeguard_dag_last_success_timestamp` | Gauge | `dag_id` | Time of the last successful task of the DAG |
| `edgeguard_task_duration_seconds` | Histogram | `task_id`, `dag_id` | Duration of collector tasks and of `run_neo4j_sync`, recorded with `dag_id="edgeguard_pipeline"` whatever DAG ran the task (no alert) |

### Airflow Component Health

`airflow standalone` (the Compose `airflow` service, or a bare-metal install that runs it) runs the scheduler,
triggerer, DAG processor and API server as subprocesses and neither restarts nor exits when one of
them dies. Airflow's health endpoint (`/api/v2/monitor/health`; `/health` on Airflow 2) then answers
HTTP 200 with `unhealthy` in its JSON body only, and no task process is left to record anything, so
the metrics server asks the endpoint at every scrape (5-second timeout) and serves the answer:

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `edgeguard_airflow_health_up` | Gauge | — | `1` when the health endpoint answered with a JSON object, `0` when it did not answer (read by `EdgeGuardAirflowHealthUnreachable`) |
| `edgeguard_airflow_component_healthy` | Gauge | `component` | `1` when Airflow reports the component `healthy`, `0` otherwise. `metadatabase` and `scheduler` always have a series (`0` also without status or when the answer does not list them); `triggerer` and `dag_processor` have one when the answer gives them a status. Airflow reports a status of `null` for a triggerer or DAG processor of which it has recorded no job, one that does not run as a process of its own (Airflow 2 parses the DAG files inside the scheduler by default), so such a component has no series. Absent while the endpoint does not answer (read by `EdgeGuardAirflowSchedulerDown` and `EdgeGuardAirflowComponentUnhealthy`) |

Airflow reports the scheduler unhealthy when its last heartbeat is older than
`[scheduler] scheduler_health_check_threshold` (30 seconds by default). Every EdgeGuard metrics
server serves the gauges: the `metrics` compose service (`src/metrics_exporter.py`), which reaches
the airflow service's API server at `http://airflow:8082` over `edgeguard_net`; on a bare-metal
install `python -m src.metrics_exporter` or `python src/metrics_server.py` (Option A); and the
server of `src/metrics_server.py` that a single-process install starts in a task or in the
`edgeguard_metrics_server` DAG (Option C). Outside Compose, `AIRFLOW_WEBSERVER_URL` points them at
the API server. `src/metrics_server.py` adds the gauges when its server starts, not when a DAG file
imports it. `EDGEGUARD_METRICS_AIRFLOW_HEALTH=false` removes them. The two alerts on
`edgeguard_airflow_component_healthy` set no `component` label of their own, so each alert keeps
the series' `component` and names the Airflow component; a rule label would overwrite it, and two
components down at once would give two alerts with the same labels, which Prometheus refuses to
evaluate.

### MISP Sync Event Accounting

These gauges enforce the invariant `events_index_total == events_processed + events_failed`
for every sync run — the `EdgeGuardSyncCoverageGap` alert fires when it breaks. Every run that
passes the service check and connects to MISP and Neo4j sets all four, on every exit path after
that; a run that stops earlier fails and keeps the previous values.

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `edgeguard_sync_events_index_total` | Gauge | - | Events returned from the MISP index on the last sync |
| `edgeguard_sync_events_processed` | Gauge | - | Events whose `sync_to_neo4j` completed successfully |
| `edgeguard_sync_events_failed` | Gauge | - | Events that failed permanently (first pass + retry pass + cap exhaustion) |
| `edgeguard_sync_events_paged_incomplete` | Gauge | - | Events of the last sync fetched in pages whose pages brought fewer attribute rows than the MISP index lists (`[PAGED-FETCH-INCOMPLETE]`; the run stays green). Read by `EdgeGuardSyncPagedFetchIncomplete` |
| `edgeguard_sync_events_untrusted_creator` | Gauge | - | Events with an EdgeGuard title that the last sync did not read, because their creator organisation is not on the allowlist (0 without one; not part of the index total) |
| `edgeguard_sync_report_records` | Gauge | `source`, `outcome` | Report rows of the last sync by source (`alienvault_otx`, `cisa_ics`, `other` for a row of neither) and outcome: `listed` and what became of each row (`written`, `unchanged`, `duplicate`, `deleted_in_misp`, `rejected`, `invalid`, `not_record`, `failed`; they sum to `listed`). `written` and `unchanged` count the accepted records, one node each; `duplicate` a row whose record another listed row of the run also holds (one of the two is bound). An item of MISP's answer that is no report row is no row and in no outcome (counter reason `invalid/item`). Every pair is set, 0 included |
| `edgeguard_sync_report_nodes_deleted` | Gauge | `source`, `reason` | Report nodes the last sync deleted (`row_deleted`, `absent_in_event`, `event_gone`) |
| `edgeguard_sync_report_errors` | Gauge | - | Report steps of the last sync that failed; above 0 the run failed. Read by `EdgeGuardSyncReportErrors` |
| `edgeguard_sync_record_entries` | Gauge | `outcome` | Entries of the graph that MISP no longer holds, in the last sync: `retracted` (taken off), `closed` (kept, restricted: the event was read incompletely, or the limit was passed), `moved_unconfirmed` (kept) and `refused` (above `EDGEGUARD_RECORD_RETRACTION_MAX`) |
| `edgeguard_sync_record_retraction_errors` | Gauge | - | Failed or refused steps of that removal in the last sync; above 0 the run failed and `last_sync` stays. Read by `EdgeGuardSyncRetractionFailed` |
| `edgeguard_sync_events_incomplete` | Gauge | - | Events of the last sync that brought fewer attributes than the MISP index counts, however they were fetched, or changed while their pages were read. Read by `EdgeGuardSyncEventsIncomplete` |
| `edgeguard_sync_report_members_unresolved` | Gauge | `source`, `kind` | Members the report records of the last sync name that the graph does not hold (counters, not errors) |
| `edgeguard_sync_report_records_rejected_total` | Counter | `source`, `reason` | Report rows the sync rejected (`rejected/<step>`) or could not read (`invalid/<step>`; `invalid/item` for an item of the answer that is no report row, which is in no outcome of `edgeguard_sync_report_records`). It grows once per sync that lists the row; a row in an event the next incremental run does not list is not counted again until a full sync or a change to the event, or until the re-link pass reads it again: a record due for re-linking that no listed event holds is read again from MISP and counted once when its row does not bind (its node is then held out of the re-link pass until its event is listed again, `relink_held_at`), and when that pass reads an event's reports index (more records due than `EDGEGUARD_REPORT_RELINK_VIEW_MAX`) the event's items that are no report rows count as `invalid/item` on each run that reads it (`[REPORT-RELINK]`, `[REPORT-SYNC-ITEM]`). Read by `EdgeGuardSyncReportRecordsRejected` over 4 days, the longest gap between two sync runs, so the alert stays on from one sync that counts the row to the next |
| `edgeguard_sync_link_tlp_links_settled` | Gauge | `rel_type`, `kind` | Feed and campaign links the settle of the last sync changed or visited. With a `kind` (a compiled kind, `ATTRIBUTED_TO:Malware->ThreatActor` for example; the list is at `edgeguard_link_removal_refused_total`): the links of that kind its link compiler wrote, deleted or closed. With an empty `kind`: the links of the type that the settler visited (it carries each report record's current level to the links that cite it; `[LINK-TLP]`), 0 for the types whose links the compiler writes |
| `edgeguard_sync_link_tlp_refs` | Gauge | `outcome` | Record refs the settler of the last sync moved: `restricted` (to `restricted_refs`) and `opened` (back to `source_refs`) |
| `edgeguard_sync_link_tlp_missing_refs` | Gauge | `source` | Record refs on `SOURCED_FROM` edges that have no report node, by report feed; they count as amber (0 for a feed without report nodes, whose refs keep their write level) |
| `edgeguard_sync_link_tlp_unjoined_links` | Gauge | - | Links the sync's settle compiled whose level failed closed: no report among the records they cite states them through its report links |
| `edgeguard_sync_link_tlp_errors` | Gauge | - | Feed-link level steps of the last sync that failed (levels map, settler reads, visits, stamp); above 0 the run failed and `last_sync` stays (`[LINK-TLP-FAILED]`) |
| `edgeguard_sync_link_rows_report_feed_without_ref` | Gauge | - | Links that attributes of a report feed (OTX, CISA ICS) stated in the last sync without naming a record of that feed: they keep their attribute's level, not a report node's. Expected 0 |

### Source-truthful Timestamp Pipeline

These counters observe the source-truthful first_seen / last_seen edge
architecture: they show which sources supply per-source timestamp claims
and which emit honest-NULL, and the failure-mode distribution of the
input-hardening layer (`coerce_iso`).

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `edgeguard_source_truthful_claim_accepted_total` | Counter | `source_id`, `field` | Per-source claim survived all layers and lands on `r.source_reported_first_at` / `r.source_reported_last_at`. `field ∈ {first_seen, last_seen}`. |
| `edgeguard_source_truthful_claim_dropped_total` | Counter | `source_id`, `reason`, `field` | Per-source claim did NOT make it onto the edge. `reason ∈ {source_not_in_allowlist, no_data_from_source, last_seen_before_first_seen}`. The last one is emitted (field `last_seen`) when a source's last_seen precedes its first_seen: the last_seen claim is dropped and first_seen is kept. `field ∈ {first_seen, last_seen}` — the first two reasons emit per-field (the relay-rejection drop and the honest-NULL drop appear in the same per-field denominator, so the operator query below is correct). Honest-NULL drops (source on the allowlist but supplied no value) ARE counted under `no_data_from_source` — non-zero baseline expected. |
| `edgeguard_source_truthful_coerce_rejected_total` | Counter | `reason` | `coerce_iso` input rejected. `reason ∈ {sentinel_epoch, malformed_string, overflow}`. No `source_id` label — `coerce_iso` is a pure utility called from many sites without source context. |
| `edgeguard_source_truthful_future_clamp_total` | Counter | - | Future-dated timestamp clamped to `now()`. Likely upstream feed bug or operator clock drift. The accompanying WARNING log carries the original value. |

**Cardinality control:** the `source_id` label is bounded by an
allowlist (~20 values: every reliable source plus a few intentionally-
rejected relays the operator wants visibility into). Anything outside
the allowlist collapses to `<other>`; `None` / empty collapses to
`<unknown>`. This caps storage at low hundreds of cells and prevents
a malformed or spoofed source tag from blowing up Prometheus.

**Operator queries:**

```promql
# Per-source acceptance rate (1.0 = source always supplies first_seen).
# Includes ALL drops in the denominator — both honest-NULL
# (no_data_from_source) and unreliable-source filter
# (source_not_in_allowlist) — so the rate reflects the full
# pipeline, not just the post-allowlist-filter slice.
rate(edgeguard_source_truthful_claim_accepted_total{field="first_seen"}[5m])
  /
(
    rate(edgeguard_source_truthful_claim_accepted_total{field="first_seen"}[5m])
  + sum without (reason) (
        rate(edgeguard_source_truthful_claim_dropped_total{field="first_seen"}[5m])
    )
)

# Relay-rejection visibility — count of unreliable-source drops per source
sum by (source_id) (
    rate(edgeguard_source_truthful_claim_dropped_total{reason="source_not_in_allowlist"}[5m])
)

# coerce_iso failure-mode distribution (spot a misbehaving collector)
sum by (reason) (rate(edgeguard_source_truthful_coerce_rejected_total[5m]))

# Spike alert: future-clamp rate > 1/min (likely upstream clock drift)
rate(edgeguard_source_truthful_future_clamp_total[5m]) > 1 / 60
```

### Source-truthful tag-impersonation defense

The tag-impersonation defense is defense-in-depth for the source-truthful timestamp pipeline. When `EDGEGUARD_TRUSTED_MISP_ORG_UUIDS` / `EDGEGUARD_TRUSTED_MISP_ORG_NAMES` is configured, the sync reads only events whose creator org is on the allowlist, and `edgeguard_sync_events_untrusted_creator` counts the others. The reader of the timestamps checks the creator once more; its rejections fire this counter, which stays 0 while the sync leaves such events out:

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `edgeguard_source_truthful_creator_rejected_total` | Counter | `source_id`, `reason` | Source-truthful claim refused because the parent MISP event's creator org failed the EdgeGuard trust allowlist. `reason ∈ {creator_org_not_allowlisted, creator_org_missing}`. |

**Operator alerts:**

```promql
# An event that looks like one of EdgeGuard's from an organisation
# that is not listed: an impersonation, or a list that misses the
# organisation of a collector's key (e.g. after a MISP migration).
# The sync's [FETCH] warning names the event ids.
edgeguard_sync_events_untrusted_creator > 0
```

**When neither allowlist env var is configured (the default), the trust check is bypassed, every source-truthful claim is accepted, and this counter never increments.**

### Defense-disabled state gauge

This gauge makes the "defense configured off" state observable to alert rules, not only to the startup log. See [`SECURITY_ROADMAP.md`](SECURITY_ROADMAP.md) for the full threat-model background and the Tier 3 fail-closed plan.

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `edgeguard_misp_tag_impersonation_defense_disabled` | Gauge | — | `1` when both allowlist env vars are empty (defense BYPASSED, all source-truthful claims accepted); `0` when at least one allowlist is populated (defense ACTIVE). Every process that imports `metrics_server` sets it from that process's environment when it loads the module. In the Compose deployment that is every Airflow process (the `metrics` service does not import it), and the newest write is served. After changing `EDGEGUARD_TRUSTED_MISP_ORG_UUIDS` / `EDGEGUARD_TRUSTED_MISP_ORG_NAMES` in `.env`, recreate the airflow service (`docker compose up -d airflow`); the gauge changes with the next task that runs. Restarting the `metrics` service has no effect. On a single-process install, restart the metrics server. |

**Suggested alert rule:**

```yaml
- alert: EdgeGuardMispTagImpersonationDefenseDisabled
  expr: edgeguard_misp_tag_impersonation_defense_disabled == 1
  for: 5m
  labels:
    severity: warning
  annotations:
    summary: MISP tag-impersonation defense is disabled
    description: |
      EdgeGuard is accepting source-truthful claims from MISP attributes
      without verifying the creator organization. Configure
      EDGEGUARD_TRUSTED_MISP_ORG_UUIDS and/or
      EDGEGUARD_TRUSTED_MISP_ORG_NAMES to enable the defense, then
      recreate the airflow service (docker compose up -d airflow; on a
      single-process install, restart the metrics server). See
      docs/SECURITY_ROADMAP.md.
```

This alert is a **backstop** for the startup `WARNING` log that fires on every process boot when the defense is disabled; it catches deployments whose log aggregator filters or suppresses that log.

## Using Metrics in Code

### Recording Collection

```python
from metrics_server import (
    record_collection,
    record_collection_duration,
    set_source_health
)

# Record successful collection
record_collection(
    source='otx',
    zone='global',
    count=100,
    status='success'
)

# Record duration
record_collection_duration('otx', 'global', 5.5)

# Set source health
set_source_health('otx', 'global', healthy=True)
```

### Recording MISP Push

```python
from metrics_server import record_misp_push

record_misp_push(
    source='nvd',
    zone='global',
    event_count=5,
    attr_count=50,  # accepted, not recorded
    duration=2.5
)
```

`record_misp_push` adds `event_count` to `edgeguard_misp_events_total` and observes `duration` in
`edgeguard_misp_push_duration_seconds`; it does not record `attr_count`.

### Recording Neo4j Sync

```python
from metrics_server import record_neo4j_sync

# Duration histogram and the last-success stamp read by EdgeGuardNeo4jSyncStale
record_neo4j_sync(node_counts={}, duration=30.0)
```

The DAG records both through `_record_successful_sync_metrics(duration)` after the scheduled sync and
after the baseline's full sync. Its `record_neo4j_node_counts()` reads the node count of every label
from the graph and sets `edgeguard_neo4j_nodes{label, zone="all"}`: after the scheduled sync, after the
sync DAG's enrichment, and for the baseline only after its enrichment, when the graph is complete.

### Recording Pipeline Errors

```python
from metrics_server import record_pipeline_error

try:
    run_collector()
except Exception as e:
    record_pipeline_error(
        task='collect_otx',
        error_type=type(e).__name__,
        source='otx'
    )
```

## Airflow Integration

### Method 0: Multi-process exposure (Docker Compose, the default)

Airflow's LocalExecutor runs every task in its own process, and a process's metrics registry lives
in that process's memory. So that the pipeline's counters and gauges reach Prometheus, the compose
deployment runs `prometheus_client` in its multi-process mode:

- `PROMETHEUS_MULTIPROC_DIR=/opt/airflow/metrics_multiproc` is set on the `airflow` service; every
  task process writes its metric values to memory-mapped files in that shared volume.
- The `metrics` service (`src/metrics_exporter.py`, same image) aggregates those files with
  `MultiProcessCollector` and serves `/metrics` on port 8001. Prometheus scrapes it as `metrics:8001`
  over `edgeguard_net`; the `127.0.0.1:8001` host publish is for local access. Task
  processes start no HTTP server in this mode; the `edgeguard_metrics_server` DAG exits
  immediately with a log line. At every scrape the service also reads Airflow's health endpoint
  ([Airflow Component Health](#airflow-component-health)).
- Gauges are declared with `multiprocess_mode="mostrecent"`: one series per label set, carrying
  the newest value written by any process. Counters, histograms and summaries are summed across
  processes, including processes that have exited.
- Compaction: `compact_multiproc_dir()` merges the files of exited processes into one file per
  type (`counter_merged.db`, `gauge_mostrecent_merged.db`, …) and deletes the originals. Tasks call
  it opportunistically from `ensure_metrics_server()` once more than 400 files exist; it is
  lock-guarded and must run inside the Airflow container (same PID namespace).
- Not exported in this mode: the `edgeguard_info` `Info` metric (unsupported by multi-process
  mode); every other metric is exported.

Methods 1 and 2 below describe the single-process server. Without `PROMETHEUS_MULTIPROC_DIR`,
neither exposes the pipeline's metrics: the server, in the metrics-DAG task or started by
`ensure_metrics_server()` in the first task process that binds the port, serves only its own
process's registry, and Method 2's server lives only as long as that task process. On a bare-metal
install, set `PROMETHEUS_MULTIPROC_DIR` and run the standalone server (Option A).

If the directory cannot be created or written (for example a volume mounted with the wrong ownership), the process logs an ERROR, removes `PROMETHEUS_MULTIPROC_DIR` from its own environment and keeps in-process metrics, so DAG parsing and task imports never fail because of metrics. The image creates `/opt/airflow/metrics_multiproc` owned by the `airflow` user so the named volume inherits writable ownership on first mount.

### Counter series start at 0

Prometheus' `increase()` and `rate()` do not count the value a series already holds in its first sample, and
the multi-process mode exports no `_created` sample that would mark where a series began. So every collector
task, at its start and before its collector runs, creates these series at 0 (`ensure_metrics_server()`, which
calls `start_series_at_zero()` in `src/metrics_server.py`):

- `edgeguard_indicators_collected_total{zone="global", status="success"}` for every collector name
  (`COLLECT_SOURCES_CANONICAL` in `src/collector_allowlist.py`), the series a run's count is added to;
- `edgeguard_report_pending_given_up_total` for `alienvault_otx` and `cisa_ics`;
- `edgeguard_sync_report_records_rejected_total` for `alienvault_otx` and `cisa_ics` and every `reason`
  (`rejected/event_id`, `rejected/event_name`, `rejected/org`, `rejected/org_untrusted`, `rejected/uuid`,
  `invalid/uuid`, `invalid/shape`, `invalid/schema`, `invalid/block`).

A series that exists keeps its value: the task adds 0. A task is a new process, so the series also come back
with the first collector task after the multi-process directory was emptied, and a run of one source creates
the series of every other source before that source's first run. `EdgeGuardNoIndicatorsCollected` therefore
counts the first run after a first deployment or an emptied directory. No gauge is set, so a source that never
runs has no `edgeguard_source_health` series and the alert does not fire for it. `run_neo4j_sync` creates the
series too (it calls `ensure_metrics_server()`), and so does the baseline's `full_neo4j_sync`. `check_sync_needed`, the
first task of every `edgeguard_neo4j_sync` run, also creates at 0 the series `EdgeGuardNeo4jSyncRunFailed` reads:
`edgeguard_pipeline_errors_total{source="edgeguard_neo4j_sync", error_type="task_failure"}` for every task of that DAG
(`_start_sync_failure_series_at_zero` in `dags/edgeguard_pipeline.py`). The `metrics` service does not: it only reads the directory,
and a process that keeps running cannot put a series back once its file was removed with the directory's
contents.

The 0 counts only when Prometheus reads it before a run adds to the series. Two cases are left, and in both
`EdgeGuardNoIndicatorsCollected` fires for the source until its next run adds to the series:

- a collector task that adds its count within one scrape interval (30 s) of the first collector task after the
  directory was emptied, or of a new deployment;
- a Prometheus that starts with an empty database after sources have run (for example a monitoring stack started
  later, or its data volume removed): its first sample of each series is the count.

### DAG run in progress

`edgeguard_dag_run_in_progress_start_timestamp{dag_id}` (read by `EdgeGuardDAGRunStuck`) is written
by the Airflow listener plugin `plugins/edgeguard_dag_run_state.py`, not by the DAG code.
`docker-compose.yml` mounts `./plugins` at `/opt/airflow/plugins` and sets
`AIRFLOW__CORE__PLUGINS_FOLDER` to it; `docker compose exec airflow airflow plugins` lists
`edgeguard_dag_run_state` when it is loaded.

| Hook | Called by | Value |
|------|-----------|-------|
| `on_dag_run_running` | the scheduler, when it starts a run (a cleared run included) | the run's `start_date` |
| `on_dag_run_success` / `on_dag_run_failed` | the scheduler, when it ends a run (also at the `dagrun_timeout`) | `0`, or the start time of another run of the DAG still running (read from the metadata database in a session of its own) |
| `on_dag_run_success` / `on_dag_run_failed` | the API server, when a run is marked successful or failed by hand: UI "Mark run as …", `PATCH /api/v2/dags/{dag_id}/dagRuns/{run_id}`, `python src/edgeguard.py dag kill` | `0`, or the start time of another run of the DAG still running (read from the metadata database in a session of its own) |

The scheduler calls its hooks in the scheduling loop, in order, so a run's end is written before the
next run of the same DAG starts. The end hooks read the DAG's running runs in a session of their own,
because with the scheduler's session they would stop the scheduler at the end of every run. The mark is
written by listener hooks, not by DAG-level success and failure callbacks, because Airflow 3 runs
none of those callbacks when a run's state is set through the UI or the API, and the DAG processor
runs them asynchronously, so a late callback could clear the mark of the next run.

The hooks write only in the multi-process mode (`PROMETHEUS_MULTIPROC_DIR`): the scheduler and the
API server are not the process that serves `/metrics`. While a listener plugin is loaded, Airflow
refuses a DAG with a deferrable task that sets `end_from_trigger=True`; no EdgeGuard task does.

A run **deleted** while in progress fires no hook; its mark stays until the DAG's next run starts.
To clear it at once (here for the baseline):

```bash
docker compose exec airflow python -c \
  "from metrics_server import DAG_RUN_START; DAG_RUN_START.labels(dag_id='edgeguard_baseline').set(0)"
```

### Method 1: Separate Metrics DAG

Create a dedicated DAG that runs the metrics server:

```python
# dags/edgeguard_metrics.py
from airflow import DAG

# Airflow 3.x: PythonOperator is provided by apache-airflow-providers-standard.
from airflow.providers.standard.operators.python import PythonOperator
from datetime import datetime

from metrics_server import start_metrics_server

def run_metrics_server():
    """Run the metrics server (blocking)."""
    server = start_metrics_server(threaded=False)

with DAG(
    'edgeguard_metrics',
    schedule=None,  # Airflow 3 takes `schedule`, not `schedule_interval`
    start_date=datetime(2024, 1, 1),
    catchup=False,
) as dag:
    
    metrics_task = PythonOperator(
        task_id='metrics_server',
        python_callable=run_metrics_server,
    )
```

### Method 2: Embedded via `ensure_metrics_server()` helper

The main pipeline DAG (`edgeguard_pipeline.py`) provides an `ensure_metrics_server()` helper that starts the server lazily within a task — never at module parse time:

```python
def ensure_metrics_server():
    """Start metrics server inside a task, not at DAG parse time."""
    global _metrics_server_instance
    if _metrics_server_instance is None:
        from metrics_server import start_metrics_server
        _metrics_server_instance = start_metrics_server(threaded=True)
    return _metrics_server_instance
```

> **Never** call `start_http_server()` at the module level of a DAG file. DAG files are parsed every 30 seconds by the Airflow scheduler, which would repeatedly attempt to bind the metrics port.

## Alerting

### Built-in Alert Rules

`prometheus/alerts.yml` is the canonical source of truth; it
defines **55 alert rules** and 3 recording rules in nine groups
(`edgeguard_collection`, `edgeguard_circuit_breaker`, `edgeguard_health`,
`edgeguard_pipeline`, `edgeguard_containers`, `edgeguard_sync_integrity`,
`edgeguard_neo4j`, `edgeguard_host_disk`,
`edgeguard_pipeline_observability`). The
table below highlights the **operator-relevant** subset; for the full
list, grep `prometheus/alerts.yml` directly. Preflight (`scripts/preflight_baseline.sh`
`[7]`) enforces a floor of `≥ 11` rules.

| Alert | Condition | Severity |
|-------|-----------|----------|
| `EdgeGuardCollectionHighFailureRate` | >20% failure rate | warning |
| `EdgeGuardCollectionStale` | No success for longer than twice the collector's cadence (OTX 2 h; CISA, VirusTotal 9 h; NVD 17 h; daily sources 26 h; `misp_to_neo4j`, the MISP→Neo4j sync, daily at 03:00 UTC, 33 h: the rest of a run after its last connect, every task at its limit (31 h 15 min; the next run starts when it ends), plus the attempts of the tasks before the next connect (32 min) — recording rule `edgeguard:collector_max_stale_seconds`) | critical |
| `EdgeGuardNoIndicatorsCollected` | No indicator from a healthy source in 26 hours. A source whose last run was `not_modified` (HTTP 304, MITRE's unchanged bundle) or `skipped` (no API key, not in `EDGEGUARD_COLLECT_SOURCES`, a baseline in progress, a transient error) is left out (`edgeguard_collector_last_run_outcome`); a source whose last run succeeded and collected nothing still fires. The counter's series start at 0 before a source's first run ([Counter series start at 0](#counter-series-start-at-0)), so the first run after a first deployment or an emptied multi-process directory is counted | warning |
| `EdgeGuardSourceAccessDenied` | A collector was skipped with `reason_class=*_auth_denied` in the last 25 hours: the provider refuses the request (rejected or revoked API key, blocked client). The task is green and nothing is collected; check with `python src/source_key_check.py` | warning |
| `EdgeGuardOtxRetryPulsesWaiting` | `edgeguard_otx_retry_pulses > 0` and the oldest pulse on the OTX retry list first failed more than 24 hours ago (`edgeguard_otx_retry_oldest_failure_timestamp_seconds`), for 30m: its items have failed up to one retry per run (more when Airflow retries a red run) while the cursor and the other pulses moved on. Nothing is lost yet; find the cause in the `collect_otx` log ([RUNBOOK.md](RUNBOOK.md), "OTX retry backlog and given-up pulses"), where `EdgeGuardDAGRunFailures` and `EdgeGuardSourceUnhealthy` firing for the same runs are explained | warning |
| `EdgeGuardOtxRetryPulsesGivenUp` | `edgeguard_otx_retry_given_up_total` rose in the last 24 hours, or appeared for the first time: OTX pulses left the retry list without being stored (`EDGEGUARD_OTX_RETRY_MAX_DAYS`, `EDGEGUARD_OTX_RETRY_MAX_PULSES`) and no scheduled run collects them. Warning, not critical: the loss is bounded to the pulses the `[OTX-RETRY-GAVE-UP]` lines name, holds nothing else back, and a baseline whose window reaches their `modified` collects them once the cause is fixed; for pulses given up by age `EdgeGuardOtxRetryPulsesWaiting` has fired for six days before, and pulses given up beyond the cap mean the list overflowed | warning |
| `EdgeGuardReportPendingWaiting` | `edgeguard_report_pending_records > 0` for a source and the record that has waited longest on its `report_pending` list first failed more than 24 hours ago, for 30m: the record's MISP Event Report push keeps failing, so MISP and the graph lack the record (its items are in MISP) | warning |
| `EdgeGuardReportPendingGivenUp` | `edgeguard_report_pending_given_up_total` rose for a source in the last 24 hours, or appeared for the first time: report records left the `report_pending` list without reaching MISP (`EDGEGUARD_REPORT_PENDING_MAX_DAYS`); the `[REPORT-GAVE-UP]` lines name them | warning |
| `EdgeGuardCircuitBreakerOpen` | Circuit open | critical |
| `EdgeGuardCircuitBreakerHalfOpen` | `edgeguard_circuit_breaker_state == 1` for 5m: the breaker of the `service` label is testing recovery | warning |
| `EdgeGuardConsecutiveFailuresHigh` | `edgeguard_consecutive_failures > 5` for 5m: more than five calls in a row failed for the `service` label | warning |
| `EdgeGuardServiceDown` | Health check fail | critical |
| `EdgeGuardMISPUnhealthy` | `edgeguard_misp_health{check_type!="workers"} == 0` for 2m: the MISP `api` or `database` health check failed (a failed `workers` check is left out: workers are optional, MISP is then degraded) | critical |
| `EdgeGuardMetricsEndpointDown` | `up{job="edgeguard"} == 0` for 15m: Prometheus cannot scrape the EdgeGuard `/metrics` endpoint (`metrics:8001`); check that the `metrics` service runs and that the monitoring stack was started together with `docker-compose.yml` (`make monitoring`), so Prometheus is on `edgeguard_net`. While it fires, the alerts on EdgeGuard metrics cannot fire | warning |
| `EdgeGuardAirflowSchedulerDown` | `edgeguard_airflow_component_healthy{component="scheduler"} == 0` for 5m: Airflow reports its scheduler not healthy: no heartbeat within its health-check threshold, or the API server cannot read the metadata database (`metadatabase` is then `0` too). No task starts, and a DAG run shown as running neither progresses nor reaches its `dagrun_timeout`, which only the scheduler enforces. Restore the metadata database first when it is down, then restart Airflow without triggering or pausing the DAG; a task still running at the restart runs again from its start ([RUNBOOK.md](RUNBOOK.md), "Airflow scheduler or triggerer stopped") | critical |
| `EdgeGuardAirflowComponentUnhealthy` | `edgeguard_airflow_component_healthy{component!="scheduler"} == 0` for 10m: the triggerer, the DAG processor or the metadata database (the alert's `component` label) is reported unhealthy. No EdgeGuard DAG defers a task to the triggerer, and a stopped DAG processor stops the parsing of the DAG files: restart Airflow when no DAG run is in progress. An unhealthy metadata database is restored first | warning |
| `EdgeGuardAirflowHealthUnreachable` | `edgeguard_airflow_health_up == 0` for 10m: the metrics server has no answer from Airflow's health endpoint (container or API server down, or not reachable), so the scheduler state is unknown and `EdgeGuardAirflowSchedulerDown` cannot fire | warning |
| `EdgeGuardPipelineDurationHigh` | The 95th percentile of `edgeguard_pipeline_duration_seconds` over 5 minutes, per `pipeline_type`, above 300 s for 5m: the incremental runs take longer than usual | warning |
| `EdgeGuardDAGRunFailures` | More than 3 failed collector or sync task attempts in one hour, across all DAGs (all counted under `dag_id="edgeguard_pipeline"`, see `edgeguard_dag_runs_total`) | warning |
| `EdgeGuardDAGRunStuck` | A DAG run marked in progress longer than its `dagrun_timeout` plus 15 minutes (`edgeguard:dag_run_max_seconds`; pipeline 5 h 45 min, medium 5 h 15 min, low and daily 8 h 45 min, Neo4j sync 68 h 15 min, baseline 32 h 15 min). The scheduler fails a run at its timeout and its listener hook clears the mark; a run marked failed or successful by hand (UI, `PATCH dagRuns`, `edgeguard dag kill`) is cleared by the API server's hook. When the run that ends is not the DAG's run in progress (an older run marked failed by hand), the mark keeps the start of the run still running. The alert therefore means a run the scheduler did not end, a run deleted while in progress, or a listener plugin that is not loaded (see [DAG run in progress](#dag-run-in-progress)); a scheduler that has stopped is reported within minutes by `EdgeGuardAirflowSchedulerDown` | critical |
| `EdgeGuardDAGLastSuccessStale` | No successful task for longer than one schedule interval plus the DAG's `dagrun_timeout` (`edgeguard:dag_max_success_gap_seconds`: `edgeguard_pipeline` 6 h, `edgeguard_medium_freq` 9 h, `edgeguard_low_freq` 16 h 30 min). The limits are per DAG because a single 6 h limit would fire about 1.5 h of every 8 h for `edgeguard_low_freq`. `edgeguard_daily` has `EdgeGuardDailyDAGStale` (25 h) | warning |
| `EdgeGuardNeo4jSyncStale` | No MISP→Neo4j sync (scheduled or baseline) completed in 57 hours at the default 8-hour limit of `run_neo4j_sync` (`EDGEGUARD_NEO4J_SYNC_TIMEOUT_HOURS`): syncs have stopped (the scheduler down, the DAG paused, a baseline lock left behind, a guard that keeps skipping). `edgeguard_neo4j_sync` runs daily at 03:00 UTC, one run at a time, and skips a run only when the last sync started at or after the latest 02:00 UTC. The longest gap between two successful syncs is the rest of a run after its sync, every task at its limit (31 h 15 min; the next run starts when it ends), plus the longest run of the next sync: 32 min of `check_sync_needed` / `neo4j_health_check` attempts and three attempts of `run_neo4j_sync` at its limit with two 5-minute retry delays (55 h 57 min in all at 8 hours). One lost daily run does not reach it. The threshold follows the limit: each attempt records it in `edgeguard_neo4j_sync_task_limit_seconds` when it starts, and each hour above 8 adds 3 hours (205200 + 10800 × (N − 8) seconds for a limit of N hours; 57 hours while no attempt has recorded a limit) | warning |
| `EdgeGuardNeo4jSyncRunFailed` | A task of `edgeguard_neo4j_sync` failed on its last attempt in the last 26 hours: `edgeguard_pipeline_errors_total{source="edgeguard_neo4j_sync", error_type="task_failure"}` rose (counted by the failure callback once per task after its retries; a task that succeeds on a retry is not counted; `check_sync_needed` creates the series of every task of the DAG at 0, see *Counter series start at 0*). That daily run did not complete, and one lost run already takes the oldest record not yet in the graph to 48 hours plus the run. 26 hours outlast the 24 hours to the next run. At the default 8-hour limit of `run_neo4j_sync` a sync that keeps timing out fails again within 24 h 42 min, so the alert stays on; from a limit of 9 hours, or when a fast failure is followed by a run that times out, it can clear between two failures, and `EdgeGuardNeo4jSyncStale` (which follows the limit) reports a sync that keeps failing. The alert clears 26 hours after the last failure, also when a later run succeeded. Labels `source` and `task` | warning |
| `EdgeGuardNeo4jFullSyncRequestPending` | A requested full MISP→Neo4j sync (Airflow Variable `NEO4J_FULL_SYNC=true`) failed on its last attempt in the last 3 days: `edgeguard_pipeline_errors_total{task="run_neo4j_sync", error_type="full_sync_request_pending"}` rose, or appeared for the first time. The Variable stays set, so every scheduled run is a full sync again and no incremental sync runs until one succeeds. The alert clears 3 days after the last failure, also when the request was resolved earlier (silence it then); see [RUNBOOK.md](RUNBOOK.md), "Requesting a full MISP → Neo4j sync" | warning |
| `EdgeGuardContainerRestartLoop` | >3 container restarts in 1 hour (requires cAdvisor) | critical |
| `EdgeGuardSyncEventsFailed` | Any MISP event in the last sync landed in `events_failed` | critical |
| `EdgeGuardSyncCoverageGap` | `events_index_total ≠ events_processed + events_failed` — silent skip detected | critical |
| `EdgeGuardSyncPagedFetchIncomplete` | `edgeguard_sync_events_paged_incomplete > 0` for 10m: the last sync fetched an event in pages and received fewer attribute rows than the MISP index lists. The rows received are synced and the run is green; an incremental sync does not write the missed rows, so after fixing the cause request a full sync ([RUNBOOK.md](RUNBOOK.md) § *Large MISP events fetched in pages*) | warning |
| `EdgeGuardSyncReportRecordsRejected` | `edgeguard_sync_report_records_rejected_total` rose for a source in the last 4 days (the longest gap between two syncs that count a row, about 64 h at the default limit of the daily sync), or appeared for the first time: the MISP→Neo4j sync did not take report rows into the graph because they failed binding or could not be read (`[REPORT-SYNC-REJECTED]`, `[REPORT-SYNC-INVALID]`, `[REPORT-SYNC-ITEM]` for an item that is no report row; the `reason` label names the step). Single rows leave the run green ([RUNBOOK.md](RUNBOOK.md) § *Report records in the MISP → Neo4j sync*) | warning |
| `EdgeGuardSyncReportErrors` | `edgeguard_sync_report_errors > 0` for 10m: report steps of the last sync failed (listing, writer organisation, node states, node write, links, reconcile); the run failed and kept `last_sync` | warning |
| `EdgeGuardSyncRetractionFailed` | `edgeguard_sync_record_retraction_errors > 0` for 10m: the last sync did not take off the graph what MISP no longer holds (above the limit, or a failed read or write); the run failed and kept `last_sync` | warning |
| `EdgeGuardSyncEventsIncomplete` | `edgeguard_sync_events_incomplete` above 1% of `edgeguard_sync_events_index_total` for 10m: these events brought fewer attributes than the MISP index counts, so nothing is removed for them | warning |
| `EdgeGuardLinkRemovalRefused` | `edgeguard_link_removal_refused_total` rose for a kind in the last 26 hours, or appeared for the first time: a compile pass of the link compiler closed the kind's stale links instead of deleting them and failed (too many links lost every record, or an unhealthy report feed; `[LINK-COMPILE-REFUSED]`, `[LINK-COMPILE-INPUT]`). Find the cause before raising `EDGEGUARD_LINK_REMOVAL_MAX_SHARE` for one run ([CONFIGURATION.md](CONFIGURATION.md#relationship-build)) | warning |
| `EdgeGuardLinkInputsOversize` | `edgeguard_link_inputs_oversize_total` rose for a list in the last 26 hours, or appeared for the first time: a write of the MISP→Neo4j sync left a `SOURCED_FROM` `record_tlps` or `link_facts` list above its bound (stored whole; acceptance check 18f fails; `[LINK-INPUTS-OVERSIZE]` names the node and source uuids) | warning |
| `EdgeGuardNeo4jLabelDropBig` | Per-label node count dropped >50% against the same label a day earlier (`offset 1d`); fed by the node counts recorded after every sync (the Grafana panel "Neo4j Node Count Change (24 h) by Label" shows the same comparison) | critical |
| `EdgeGuardNeo4jNodesLow` | `sum(edgeguard_neo4j_nodes) < 100` for 1h: the graph holds fewer than 100 nodes (emptied, or never loaded) | warning |
| `EdgeGuardMispBatchPermanentFailure` | MISP push 5xx exhausted retries | critical |
| `EdgeGuardMispPushStopped` | `edgeguard_misp_push_stopped_total` rose in the last hour, or appeared for the first time: a MISP push stopped because MISP kept failing for longer than its cap (`EDGEGUARD_MISP_PUSH_MAX_FAILING_SEC`, 900 s; the baseline's `EDGEGUARD_MISP_PUSH_MAX_FAILING_SEC_BASELINE`, 3600 s); the items not sent count as failed and wait for a later run ([RUNBOOK.md](RUNBOOK.md), "MISP push stopped (MISP kept failing)") | critical |
| `EdgeGuardMispSustainedBackoff` | MISP push backoff fired >1× in 15m | warning |
| `EdgeGuardMispEventAttributesTruncated` | `MISPCollector.collect` sliced an event to `MAX_ATTRIBUTES_PER_EVENT` (500) attributes, and the rest of the event is lost. No pipeline path runs `MISPCollector` (`src/run_pipeline.py` leaves it out, no DAG uses it), so the rule does not fire; the sync's deferral of events above `EDGEGUARD_MAX_EVENT_ATTRIBUTES` does not fire it either | warning |
| `EdgeGuardBuildRelationshipsSilentDeath` | A MISP→Neo4j sync completed between 15 h 25 min and 36 h ago (`edgeguard_neo4j_sync_last_success_timestamp`) and no build_relationships completion has been stamped since (`edgeguard_build_relationships_last_completion_timestamp`). build_relationships runs after the sync in both the scheduled sync DAG and the baseline; every attempt is limited to 5 h and the scheduled DAG retries twice, 5 min apart, so the rule waits until every attempt has ended (15 h 10 min) plus 15 min. The sync DAG's build_relationships skips while a baseline holds the baseline lock, so a sync that started before the lock is followed by no completion: the rule is silent while an `edgeguard_baseline` run is in progress (`edgeguard_dag_run_in_progress_start_timestamp{dag_id="edgeguard_baseline"} > 0`) and fires after a baseline that ended before its own full sync and build_relationships | critical |
| `EdgeGuardApocBatchPartial` | apoc.periodic.iterate reported per-row errors | warning |
| `EdgeGuardMispFetchFallbackActive` | `sum by (branch) (rate(...{outcome="engaged"}[10m])) > 0` for 10m. Sustained engagement of the PyMISP / requests-restSearch fallback signals the primary `/events/index` is broken. | warning |
| `EdgeGuardMispFetchFallbackHardError` | `sum by (branch) (rate(...{outcome="hard_error"}[5m])) > 0` for 1m. A fallback branch (PyMISP or restSearch) raised the `_MispFallbackHardError` sentinel in `src/run_misp_to_neo4j.py` (errors payload, unexpected shape, non-200 mid-pagination, or cap hit). The baseline's `full_neo4j_sync` has no retry, so its run has failed; the scheduled `run_neo4j_sync` is retried twice, 5 minutes apart. The primary `/events/index` listing raises the same sentinel on a failed later page or a non-listing answer, and a listing cut at the page cap fails the run; these failures do not increment the counter and show only as a failed `run_neo4j_sync` (and, if they persist, as `EdgeGuardNeo4jSyncStale`). | critical |
| `EdgeGuardDiskFree15Pct` | Less than 15% free on a host filesystem (node-exporter; tmpfs, overlay and devtmpfs left out) for 10m: the next baseline will likely take it below 5%. Prune Airflow logs older than 30 days or expand the volume | warning |
| `EdgeGuardDiskFree5Pct` | Less than 5% free on a host filesystem for 2m: writes to Neo4j and MISP are about to fail. Pause the scheduled DAGs (`airflow dags pause <dag_id>`, as in [RUNBOOK.md](RUNBOOK.md) § *Baseline-day protocol*), then prune or expand the volume | critical |
| `EdgeGuardInodesFree10Pct` | Less than 10% of the inodes free on a host filesystem for 10m: the Airflow logs create many small files and can exhaust the inodes before the bytes. Prune the logs | warning |

What the sync-integrity, build_relationships and MISP-fallback alerts catch:
- **`SyncEventsFailed` / `SyncCoverageGap` / `Neo4jLabelDropBig`** — catch MISP events the MISP→Neo4j sync skips silently, and large drops in a label's node count.
- **`SyncPagedFetchIncomplete`** — reports events fetched in pages with fewer attribute rows than the MISP index lists, which leave the run green.
- **`BuildRelationshipsSilentDeath` / `ApocBatchPartial`** — surface a `build_relationships` run that dies silently after the sync, and APOC partial-batch responses.
- **`MispEventAttributesTruncated`** — surfaces events `MISPCollector` sliced to 500 attributes; no pipeline path runs `MISPCollector`, so it does not fire.
- **`MispFetchFallbackActive` / `MispFetchFallbackHardError`** — see § "MISP fetch fallback" in [`docs/RUNBOOK.md`](RUNBOOK.md) § 8 for triage.

The invariant the `EdgeGuardSyncCoverageGap` alert guards and the count `EdgeGuardSyncPagedFetchIncomplete` reads are set by `record_sync_event_accounting` (`src/metrics_server.py`), which `MISPToNeo4jSync.run` calls on every exit path once it has connected (see *MISP Sync Event Accounting* above).

### Alertmanager notifications

`prometheus/alertmanager.yml` loads without any secret. The Slack incoming-webhook URL is read from
a file when a Slack notification is sent (`slack_api_url_file: /etc/alertmanager/secrets/slack_api_url`);
every Slack receiver (`critical`, `team-platform`) inherits it. The configuration carries no inline
URL because Alertmanager v0.28 refuses an empty `slack_api_url: ''` at startup (unsupported scheme)
and restarts in a loop under the `alerts` profile.

To deliver to Slack:

```bash
# One line: the incoming-webhook URL. prometheus/secrets/ is ignored by git except its .gitignore.
printf '%s\n' 'https://hooks.slack.com/services/…' > prometheus/secrets/slack_api_url
# The Alertmanager image runs as uid 65534 (nobody); the file must be readable by it. chmod first:
# after the chown only root may change the mode.
chmod 0400 prometheus/secrets/slack_api_url && sudo chown 65534 prometheus/secrets/slack_api_url
docker compose -f docker-compose.yml -f docker-compose.monitoring.yml --profile alerts up -d alertmanager
```

`docker-compose.monitoring.yml` mounts `./prometheus/secrets` read-only at
`/etc/alertmanager/secrets`. Without the file Alertmanager starts and serves its UI and API; each
Slack delivery fails and is logged, and the other receivers are unaffected. The e-mail receivers
(`smtp_smarthost: localhost:587`, `*@edgeguard.local`) and the PagerDuty key
(`${EDGEGUARD_PAGERDUTY_INTEGRATION_KEY}`, refused by `scripts/preflight_baseline.sh` check [7b]
until it is rendered, a warning where Alertmanager does not run) are placeholders to replace for a deployment.

### Reloading Prometheus after editing `alerts.yml`

Prometheus loads alert rules at startup. After you edit `prometheus/alerts.yml`:

```bash
# Validate the rules first (syntax + expression). Both files: the prometheus service is defined in
# docker-compose.monitoring.yml only.
docker compose -f docker-compose.yml -f docker-compose.monitoring.yml exec prometheus \
  promtool check rules /etc/prometheus/alerts.yml

# Hot-reload without restarting Prometheus (requires --web.enable-lifecycle).
curl -X POST http://localhost:9090/-/reload
```

If `--web.enable-lifecycle` is not set, restart the container:
`docker compose -f docker-compose.yml -f docker-compose.monitoring.yml restart prometheus`.

`docker-compose.monitoring.yml` mounts `prometheus/alerts.yml` as a single file. A `git pull`, a
`git checkout` or a `sed -i` writes a new file in its place; on a Linux Docker host the running
container keeps reading the previous file, so `/-/reload` reloads the previous rules. After such a
change, restart the container with the command above and check the rules at
`http://localhost:9090/rules`.

### Custom Alerts

Add custom alerts to `prometheus/alerts.yml`:

```yaml
groups:
  - name: custom
    rules:
      - alert: MyCustomAlert
        expr: edgeguard_indicators_collected_total > 1000000
        for: 5m
        labels:
          severity: info
        annotations:
          summary: "Milestone reached"
```

## Troubleshooting

### Metrics Not Appearing

1. Check metrics server is running:
   ```bash
   curl http://localhost:8001/health
   curl http://localhost:8001/metrics
   ```

2. Check Prometheus targets:
   - Open http://localhost:9090/targets
   - Ensure the `edgeguard` target is UP. `node-exporter` and `cadvisor` are DOWN unless the stack
     was started with `--profile host-monitoring` (Linux hosts). While they are down, the host disk alerts
     (`EdgeGuardDiskFree15Pct`, `EdgeGuardDiskFree5Pct`, `EdgeGuardInodesFree10Pct`) and
     `EdgeGuardContainerRestartLoop` cannot fire: watch the disk space of the host by hand

3. Check Prometheus can reach the server:
   ```bash
   docker exec edgeguard_prometheus wget -qO- http://metrics:8001/metrics | head
   ```
   A `bad address 'metrics'` answer means Prometheus is not attached to `edgeguard_net`: start the
   monitoring stack with both compose files (`make monitoring`).

### Grafana Dashboard Not Loading

1. Check Grafana logs:
   ```bash
   docker logs edgeguard_grafana
   ```

2. Verify dashboard provisioning:
   ```bash
   docker exec edgeguard_grafana ls -la /var/lib/grafana/dashboards/
   ```

3. Manually import the dashboard if needed

### High Memory Usage

Resource limits are pre-configured in `docker-compose.monitoring.yml`:

| Service | Memory Limit |
|---------|-------------|
| Prometheus | 1 GB |
| Grafana | 512 MB |
| Alertmanager | 256 MB |

To further reduce usage:

1. Reduce Prometheus retention:
   ```yaml
   # In docker-compose.monitoring.yml
   command:
     - '--storage.tsdb.retention.time=7d'  # the file sets 15d
   ```

2. Increase scrape intervals:
   ```yaml
   scrape_interval: 60s  # prometheus/prometheus.yml sets 30s
   ```

## Maintenance

### Backup Grafana Dashboards

```bash
# Export dashboard
# with GRAFANA_ADMIN_PASSWORD (and GRAFANA_ADMIN_USER, if set) exported from .env
curl -u "${GRAFANA_ADMIN_USER:-admin}:${GRAFANA_ADMIN_PASSWORD}" http://localhost:3000/api/dashboards/uid/edgeguard-overview > backup-dashboard.json
```

### Upgrade

```bash
# Pull the monitoring images
docker compose -f docker-compose.yml -f docker-compose.monitoring.yml pull prometheus grafana alertmanager

# Recreate containers
docker compose -f docker-compose.yml -f docker-compose.monitoring.yml up -d
```

### Cleanup

The monitoring services share the Compose project of the application stack, so name them:
`down` on the two files would also stop Neo4j, Airflow and the APIs, and `down -v` would delete their
volumes.

```bash
# Stop and remove the monitoring services only
docker compose -f docker-compose.yml -f docker-compose.monitoring.yml rm -s -f prometheus grafana alertmanager node-exporter cadvisor

# Remove the monitoring volumes (WARNING: deletes the Prometheus history and the Grafana state)
docker volume ls --filter name=prometheus_data --filter name=grafana_data --filter name=alertmanager_data
docker volume rm <project>_prometheus_data <project>_grafana_data <project>_alertmanager_data
```

## Security Considerations

1. **Change default passwords** in production
2. **Use HTTPS** for external access
3. **Limit network access** to metrics endpoints
4. **Enable authentication** on metrics server if exposed externally
5. **Review alert rules** to prevent alert fatigue

## Reference

- [Prometheus Documentation](https://prometheus.io/docs/)
- [Grafana Documentation](https://grafana.com/docs/)
- [PromQL Query Guide](https://prometheus.io/docs/prometheus/latest/querying/basics/)

---

_Last updated: 2026-12-27_

## History

- 2026-12-27 — `edgeguard_misp_unmapped_source_tags_total`: the tags of restricted attributes share one label.
- 2026-12-25 — The dashboard has no panel or query on a metric nothing writes (`edgeguard_misp_attributes_total`, `edgeguard_dag_run_duration_seconds`); which targets are down by design.
- 2026-12-25 — Source label values: the job `virustotal_enrich` is gone with the older VirusTotal module.
- 2026-12-24 — Gauge `edgeguard_sync_events_untrusted_creator`; the example alert on impersonated events reads it (it read `edgeguard_source_truthful_creator_rejected_total`).
- 2026-12-24 — The gauges `edgeguard_sync_record_entries`, `edgeguard_sync_record_retraction_errors` and `edgeguard_sync_events_incomplete`, with the alerts `EdgeGuardSyncRetractionFailed` and `EdgeGuardSyncEventsIncomplete`.
- 2026-12-23 — `edgeguard_sync_link_tlp_unjoined_links` counts the links the sync's settle compiled; it read 0 since the report-stated kinds moved to the link compiler.
- 2026-12-23 — The `kind` label of the link compiler's metrics also takes `EXPLOITS:Indicator->Vulnerability` and `EXPLOITS:Indicator->CVE`; `edgeguard_neo4j_relationships` has no `exploits_vuln` and `exploits_cve` rows (the kinds' rows are `compile_exploits_indicator_vulnerability` and `compile_exploits_indicator_cve`).
- 2026-12-23 — The `kind` label of the link compiler's metrics also takes `USES_MALWARE:ThreatActor->Malware`, `USES_TOOL:ThreatActor->Tool`, `EXPLOITS:ThreatActor->CVE` and `EXPLOITS:Malware->CVE`; `edgeguard_neo4j_relationships` has no `uses_malware` and `uses_tool` rows (the kinds' rows are `compile_uses_malware_threatactor_malware` and `compile_uses_tool_threatactor_tool`).
- 2026-12-23 — The `kind` label of the link compiler's metrics also takes `USES_TECHNIQUE:Indicator->Technique`; `edgeguard_neo4j_relationships` has no `indicator_uses_technique` row (the kind's row is `compile_uses_technique_indicator_technique`).
- 2026-12-23 — `edgeguard_otx_technique_link_removal_refused_total` is the former name of `edgeguard_link_removal_refused_total` for the technique links of actors and malware (one release).
- 2026-12-23 — The `kind` label of the link compiler's metrics also takes `IN_TACTIC:Technique->Tactic`, `SUBTECHNIQUE_OF:Technique->Technique` and `IMPLEMENTS_TECHNIQUE:Tool->Technique`.
- 2026-12-21 — Label `kind` on `edgeguard_sync_link_tlp_links_settled` and `edgeguard_link_entries_malformed_total`: the kind the link compiler wrote or read, empty otherwise. The series of `INDICATES` summed Indicator → Malware and Indicator → CVE; a query that wants the old value sums by `rel_type` or by `read`. The settled links of `ATTRIBUTED_TO` and `INDICATES` moved to the series with a `kind`.
- 2026-12-20 — Link compiler (S2c follow-up): `edgeguard_link_entries_malformed_total{read}` counts an entry when it is not of the entry form, whether or not it parses, a repeated key included; a kind's batches count the entries on their start nodes once per pass (a compile's plan batches; they also counted after every compile batch, so a compile counted each entry twice and a retried batch again). The `levels map` read is said to read only the report feeds that have report nodes (a corrupt entry on a report feed without them forces none of the feed's refs red).
- 2026-12-19 — Link compiler (S2c): `ATTRIBUTED_TO` and both `INDICATES` kinds are compiled, so `edgeguard_link_removal_refused_total{kind}` and `edgeguard_link_compile_seconds{kind,pass}` carry them; `edgeguard_sync_link_tlp_links_settled` counts, for `ATTRIBUTED_TO` and `INDICATES`, the links the settle compiled (written, deleted or closed) instead of the links the settler visited; new counter `edgeguard_link_entries_malformed_total{read}` (with `read` = `levels map` the skipped entries' edges' refs read red); the technique-link counter stays one release as an alias.
- 2026-12-19 — Built-in Alert Rules: rows for the nine alerts the table left out (`EdgeGuardCircuitBreakerHalfOpen`, `EdgeGuardConsecutiveFailuresHigh`, `EdgeGuardMISPUnhealthy`, `EdgeGuardMetricsEndpointDown`, `EdgeGuardNeo4jNodesLow`, `EdgeGuardDiskFree15Pct`, `EdgeGuardDiskFree5Pct`, `EdgeGuardInodesFree10Pct`) and `EdgeGuardPipelineDurationHigh`; the `virustotal_enrich` job is the legacy `/files` collector, not a re-enrichment of the hashes in MISP. Link compiler (S2a): the counter `edgeguard_link_removal_refused_total{kind}` and the gauge `edgeguard_link_compile_seconds{kind,pass}`, set by the compile passes (a refusal of an OTX technique kind also counts in `edgeguard_otx_technique_link_removal_refused_total`); the alerts `EdgeGuardLinkRemovalRefused` and `EdgeGuardLinkInputsOversize` (warning, any increase in 26 hours; 53 alert rules); `edgeguard_link_inputs_oversize_total` now has an alert.
- 2026-12-19 — Link records (S1b): the counter `edgeguard_link_inputs_oversize_total{list}` (a `SOURCED_FROM` record or fact list above its bound, stored whole, counted once per edge and list per run; no alert).
- 2026-11-30 — OTX technique links: the counter `edgeguard_otx_technique_link_removal_refused_total{rel_type}` (a removal refused by the share guard of steps 5b and 6b; no alert: the step fails).
- 2026-11-29 — Feed-link levels: the gauges `edgeguard_sync_link_tlp_links_settled`, `edgeguard_sync_link_tlp_refs`, `edgeguard_sync_link_tlp_missing_refs`, `edgeguard_sync_link_tlp_unjoined_links`, `edgeguard_sync_link_tlp_errors` and `edgeguard_sync_link_rows_report_feed_without_ref` (set every run; no alert: a failed step fails the run, which the sync alerts already read).
- 2026-11-28 — The MISP→Neo4j sync runs daily at 03:00 UTC: `EdgeGuardNeo4jSyncStale` 57 hours at the default limit (was 122), the `misp_to_neo4j` staleness 33 hours (was 98), and the new `EdgeGuardNeo4jSyncRunFailed` (warning) for a task of the sync DAG that failed on its last attempt in the last 26 hours, which no rule read before (the failure series of the DAG's tasks start at 0); 51 alert rules. The 3-day window of `EdgeGuardNeo4jFullSyncRequestPending` and the 4-day window of `EdgeGuardSyncReportRecordsRejected` stay.
- 2026-11-28 — `edgeguard_sync_report_records` gains the outcome `duplicate` (a row whose record another listed row also holds; it counted `unchanged`), and an item of MISP's answer that is no report row is in no outcome (it counted `listed` and `invalid`; the counter still counts it as `invalid/item`).
- 2026-11-28 — New counter `edgeguard_sync_feed_fact_values_dropped_total{source,reason}` (list-source values the sync did not lift; no alert).
- 2026-11-28 — `EdgeGuardSyncReportRecordsRejected` reads 4 days (was 25 hours, a daily collector's window): the counter grows only at a sync, every 72 hours, so the alert cleared a day after the sync while the row was still not in the graph; the counter's description says what it counts.
- 2026-11-28 — Report records in the MISP→Neo4j sync: the gauges `edgeguard_sync_report_records`, `edgeguard_sync_report_nodes_deleted`, `edgeguard_sync_report_errors` and `edgeguard_sync_report_members_unresolved` and the counter `edgeguard_sync_report_records_rejected_total` (its series start at 0 in every collector task, `run_neo4j_sync` and the baseline's `full_neo4j_sync`); the alerts `EdgeGuardReportPendingWaiting`, `EdgeGuardReportPendingGivenUp`, `EdgeGuardSyncReportRecordsRejected` and `EdgeGuardSyncReportErrors` (warning; 50 alert rules). Before, a run whose report records all failed ended green, and no alert read the `report_pending` metrics.
- 2026-11-28 — Report links: `edgeguard_sync_report_records_rejected_total` also counts the rows the re-link pass reads again, once per record whose row does not bind (its node is then held out of the pass until its event is listed again), and the items that are no report rows of the event indexes that pass reads; the counter's description, its code comment and the comment of `EdgeGuardSyncReportRecordsRejected` say so.
- 2026-11-08 — Every collector task creates, before its collector runs, the `success` series of `edgeguard_indicators_collected_total` of every collector and the `edgeguard_report_pending_given_up_total` series of both report sources at 0 ([Counter series start at 0](#counter-series-start-at-0)). A series created by its first run's count added nothing to `increase()`: after a first deployment or an emptied multi-process directory, `EdgeGuardNoIndicatorsCollected` fired for every source that had collected, until that source's next run (8 sources after a 730-day baseline), and the given-up counter had no series until its first give-up.
- 2026-11-08 — The source-label table places the report_pending metrics (`edgeguard_report_pending_records`, `edgeguard_report_pending_oldest_failure_timestamp_seconds`, `edgeguard_report_pending_given_up_total`) with the metrics that carry the canonical source id.
- 2026-11-07 — The CISA ICS collector writes report records and sets `edgeguard_report_pending_records`, `edgeguard_report_pending_oldest_failure_timestamp_seconds` and `edgeguard_report_pending_given_up_total` for `source="cisa_ics"`.
- 2026-11-07 — The OTX collector sets the `report_pending` gauges of `alienvault_otx` on every run that pushes; `edgeguard_report_pending_given_up_total` also counts the records whose source record kept failing to be fetched for `EDGEGUARD_REPORT_PENDING_MAX_DAYS`.
- 2026-11-07 — The gauges `edgeguard_report_pending_records` and `edgeguard_report_pending_oldest_failure_timestamp_seconds` and the counter `edgeguard_report_pending_given_up_total`, per report source: the records whose MISP Event Report push failed or was not tried. A fresh baseline's wipe sets the gauges to empty lists. No alert reads them yet.
- 2026-11-03 — Counter `edgeguard_misp_push_stopped_total` and the alert `EdgeGuardMispPushStopped` (critical; 46 alert rules): a MISP push stops once MISP has kept failing for `EDGEGUARD_MISP_PUSH_MAX_FAILING_SEC` (900 s; the baseline's writer `EDGEGUARD_MISP_PUSH_MAX_FAILING_SEC_BASELINE`, 3600 s), counts the items not sent as failed and lets the run go on. Before, nothing stopped such a push, and a long push against a failing MISP ran until the task was killed, with no metric.
- 2026-11-02 — OTX retry list: the gauges `edgeguard_otx_retry_pulses` and `edgeguard_otx_retry_oldest_failure_timestamp_seconds` and the counter `edgeguard_otx_retry_given_up_total`, read by the new alerts `EdgeGuardOtxRetryPulsesWaiting` and `EdgeGuardOtxRetryPulsesGivenUp` (warning; 45 alert rules). A scheduled OTX run whose push leaves items unstored in batches MISP answered moves its cursor on and retries their pulses by id; a pulse whose item kept failing held the cursor before, with no metric. A fresh baseline's wipe sets the gauges to an empty list.
- 2026-11-02 — `edgeguard_misp_push_permanent_failure_total`: of a counted batch only the attributes MISP does not hold are lost, and a batch MISP stored in full despite a 5xx is not counted (the row called each count a lost batch). `EdgeGuardAirflowHealthUnreachable` names the metrics server (it named the Compose metrics service). The metric tables list `edgeguard_enrichment_duration_seconds` and the defined metrics no code path writes: `edgeguard_indicators_processed_total`, `edgeguard_pipeline_stage`, `edgeguard_neo4j_list_dedup_size` and `edgeguard_circuit_open`.
- 2026-11-02 — `edgeguard_neo4j_relationships`: its help text and this row say what it holds, the input rows each `build_relationships` step processed (the help said "Number of relationships in Neo4j by type"); the `multi_zone_indicators` key, which no code writes, and step 2's `attributed_to` key, a step that runs no query, are no longer listed. On the 730-day baseline of 2026-11-01, step 8 processed 130,419 rows and created 1,565,094 links.
- 2026-11-02 — `src/metrics_server.py` serves the Airflow component health as well (`python src/metrics_server.py`, the in-task server, the `edgeguard_metrics_server` DAG); before, only `src/metrics_exporter.py` served it, and on the other servers the alerts on the gauges could not fire. `EdgeGuardMispEventAttributesTruncated` and its counter: no pipeline path runs `MISPCollector` (the text said the CLI pipeline does).
- 2026-11-01 — Counter `edgeguard_neo4j_cve_batch_fallback_total{reason}`: CVE batches of the MISP→Neo4j sync written one CVE at a time after their transaction failed (no alert).
- 2026-11-01 — Airflow component health: the metrics exporter reads Airflow's health endpoint at every scrape and serves `edgeguard_airflow_health_up` and `edgeguard_airflow_component_healthy{component}` (`EDGEGUARD_METRICS_AIRFLOW_HEALTH`), read by the new alerts `EdgeGuardAirflowSchedulerDown` (critical), `EdgeGuardAirflowComponentUnhealthy` and `EdgeGuardAirflowHealthUnreachable` (43 alert rules); the two alerts on the component gauge keep its `component` label. Before, a scheduler that had stopped while the API server kept answering was reported only by `EdgeGuardDAGRunStuck`, after the run's `dagrun_timeout`.
- 2026-10-25 — Sync accounting gauges: set by every run that passes the service check and connects; a run that stops earlier keeps the previous values.
- 2026-10-25 — Gauge `edgeguard_sync_events_paged_incomplete` and warning `EdgeGuardSyncPagedFetchIncomplete` for events fetched in pages with fewer attribute rows than the MISP index lists (40 alert rules); gauge `edgeguard_neo4j_sync_task_limit_seconds`; a change that replaces `prometheus/alerts.yml` (a pull, a checkout) needs a restart of the prometheus container, because the file is mounted on its own and `/-/reload` reloads the previous rules.
- 2026-10-25 — "Source label values": the two namings of the `source` label (collector and job metrics: the CLI name; writer metrics: the canonical id) and the test that keeps every collector and staleness-rule name a registered source; `edgeguard_merge_reject_placeholder_total` resolves a variant to the canonical id like the other writer metrics.
- 2026-10-25 — `EdgeGuardNeo4jSyncStale`: the 8-hour limit of the three `run_neo4j_sync` attempts is the default (`EDGEGUARD_NEO4J_SYNC_TIMEOUT_HOURS`), and the threshold follows the configured limit through the gauge `edgeguard_neo4j_sync_task_limit_seconds`, which each attempt sets when it starts.
- 2026-10-20 — `edgeguard_misp_attributes_dropped_total` lists its reasons, with `attack_id_invalid` for ATT&CK values without a valid ATT&CK id.
- 2026-10-18 — Removed the procedures for data written by earlier versions (the project re-baselines after larger changes).
- 2026-10-17 — Main text restated as a guide to current behaviour; change history moved to this section and the leftover metric series of earlier versions to the appendix.
- 2026-10-17 — Metric descriptions follow the code: `edgeguard_dag_runs_total` counts collector and sync task attempts under `dag_id="edgeguard_pipeline"`, `edgeguard_misp_events_total` counts collector runs, `edgeguard_misp_attributes_total` and `edgeguard_dag_run_duration_seconds` are written by no code path, `edgeguard_neo4j_relationships` holds the counts of the last `build_relationships` run, and the `last_seen_before_first_seen` drop reason is listed.
- 2026-10-17 — The metrics read by alert rules are listed with the rule that reads each (39 alert rules and 3 recording rules in nine groups, preflight check `[7]`); `EdgeGuardSyncEventsFailed` is critical, `EdgeGuardMispEventAttributesTruncated` fires for the CLI pipeline only, and failures of the primary MISP listing do not increment the fallback counter.
- 2026-10-17 — `EDGEGUARD_ENABLE_METRICS` is ignored with `PROMETHEUS_MULTIPROC_DIR`, a metrics server without that directory exposes none of the pipeline's metrics, the defense-disabled gauge is set by every Airflow process, and the Grafana backup command reads the password from the environment.
- 2026-10-16 — `EdgeGuardBuildRelationshipsSilentDeath` is silent while a baseline run is in progress, because the sync DAG's build_relationships skips while a baseline holds the baseline lock; the primary `/events/index` listing fails the sync on a failed later page, a non-listing answer or the page cap.
- 2026-10-16 — The end hooks of the DAG run listener read the DAG's running runs in a session of their own, because with the scheduler's session they stopped the scheduler at the end of every run.
- 2026-10-16 — `EdgeGuardNeo4jSyncStale` lowered from 145 h to 122 h and the `misp_to_neo4j` staleness set to 98 h, derived from the 72-hour sync schedule and its 24-hour skip guard; the former cron `0 3 */3 * *` with a 71 h guard left 96 h gaps at most month ends, 120 h after 28 February of a leap year and up to 143 h after a baseline.
- 2026-10-16 — `EdgeGuardNeo4jFullSyncRequestPending` added to the alert table; it clears 3 days after the last failure.
- 2026-10-15 — The DAG run in progress is marked by the listener plugin `plugins/edgeguard_dag_run_state.py` (scheduler and API server hooks, with a command to clear the mark of a deleted run), replacing DAG-level callbacks that Airflow 3 does not run for a run marked by hand and runs asynchronously; the mark of a run still in progress is kept when another run of the DAG ends.
- 2026-10-15 — `edgeguard_dag_run_in_progress_start_timestamp` replaced `edgeguard_dag_run_start_timestamp`, which was refreshed on every task success and never cleared, and `EdgeGuardDAGRunStuck` received per-DAG limits; before, it fired from one hour after a run until the DAG's next run (permanently after the baseline).
- 2026-10-15 — `EdgeGuardBuildRelationshipsSilentDeath` compares the last successful sync with the new gauge `edgeguard_build_relationships_last_completion_timestamp`, because the former rule (no completion in 6 h while a baseline task succeeded) fired through every collection phase of a baseline.
- 2026-10-15 — `EdgeGuardNeo4jSyncStale` set to 145 h and the Neo4j sync limit of `EdgeGuardDAGRunStuck` to 68 h 15 min, following the sync DAG's 68 h `dagrun_timeout` and the sync task's 8 h limit with two retries.
- 2026-10-15 — The monitoring stack runs in the Compose project of the application and Prometheus scrapes `metrics:8001` over `edgeguard_net`, because the former target `host.docker.internal:8001` was refused on Linux; upgrade, cleanup, promtool and restart commands use both compose files.
- 2026-10-15 — Alertmanager reads the Slack URL from `prometheus/secrets/slack_api_url` (`chmod` before `chown`), because the former `slack_api_url: ''` made Alertmanager v0.28 refuse its configuration and restart in a loop.
- 2026-10-15 — `edgeguard_neo4j_nodes` is read from the graph after every sync and enrichment, with 0 for a label without nodes (before, every sync set four labels to 0 under `zone="unknown"`); collection counts and sync durations are recorded once per run (the Compose deployment had counted every collection twice).
- 2026-10-15 — `edgeguard_collector_last_run_outcome` added; `EdgeGuardNoIndicatorsCollected` leaves out not-modified and skipped runs, `EdgeGuardDAGLastSuccessStale` uses per-DAG limits, and `misp_to_neo4j` joined the staleness map.
- 2026-10-11 — Multi-process metrics exposure: Airflow task processes write to `PROMETHEUS_MULTIPROC_DIR` and the `metrics` service serves the aggregate, because each task process had kept a private registry and the pipeline's metrics never reached Prometheus.
- 2026-04-26 — Alert table limited to the operator-relevant subset with `prometheus/alerts.yml` as the canonical source; it documents the sync-integrity alerts and event-accounting gauges (added after a single MISP 5xx lost about 99K NVD CVEs from the graph), the build_relationships and APOC alerts, the attribute-truncation alert and the two MISP fetch fallback alerts with their counter.
- 2026-04-20 — Gauge `edgeguard_misp_tag_impersonation_defense_disabled` added, so that alert rules see a disabled tag-impersonation defense and not only the startup log.
- 2026-04-19 — Counters of the source-truthful timestamp pipeline (accepted, dropped, coerce-rejected and future-clamped claims) and of the MISP tag-impersonation defense (`edgeguard_source_truthful_creator_rejected_total`) added.
- 2026-03-24 — The metrics server listens on port 8001 (8000 is the REST API); `prometheus/prometheus.yml` scraped it at `host.docker.internal:8001`.
