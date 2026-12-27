#!/usr/bin/env python3
"""
EdgeGuard Prometheus Metrics Server

Exposes Prometheus metrics for EdgeGuard threat intelligence pipeline.
Can run as standalone server or embedded thread.

Metrics exposed:
- edgeguard_indicators_collected_total - Total indicators collected by source/zone
- edgeguard_collection_failures_total - Collection failures by source
- edgeguard_collection_duration_seconds - Collection duration histogram
- edgeguard_otx_retry_pulses / edgeguard_otx_retry_oldest_failure_timestamp_seconds - OTX retry list after a run
- edgeguard_otx_retry_given_up_total - OTX pulses given up from the retry list
- edgeguard_report_pending_records / edgeguard_report_pending_oldest_failure_timestamp_seconds - report records
  waiting on a source's report_pending list
- edgeguard_report_pending_given_up_total - report records given up from a report_pending list
- edgeguard_misp_events_total - MISP events by source
- edgeguard_misp_attributes_total - MISP attributes by type
- edgeguard_misp_push_stopped_total - MISP pushes stopped because MISP kept failing past the push's cap
- edgeguard_neo4j_nodes - Neo4j node counts by label
- edgeguard_neo4j_relationships - Neo4j relationship counts
- edgeguard_neo4j_sync_duration_seconds - Neo4j sync duration
- edgeguard_circuit_breaker_state - Circuit breaker state (0=closed, 1=half-open, 2=open)
- edgeguard_service_up - Service health (1=up, 0=down)
- edgeguard_last_success_timestamp - Unix timestamp of last successful collection
- edgeguard_pipeline_duration_seconds - Total pipeline duration
- edgeguard_dag_runs_total - DAG run counter by status
- edgeguard_source_truthful_claim_accepted_total - Source-truthful timestamp claim accepted (per source + field)
- edgeguard_source_truthful_claim_dropped_total - Source-truthful timestamp claim dropped (per source + reason + field)
- edgeguard_source_truthful_coerce_rejected_total - coerce_iso input rejected (per failure-mode reason)
- edgeguard_source_truthful_future_clamp_total - Future-dated timestamp clamped to now()
- edgeguard_source_truthful_creator_rejected_total - Tag-impersonation rejection (per source + reason; chip 5e)
"""

import json
import logging
import os
import re
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from typing import Dict, Mapping, Optional, Tuple

# Add src to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# 2026-10: multi-process exposure (Airflow LocalExecutor). Importing metrics_exporter BEFORE
# prometheus_client prepares PROMETHEUS_MULTIPROC_DIR (created, writability-probed, or the mode is
# disabled for this process) — prometheus_client reads the variable when it is first imported.
from metrics_exporter import AIRFLOW_HEALTH_ENV as _AIRFLOW_HEALTH_ENV
from metrics_exporter import AirflowHealthCollector as _AirflowHealthCollector
from metrics_exporter import airflow_health_enabled as _airflow_health_enabled
from metrics_exporter import build_registry as _build_multiproc_registry
from metrics_exporter import multiprocess_mode_active as _multiprocess_mode_active

# Prometheus client
try:
    from prometheus_client import (
        CONTENT_TYPE_LATEST,
        REGISTRY,
        Counter,
        Gauge,
        Histogram,
        Info,
        generate_latest,
    )

    PROMETHEUS_AVAILABLE = True
except ImportError:
    PROMETHEUS_AVAILABLE = False
    raise ImportError("prometheus_client not installed. Run: pip install prometheus_client")

# Import existing metrics from resilience module
from resilience import PROMETHEUS_AVAILABLE as RESILIENCE_PROMETHEUS_AVAILABLE

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s")
logger = logging.getLogger(__name__)

# ================================================================================
# METRICS REGISTRY - EdgeGuard Metrics
# ================================================================================

# Use the default registry to include resilience.py metrics
registry = REGISTRY

# Application info
APP_INFO = Info("edgeguard", "EdgeGuard application information")

# Collection metrics
INDICATORS_COLLECTED = Counter(
    "edgeguard_indicators_collected_total", "Total indicators collected", ["source", "zone", "status"]
)

COLLECTOR_SKIPS = Counter(
    "edgeguard_collector_skips_total",
    "Collector skipped (optional source, e.g. missing API key) — task still succeeded",
    ["source", "reason_class"],
)

# 2026-10: outcome of each source's most recent collector run, one series per outcome (1 for the
# latest outcome, 0 for the others). A run that collects nothing, a conditional GET answered with
# HTTP 304 and a skipped run all add 0 to edgeguard_indicators_collected_total; this gauge tells
# them apart, so EdgeGuardNoIndicatorsCollected can leave out the sources whose last run was
# ``not_modified`` or ``skipped`` (before, MITRE's daily 304 and every keyless source fired it).
COLLECTOR_RUN_OUTCOMES = ("collected", "empty", "not_modified", "skipped", "failed")

COLLECTOR_LAST_RUN_OUTCOME = Gauge(
    "edgeguard_collector_last_run_outcome",
    "Outcome of the most recent collector run of a source (1 = this outcome, 0 = another): "
    "collected, empty (success, nothing collected), not_modified (HTTP 304), skipped, failed",
    ["source", "outcome"],
    multiprocess_mode="mostrecent",
)

# 2026-11-02: the OTX retry list (``otx_collector``). A scheduled OTX run whose push left items unstored in
# batches MISP answered moves its cursor on and puts the pulses of those items on a list in the incremental
# state; each later run fetches some of them by id and pushes them again. The gauges are set after every
# scheduled run and by the fresh baseline's wipe (``baseline_clean._wipe_checkpoints``), the counter counts the
# pulses a run gave up (older than EDGEGUARD_OTX_RETRY_MAX_DAYS and tried since, or beyond
# EDGEGUARD_OTX_RETRY_MAX_PULSES), which no scheduled run collects any more. Read by
# EdgeGuardOtxRetryPulsesWaiting and EdgeGuardOtxRetryPulsesGivenUp.
OTX_RETRY_PULSES = Gauge(
    "edgeguard_otx_retry_pulses",
    "OTX pulses on the retry list after the latest scheduled OTX run: pulses with items MISP did not store, "
    "which later runs fetch by id and push again",
    multiprocess_mode="mostrecent",
)

OTX_RETRY_OLDEST_FAILURE = Gauge(
    "edgeguard_otx_retry_oldest_failure_timestamp_seconds",
    "First failure (Unix time) of the pulse that has waited longest on the OTX retry list after the latest "
    "scheduled OTX run; 0 when the list is empty",
    multiprocess_mode="mostrecent",
)

OTX_RETRY_GIVEN_UP = Counter(
    "edgeguard_otx_retry_given_up_total",
    "OTX pulses given up from the retry list ([OTX-RETRY-GAVE-UP]): still failing EDGEGUARD_OTX_RETRY_MAX_DAYS "
    "after their first failure, or beyond EDGEGUARD_OTX_RETRY_MAX_PULSES; a baseline whose window reaches their "
    "modified collects them again",
)

# 2026-11-07: the report_pending lists (``report_records``): per report source (``alienvault_otx``, ``cisa_ics``), the
# records whose MISP Event Report push failed or was not tried, kept in the incremental state until a push settles
# them. The gauges are set whenever a list is written and by the fresh baseline's wipe
# (``baseline_clean._wipe_checkpoints``); the counter counts the records given up (failing longer than
# EDGEGUARD_REPORT_PENDING_MAX_DAYS and tried since).
REPORT_PENDING_RECORDS = Gauge(
    "edgeguard_report_pending_records",
    "Report records on a source's report_pending list: records whose MISP Event Report push failed or was not "
    "tried, which later pushes write again",
    ["source"],
    multiprocess_mode="mostrecent",
)

REPORT_PENDING_OLDEST_FAILURE = Gauge(
    "edgeguard_report_pending_oldest_failure_timestamp_seconds",
    "First failure (Unix time) of the record that has waited longest on a source's report_pending list; 0 when "
    "the list is empty",
    ["source"],
    multiprocess_mode="mostrecent",
)

REPORT_PENDING_GIVEN_UP = Counter(
    "edgeguard_report_pending_given_up_total",
    "Report records given up from a source's report_pending list ([REPORT-GAVE-UP]): still failing "
    "EDGEGUARD_REPORT_PENDING_MAX_DAYS after their first failure and tried since",
    ["source"],
)

COLLECTION_DURATION = Histogram(
    "edgeguard_collection_duration_seconds",
    "Time spent collecting indicators",
    ["source", "zone"],
    buckets=[0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, 120.0, 300.0],
)

# MISP metrics
MISP_EVENTS = Counter("edgeguard_misp_events_total", "Total MISP events created", ["source", "zone"])

MISP_ATTRIBUTES = Counter("edgeguard_misp_attributes_total", "Total MISP attributes created", ["type", "source"])

# PR #33 round 13: dropped-attribute counter for the dedup pre-stage and the
# parse. Surfaces silent-skip rate: any spike in a particular reason class
# (missing_cve_id, missing_key, attack_id_invalid) is a data-quality signal
# worth alerting on.
MISP_ATTRIBUTES_DROPPED = Counter(
    "edgeguard_misp_attributes_dropped_total",
    "MISP attributes dropped during dedup/parse — by reason",
    ["reason"],
)

# 2026-11-28: list-source values of a MISP attribute's ``TF_META`` the sync did not lift into the graph
# (``feed_facts.parse``: a value of the wrong kind, over its cap, beyond a list's cap, from a source outside
# the fact's sources, or VirusTotal counts that contradict each other). MISP keeps every value; the sync logs
# ``[FEED-FACT]`` per event. No alert reads it, so it gets no zero start.
SYNC_FEED_FACT_VALUES_DROPPED = Counter(
    "edgeguard_sync_feed_fact_values_dropped_total",
    "List-source TF_META values the MISP->Neo4j sync did not lift into the graph — by source and reason",
    ["source", "reason"],
)

# PR #34 round 18: counter for unmapped MISP attribute types. Each MISP
# attribute type that EdgeGuard's mapping doesn't recognize falls into the
# "unknown" bucket; this counter surfaces the type-name distribution so an
# operator can see when MISP adds a new type and EdgeGuard's mapping needs
# to catch up.
MISP_UNMAPPED_ATTRIBUTE_TYPES = Counter(
    "edgeguard_misp_unmapped_attribute_types_total",
    "MISP attribute types not in EdgeGuard's mapping — by type name",
    ["attr_type"],
)

# 2026-10: counter for ``source:*`` MISP tags that ``run_misp_to_neo4j``
# cannot map to a registered source (for example a tag written by a
# collector that has since been removed from the framework). The attribute
# is still ingested under source_id ``misp``; this counter keeps the
# unmapped provenance visible. The caller bounds the label cardinality.
MISP_UNMAPPED_SOURCE_TAGS = Counter(
    "edgeguard_misp_unmapped_source_tags_total",
    "MISP source:* tags not in EdgeGuard's source mapping — by tag name",
    ["source_tag"],
)

# Chip 5e — defense-in-depth against MISP tag impersonation. Counter
# fires when ``extract_source_truthful_timestamps`` drops a claim
# because the parent event's creator org is NOT on the EdgeGuard
# trust allowlist (env vars EDGEGUARD_TRUSTED_MISP_ORG_UUIDS /
# EDGEGUARD_TRUSTED_MISP_ORG_NAMES). A non-zero rate is the operator
# signal for an active impersonation attempt OR a misconfigured
# allowlist (e.g. operator forgot to add the EdgeGuard collector
# org's UUID after a MISP migration).
SOURCE_TRUTHFUL_CREATOR_REJECTED = Counter(
    "edgeguard_source_truthful_creator_rejected_total",
    "Source-truthful claim rejected because the parent MISP event's "
    "creator org is not on the EdgeGuard trust allowlist (chip 5e). "
    "Reason label is bounded — see source_trust.py for the enum.",
    ["source_id", "reason"],
    # reason ∈ {creator_org_not_allowlisted, creator_org_missing}.
    # The other source_trust reasons (trust_check_disabled,
    # creator_org_in_uuid_allowlist, creator_org_in_name_allowlist)
    # are NOT rejection reasons and therefore never appear here.
)

MISP_PUSH_DURATION = Histogram(
    "edgeguard_misp_push_duration_seconds",
    "Time spent pushing to MISP",
    ["source"],
    buckets=[0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, 120.0],
)

# PR-N4: permanent batch failure after exhausting MISPWriter's
# @retry_with_backoff on 5xx (2026-11-03: max_retries=3, four attempts). The on-call report from
# Bravo Vanko on 2026-04-21 had 7 OTX + 16 NVD batches × 500 attrs ≈
# 11,500 attrs silently dropped during a 730-day baseline; Bravo had
# to hand-count from the logs because no metric existed. A non-zero
# rate is the operator signal that MISP backend is undersized for the
# current event size — see docs/MISP_TUNING.md for the tuning playbook.
#
# PR-N4 round 2 (Maintainer Dev #4, Bug Hunter #4): label set is
# ``["source"]`` only. ``event_id`` was dropped because each MISP run
# creates a new event (date-stamped name like ``EdgeGuard-otx-2026-04-21``),
# which would balloon the time-series cardinality by ~365/year per source
# (12 sources × 365 days = ~4.4K series/year just from this metric).
# The actionable signal for operators is "is source X dropping batches?",
# which ``source`` alone provides; the specific event_id is recoverable
# from logs.
MISP_PUSH_PERMANENT_FAILURES = Counter(
    "edgeguard_misp_push_permanent_failure_total",
    "MISP batch pushes that failed permanently after retry exhaustion. "
    "Each increment = one batch (typically 500 attributes) lost. "
    "See docs/MISP_TUNING.md for ops tuning playbook.",
    ["source"],
)

# PR-N4: adaptive backoff trigger — fires when the writer enters
# extended-pause mode after N consecutive 5xx failures. Lets operators
# distinguish "occasional flap MISP is recovering from" from "MISP is
# sustained-degraded and we're throttling ourselves down."
MISP_PUSH_BACKOFF_TRIGGERED = Counter(
    "edgeguard_misp_push_backoff_triggered_total",
    "Number of times MISPWriter entered extended-cooldown mode after "
    "N consecutive HTTP 5xx batch failures (default N=3, see "
    "EDGEGUARD_MISP_BACKOFF_THRESHOLD).",
    ["source"],
)

# 2026-11-03: a MISP push that stopped because MISP kept failing for longer than its cap
# (EDGEGUARD_MISP_PUSH_MAX_FAILING_SEC, or EDGEGUARD_MISP_PUSH_MAX_FAILING_SEC_BASELINE for the baseline's writer;
# ``[MISP-PUSH-STOPPED]``): the items not sent count as failed and the run goes on. One increment per stopped
# push, labelled by source only (as the counters above). Read by EdgeGuardMispPushStopped.
MISP_PUSH_STOPPED = Counter(
    "edgeguard_misp_push_stopped_total",
    "MISP pushes that stopped because MISP kept failing for longer than the push's cap "
    "(EDGEGUARD_MISP_PUSH_MAX_FAILING_SEC, or EDGEGUARD_MISP_PUSH_MAX_FAILING_SEC_BASELINE for the baseline); "
    "the items not sent count as failed and the run goes on.",
    ["source"],
)

# PR-N5 C7: honest-NULL invariant violation counter. Fires when
# MISPWriter's runtime validator spots an incoming item whose
# ``first_seen`` / ``last_seen`` is suspiciously close to wall-clock
# NOW (default ±5 min heuristic in ``_validate_honest_null``) —
# a strong signal that a collector is manufacturing NOW() substitutes
# instead of honoring the PR-M2 honest-NULL contract. Source-only
# label keeps cardinality bounded (same reasoning as PR-N4 round 2:
# ``event_id`` would explode time-series count).
MISP_HONEST_NULL_VIOLATIONS = Counter(
    "edgeguard_misp_honest_null_violation_total",
    "Count of MISPWriter items flagged as violating the honest-NULL "
    "invariant (first_seen / last_seen within ±5 min of wall-clock NOW, "
    "a strong proxy for 'collector manufactured a NOW substitute instead "
    "of passing NULL through'). Non-zero rate on a source indicates the "
    "collector needs auditing.",
    ["source", "field"],
)

MISP_HEALTH = Gauge(
    "edgeguard_misp_health",
    "MISP health status (1=healthy, 0=unhealthy)",
    ["check_type"],
    multiprocess_mode="mostrecent",
)

# Neo4j metrics
NEO4J_NODES = Gauge(
    "edgeguard_neo4j_nodes", "Number of nodes in Neo4j by label", ["label", "zone"], multiprocess_mode="mostrecent"
)

# 2026-11-02: the help said "Number of relationships in Neo4j by type"; the values are, and were, the
# input rows of each build_relationships step (``rel_type`` is the step key), not a graph size.
NEO4J_RELATIONSHIPS = Gauge(
    "edgeguard_neo4j_relationships",
    "Input rows (APOC outer rows) each build_relationships step processed in its last run, by step key "
    "(rel_type); not the number of relationships in Neo4j",
    ["rel_type"],
    multiprocess_mode="mostrecent",
)

NEO4J_SYNC_DURATION = Histogram(
    "edgeguard_neo4j_sync_duration_seconds",
    "Time spent syncing MISP to Neo4j",
    buckets=[1.0, 5.0, 10.0, 30.0, 60.0, 120.0, 300.0, 600.0],
)

# PR-N12 (pre-baseline audit Fix #1, 2026-04-21): dedicated gauge for the
# last successful MISP→Neo4j sync wall-clock. Pre-PR-N12 the
# EdgeGuardNeo4jSyncStale alert used the nonsensical expression
# ``time() - (edgeguard_neo4j_sync_duration_seconds_count > 0) > 259200``
# which subtracted a histogram COUNT (e.g. 42) from current time; the
# alert was permanently firing or permanently silent depending on eval
# semantics. Either way it carried no signal. This gauge is written on
# every successful sync completion and read by the alert as
# ``time() - edgeguard_neo4j_sync_last_success_timestamp > <threshold>``
# (57 h at the default 8 h limit of run_neo4j_sync: the longest the daily schedule leaves between two
# successful syncs, the rest of a run after its sync plus the next sync's longest run; the threshold follows
# the limit through NEO4J_SYNC_TASK_LIMIT below, and the derivation is in prometheus/alerts.yml). The
# baseline DAG's full sync writes it too.
NEO4J_SYNC_LAST_SUCCESS = Gauge(
    "edgeguard_neo4j_sync_last_success_timestamp",
    "Unix timestamp (seconds) of the last successful MISP→Neo4j sync "
    "completion. Used by EdgeGuardNeo4jSyncStale alert. Set on every "
    "successful run of MISPToNeo4jSync.run() after counters are flushed.",
    multiprocess_mode="mostrecent",
)

# The limit of one run_neo4j_sync attempt (the task's execution_timeout, EDGEGUARD_NEO4J_SYNC_TIMEOUT_HOURS),
# set when an attempt starts. EdgeGuardNeo4jSyncStale adds three times the part above the default 8 h to
# its threshold, so the alert follows the configured limit; without the series it uses the default.
NEO4J_SYNC_TASK_LIMIT = Gauge(
    "edgeguard_neo4j_sync_task_limit_seconds",
    "Per-attempt limit of run_neo4j_sync (EDGEGUARD_NEO4J_SYNC_TIMEOUT_HOURS) in seconds, set when an "
    "attempt starts; read by EdgeGuardNeo4jSyncStale.",
    multiprocess_mode="mostrecent",
)

# Distribution of accumulator-list sizes on Neo4j nodes/relationships.
# Sampled periodically (NOT per-write) — see ``record_neo4j_list_dedup_size``
# in this module and the ``scrape_list_dedup_sizes`` helper in neo4j_client.
#
# Why we measure: the apoc.coll.toSet → native-Cypher migration plan
# includes Phase 3, which flips ``_dedup_concat_clause`` internals from
# ``apoc.coll.toSet(...)`` to a native ``CASE WHEN $x IN coalesce(...)``
# pattern. The pure-``reduce()`` alternative is O(n²) — at p99=500 list
# size on a 350K-relationship build_relationships pass that adds ~22 min
# (per the prod-readiness audit). To know whether we can ship Phase 3
# safely we need the live distribution: if our actual p99 is 20, the
# perf concern is moot; if it's 500+, we must use the O(n) CASE form
# (which is exact only for append-of-one — most callsites — but breaks
# subtly for two-list merges).
#
# Buckets are tuned for the threat-intel list shapes:
#   1, 5, 10 — typical n.source / r.sources
#   25, 50   — typical n.tags / n.misp_event_ids on cold indicators
#   100, 250 — hot indicators across many MISP events
#   500, 1000, 2500 — worst-case OTX hot-IPs across the 2-year baseline
NEO4J_LIST_DEDUP_SIZE = Histogram(
    "edgeguard_neo4j_list_dedup_size",
    "Sampled distribution of list sizes on dedup-accumulator properties "
    "(n.source, n.misp_event_ids, r.sources, r.misp_event_ids, etc). "
    "Periodic sample, not per-write. Used to size the eventual native-Cypher "
    "replacement for apoc.coll.toSet (see neo4j_client._dedup_concat_clause).",
    ["label_or_type", "prop"],
    buckets=[1, 5, 10, 25, 50, 100, 250, 500, 1000, 2500],
)

# Per-run sync accounting. Gauges (not counters) so they reset each run
# and alerts can fire on the CURRENT run's damage, not cumulative history.
# Added after the 2026-04-14 NVD regression where a single MISP 500 dropped
# ~99K CVEs silently: events_failed stayed 0 because the accounting bug
# never recorded the skipped event, so no alert fired. Exporting these
# three invariants (processed + failed + index_total) lets a coverage-gap
# alert catch that exact silent-skip pattern.
SYNC_EVENTS_PROCESSED = Gauge(
    "edgeguard_sync_events_processed",
    "Events successfully processed in the most recent MISP->Neo4j sync run",
    multiprocess_mode="mostrecent",
)

SYNC_EVENTS_FAILED = Gauge(
    "edgeguard_sync_events_failed",
    "Events that failed in the most recent MISP->Neo4j sync run (after all retries)",
    multiprocess_mode="mostrecent",
)

SYNC_EVENTS_INDEX_TOTAL = Gauge(
    "edgeguard_sync_events_index_total",
    "Total events returned by MISP events index for the most recent sync run",
    multiprocess_mode="mostrecent",
)

# Events of the run fetched in pages (``fetch_event_details_paged``) whose pages brought fewer attribute
# rows than the MISP index lists ([PAGED-FETCH-INCOMPLETE]). The rows received are synced and the run
# stays green, so EdgeGuardSyncPagedFetchIncomplete reads this gauge.
SYNC_EVENTS_PAGED_INCOMPLETE = Gauge(
    "edgeguard_sync_events_paged_incomplete",
    "Events of the most recent MISP->Neo4j sync run fetched in pages with fewer attribute rows than the "
    "MISP index lists ([PAGED-FETCH-INCOMPLETE])",
    multiprocess_mode="mostrecent",
)

# 2026-12-24: listed EdgeGuard events the run did not read, because their creator organisation is not on the allowlist.
SYNC_EVENTS_UNTRUSTED_CREATOR = Gauge(
    "edgeguard_sync_events_untrusted_creator",
    "Events with an EdgeGuard title that the most recent MISP->Neo4j sync run did not read: their creator organisation "
    "is not on the allowlist (EDGEGUARD_TRUSTED_MISP_ORG_UUIDS / _NAMES)",
    multiprocess_mode="mostrecent",
)

# 2026-11-28: report records in the MISP -> Neo4j sync (``MISPToNeo4jSync._run_report_phase``). Per run, every
# (source, outcome) pair is set, 0 when absent: the rows MISP listed (``listed``) and what became of each (written,
# unchanged, duplicate, deleted_in_misp, rejected, invalid, not_record, failed; they sum to ``listed``; an item of a
# report answer that is no row is in none of them, only in the rejected counter as ``invalid/item``); the report
# nodes the run deleted by reason; the report steps that failed (listing, writer organisation, node states, node
# write, links, reconcile), which fail the run; and the members a report names that the graph does not hold. Read by
# EdgeGuardSyncReportErrors. ``source`` is ``alienvault_otx``, ``cisa_ics`` or ``other`` (a row of neither source).
SYNC_REPORT_RECORDS = Gauge(
    "edgeguard_sync_report_records",
    "Report rows of the most recent MISP->Neo4j sync run by source and outcome (listed = the sum of the others)",
    ["source", "outcome"],
    multiprocess_mode="mostrecent",
)

SYNC_REPORT_NODES_DELETED = Gauge(
    "edgeguard_sync_report_nodes_deleted",
    "Report nodes the most recent MISP->Neo4j sync run deleted, by source and reason (row_deleted, absent_in_event, "
    "event_gone)",
    ["source", "reason"],
    multiprocess_mode="mostrecent",
)

SYNC_REPORT_ERRORS = Gauge(
    "edgeguard_sync_report_errors",
    "Report steps that failed in the most recent MISP->Neo4j sync run (listing, writer organisation, node states, "
    "node write, links, reconcile); a value above 0 fails the run",
    multiprocess_mode="mostrecent",
)

SYNC_REPORT_MEMBERS_UNRESOLVED = Gauge(
    "edgeguard_sync_report_members_unresolved",
    "Members the report records of the most recent MISP->Neo4j sync run name that the graph does not hold, by source "
    "and kind",
    ["source", "kind"],
    multiprocess_mode="mostrecent",
)

# 2026-11-29: the settler of the feed-link levels (``MISPToNeo4jSync._settle_link_tlp``, ``link_tlp``), per run, every
# pair set, 0 when absent: the feed and campaign links it visited by type; the refs it moved to the restricted list
# and back to the open list; the refs on ``SOURCED_FROM`` edges without a report node, by report feed (they count as
# amber); the visited links of a report-joined kind whose level failed closed; and the failed steps (the levels map
# read, the settler's reads, visits and stamp), which fail the run.
# 2026-12-21: ``kind`` is the link compiler's kind (``link_tlp.kind_label``) for the links the settle compiled (written,
# deleted or closed), so the two kinds of ``INDICATES`` are told apart; "" for those the settler visited.
SYNC_LINK_TLP_LINKS_SETTLED = Gauge(
    "edgeguard_sync_link_tlp_links_settled",
    "Feed and campaign links the settle of the most recent MISP->Neo4j sync run visited, by relationship type, or "
    "wrote, deleted or closed, by relationship type and compiled link kind (kind; empty for a visited link)",
    ["rel_type", "kind"],
    multiprocess_mode="mostrecent",
)

SYNC_LINK_TLP_REFS = Gauge(
    "edgeguard_sync_link_tlp_refs",
    "Record refs the settler of the most recent MISP->Neo4j sync run moved, by outcome (restricted: to "
    "restricted_refs; opened: back to source_refs)",
    ["outcome"],
    multiprocess_mode="mostrecent",
)

SYNC_LINK_TLP_MISSING_REFS = Gauge(
    "edgeguard_sync_link_tlp_missing_refs",
    "Record refs on SOURCED_FROM edges without a report node in the most recent MISP->Neo4j sync run, by report "
    "feed; they count as amber",
    ["source"],
    multiprocess_mode="mostrecent",
)

SYNC_LINK_TLP_UNJOINED = Gauge(
    "edgeguard_sync_link_tlp_unjoined_links",
    "Links the settle of the most recent MISP->Neo4j sync run compiled whose level failed closed: no report among "
    "the records they cite states them through its report links",
    multiprocess_mode="mostrecent",
)

# 2026-12-24: what MISP no longer holds (``MISPToNeo4jSync._retract_records``).
RETRACTION_OUTCOMES: Tuple[str, ...] = ("retracted", "closed", "moved_unconfirmed", "refused")
SYNC_RECORD_ENTRIES = Gauge(
    "edgeguard_sync_record_entries",
    "Entries of the graph that MISP no longer holds, in the most recent MISP->Neo4j sync run, by outcome: retracted "
    "(taken off), closed (kept, restricted), moved_unconfirmed (kept) and refused (above the limit, closed)",
    ["outcome"],
    multiprocess_mode="mostrecent",
)
SYNC_RECORD_RETRACTION_ERRORS = Gauge(
    "edgeguard_sync_record_retraction_errors",
    "Failed or refused steps of the retraction in the most recent MISP->Neo4j sync run; a value above 0 fails the run",
    multiprocess_mode="mostrecent",
)
SYNC_EVENTS_INCOMPLETE = Gauge(
    "edgeguard_sync_events_incomplete",
    "Events of the most recent MISP->Neo4j sync run that brought fewer attribute rows than the MISP index lists, "
    "however they were fetched",
    multiprocess_mode="mostrecent",
)

SYNC_LINK_TLP_ERRORS = Gauge(
    "edgeguard_sync_link_tlp_errors",
    "Feed-link level steps that failed in the most recent MISP->Neo4j sync run (levels map, settler reads, visits, "
    "stamp); a value above 0 fails the run",
    multiprocess_mode="mostrecent",
)

SYNC_LINK_ROWS_REPORT_FEED_WITHOUT_REF = Gauge(
    "edgeguard_sync_link_rows_report_feed_without_ref",
    "Link rows of a report feed (OTX, CISA ICS) that named no record of that feed in the most recent MISP->Neo4j "
    "sync run; they are written as assertions at their attribute's level, not at a report node's level",
    multiprocess_mode="mostrecent",
)

# A counter, read with a window of the sync cadence (4 days, EdgeGuardSyncReportRecordsRejected): it grows once per
# sync that lists the row, so the alert stays on from one such sync to the next. A row in an event the next
# incremental run does not list is not counted again until a full sync or a change to the event, or until the re-link
# pass reads it again: a record due for re-linking that no listed event holds is read again and counted once when its
# row does not bind (its node is then held out of the pass until its event is listed again, ``relink_held_at``), and
# when that pass reads an event's reports index (above EDGEGUARD_REPORT_RELINK_VIEW_MAX records due) the event's items
# that are no report rows count ``invalid/item`` on each run that reads it ([REPORT-RELINK]). The
# [REPORT-SYNC-REJECTED] / [REPORT-SYNC-INVALID] log lines name the rows ([REPORT-SYNC-ITEM] the items of an answer
# that are no rows, ``invalid/item``). ``reason`` is ``rejected/<step>`` or ``invalid/<step>``
# (``report_records.REJECTED_REASONS`` / ``INVALID_REASONS``).
SYNC_REPORT_RECORDS_REJECTED = Counter(
    "edgeguard_sync_report_records_rejected_total",
    "Report rows the MISP->Neo4j sync did not take into the graph because they failed binding (rejected) or could "
    "not be read (invalid), by source and reason",
    ["source", "reason"],
)

# PR-N31 (post-PR-N29 follow-up, 2026-04-25): MISP fetch fallback activity.
# The PyMISP / requests-restSearch fallback is engaged ONLY when the
# primary ``/events/index`` path errors out (auth, 5xx, malformed
# payload). Pre-PR-N29 the fallback silently truncated at 1000 events;
# PR-N29 added pagination + the ``_MispFallbackHardError`` sentinel that
# raises on errors-payload, unexpected-shape, non-200 mid-pagination,
# and cap-hit. We now want operator-visible signal for BOTH events:
#
#   * fallback ENGAGED at all (signals primary index path is degraded)
#   * fallback raised the sentinel (signals real upstream MISP problem)
#
# Without these counters, the only signal was the
# ``[MISP-FETCH-FALLBACK-ACTIVE]`` log token — invisible to Prometheus,
# easy to miss in noisy logs. Pairing with the
# ``EdgeGuardMispFetchFallbackActive`` alert in prometheus/alerts.yml
# means any sustained fallback usage pages the operator within 10 min.
#
# Why Counter not Gauge: fallback-engaged is a discrete event, not a
# state. ``rate()`` over the counter answers "how often are we falling
# back" — which is the question that drives the alert and a future
# Grafana panel. A Gauge would only reflect the most-recent run.
#
# Labels:
#   branch — ``pymisp`` or ``rest_search``. Both branches paginate
#            independently and can fail independently; per-branch counts
#            help diagnose whether the issue is PyMISP-version-specific
#            or HTTP-layer.
#   outcome — ``engaged`` (fallback ran at all), ``hard_error`` (the
#             sentinel was raised — i.e. genuine truncation refusal).
#             Allows the alert to distinguish "fallback works fine, just
#             active" from "fallback also failing."
MISP_FETCH_FALLBACK_ACTIVE = Counter(
    "edgeguard_misp_fetch_fallback_active_total",
    "MISP fetch fallback engaged (primary /events/index path failed). "
    "Labels: branch={pymisp,rest_search}, outcome={engaged,hard_error}. "
    "engaged = fallback path ran; hard_error = _MispFallbackHardError raised "
    "(errors payload, unexpected shape, non-200 mid-pagination, or cap-hit). "
    "See PR-N29 + PR-N31 + docs/RUNBOOK.md § 'MISP fetch fallback'.",
    ["branch", "outcome"],
)


def record_misp_fetch_fallback(branch: str, outcome: str) -> None:
    """Record one MISP fetch fallback event.

    Defensive wrapper so call-sites in run_misp_to_neo4j don't have to
    care whether prometheus_client is installed (the
    ``_METRICS_AVAILABLE`` flag in run_misp_to_neo4j gates this; this
    function's existence here lets the caller import-once at module
    load and call without conditionals later).

    branch: 'pymisp' or 'rest_search'
    outcome: 'engaged' or 'hard_error'
    """
    if not PROMETHEUS_AVAILABLE:  # pragma: no cover — Prometheus is required in CI
        return
    MISP_FETCH_FALLBACK_ACTIVE.labels(branch=branch, outcome=outcome).inc()


# PR-I (2026-04-20 multi-agent audit Red Team #4): MISP tag-impersonation
# defense can be configured OFF (both allowlists empty). Prior to PR-I,
# that state was signalled only by a startup log line that fired ONLY in
# prod/staging — which silently accepted the default dev env.  This
# gauge mirrors the defense's configured state at metrics-server boot:
#
#   value 0 → defense ENABLED (at least one allowlist populated)
#   value 1 → defense DISABLED (all source-truthful claims accepted)
#
# Suggested alert rule (see docs/PROMETHEUS_SETUP.md):
#
#   ALERT EdgeGuardMispTagImpersonationDefenseDisabled
#     IF edgeguard_misp_tag_impersonation_defense_disabled == 1
#     FOR 5m
#     LABELS { severity="warning" }
#
# Labelless by design: alert rules care about "is it on?", not
# "what kind of allowlist?". If operators later need config-audit
# gauges (count of trusted uuids / names, per-env breakdown), those
# land as separate metrics — one gauge per question.
MISP_TAG_IMPERSONATION_DEFENSE_DISABLED = Gauge(
    "edgeguard_misp_tag_impersonation_defense_disabled",
    "MISP tag-impersonation defense: 1 = disabled (all source claims accepted "
    "without creator-org verification), 0 = enabled. Set EDGEGUARD_TRUSTED_MISP_ORG_UUIDS "
    "and/or EDGEGUARD_TRUSTED_MISP_ORG_NAMES to enable. See docs/SECURITY_ROADMAP.md.",
    multiprocess_mode="mostrecent",
)


def _initialize_misp_defense_gauge() -> None:
    """Populate the MISP_TAG_IMPERSONATION_DEFENSE_DISABLED gauge from
    source_trust's current state. Called once at module load.

    The gauge reflects env-var state AT METRICS-SERVER BOOT; an operator
    who changes the env vars must restart the metrics-server process
    for the gauge to update. This matches the semantics of every other
    config-derived gauge in this file (e.g. NEO4J_POOL_SIZE, which is
    also read-once-at-boot). Documented in docs/SECURITY_ROADMAP.md.
    """
    try:
        from source_trust import is_trust_check_configured
    except ImportError:  # pragma: no cover — defensive; source_trust is always present
        # source_trust module not available in the environment metrics
        # is running in — safer to report ``disabled`` so operators
        # notice that something is off than to stay silent.
        MISP_TAG_IMPERSONATION_DEFENSE_DISABLED.set(1)
        return
    MISP_TAG_IMPERSONATION_DEFENSE_DISABLED.set(0 if is_trust_check_configured() else 1)


_initialize_misp_defense_gauge()

NEO4J_QUERIES = Counter("edgeguard_neo4j_queries_total", "Total Neo4j queries executed", ["query_type", "status"])

NEO4J_QUERY_DURATION = Histogram(
    "edgeguard_neo4j_query_duration_seconds",
    "Time spent on Neo4j queries",
    ["query_type"],
    buckets=[0.01, 0.05, 0.1, 0.5, 1.0, 5.0],
)

# PR-N9 B6 (audit 09 Prod Readiness #2): ineffective-batch counter —
# fires when ``merge_indicators_batch`` (and, until 2026-11-28, the Vulnerability batch writer)
# runs a non-empty batch that produces ZERO counter-visible writes
# (no nodes_created, nodes_updated, properties_set, rels_created or
# rels_updated). The typical silent-failure causes are:
#
#  * Source node missing (the SOURCED_FROM MATCH inside the UNWIND
#    returns zero rows; the per-row edge MERGE never runs)
#  * Constraint violation on the primary MERGE key (write rejected
#    silently; caller still returns ``len(batch)`` as success_count)
#  * Schema mismatch or broken Cypher
#
# Labels are bounded: ``label`` is one of the static node labels
# (Indicator / Vulnerability / …), ``source`` is the per-source
# identifier (otx / nvd / misp / …). No unbounded cardinality axes.
# Alerting: ``rate(edgeguard_neo4j_merge_ineffective_batch_total[5m])
# > 0`` for 5 min → write path is silently dropping edges.
NEO4J_MERGE_INEFFECTIVE_BATCH = Counter(
    "edgeguard_neo4j_merge_ineffective_batch_total",
    "Non-empty Neo4j MERGE batches that produced ZERO counter-visible "
    "writes (no nodes / rels / properties touched). Indicates silent-"
    "write failure — missing prerequisite Source, constraint violation, "
    "or schema drift. Non-zero rate is an operator-actionable signal.",
    ["label", "source"],
)

# PR-N15 (2026-04-21 pre-baseline audit Fix #2 + #3): permanent-failure
# counter for ``merge_indicators_batch`` (until 2026-11-28 also the Vulnerability batch writer)
# batches that either (a) raised a non-retryable exception or (b)
# exhausted the retry budget on transient errors. Pre-PR-N15 these
# counted as anonymous error_count + one WARN log line — no metric,
# so Prometheus alerting was blind to silent data loss.
#
# Over a 730d baseline with ~30 sync cycles, a 5-second Neo4j GC pause
# mid-NVD-sync dropped 1000 CVEs per batch: thousands of nodes silently
# lost without any operator signal beyond post-hoc log greps. This
# counter makes that failure mode alertable.
#
# Labels are bounded: ``label`` is a static node label (Indicator /
# Vulnerability), ``source`` is the per-source identifier (otx / nvd
# / …), ``reason`` is the enum {``non_retryable``, ``retries_exhausted``}.
# Alerting (intended in a follow-up alert PR):
# ``rate(edgeguard_neo4j_batch_permanent_failure_total[5m]) > 0`` for
# 5 min = silent-data-loss in progress — pause ingest + investigate.
NEO4J_BATCH_PERMANENT_FAILURES = Counter(
    "edgeguard_neo4j_batch_permanent_failure_total",
    "Neo4j MERGE batches that failed permanently after retry exhaustion "
    "(retries_exhausted) or non-retryable exception (non_retryable). "
    "Each increment = one batch (up to BATCH_SIZE items) not written; after an outage the sync "
    "tries its event once more in the same run. "
    'See docs/RUNBOOK.md § "5. Neo4j batch PERMANENT failure (retry exhaustion)".',
    ["label", "source", "reason"],
)

# 2026-11: batches of the MISP→Neo4j sync's CVE writes (``Neo4jClient.merge_cves_batch``) whose batched
# write failed, so that their CVEs were written one at a time by ``merge_cve`` ([CVE-BATCH-FALLBACK]).
# Nothing is lost, but each such batch takes the per-CVE write time, so batches that keep falling back
# slow the sync down. ``reason``: ``retries_exhausted`` (a retryable error outlasted the retries: Neo4j
# overloaded), ``non_retryable`` (the server refused a statement, often one record of the batch, or the batch
# reached its transaction timeout, logged as ``[NEO4J-TIMEOUT]``) or ``batch_writer_error`` (``merge_cves_batch``
# itself raised). The run summary of the sync reports the same fallbacks (``cve_batch_fallbacks``); no alert
# reads the counter.
NEO4J_CVE_BATCH_FALLBACKS = Counter(
    "edgeguard_neo4j_cve_batch_fallback_total",
    "Batches of the MISP->Neo4j sync's CVE writes whose batched write failed, so that their CVEs were "
    "written one at a time ([CVE-BATCH-FALLBACK]; nothing lost, each such batch takes the per-CVE write time). "
    "reason: retries_exhausted, non_retryable or batch_writer_error.",
    ["reason"],
)

_CVE_BATCH_FALLBACK_REASONS = frozenset({"retries_exhausted", "non_retryable", "batch_writer_error"})

# 2026-12-19 (S1b, build spec 0.2.4): SOURCED_FROM edges whose record or fact list (``record_tlps``, ``link_facts``)
# a write left above 4,096 entries, 1 MiB of text or an entry of 16 KiB ([LINK-INPUTS-OVERSIZE] ERROR with the node
# uuid). The list is stored whole (never cut, the run not failed); acceptance check 18f fails on it. ``list``:
# ``record_tlps`` or ``link_facts``.
LINK_INPUTS_OVERSIZE = Counter(
    "edgeguard_link_inputs_oversize_total",
    "Writes of the MISP->Neo4j sync that left a SOURCED_FROM record or fact list above its bound (4,096 entries, "
    "1 MiB of text or a 16 KiB entry; stored whole, [LINK-INPUTS-OVERSIZE]). list: record_tlps or link_facts.",
    ["list"],
)

_LINK_INPUT_LISTS = frozenset({"record_tlps", "link_facts"})


def record_link_inputs_oversize(list_name: str) -> None:
    """Count one SOURCED_FROM list a write left above its bound (``list_name`` ``record_tlps`` or ``link_facts``; any
    other value counts as ``other``) — see LINK_INPUTS_OVERSIZE (2026-12-19)."""
    LINK_INPUTS_OVERSIZE.labels(list=list_name if list_name in _LINK_INPUT_LISTS else "other").inc()


# 2026-12-19 (S2c, the owner's accepted follow-up b): record or fact entries a whole-graph read of the link compiler
# skipped because they are not of the entry form (``link_records.has_entry_form``; [LINK-ENTRIES-MALFORMED]): the levels
# map (the refs of their edges then read red, owner decision 2026-12-19) and the per-pass reads of the kinds. Check 18f
# names the edges. ``read``: ``levels map`` or the kind's relationship type. 2026-12-20 (S2c follow-up): a kind's batches count the
# entries on their start nodes once per pass (``link_compiler._note_batch_malformed``); a count is per read and pass, not
# of distinct entries. 2026-12-21: ``kind`` names the kind that read (``link_tlp.kind_label``; "" for the levels map).
LINK_ENTRIES_MALFORMED = Counter(
    "edgeguard_link_entries_malformed_total",
    "Record or fact entries (SOURCED_FROM record_tlps, link_facts) a read of the link compiler skipped because they "
    "are not of the entry form, whether or not they parse ([LINK-ENTRIES-MALFORMED]), by read and by link kind.",
    ["read", "kind"],
)

_LEVELS_MAP_READ = "levels map"


def record_link_entries_malformed(read: str, count: int) -> None:
    """Add *count* skipped entries of one read (*read*: ``levels map``, or the kind that read, ``link_tlp.kind_label``)
    — see LINK_ENTRIES_MALFORMED (2026-12-19, S2c). The label ``read`` is ``levels map`` or the kind's relationship
    type (``IN_TACTIC`` of ``IN_TACTIC:Technique->Tactic``; 2026-12-23: of every kind); any other text counts as
    ``other``."""
    if read == _LEVELS_MAP_READ:
        name, kind = _LEVELS_MAP_READ, ""
    else:
        kind = _kind_label(read)
        name = kind.split(":")[0]
    LINK_ENTRIES_MALFORMED.labels(read=name, kind=kind).inc(max(0, int(count)))


def record_cve_batch_fallback(reason: str) -> None:
    """Count one CVE batch written one CVE at a time after its batched write failed (``reason`` one of
    ``retries_exhausted`` / ``non_retryable`` / ``batch_writer_error``; any other value counts as ``other``)."""
    NEO4J_CVE_BATCH_FALLBACKS.labels(reason=reason if reason in _CVE_BATCH_FALLBACK_REASONS else "other").inc()


# PR-N18 (2026-04-22): placeholder-name MERGE reject counter. PR-N11
# promised this counter but it was deferred. Landing now so the
# RUNBOOK's failure mode 6 (placeholder-name MERGE spike) detection step switches from log-grep
# to proper Prometheus alerting.
#
# Fires when ``merge_malware`` / ``merge_actor`` rejects a MERGE
# because the incoming ``name`` matches a known placeholder sentinel
# (``unknown``, ``N/A``, ``generic``, …) from the
# ``_REJECTED_PLACEHOLDER_NAMES`` frozenset.
#
# Low baseline rate is expected (many feeds emit ``unknown`` as a
# fallback). High rate = adversarial injection or feed schema
# regression. Alert threshold: >10/15min per source.
#
# Labels are bounded: ``label`` is ``Malware`` or ``ThreatActor``;
# ``source`` is the per-source identifier (otx, threatfox, …).
MERGE_REJECT_PLACEHOLDER = Counter(
    "edgeguard_merge_reject_placeholder_total",
    "MERGE attempts rejected because the node name matched a known "
    "placeholder sentinel (unknown / N/A / generic / …). Spike = "
    "adversarial or malconfigured collector emitting placeholder-named "
    "Malware or ThreatActor nodes. Low baseline rate is normal.",
    ["label", "source"],
)

# PR-N23 BLOCKER #6 (proactive audit 2026-04-22): a MISP event whose
# attribute list exceeds MAX_ATTRIBUTES_PER_EVENT (default 500) is
# silently sliced by ``MISPCollector.collect``. Pre-N23 the WARN log
# was the only signal — no counter, no alert, no visibility in
# Airflow task status. Large NVD events (2000+ CVEs/event at baseline
# scale) routinely hit this and lose 75%+ of their data with nothing
# actionable surfaced.
#
# Fires once per truncated event, labelled by source_id (bounded
# cardinality, ~12 known sources). Non-zero rate = data loss; operators
# should either raise the cap (if MISP can handle it) or investigate
# why the source feed is producing over-sized events.
MISP_EVENT_ATTRIBUTES_TRUNCATED = Counter(
    "edgeguard_misp_event_attributes_truncated_total",
    "MISP events whose attribute list exceeded MAX_ATTRIBUTES_PER_EVENT "
    "and got silently sliced by MISPCollector.collect. Non-zero rate = "
    "data loss from over-sized events. See src/collectors/misp_collector.py.",
    ["source"],
)

# Pipeline metrics
PIPELINE_DURATION = Histogram(
    "edgeguard_pipeline_duration_seconds",
    "Total pipeline execution time",
    ["pipeline_type"],
    buckets=[1.0, 5.0, 10.0, 30.0, 60.0, 120.0, 300.0, 600.0],
)

# ----------------------------------------------------------------------------
# build_relationships observability (PR-N21 follow-up, Bravo's ops list)
# ----------------------------------------------------------------------------
# Bravo flagged two operational gaps that would catch a build_relationships
# failure the streaming helper (PR-K3) can't protect against — specifically
# a mid-run OOM of Neo4j itself (``MemoryLimitExceededException`` inside the
# transaction, not Python buffering) that kills APOC batches without
# graceful rollback.
#
# 1. ``BUILD_RELATIONSHIPS_COMPLETIONS`` — incremented exactly once when
#    build_relationships emits its ``[BUILD_RELATIONSHIPS SUMMARY]``
#    line. Its ABSENCE after ``baseline_start`` is the signal that the
#    subprocess died silently (exit 137 OOM, SIGKILL from timeout, etc.).
#    Alert: ``absent()`` or ``rate == 0`` for 6h+ after baseline kickoff.
#
# 2. ``APOC_BATCH_PARTIAL`` — incremented per ``[PARTIAL]`` log line that
#    APOC emits when a ``apoc.periodic.iterate`` batch fails mid-stream.
#    Any occurrence = partial data loss in that step → P2 alert so
#    operator can re-run that specific step before it contaminates
#    downstream analysis.
BUILD_RELATIONSHIPS_COMPLETIONS = Counter(
    "edgeguard_build_relationships_completions_total",
    "build_relationships SUMMARY emissions (one per successful end-to-end run). "
    "Absence after a baseline started = silent subprocess death (OOM / SIGKILL).",
)

# 2026-10: when build_relationships last completed. EdgeGuardBuildRelationshipsSilentDeath compares it
# with the last successful MISP→Neo4j sync, which build_relationships follows in both the scheduled
# sync DAG and the baseline. Since 2026-10-16 the sync DAG's build_relationships skips while a baseline
# holds the baseline lock, so the rule is silent while a baseline run is in progress.
BUILD_RELATIONSHIPS_LAST_COMPLETION = Gauge(
    "edgeguard_build_relationships_last_completion_timestamp",
    "Unix timestamp (seconds) of the last build_relationships run that reached its [BUILD_RELATIONSHIPS SUMMARY] line.",
    multiprocess_mode="mostrecent",
)

APOC_BATCH_PARTIAL = Counter(
    "edgeguard_apoc_batch_partial_total",
    "APOC periodic.iterate batches that reported partial success (non-empty "
    "errorMessages) — each one = partial data-loss in a build_relationships "
    "step. Labelled by step identifier so operators can target a re-run.",
    ["step"],
)

# 2026-11-30 (build spec L2-5): refused removals of an actor's or a malware's technique links. Since 2026-12-23 the link
# compiler writes those links and counts every refused removal in ``edgeguard_link_removal_refused_total``; this name
# counts its refusals for the two technique kinds too, for one release, so an existing alert keeps working.
OTX_TECHNIQUE_LINK_REMOVAL_REFUSED = Counter(
    "edgeguard_otx_technique_link_removal_refused_total",
    "Compile passes whose removal of an actor's or a malware's technique links nothing states any more was refused "
    "by the removal guard (EDGEGUARD_LINK_REMOVAL_MAX_SHARE), by relationship type. Former name of "
    "edgeguard_link_removal_refused_total for these two types, kept for one release.",
    ["rel_type"],
)

# 2026-12-19 (S2a, build spec 0.6.4, S2-12): compile passes of the link compiler that closed the stale links of a kind
# instead of deleting them, because more were lost than max(EDGEGUARD_LINK_REMOVAL_MAX_SHARE x own links,
# EDGEGUARD_LINK_REMOVAL_MIN_LINKS) or a report feed it reads was unhealthy ([LINK-COMPILE-REFUSED],
# [LINK-COMPILE-INPUT]). The step fails too; EdgeGuardLinkRemovalRefused reads the counter. ``kind``:
# ``link_tlp.kind_label`` (``"<type>:<start>-><end>"``).
LINK_REMOVAL_REFUSED = Counter(
    "edgeguard_link_removal_refused_total",
    "Link compile passes whose deletion of a kind's stale links was refused (closed instead; the share guard "
    "EDGEGUARD_LINK_REMOVAL_MAX_SHARE with its floor EDGEGUARD_LINK_REMOVAL_MIN_LINKS, or an unhealthy report feed), "
    "by kind.",
    ["kind"],
)

# 2026-12-19 (S2a, build spec 0.6.4): the seconds of the last compile pass of each kind, by kind and pass (``settle``,
# the sync's settle, or ``build``, build_relationships).
LINK_COMPILE_SECONDS = Gauge(
    "edgeguard_link_compile_seconds",
    "Seconds the last compile pass of a link kind took (plan and compile), by kind and pass (settle or build).",
    ["kind", "pass"],
    multiprocess_mode="mostrecent",
)

_LINK_COMPILE_PASSES = frozenset({"settle", "build"})
_KIND_LABEL_RE = re.compile(r"[A-Z][A-Z_]{0,39}:[A-Za-z][A-Za-z0-9]{0,39}->[A-Za-z][A-Za-z0-9]{0,39}")


def _kind_label(kind: str) -> str:
    """A kind label as the link metrics take it (``link_tlp.kind_label``); any other text counts as ``other``."""
    text = str(kind or "")
    return text if _KIND_LABEL_RE.fullmatch(text) else "other"


def record_link_removal_refused(kind: str) -> None:
    """Count one refused deletion of a kind's stale links by the link compiler (2026-12-19, S2a) — see
    LINK_REMOVAL_REFUSED. *kind*: ``link_tlp.kind_label``; any other text counts as ``other``."""
    LINK_REMOVAL_REFUSED.labels(kind=_kind_label(kind)).inc()


def record_link_compile_seconds(kind: str, pass_name: str, seconds: float) -> None:
    """Set the seconds of a kind's last compile pass (2026-12-19, S2a) — see LINK_COMPILE_SECONDS. *pass_name*:
    ``settle`` or ``build`` (any other value counts as ``other``)."""
    LINK_COMPILE_SECONDS.labels(
        kind=_kind_label(kind), **{"pass": pass_name if pass_name in _LINK_COMPILE_PASSES else "other"}
    ).set(max(0.0, float(seconds)))


PIPELINE_ERRORS = Counter("edgeguard_pipeline_errors_total", "Total pipeline errors", ["task", "error_type", "source"])

PIPELINE_STAGES = Gauge(
    "edgeguard_pipeline_stage", "Current pipeline stage (1=running, 0=idle)", ["stage"], multiprocess_mode="mostrecent"
)

# DAG/Airflow metrics
DAG_RUNS = Counter("edgeguard_dag_runs_total", "Total DAG runs", ["dag_id", "status", "run_type"])

# Stuck-run detection: set to time.time() on success, alert if stale
DAG_LAST_SUCCESS = Gauge(
    "edgeguard_dag_last_success_timestamp",
    "Unix timestamp of last successful DAG run (0 = never succeeded)",
    ["dag_id"],
    multiprocess_mode="mostrecent",
)

# 2026-10: the start time of the DAG run in progress, 0 when none is. Written by the Airflow
# listener plugin plugins/edgeguard_dag_run_state.py: the scheduler's run-started hook sets the
# run's start_date, the run-succeeded and run-failed hooks (scheduler, and API server for a run
# marked by hand) set 0; with ``mostrecent`` the newest write of any process wins. Before, it was
# refreshed on every task success and never cleared, so EdgeGuardDAGRunStuck fired from one hour
# after a run until the DAG's next run (permanently after the baseline). The series name changed
# with the meaning: values the former ``edgeguard_dag_run_start_timestamp`` left in the metrics
# directory are not read by any rule.
DAG_RUN_START = Gauge(
    "edgeguard_dag_run_in_progress_start_timestamp",
    "Unix timestamp at which the DAG run in progress started (0 = no run in progress)",
    ["dag_id"],
    multiprocess_mode="mostrecent",
)

DAG_RUN_DURATION = Histogram(
    "edgeguard_dag_run_duration_seconds",
    "DAG run duration",
    ["dag_id"],
    buckets=[30.0, 60.0, 120.0, 300.0, 600.0, 1200.0],
)

TASK_DURATION = Histogram(
    "edgeguard_task_duration_seconds",
    "Individual task duration",
    ["task_id", "dag_id"],
    buckets=[1.0, 5.0, 10.0, 30.0, 60.0, 120.0, 300.0],
)

# Data source health
SOURCE_HEALTH = Gauge(
    "edgeguard_source_health",
    "Data source health status (1=healthy, 0=unhealthy)",
    ["source", "zone"],
    multiprocess_mode="mostrecent",
)

SOURCE_LATENCY = Histogram(
    "edgeguard_source_latency_seconds",
    "Data source response latency",
    ["source"],
    buckets=[0.1, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0],
)

# Processing metrics
INDICATORS_PROCESSED = Counter(
    "edgeguard_indicators_processed_total",
    "Total indicators processed (enriched, transformed)",
    ["operation", "status"],
)

ENRICHMENT_DURATION = Histogram(
    "edgeguard_enrichment_duration_seconds",
    "Time spent enriching indicators",
    ["enricher_type"],
    buckets=[0.1, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0],
)

# ================================================================================
# Source-truthful timestamp pipeline (PR #41 follow-up)
# ================================================================================
# Counters that surface how the per-source first_seen / last_seen pipeline
# (src/source_truthful_timestamps.py) is performing in production. Without
# them an operator has no visibility into:
#  - which sources actually supply the values vs. emit honest-NULL
#  - the failure-mode distribution of coerce_iso (sentinel epochs vs.
#    malformed strings vs. overflow)
#  - upstream feed bugs producing future-dated timestamps
# Cardinality budget: ~16 sources × {first_seen, last_seen, both} × small
# reason set ≈ low hundreds of cells; well within Prometheus comfort.

SOURCE_TRUTHFUL_CLAIM_ACCEPTED = Counter(
    "edgeguard_source_truthful_claim_accepted_total",
    "Source-truthful timestamp claim accepted onto the SOURCED_FROM edge — by source + field. "
    "Incremented exactly once per (extract call, field) when the final post-Layer-2 value is non-NULL.",
    ["source_id", "field"],  # field ∈ {first_seen, last_seen}
)

SOURCE_TRUTHFUL_CLAIM_DROPPED = Counter(
    "edgeguard_source_truthful_claim_dropped_total",
    "Source-truthful timestamp claim dropped — by source + reason + field. "
    "honest-NULL drops (source on the allowlist but supplied no value) ARE counted here under "
    "reason=no_data_from_source — operators looking at total_dropped should expect a non-zero baseline.",
    ["source_id", "reason", "field"],
    # reason ∈ {
    #   "source_not_in_allowlist",  # caller's source not on the reliable list (Layer 1 filter)
    #   "no_data_from_source",      # source on the list but Layer 1 + Layer 2 both empty (honest-NULL)
    #   "last_seen_before_first_seen",  # inconsistent pair: the last-seen claim is dropped, first-seen kept
    # }
    # field: first_seen / last_seen — "both" is used for the single
    # source_not_in_allowlist emit (we never even attempt per-field).
)

SOURCE_TRUTHFUL_COERCE_REJECTED = Counter(
    "edgeguard_source_truthful_coerce_rejected_total",
    "coerce_iso input rejected — by failure-mode reason. No source_id label: coerce_iso is a "
    "pure utility called from many sites (STIX exporter, alert processor, etc.) without source context.",
    ["reason"],
    # reason ∈ {
    #   "sentinel_epoch",    # int/float ≤ 0 or > epoch ceil
    #   "malformed_string",  # non-ISO / invalid calendar / non-ASCII / parse failure
    #   "overflow",          # OverflowError / OSError from datetime.fromtimestamp
    # }
)

SOURCE_TRUTHFUL_FUTURE_CLAMP = Counter(
    "edgeguard_source_truthful_future_clamp_total",
    "Future-dated timestamp clamped to now() — likely upstream feed bug or operator clock drift. "
    "The corresponding WARNING log carries the original value for triage.",
    [],
)

# 2026-10 (shared-database contract): every destructive graph operation EdgeGuard runs — the
# full wipe, the edgeguard-only wipe, CVSS de-duplication, the alias Source cleanup of ensure_sources —
# increments this and appends one line
# to the JSONL trail written by ``destructive_ops_audit``.
DESTRUCTIVE_OPS = Counter(
    "edgeguard_destructive_ops_total",
    "Destructive operations EdgeGuard executed against a shared store (node deletes, wipes)",
    ["operation", "target"],
)

# Set application info
APP_INFO.info(
    {"version": os.getenv("EDGEGUARD_VERSION", "1.0.0"), "environment": os.getenv("EDGEGUARD_ENV", "development")}
)

# ================================================================================
# HELPER FUNCTIONS
# ================================================================================


def record_collection(source: str, zone: str, count: int, status: str = "success"):
    """Record indicator collection."""
    INDICATORS_COLLECTED.labels(source=source, zone=zone, status=status).inc(count)


def record_collector_skip(source: str, reason_class: str = "missing_api_key"):
    """Record that an optional collector was skipped (e.g. no API key)."""
    safe = (reason_class or "unknown").replace('"', "")[:80]
    COLLECTOR_SKIPS.labels(source=source, reason_class=safe).inc()


def record_collector_outcome(source: str, outcome: str) -> None:
    """Record the outcome of a source's latest collector run (see COLLECTOR_LAST_RUN_OUTCOME).

    Every outcome series of the source is written, so the previous outcome drops to 0 in the same
    step and the most-recent merge across task processes always shows exactly one outcome at 1.
    """
    if outcome not in COLLECTOR_RUN_OUTCOMES:
        raise ValueError(f"unknown collector outcome {outcome!r}; expected one of {COLLECTOR_RUN_OUTCOMES}")
    for candidate in COLLECTOR_RUN_OUTCOMES:
        COLLECTOR_LAST_RUN_OUTCOME.labels(source=source, outcome=candidate).set(1 if candidate == outcome else 0)


def record_otx_retry_list(pending: int, oldest_first_failure: float, given_up: int) -> None:
    """Record the OTX retry list after a scheduled OTX run (2026-11-02): the pulses on it, the first failure
    (Unix time, 0 for an empty list) of the one that has waited longest, and the pulses the run gave up."""
    OTX_RETRY_PULSES.set(max(0, pending))
    OTX_RETRY_OLDEST_FAILURE.set(oldest_first_failure if pending > 0 else 0)
    if given_up > 0:
        OTX_RETRY_GIVEN_UP.inc(given_up)


def record_report_pending(source: str, pending: int, oldest_first_failure: float, given_up: int) -> None:
    """Record a source's report_pending list after it was written (2026-11-07): the records on it, the first
    failure (Unix time, 0 for an empty list) of the one that has waited longest, and the records given up."""
    REPORT_PENDING_RECORDS.labels(source=source).set(max(0, pending))
    REPORT_PENDING_OLDEST_FAILURE.labels(source=source).set(oldest_first_failure if pending > 0 else 0)
    if given_up > 0:
        REPORT_PENDING_GIVEN_UP.labels(source=source).inc(given_up)


# 2026-11-08: counter series that start at 0. Prometheus' increase() and rate() do not count the value a series
# already holds in its first sample, and the multi-process mode exports no ``_created`` sample that would mark where
# a series began. A series created by its first run's increment therefore added nothing to increase(): after a first
# deployment or an emptied PROMETHEUS_MULTIPROC_DIR, EdgeGuardNoIndicatorsCollected fired for every source that had
# collected, until that source's next run. ``run_collector_with_metrics`` records a run under the zone its status names,
# and no collector's status names one, so every run is counted under ``global``.
ZERO_START_ZONE = "global"
ZERO_START_STATUS = "success"


def start_series_at_zero() -> int:
    """Create at 0 the counter series that ``increase()`` reads, before a run adds to them (2026-11-08).

    ``edgeguard_indicators_collected_total{source, zone="global", status="success"}`` for every collector name
    (``collector_allowlist.COLLECT_SOURCES_CANONICAL``) and ``edgeguard_report_pending_given_up_total{source}``
    for every report source (``report_records.REPORT_SOURCES``). The DAG calls it at the start of every collector
    task (``ensure_metrics_server``), before the collector runs, so a scrape during the run sees the series at 0
    and ``increase()`` counts the run's indicators; a run of one source also creates the series of every other
    source before that source's first run.

    A series that already exists keeps its value: the call adds 0, which in the multi-process mode writes a 0
    into this process's own file, and the aggregate sums it with the other processes' values. It sets no gauge,
    so a source that never runs gets no ``edgeguard_source_health`` series and EdgeGuardNoIndicatorsCollected
    does not fire for it. Returns the number of series.
    """
    from collector_allowlist import COLLECT_SOURCES_CANONICAL
    from report_records import REPORT_SOURCES

    created = 0
    for source in sorted(COLLECT_SOURCES_CANONICAL):
        INDICATORS_COLLECTED.labels(source=source, zone=ZERO_START_ZONE, status=ZERO_START_STATUS).inc(0)
        created += 1
    for source in REPORT_SOURCES:
        REPORT_PENDING_GIVEN_UP.labels(source=source).inc(0)
        created += 1
    # 2026-11-28: the report rows the sync rejected, by source and reason (EdgeGuardSyncReportRecordsRejected).
    for source in REPORT_SOURCES:
        for reason in report_rejection_reasons():
            SYNC_REPORT_RECORDS_REJECTED.labels(source=source, reason=reason).inc(0)
            created += 1
    return created


def record_collection_duration(source: str, zone: str, duration: float):
    """Record collection duration."""
    COLLECTION_DURATION.labels(source=source, zone=zone).observe(duration)


def record_misp_push(source: str, zone: str, event_count: int, attr_count: int, duration: float):
    """Record MISP push metrics."""
    MISP_EVENTS.labels(source=source, zone=zone).inc(event_count)
    MISP_PUSH_DURATION.labels(source=source).observe(duration)


def record_misp_attribute(indicator_type: str, source: str):
    """Record MISP attribute creation."""
    MISP_ATTRIBUTES.labels(type=indicator_type, source=source).inc()


def record_misp_attribute_dropped(reason: str, count: int = 1):
    """Record an attribute dropped during dedup/parse — see MISP_ATTRIBUTES_DROPPED."""
    safe = (reason or "unknown").replace('"', "")[:80]
    MISP_ATTRIBUTES_DROPPED.labels(reason=safe).inc(count)


def record_sync_feed_fact_values_dropped(source: str, reason: str, count: int = 1):
    """Record list-source values the sync did not lift — see SYNC_FEED_FACT_VALUES_DROPPED (2026-11-28)."""
    safe_source = (source or "unknown").replace('"', "")[:80]
    safe_reason = (reason or "unknown").replace('"', "")[:80]
    SYNC_FEED_FACT_VALUES_DROPPED.labels(source=safe_source, reason=safe_reason).inc(count)


# ----------------------------------------------------------------------------
# Source-truthful timestamp pipeline helpers (see SOURCE_TRUTHFUL_* counters)
# ----------------------------------------------------------------------------
# These are imported defensively from src/source_truthful_timestamps.py so
# they tolerate import failures (tests that don't bring up prometheus_client,
# etc.). The counters themselves are always-on once this module imports.

# Allowlist used to keep the source_id label cardinality bounded. Anything
# outside the list collapses to "<other>" so a malformed / surprise tag
# can't blow up Prometheus storage.
#
# Composition is two-part:
#   1. RELIABLE — every entry in
#      ``source_truthful_timestamps._RELIABLE_FIRST_SEEN_SOURCES``
#      (mirrored byte-for-byte; see test
#      ``test_source_label_allowlist_mirrors_reliable_first_seen_sources``
#      that pins parity).
#   2. REJECTED-ON-PURPOSE — relays we deliberately exclude from the
#      reliable allowlist but still want metric visibility for so
#      operators can SEE the rejection rate as signal, not silence.
#
# PR #42 audit M1 (Cross-Checker): the previous hand-maintained
# allowlist drifted from ``_RELIABLE_FIRST_SEEN_SOURCES`` — it
# included ``sslbl`` even though no source emits that tag (the
# canonical SSL-Blacklist tags are ``ssl_blacklist`` /
# ``abusech_ssl``). Drift was silent: the sslbl cell was dead and a
# future source added to the reliable allowlist would have collapsed
# into ``<other>`` until somebody remembered to update both files.
_REJECTED_ON_PURPOSE_SOURCES: frozenset[str] = frozenset(
    {
        "otx",
        "alienvault_otx",
        "misp",
    }
)


def _build_source_label_allowlist() -> frozenset[str]:
    """Compose the metrics allowlist from the source-truthful module.

    Lazy + late-bound so the import order (``metrics_server`` ←
    ``source_truthful_timestamps``) doesn't form a cycle: the
    source-truthful module imports ``record_*`` functions from us,
    so we cannot import ``_RELIABLE_FIRST_SEEN_SOURCES`` at
    module-load time. By the time any caller hits
    ``_safe_source_label``, the source-truthful module is already
    fully imported (the call only fires from inside its
    ``extract_source_truthful_timestamps`` body).
    """
    try:
        from source_truthful_timestamps import _RELIABLE_FIRST_SEEN_SOURCES
    except ImportError:  # pragma: no cover — defensive
        return _REJECTED_ON_PURPOSE_SOURCES
    return frozenset(_RELIABLE_FIRST_SEEN_SOURCES) | _REJECTED_ON_PURPOSE_SOURCES


# Module-level cache: built lazily on first call. ``None`` sentinel
# means "not yet initialized"; ``frozenset()`` would be the empty
# allowlist which is a different state (every source → ``<other>``).
#
# CRITICAL: this MUST be lazy. ``source_truthful_timestamps`` imports
# the ``record_*`` helpers from this module. If we eagerly build the
# allowlist at import time, Python's circular-import handling returns
# a half-initialized ``metrics_server`` to ``source_truthful_timestamps``
# — its defensive ``try/except ImportError`` catches the missing
# names and silently installs no-op shims. The metrics never fire.
# Lazy build avoids that: by the time ``_source_label_allowlist`` is
# called from inside ``_safe_source_label``, both modules are fully
# loaded and the import succeeds.
_SOURCE_LABEL_ALLOWLIST_CACHE: frozenset[str] | None = None


def _source_label_allowlist() -> frozenset[str]:
    """Return the cached allowlist; build on first call."""
    global _SOURCE_LABEL_ALLOWLIST_CACHE
    if _SOURCE_LABEL_ALLOWLIST_CACHE is None:
        _SOURCE_LABEL_ALLOWLIST_CACHE = _build_source_label_allowlist()
    return _SOURCE_LABEL_ALLOWLIST_CACHE


def _safe_source_label(source_id: str | None) -> str:
    """Coerce a source_id to a bounded-cardinality Prometheus label.

    ``None`` / empty → ``"<unknown>"``; anything outside the allowlist →
    ``"<other>"``. Caps Prometheus storage at ~20 source labels rather
    than allowing an unbounded set of malformed / spoofed tags.
    """
    if not source_id:
        return "<unknown>"
    norm = source_id.strip().lower()
    if not norm:
        return "<unknown>"
    # Use the lazy lookup so a hypothetical late binding of
    # source_truthful_timestamps still resolves correctly. Falls back
    # to the eagerly-built constant if the module-level cache has
    # already settled.
    return norm if norm in _source_label_allowlist() else "<other>"


# PR #42 audit M2 (Bug Hunter): bounded enums for ``reason`` labels on
# the source-truthful counters. Without these, a future caller could
# pass an unbounded string and blow up Prometheus cardinality —
# Prometheus stores ONE time series per unique label combination, so
# even one ``reason=<random uuid>`` per call would O(N) explode the
# memory footprint over time. PR #42 audit M3 (Logic Tracker): the
# ``field`` label gets the same treatment for the same reason, plus
# the historical ``"both"`` value was dropped when source_not_in_allowlist
# switched to per-field emit (see source_truthful_timestamps.py).
_VALID_DROP_REASONS: frozenset[str] = frozenset(
    {"source_not_in_allowlist", "no_data_from_source", "last_seen_before_first_seen"}
)
_VALID_COERCE_REASONS: frozenset[str] = frozenset({"sentinel_epoch", "malformed_string", "overflow"})
_VALID_FIELD_LABELS: frozenset[str] = frozenset({"first_seen", "last_seen"})


def _safe_enum_label(value: str | None, valid: frozenset[str]) -> str:
    """Clamp a label value to a known enum; unknown → ``<other>``.

    Empty / None → ``<unknown>`` (operator-distinguishable from
    ``<other>``: the former is missing data, the latter is an
    out-of-band reason value worth investigating).
    """
    if not value:
        return "<unknown>"
    norm = value.strip().lower()[:80].replace('"', "")
    if not norm:
        return "<unknown>"
    return norm if norm in valid else "<other>"


def record_source_truthful_claim_accepted(source_id: str | None, field: str) -> None:
    """Record a source-truthful claim that survived the full pipeline.

    Called from ``extract_source_truthful_timestamps`` exactly once per
    (call, field) when the final post-Layer-2 value is non-NULL.
    """
    SOURCE_TRUTHFUL_CLAIM_ACCEPTED.labels(
        source_id=_safe_source_label(source_id),
        field=_safe_enum_label(field, _VALID_FIELD_LABELS),
    ).inc()


def record_source_truthful_claim_dropped(source_id: str | None, reason: str, field: str) -> None:
    """Record a source-truthful claim that did NOT make it onto the edge.

    Called from ``extract_source_truthful_timestamps`` for two distinct
    reasons (source_not_in_allowlist / no_data_from_source). Honest-NULL
    drops are counted here under ``no_data_from_source`` — operators
    monitoring this counter should expect a non-zero baseline.
    """
    SOURCE_TRUTHFUL_CLAIM_DROPPED.labels(
        source_id=_safe_source_label(source_id),
        reason=_safe_enum_label(reason, _VALID_DROP_REASONS),
        field=_safe_enum_label(field, _VALID_FIELD_LABELS),
    ).inc()


def record_source_truthful_coerce_rejected(reason: str) -> None:
    """Record a coerce_iso input that the input-hardening layer refused.

    Called from inside ``coerce_iso`` itself — pure utility, no source
    context available. The reason label IS bounded
    (sentinel_epoch / malformed_string / overflow); see the counter
    definition for the full enum.
    """
    SOURCE_TRUTHFUL_COERCE_REJECTED.labels(
        reason=_safe_enum_label(reason, _VALID_COERCE_REASONS),
    ).inc()


def record_source_truthful_future_clamp() -> None:
    """Record one future-dated timestamp clamp (likely feed bug / clock drift).

    The accompanying WARNING log carries the original value for triage.
    """
    SOURCE_TRUTHFUL_FUTURE_CLAMP.inc()


def record_source_truthful_creator_rejected(source_id: str | None, reason: str) -> None:
    """Record a source-truthful claim rejected by the chip 5e creator-org check.

    Wired from ``source_truthful_timestamps.extract_source_truthful_timestamps``
    when the parent event's creator org fails the EdgeGuard trust
    allowlist. Operators MUST alert on a non-zero rate for any
    allowlisted source — that signal is either an active spoofing
    attempt OR a misconfigured allowlist (e.g. forgot to register a
    new EdgeGuard collector org's UUID after a MISP migration).

    PR #44 audit M6 (Maintainer Dev): clamp ``reason`` to the bounded
    rejection enum from ``source_trust``. Unknown reason values
    collapse to ``<other>`` rather than create new Prometheus cells —
    catches a future TRUST_REASON_* rename that forgets to update
    this counter's label semantics.
    """
    # Lazy import to avoid the module-load circular (source_trust
    # itself does NOT depend on metrics_server, but keeping the
    # import lazy is defensive against future changes).
    try:
        from source_trust import TRUST_REASON_CREATOR_MISSING, TRUST_REASON_NOT_ALLOWLISTED

        valid_rejection_reasons = frozenset({TRUST_REASON_NOT_ALLOWLISTED, TRUST_REASON_CREATOR_MISSING})
    except ImportError:  # pragma: no cover — defensive
        valid_rejection_reasons = frozenset({"creator_org_not_allowlisted", "creator_org_missing"})

    # ``source_id`` comes from MISP tags that other parties can write: only registered source
    # identifiers become label values, anything else collapses to ``<other>`` (bounded cardinality).
    raw_source = (source_id or "").strip().lower()[:80]
    safe_source = "<unknown>"
    if raw_source:
        try:
            from source_registry import get_source

            known = get_source(raw_source)
        except Exception:  # pragma: no cover — registry import failure must not break metrics
            known = None
        safe_source = known.canonical_id if known is not None else "<other>"
    norm_reason = (reason or "").strip().lower()[:80].replace('"', "")
    safe_reason = norm_reason if norm_reason in valid_rejection_reasons else "<other>"
    SOURCE_TRUTHFUL_CREATOR_REJECTED.labels(source_id=safe_source, reason=safe_reason).inc()


def record_misp_unmapped_attribute_type(attr_type: str, count: int = 1):
    """Record a MISP attribute type that EdgeGuard's mapping doesn't recognize.

    See MISP_UNMAPPED_ATTRIBUTE_TYPES — surfaces silent fall-through to the
    'unknown' bucket so operators see when MISP adds a new type.
    """
    safe = (attr_type or "<empty>").replace('"', "")[:80]
    MISP_UNMAPPED_ATTRIBUTE_TYPES.labels(attr_type=safe).inc(count)


def record_misp_unmapped_source_tag(source_tag: str, count: int = 1):
    """Record a MISP ``source:*`` tag that ``SOURCE_MAPPING`` does not recognize.

    See MISP_UNMAPPED_SOURCE_TAGS — the attribute falls back to source_id
    ``misp``; this surfaces how often that happens and for which tag. The sync gives
    ``<restricted>`` for the tag of an attribute that is not open (2026-12-27).
    """
    safe = (source_tag or "<empty>").replace('"', "")[:80]
    MISP_UNMAPPED_SOURCE_TAGS.labels(source_tag=safe).inc(count)


def record_neo4j_sync(node_counts: Dict[str, int], duration: float):
    """Record Neo4j sync metrics.

    PR-N12 (2026-04-21): also stamp ``NEO4J_SYNC_LAST_SUCCESS`` with
    the current wall-clock so ``EdgeGuardNeo4jSyncStale`` has a real
    signal to alert on. Called at the END of a sync, so a crashed
    sync does NOT update the gauge (which is exactly the behaviour the
    staleness alert needs)."""
    NEO4J_SYNC_DURATION.observe(duration)
    NEO4J_SYNC_LAST_SUCCESS.set(time.time())
    for label, count in node_counts.items():
        zone = "unknown"
        if ":" in label:
            label, zone = label.split(":", 1)
        NEO4J_NODES.labels(label=label, zone=zone).set(count)


def record_sync_event_accounting(
    events_index_total: int,
    events_processed: int,
    events_failed: int,
    events_paged_incomplete: int = 0,
    events_untrusted_creator: int = 0,
) -> None:
    """Export the per-run event accounting so alerts can catch silent skips.

    The invariant ``events_index_total == events_processed + events_failed``
    is what would have caught the 2026-04-14 NVD regression (event 4 was
    neither processed nor failed — it was silently dropped, and the counter
    gap stayed hidden because nothing exported the numbers).
    ``events_paged_incomplete`` counts the events whose paged fetch brought fewer attribute
    rows than the MISP index lists; each run sets it, so it clears with the next complete run.
    ``events_untrusted_creator`` counts the events left out for their creator organisation; they are
    not part of ``events_index_total``.
    """
    SYNC_EVENTS_INDEX_TOTAL.set(max(events_index_total, 0))
    SYNC_EVENTS_PROCESSED.set(max(events_processed, 0))
    SYNC_EVENTS_FAILED.set(max(events_failed, 0))
    SYNC_EVENTS_PAGED_INCOMPLETE.set(max(events_paged_incomplete, 0))
    SYNC_EVENTS_UNTRUSTED_CREATOR.set(max(events_untrusted_creator, 0))


def report_rejection_reasons() -> Tuple[str, ...]:
    """The ``reason`` values of ``edgeguard_sync_report_records_rejected_total``: ``rejected/<step>`` and
    ``invalid/<step>`` of ``report_records.classify_report``."""
    from report_records import INVALID_REASONS, REJECTED_REASONS

    return tuple(f"rejected/{r}" for r in REJECTED_REASONS) + tuple(f"invalid/{r}" for r in INVALID_REASONS)


def record_sync_report_records(
    report_records: Mapping[str, Mapping[str, int]],
    nodes_deleted: Mapping[str, Mapping[str, int]],
    report_errors: int,
    members_unresolved: Mapping[str, Mapping[str, int]],
    rejected: Optional[Mapping[str, Mapping[str, int]]] = None,
) -> None:
    """Export the report records of one MISP->Neo4j sync run (2026-11-28): every (source, outcome), (source,
    reason) and (source, kind) pair the mappings hold is set, 0 included, so a pair that was not 0 in the previous
    run is reset; *rejected* (rows by source and ``rejected/<step>`` / ``invalid/<step>``) is added to the counter."""
    for source, outcomes in report_records.items():
        for outcome, value in outcomes.items():
            SYNC_REPORT_RECORDS.labels(source=source, outcome=outcome).set(max(int(value or 0), 0))
    for source, reasons in nodes_deleted.items():
        for reason, value in reasons.items():
            SYNC_REPORT_NODES_DELETED.labels(source=source, reason=reason).set(max(int(value or 0), 0))
    SYNC_REPORT_ERRORS.set(max(int(report_errors or 0), 0))
    for source, kinds in members_unresolved.items():
        for kind, value in kinds.items():
            SYNC_REPORT_MEMBERS_UNRESOLVED.labels(source=source, kind=kind).set(max(int(value or 0), 0))
    for source, reasons in (rejected or {}).items():
        for reason, value in reasons.items():
            if int(value or 0) > 0:
                SYNC_REPORT_RECORDS_REJECTED.labels(source=source, reason=reason).inc(int(value))


def record_sync_retraction(outcomes: Mapping[str, int], errors: int, events_incomplete: int) -> None:
    """Export what a MISP->Neo4j sync run took off the graph (2026-12-24): every outcome of ``RETRACTION_OUTCOMES`` is
    set, 0 when absent, so a value of the previous run is reset."""
    for outcome in RETRACTION_OUTCOMES:
        SYNC_RECORD_ENTRIES.labels(outcome=outcome).set(max(int(outcomes.get(outcome, 0) or 0), 0))
    SYNC_RECORD_RETRACTION_ERRORS.set(max(int(errors or 0), 0))
    SYNC_EVENTS_INCOMPLETE.set(max(int(events_incomplete or 0), 0))


def record_sync_link_tlp(
    links_settled: Mapping[str, int],
    refs_restricted: int,
    refs_opened: int,
    missing_refs: Mapping[str, int],
    unjoined: int,
    errors: int,
    report_feed_rows_without_ref: int = 0,
) -> None:
    """Export the feed-link level counters of one MISP->Neo4j sync run (2026-11-29, ``link_tlp``): every type and
    feed the mappings hold is set, 0 included, so a value of the previous run is reset. A key of *links_settled* is a
    type (the links the settler visited) or a compiled kind (``link_tlp.kind_label``; 2026-12-21).
    *report_feed_rows_without_ref* is the sync's ``link_rows_report_feed_without_ref``."""
    for name, value in links_settled.items():
        SYNC_LINK_TLP_LINKS_SETTLED.labels(
            rel_type=name.split(":")[0], kind=_kind_label(name) if ":" in name else ""
        ).set(max(int(value or 0), 0))
    SYNC_LINK_TLP_REFS.labels(outcome="restricted").set(max(int(refs_restricted or 0), 0))
    SYNC_LINK_TLP_REFS.labels(outcome="opened").set(max(int(refs_opened or 0), 0))
    for source, value in missing_refs.items():
        SYNC_LINK_TLP_MISSING_REFS.labels(source=source).set(max(int(value or 0), 0))
    SYNC_LINK_TLP_UNJOINED.set(max(int(unjoined or 0), 0))
    SYNC_LINK_TLP_ERRORS.set(max(int(errors or 0), 0))
    SYNC_LINK_ROWS_REPORT_FEED_WITHOUT_REF.set(max(int(report_feed_rows_without_ref or 0), 0))


def record_neo4j_sync_task_limit(seconds: float) -> None:
    """Export the limit of the run_neo4j_sync attempt that starts (read by EdgeGuardNeo4jSyncStale)."""
    NEO4J_SYNC_TASK_LIMIT.set(max(float(seconds), 0.0))


def record_neo4j_relationships(rel_counts: Dict[str, int]):
    """Record the input rows each ``build_relationships`` step processed, by step key (``NEO4J_RELATIONSHIPS``)."""
    for rel_type, count in rel_counts.items():
        NEO4J_RELATIONSHIPS.labels(rel_type=rel_type).set(count)


def record_neo4j_list_dedup_size(label_or_type: str, prop: str, size: int) -> None:
    """Observe one sample of a dedup-accumulator list size.

    See ``NEO4J_LIST_DEDUP_SIZE`` for rationale. ``label_or_type`` is the
    node label (``"Indicator"``) or relationship type (``"INDICATES"``)
    that owns the property; both are normalized to bounded short strings
    to keep Prometheus cardinality finite. ``prop`` is the property name
    (``"misp_event_ids"``, ``"sources"``, etc).

    Negative or non-int sizes are silently dropped — the scrape helper
    in neo4j_client filters NULLs upstream, so a non-int here would be a
    programming error rather than data quality.
    """
    if not isinstance(size, int) or size < 0:
        return
    safe_lt = (label_or_type or "<unknown>").strip()[:80] or "<unknown>"
    safe_prop = (prop or "<unknown>").strip()[:80] or "<unknown>"
    NEO4J_LIST_DEDUP_SIZE.labels(label_or_type=safe_lt, prop=safe_prop).observe(size)


def record_pipeline_duration(pipeline_type: str, duration: float):
    """Record pipeline execution duration."""
    PIPELINE_DURATION.labels(pipeline_type=pipeline_type).observe(duration)


def record_pipeline_error(task: str, error_type: str, source: str = "unknown"):
    """Record pipeline error."""
    PIPELINE_ERRORS.labels(task=task, error_type=error_type, source=source).inc()


def record_dag_run(dag_id: str, status: str, run_type: str = "scheduled"):
    """Record DAG run."""
    DAG_RUNS.labels(dag_id=dag_id, status=status, run_type=run_type).inc()


def record_task_duration(task_id: str, dag_id: str, duration: float):
    """Record task execution duration."""
    TASK_DURATION.labels(task_id=task_id, dag_id=dag_id).observe(duration)


def set_source_health(source: str, zone: str, healthy: bool):
    """Set source health status."""
    SOURCE_HEALTH.labels(source=source, zone=zone).set(1 if healthy else 0)


def record_source_latency(source: str, latency: float):
    """Record source response latency."""
    SOURCE_LATENCY.labels(source=source).observe(latency)


def set_misp_health(api_healthy: bool, db_healthy: bool, workers_healthy: bool):
    """Set MISP health status."""
    MISP_HEALTH.labels(check_type="api").set(1 if api_healthy else 0)
    MISP_HEALTH.labels(check_type="database").set(1 if db_healthy else 0)
    MISP_HEALTH.labels(check_type="workers").set(1 if workers_healthy else 0)


def set_pipeline_stage(stage: str, running: bool):
    """Set pipeline stage status."""
    PIPELINE_STAGES.labels(stage=stage).set(1 if running else 0)


def record_indicators_processed(operation: str, count: int, status: str = "success"):
    """Record processed indicators."""
    INDICATORS_PROCESSED.labels(operation=operation, status=status).inc(count)


def record_enrichment_duration(enricher_type: str, duration: float):
    """Record enrichment duration."""
    ENRICHMENT_DURATION.labels(enricher_type=enricher_type).observe(duration)


def record_build_relationships_completion() -> None:
    """PR-N21 Bravo-ops: call once per successful build_relationships run,
    when ``[BUILD_RELATIONSHIPS SUMMARY]`` is emitted. Absence after a
    baseline starts = silent subprocess death (OOM / SIGKILL). The
    ``EdgeGuardBuildRelationshipsSilentDeath`` alert fires when a sync completed more than
    15 h 25 min ago (every attempt, retries included, has ended) and no completion has been
    stamped since (2026-10)."""
    BUILD_RELATIONSHIPS_COMPLETIONS.inc()
    BUILD_RELATIONSHIPS_LAST_COMPLETION.set(time.time())


def record_otx_technique_link_removal_refused(rel_type: str) -> None:
    """2026-11-30 (build spec L2-5): one refused removal of an actor's or a malware's technique links
    (``EMPLOYS_TECHNIQUE`` or ``IMPLEMENTS_TECHNIQUE``) by the link compiler's removal guard."""
    safe = str(rel_type).strip()[:40] if rel_type else "<unknown>"
    OTX_TECHNIQUE_LINK_REMOVAL_REFUSED.labels(rel_type=safe).inc()


def record_apoc_batch_partial(step: str) -> None:
    """PR-N21 Bravo-ops: call per partial/errored APOC batch (any
    ``errorMessages`` entry from ``apoc.periodic.iterate``). Any
    occurrence = partial data-loss for that step → P2 alert so the
    operator can re-run the specific step before downstream is
    contaminated.

    Args:
        step: short, bounded-cardinality identifier of the build_relationships
            step that reported the partial batch (e.g. ``"4"``, ``"9"``,
            ``"link_indicators"``). Keep it low-cardinality to avoid
            unbounded label explosion.
    """
    # Bound cardinality: unknown/long step identifiers collapse to "<other>"
    safe_step = str(step).strip()[:40] if step else "<unknown>"
    APOC_BATCH_PARTIAL.labels(step=safe_step).inc()


# 2026-11: Airflow's component health (``metrics_exporter.AirflowHealthCollector``: the gauges
# ``edgeguard_airflow_health_up`` and ``edgeguard_airflow_component_healthy``, read from Airflow's health
# endpoint at every scrape), served by this server as by the exporter. Decided when the first
# ``MetricsServer`` of the process starts, not at import: a DAG file imports this module. ``None`` until
# then; False when ``EDGEGUARD_METRICS_AIRFLOW_HEALTH`` turns it off.
_airflow_health_lock = threading.Lock()
_airflow_health_served: Optional[bool] = None
# The collector on the default registry (single-process mode); the multi-process registry of each scrape
# gets one of its own.
_airflow_health_collector: Optional[_AirflowHealthCollector] = None


def _serve_airflow_health() -> None:
    """Serve Airflow's component health from now on (once per process; later calls do nothing).

    In single-process mode the collector is registered on the default registry, which raises on a second
    registration of the same series; in multi-process mode ``get_all_metrics`` registers one on the registry
    it builds for each scrape.
    """
    global _airflow_health_served, _airflow_health_collector
    with _airflow_health_lock:
        if _airflow_health_served is not None:
            return
        if not _airflow_health_enabled():
            logger.info("%s is off — Airflow component health is not exported", _AIRFLOW_HEALTH_ENV)
            _airflow_health_served = False
            return
        if not _multiprocess_mode_active():
            collector = _AirflowHealthCollector()
            try:
                registry.register(collector)
            except ValueError as exc:
                logger.warning("Airflow component health not served: %s", exc)
                _airflow_health_served = False
                return
            _airflow_health_collector = collector
        _airflow_health_served = True


def get_all_metrics() -> bytes:
    """All metrics in Prometheus format — aggregated across processes in multiprocess mode — with Airflow's
    component health once a ``MetricsServer`` serves them (``_serve_airflow_health``)."""
    if _multiprocess_mode_active():
        served = _build_multiproc_registry()
        if _airflow_health_served:
            served.register(_AirflowHealthCollector())
        return generate_latest(served)
    return generate_latest(registry)


# ================================================================================
# HTTP SERVER
# ================================================================================


class ThreadedHTTPServer(ThreadingMixIn, HTTPServer):
    """Handle requests in a separate thread."""

    allow_reuse_address = True
    daemon_threads = True


class MetricsHandler(BaseHTTPRequestHandler):
    """HTTP request handler for Prometheus metrics."""

    def log_message(self, format, *args):
        """Suppress default logging."""
        logger.debug(f"{self.address_string()} - {format % args}")

    def do_GET(self):
        """Handle GET requests."""
        if self.path == "/metrics":
            self.send_response(200)
            self.send_header("Content-Type", CONTENT_TYPE_LATEST)
            self.end_headers()
            self.wfile.write(get_all_metrics())
        elif self.path == "/health":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            health_status = {
                "status": "healthy",
                "timestamp": time.time(),
                "metrics_enabled": True,
                "resilience_metrics": RESILIENCE_PROMETHEUS_AVAILABLE,
            }
            self.wfile.write(json.dumps(health_status).encode())
        elif self.path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"""
                <html>
                <head><title>EdgeGuard Metrics</title></head>
                <body>
                <h1>EdgeGuard Prometheus Metrics</h1>
                <p><a href="/metrics">Metrics</a></p>
                <p><a href="/health">Health Check</a></p>
                </body>
                </html>
            """)
        else:
            self.send_response(404)
            self.end_headers()

    def do_HEAD(self):
        """Handle HEAD requests."""
        if self.path == "/health":
            self.send_response(200)
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()


# ================================================================================
# SERVER CLASSES
# ================================================================================


class MetricsServer:
    """
    Standalone Prometheus metrics server for EdgeGuard.

    Usage:
        # Standalone mode
        server = MetricsServer(port=8001)
        server.start()

        # Embedded mode (as thread)
        server = MetricsServer(port=8001)
        server.start_threaded()
    """

    def __init__(self, host: str = "127.0.0.1", port: int = 8001):
        self.host = host
        self.port = port
        self.server: Optional[ThreadedHTTPServer] = None
        self.thread: Optional[threading.Thread] = None
        self._running = False

    def start(self):
        """Start the metrics server (blocking)."""
        try:
            self.server = ThreadedHTTPServer((self.host, self.port), MetricsHandler)
        except OSError as e:
            logger.error(f"Cannot start metrics server on {self.host}:{self.port}: {e}")
            logger.error("Port may be in use. Pipeline will continue without metrics.")
            return
        self._running = True
        _serve_airflow_health()
        logger.info(f"Prometheus metrics server starting on http://{self.host}:{self.port}")
        logger.info(f"  - Metrics: http://{self.host}:{self.port}/metrics")
        logger.info(f"  - Health:  http://{self.host}:{self.port}/health")

        try:
            self.server.serve_forever()
        except KeyboardInterrupt:
            logger.info("Shutting down metrics server...")
            self.stop()

    def start_threaded(self) -> threading.Thread:
        """Start the metrics server in a separate thread (non-blocking)."""
        try:
            self.server = ThreadedHTTPServer((self.host, self.port), MetricsHandler)
        except OSError as e:
            logger.error(f"Cannot start metrics server on {self.host}:{self.port}: {e}")
            logger.error("Port may be in use. Pipeline will continue without metrics.")
            return None
        self._running = True
        _serve_airflow_health()

        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

        logger.info(f"Prometheus metrics server started in thread on http://{self.host}:{self.port}")
        logger.info(f"  - Metrics: http://{self.host}:{self.port}/metrics")
        logger.info(f"  - Health:  http://{self.host}:{self.port}/health")

        return self.thread

    def stop(self):
        """Stop the metrics server."""
        self._running = False
        if self.server:
            self.server.shutdown()
            self.server.server_close()
            logger.info("Metrics server stopped")

    def is_running(self) -> bool:
        """Check if server is running."""
        return self._running


# ================================================================================
# SINGLETON INSTANCE
# ================================================================================

_server_instance: Optional[MetricsServer] = None


def get_metrics_server(host: str = None, port: int = None) -> MetricsServer:
    """
    Get or create the singleton metrics server instance.

    Usage:
        server = get_metrics_server(port=8001)
        server.start_threaded()  # Start in background thread
    """
    global _server_instance

    if _server_instance is None:
        host = host or os.getenv("EDGEGUARD_METRICS_HOST", "127.0.0.1")
        if port is None:
            try:
                port = int(os.getenv("EDGEGUARD_METRICS_PORT", "8001"))
            except (ValueError, TypeError):
                port = 8001
        _server_instance = MetricsServer(host=host, port=port)

    return _server_instance


def start_metrics_server(host: str = None, port: int = None, threaded: bool = True) -> Optional[MetricsServer]:
    """
    Convenience function to start the metrics server.

    Args:
        host: Bind host (default: 127.0.0.1)
        port: Bind port (default: 8001)
        threaded: If True, start in background thread; if False, block

    Returns:
        MetricsServer instance if threaded, None if blocking
    """
    server = get_metrics_server(host, port)

    if threaded:
        server.start_threaded()
        return server
    else:
        server.start()
        return None


# ================================================================================
# MAIN
# ================================================================================

if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="EdgeGuard Prometheus Metrics Server")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8001, help="Bind port (default: 8001)")
    parser.add_argument("--test-metrics", action="store_true", help="Generate test metrics")

    args = parser.parse_args()

    # Generate test metrics if requested
    if args.test_metrics:
        logger.info("Generating test metrics...")

        # Simulate some data
        for source in ["otx", "nvd", "cisa", "misp", "abuseipdb"]:
            record_collection(source, "global", 100, "success")
            record_collection(source, "global", 5, "failed")
            set_source_health(source, "global", True)
            record_collection_duration(source, "global", 5.0)
            record_misp_push(source, "global", 10, 100, 2.0)

        # Neo4j metrics
        record_neo4j_sync({"Indicator": 5000, "Threat": 500, "Sector": 10, "Country": 200}, 30.0)

        # Circuit breaker metrics (through resilience module)
        from resilience import CIRCUIT_BREAKER_STATE

        CIRCUIT_BREAKER_STATE.labels(service="otx").set(0)
        CIRCUIT_BREAKER_STATE.labels(service="nvd").set(0)

        logger.info("Test metrics generated")

    # Start server (blocking mode)
    logger.info("Starting EdgeGuard Metrics Server...")
    server = MetricsServer(host=args.host, port=args.port)
    server.start()
