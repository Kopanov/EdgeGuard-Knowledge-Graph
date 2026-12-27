"""
EdgeGuard Pipeline DAG - Apache Airflow
Comprehensive Threat Intelligence Collection

MISP-as-Source-of-Truth Architecture:
- Task Group 1: Collect sources → Push to MISP (configurable intervals)
- Task Group 2: MISP → Neo4j sync (daily at 03:00 UTC, ``NEO4J_SYNC_SCHEDULE``)
- MISP preflight (**PythonOperator**) before collector operations

Config:
- MISP_REFRESH_INTERVAL: informational only (logged at parse time); the collector DAGs run on fixed cron schedules
- NEO4J_SYNC_INTERVAL: no longer read (2026-10). The sync DAG runs daily at 03:00 UTC (``NEO4J_SYNC_SCHEDULE``),
  one hour after the daily collection (``DAILY_COLLECTION_SCHEDULE``, 02:00 UTC), and skips a run only when the
  last sync started after that day's collection was due (``sync_needed_since``); the Prometheus thresholds are derived
  from both
- EDGEGUARD_COLLECT_SOURCES: Optional comma-separated allowlist of collector names
  (e.g. ``otx,nvd,cisa``). Unset = all collectors run. ``none`` or ``-`` = disable all.
  Skipped collectors return ``skipped`` with ``skip_reason_class=collector_disabled_by_config``.

================================================================================
                           CONFIGURATION FLAGS
================================================================================
Both flags are env-driven (set in .env; docker-compose passes them through):

ENABLE_PROMETHEUS_METRICS: EDGEGUARD_ENABLE_METRICS=true to export Prometheus metrics
    - Exports: edgeguard_indicators_total, edgeguard_sync_duration_seconds, etc.
    - Default: false

ENABLE_SLACK_ALERTS: EDGEGUARD_ENABLE_SLACK_ALERTS=1 to send alerts to Slack on failure
    - Requires: SLACK_WEBHOOK_URL or AIRFLOW__SLACK__WEBHOOK_URL env var
    - Default: false (off — Slack is an optional integration)

ENABLE_METRICS_EXPORT: Legacy flag (use ENABLE_PROMETHEUS_METRICS)

================================================================================
                           COLLECTOR SCHEDULES
================================================================================
This DAG uses optimized schedules for each collector based on rate limits:

HIGH FREQUENCY (Every 30 minutes):
- OTX: AlienVault OTX - High volume active threat feed

MEDIUM FREQUENCY (Every 4 hours):
- CISA: Known Exploited Vulnerabilities catalog
- VirusTotal: 4 req/min limit, 500/day free tier

LOW FREQUENCY (Every 8 hours):
- NVD: National Vulnerability Database updates

DAILY (Once per day):
- MITRE ATT&CK: Framework updates (rarely changes)
- ThreatFox: abuse.ch malware IOC feed
- AbuseIPDB: IP reputation (1,000/day limit)
- URLhaus: Malware distribution sites
- Feodo Tracker: Botnet C2 IPs
- SSLBlacklist: Malicious SSL certificates

SYNC (Daily at 03:00 UTC, one hour after the daily collectors):
- MISP → Neo4j: incremental graph synchronization

================================================================================
                           AVAILABLE COLLECTORS
================================================================================
Working Collectors (all integrated into this DAG):

Core Intelligence:
✅ otx_collector.py - AlienVault OTX (30 min)
✅ nvd_collector.py - NVD CVEs (8 hours)
✅ cisa_collector.py - CISA KEV (4 hours)
✅ mitre_collector.py - ATT&CK framework (daily)

VirusTotal:
✅ vt_collector.py - VirusTotal → MISP (4 hours)

IP Reputation:
✅ abuseipdb_collector.py - NEW: AbuseIPDB blacklist (daily)

Global Feeds (global_feed_collector.py):
✅ ThreatFox - Malware IOCs (daily)
✅ URLhaus - Malware distribution (daily)

Finance Sector (finance_feed_collector.py):
✅ Feodo Tracker - Botnet C2 (daily)
✅ SSLBlacklist - Malicious SSL (daily)

Sector-Specific (Placeholders):
📝 energy_feed_collector.py - Energy sector placeholder
📝 healthcare_feed_collector.py - Healthcare sector placeholder

================================================================================
"""

import contextlib
import inspect
import logging
import os
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

import pendulum
from airflow import DAG

try:  # Airflow 3.3+: exceptions moved to the Task SDK; the old path still works but warns on every parse
    from airflow.sdk.exceptions import AirflowException, AirflowFailException, AirflowSkipException
except ImportError:  # pragma: no cover - Airflow 2.x / 3.2 fallback
    from airflow.exceptions import AirflowException, AirflowFailException, AirflowSkipException

# Airflow 3.x: BashOperator / PythonOperator / ShortCircuitOperator moved
# from airflow-core into the ``apache-airflow-providers-standard`` package.
# The provider package is forward-compatible — it works on Airflow 2.x too
# when installed explicitly — so a single import path covers both versions.
# Requires ``apache-airflow-providers-standard>=1.5`` in requirements.txt
# and requirements-airflow-docker.txt.
from airflow.providers.standard.operators.bash import BashOperator
from airflow.providers.standard.operators.python import (
    PythonOperator,
    ShortCircuitOperator,
)

# Airflow 3.x moved TaskGroup and Variable to the Task SDK namespace
# (``airflow.sdk.TaskGroup`` / ``airflow.sdk.Variable``). The old paths
# still work on 3.x as deprecated aliases, and are the ONLY paths that
# exist on Airflow 2.x. Use try/except so DAG parsing works under both
# versions during rollout and rollback. Importing ``Variable`` at module
# scope is safe — only the ``Variable.get()`` / ``Variable.set()`` calls
# hit the metadata DB, and those still happen lazily inside task
# callables.
try:
    from airflow.sdk import TaskGroup  # Airflow 3.x
except ImportError:  # pragma: no cover - 2.x fallback
    from airflow.utils.task_group import TaskGroup  # Airflow 2.x

try:
    from airflow.sdk import Variable  # Airflow 3.x
except ImportError:  # pragma: no cover - 2.x fallback
    from airflow.models import Variable  # Airflow 2.x

try:  # Airflow 3.3+: moved; the old path still works but emits DeprecatedImportWarning
    from airflow.task.trigger_rule import TriggerRule
except ImportError:  # pragma: no cover - Airflow 2.x / 3.2 fallback
    from airflow.utils.trigger_rule import TriggerRule

# Fixed start date — must not be dynamic (pendulum.now()) because Airflow
# recomputes it on every scheduler heartbeat which breaks run deduplication
# and causes catchup/backfill instability.
_DAG_START_DATE = pendulum.datetime(2025, 1, 1, tz="UTC")

# 2026-11-28: the MISP → Neo4j sync runs daily at 03:00 UTC, one hour after the daily collection (``edgeguard_daily``,
# 02:00 UTC); both cron strings are built from the two hours below. With ``[scheduler] create_cron_data_intervals``
# False (the default) Airflow 3 makes a cron string a CronTriggerTimetable: a run is due at the cron time and its data
# interval is that instant. A fixed time and no trigger from the collection, because:
#   * the daily DAG ended by 02:05 UTC in every run measured on the test instance and by 02:26 UTC in the run measured
#     on the hosted one. The sync reads what MISP holds when it runs, and a record written later is read by the next
#     run (the window starts at the last sync's start minus the overlap, ``_sync_window_overlap``), so a late collector
#     costs a day at most and a stuck one never holds the sync back;
#   * an Airflow asset fires only when the daily DAG succeeds, so it needs a time backstop anyway, and it adds runs
#     without a fixed time; a sensor puts the Airflow API in the sync's path. A fixed time is simpler for operators,
#     baselines and deploys, and for the alert thresholds (prometheus/alerts.yml).
# The 72 h timedelta schedule it replaces ran at the minute of the first unpause (about 22:30 UTC hosted, 23:50 UTC on
# the test instance), never after the collection. ``catchup=False``: a run that fell due while the DAG was paused or
# Airflow was down starts once, for the latest 03:00 UTC, when it resumes; missed days are not replayed. The deploy
# that replaced the 72 h schedule is such a case: the next run is the later of the latest 03:00 UTC at or before the
# pull and the first 03:00 UTC after the last 72 h run, so a run starts at once whenever a 03:00 UTC has passed since
# that run; a pull before 03:00 UTC waits only on the night right after it. ``max_active_runs=1``: a run that outlasts
# the next 03:00 UTC makes that run start as soon as it ends.
DAILY_COLLECTION_HOUR_UTC = 2
NEO4J_SYNC_HOUR_UTC = 3
DAILY_COLLECTION_SCHEDULE = f"0 {DAILY_COLLECTION_HOUR_UTC} * * *"
NEO4J_SYNC_SCHEDULE = f"0 {NEO4J_SYNC_HOUR_UTC} * * *"
# The spacing of two scheduled sync runs (the parse-time log line; the tests derive it from the timetable).
NEO4J_SYNC_EVERY = timedelta(days=1)
# 2026-11-28: ``check_sync_needed`` skips a run only when the last successful sync (the state file's ``last_sync``, the
# START of that sync) started at or after the latest daily collection due time: the latest 02:00 UTC at or before the
# wall clock when the task runs (``last_daily_collection_due``; the wall clock, not the run's logical date, so a queued
# run that starts after the next 02:00 UTC still syncs). Such a sync was a baseline's full sync, a ``force_sync`` run or
# a run that started late. Records written after it started are read by the next 03:00 UTC run, so a record waits at
# most about 25 h plus that run, as on a normal day. Every other run syncs. A regular 03:00 UTC run is skipped when the
# previous run's successful attempt started at or after 02:00 UTC the next day, 23 h after that run was due. At the
# latest, that attempt starts 32 min of ``check_sync_needed`` / ``neo4j_health_check`` attempts and two failed attempts
# of ``run_neo4j_sync`` at its limit L (``EDGEGUARD_NEO4J_SYNC_TIMEOUT_HOURS``) with their 5 min retry delays after
# that run started: D + 32 min + 2 × (L + 5 min) >= 23 h, where D is how late the run started. A run that started on
# time (D = 0) needs L >= 11 h 9 min. A run that waited behind the tail of the run before it (``max_active_runs=1``)
# needs less: at the default 8 h, D >= 6 h 18 min (more when its sync needed fewer attempts). The data then waits one
# more day. The former guard skipped a run less than 24 h after the last sync start (``NEO4J_SYNC_MIN_GAP``): with a
# daily schedule it skipped the run after a forced sync in the afternoon, and a shorter time guard cannot tell a forced
# sync from a late regular one. A ``last_sync`` later than now (a clock that moved back) is treated as an unreadable
# state file by the guard (a warning, and the run syncs) and by the sync window (the fixed
# ``EDGEGUARD_SYNC_INTERVAL_DAYS`` window): a window starting in the future lists no event, and
# ``EDGEGUARD_SYNC_MIN_EVENTS`` would fail every attempt.

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# ================================================================================
#  CONFIGURATION FLAGS - Toggle features here
# ================================================================================

# Prometheus metrics export
# 2026-10: in multiprocess mode (PROMETHEUS_MULTIPROC_DIR, set by docker-compose) every task process
# writes its metrics to the shared directory and the `metrics` service exposes them, so metrics are
# on regardless of the in-process-server flag.
MULTIPROC_METRICS_DIR = (os.getenv("PROMETHEUS_MULTIPROC_DIR") or "").strip() or None
ENABLE_PROMETHEUS_METRICS = os.getenv("EDGEGUARD_ENABLE_METRICS", "false").lower() == "true" or bool(
    MULTIPROC_METRICS_DIR
)

# Slack alerting on failures — enable with EDGEGUARD_ENABLE_SLACK_ALERTS=1
# plus SLACK_WEBHOOK_URL (or AIRFLOW__SLACK__WEBHOOK_URL). The env var has
# been documented in .env.example since PR #35, but this flag used to be a
# hardcoded ``False`` that silently ignored it, so repeated sync failures
# were visible only to operators who opened the Airflow UI (2026-11-28: a
# failed task of the daily sync is also an alert, EdgeGuardNeo4jSyncRunFailed).
ENABLE_SLACK_ALERTS = os.getenv("EDGEGUARD_ENABLE_SLACK_ALERTS", "false").strip().lower() in (
    "1",
    "true",
    "yes",
    "on",
)

# Metrics settings
METRICS_PORT = int(os.getenv("EDGEGUARD_METRICS_PORT", "8001"))
METRICS_HOST = os.getenv("EDGEGUARD_METRICS_HOST", "127.0.0.1")


# Use relative path or environment variable for base directory
BASE_DIR = os.getenv("EDGEGUARD_BASE_DIR", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(BASE_DIR, "src"))

from collector_allowlist import is_collector_enabled_by_allowlist

# Import configuration
try:
    from config import MISP_API_KEY, MISP_URL, get_effective_limit, resolve_collection_limit
except (ImportError, RuntimeError) as e:
    logger.warning(f"Could not import config: {e}")
    MISP_URL = os.getenv("MISP_URL", "https://localhost:8443")
    MISP_API_KEY = os.getenv("MISP_API_KEY", "")
    if not MISP_API_KEY:
        raise AirflowException("MISP_API_KEY is required but not set")

    def get_effective_limit(source=None):
        return 100

    def resolve_collection_limit(limit, source=None, baseline=False):
        if limit is not None:
            return limit
        if baseline:
            return None
        return get_effective_limit(source)


# Import resilience utilities for circuit breaker and metrics
try:
    from resilience import (
        CIRCUIT_BREAKER_STATE,
        COLLECTION_FAILURES,
        LAST_SUCCESS,
        SERVICE_UP,
        get_all_circuit_breaker_status,
        record_collection_failure,
        record_collection_success,
        reset_circuit_breaker,
    )
    from resilience import (
        PROMETHEUS_AVAILABLE as RESILIENCE_METRICS_AVAILABLE,
    )
except ImportError:
    RESILIENCE_METRICS_AVAILABLE = False
    logger.warning("resilience module not available - circuit breaker metrics disabled")

# The import above runs the guard in metrics_exporter, which removes PROMETHEUS_MULTIPROC_DIR from
# this process when the directory cannot be created or written (it logs an ERROR). Re-read the
# flags so the rest of the module reflects the mode actually in effect.
if MULTIPROC_METRICS_DIR and not os.getenv("PROMETHEUS_MULTIPROC_DIR"):
    MULTIPROC_METRICS_DIR = None
    ENABLE_PROMETHEUS_METRICS = os.getenv("EDGEGUARD_ENABLE_METRICS", "false").lower() == "true"

# Import metrics server for enhanced metrics
try:
    from metrics_server import (
        get_metrics_server,
        record_collection,
        record_collection_duration,
        record_collector_outcome,
        record_collector_skip,
        record_dag_run,
        record_misp_push,
        record_neo4j_sync,
        record_neo4j_sync_task_limit,
        record_pipeline_error,
        record_task_duration,
        set_source_health,
        start_metrics_server,
        start_series_at_zero,
    )

    METRICS_SERVER_AVAILABLE = True
    logger.info("Metrics server module loaded successfully")
except ImportError as e:
    METRICS_SERVER_AVAILABLE = False
    logger.warning(f"metrics_server module not available: {e}")

# ================================================================================
# METRICS SERVER INITIALIZATION
# ================================================================================

_metrics_server_instance = None
_metrics_server_lock = threading.Lock()


def ensure_metrics_server():
    """
    Ensure the metrics server is running.
    Call this in each task to ensure metrics are exposed. Called at the start of every collector task
    (``run_collector_with_metrics``, before the collector runs) and of ``run_neo4j_sync``; it also creates the
    counter series that ``increase()`` reads at 0 (``start_series_at_zero``).
    """
    global _metrics_server_instance
    if not ENABLE_PROMETHEUS_METRICS or not METRICS_SERVER_AVAILABLE:
        return None
    # 2026-11-08: the counter series that alerts read with increase() exist at 0 before this task adds to them
    # (metrics_server.start_series_at_zero). A task is a new process, so the series come back with the first
    # collector task after the multi-process directory was emptied, and a run of one source creates the series
    # of every other source before that source's first run.
    try:
        start_series_at_zero()
    except Exception as e:  # never let bookkeeping fail a task
        logger.warning("Counter series not created at 0 (increase() may not count this run): %s", e)
    if MULTIPROC_METRICS_DIR:
        # Values are written to the shared directory and served by the `metrics` compose service;
        # an in-task HTTP server would expose only this process. Compact the directory when the
        # files of exited task processes have piled up (lock-guarded; concurrent tasks skip).
        try:
            from metrics_exporter import compact_multiproc_dir

            report = compact_multiproc_dir(MULTIPROC_METRICS_DIR, min_files=400)
            if "merged_types" in report:
                logger.info("Metrics directory compacted: %s", report)
        except Exception as e:  # never let bookkeeping fail a task
            logger.warning("Metrics directory compaction skipped: %s", e)
        return None

    if _metrics_server_instance is None:
        with _metrics_server_lock:
            if _metrics_server_instance is None:
                try:
                    _metrics_server_instance = start_metrics_server(host=METRICS_HOST, port=METRICS_PORT, threaded=True)
                    logger.info(f"Started metrics server on {METRICS_HOST}:{METRICS_PORT}")
                except Exception as e:
                    logger.warning(f"Failed to start metrics server: {e}")

    return _metrics_server_instance


# ================================================================================
#  PROMETHEUS METRICS - Only initialize if enabled
# ================================================================================

PROMETHEUS_AVAILABLE = False

# When metrics_server IS available (production), import gauges from it to avoid
# duplicate registration.  When NOT available (standalone/dev), define them locally.
if ENABLE_PROMETHEUS_METRICS and METRICS_SERVER_AVAILABLE:
    try:
        from metrics_server import (
            DAG_LAST_SUCCESS,
            INDICATORS_COLLECTED,
            MISP_PUSH_DURATION,
            NEO4J_NODES,
            NEO4J_SYNC_DURATION,
            PIPELINE_ERRORS,
            SOURCE_HEALTH,
        )
        from metrics_server import (
            DAG_RUNS as DAG_RUNS_TOTAL,
        )

        # CIRCUIT_OPEN is not in metrics_server; define locally
        try:
            from prometheus_client import Gauge as _Gauge

            CIRCUIT_OPEN = _Gauge(
                "edgeguard_circuit_open",
                "Circuit breaker state (1=open, 0=closed)",
                ["service"],
                multiprocess_mode="mostrecent",
            )
        except Exception as e:
            CIRCUIT_OPEN = None
            logger.warning(f"Could not create CIRCUIT_OPEN gauge: {e}")

        PROMETHEUS_AVAILABLE = True
        logger.info("Prometheus metrics imported from metrics_server (production mode)")
    except (ImportError, AttributeError) as e:
        logger.warning(f"Could not import metrics from metrics_server: {e}")

if ENABLE_PROMETHEUS_METRICS and not METRICS_SERVER_AVAILABLE and not PROMETHEUS_AVAILABLE:
    try:
        from prometheus_client import Counter, Gauge, Histogram

        PROMETHEUS_AVAILABLE = True

        # Define metrics
        DAG_RUNS_TOTAL = Counter(
            "edgeguard_dag_runs_total", "Total number of DAG runs", ["dag_id", "status", "run_type"]
        )
        INDICATORS_COLLECTED = Counter(
            "edgeguard_indicators_collected_total", "Total indicators collected", ["source", "zone", "status"]
        )
        MISP_PUSH_DURATION = Histogram("edgeguard_misp_push_duration_seconds", "Time spent pushing to MISP", ["source"])
        NEO4J_SYNC_DURATION = Histogram("edgeguard_neo4j_sync_duration_seconds", "Time spent syncing to Neo4j")
        NEO4J_NODES = Gauge(
            "edgeguard_neo4j_nodes",
            "Number of nodes in Neo4j by label",
            ["label", "zone"],
            multiprocess_mode="mostrecent",
        )
        PIPELINE_ERRORS = Counter(
            "edgeguard_pipeline_errors_total", "Total pipeline errors", ["task", "error_type", "source"]
        )
        SOURCE_HEALTH = Gauge(
            "edgeguard_source_health", "Data source health status", ["source", "zone"], multiprocess_mode="mostrecent"
        )

        # Circuit breaker state metrics
        CIRCUIT_OPEN = Gauge(
            "edgeguard_circuit_open",
            "Circuit breaker state (1=open, 0=closed)",
            ["service"],
            multiprocess_mode="mostrecent",
        )
        # Note: edgeguard_last_success_timestamp is already registered by resilience.py
        # (imported above). Do NOT re-register here to avoid duplicate timeseries error.

        # DAG-level stuck-run detection. The run in progress mark
        # (edgeguard_dag_run_in_progress_start_timestamp) is written by the listener plugin
        # plugins/edgeguard_dag_run_state.py in the multi-process mode only (2026-10).
        DAG_LAST_SUCCESS = Gauge(
            "edgeguard_dag_last_success_timestamp",
            "Unix timestamp of last successful DAG run (0 = never succeeded)",
            ["dag_id"],
            multiprocess_mode="mostrecent",
        )

        logger.info("Prometheus metrics enabled (standalone mode)")
    except ImportError:
        logger.warning("prometheus_client not installed. Install with: pip install prometheus_client")
        ENABLE_PROMETHEUS_METRICS = False


# record_dag_run and set_source_health are only defined locally when metrics_server
# is unavailable; otherwise the imported versions from metrics_server remain active.
if not METRICS_SERVER_AVAILABLE:

    def record_dag_run(dag_id: str, status: str = "success", run_type: str = "scheduled"):
        """Record a DAG run in metrics."""
        if PROMETHEUS_AVAILABLE:
            DAG_RUNS_TOTAL.labels(dag_id=dag_id, status=status, run_type=run_type).inc()


def record_indicators(source: str, zone: str, count: int, status: str = "success"):
    """Record collected indicators (standalone mode; with metrics_server, ``record_collection`` does it)."""
    if PROMETHEUS_AVAILABLE:
        INDICATORS_COLLECTED.labels(source=source, zone=zone, status=status).inc(count)


def record_misp_push_duration(source: str, duration: float):
    """Record MISP push duration."""
    if PROMETHEUS_AVAILABLE:
        MISP_PUSH_DURATION.labels(source=source).observe(duration)


def record_neo4j_sync_duration(duration: float):
    """Record Neo4j sync duration."""
    if PROMETHEUS_AVAILABLE:
        NEO4J_SYNC_DURATION.observe(duration)


def record_neo4j_nodes(node_type: str, count: int, zone: str = "all"):
    """Record Neo4j node counts."""
    if PROMETHEUS_AVAILABLE:
        NEO4J_NODES.labels(label=node_type, zone=zone).set(count)


def record_neo4j_node_counts() -> bool:
    """Export the node count of every label EdgeGuard writes to ``edgeguard_neo4j_nodes`` (2026-10).

    Called after a successful scheduled MISP→Neo4j sync and after a successful enrichment step of
    the sync DAG and of the baseline (the baseline counts only after its enrichment, see
    ``run_baseline_enrichment``). One read-only query (``Neo4jClient.count_nodes_by_label``),
    recorded through ``record_neo4j_nodes`` with ``zone="all"``: one series per label, so
    ``sum(edgeguard_neo4j_nodes)`` is the node total that EdgeGuardNeo4jNodesLow and the dashboard
    read, and EdgeGuardNeo4jLabelDropBig compares each label with its own value a day earlier. A label
    without nodes is recorded as 0. Before, the sync task passed attributes MISPToNeo4jSync does not
    have and every label was recorded as 0. A failed count logs a warning and leaves the gauges at
    their previous values; it never records a count it did not read. Returns True when recorded.
    """
    if not (ENABLE_PROMETHEUS_METRICS and PROMETHEUS_AVAILABLE):
        return False
    client = None
    try:
        from neo4j_client import Neo4jClient

        client = Neo4jClient()
        if not client.connect():
            raise RuntimeError("could not connect to Neo4j")
        counts = client.count_nodes_by_label()
        for label, count in counts.items():
            record_neo4j_nodes(label, count)
    except Exception as e:
        logger.warning("Neo4j node counts not recorded; edgeguard_neo4j_nodes keeps its previous values: %s", e)
        return False
    finally:
        if client is not None:
            client.close()
    logger.info("Neo4j node counts recorded: %s", counts)
    return True


def _record_successful_sync_metrics(duration: float, *, node_counts: bool = True) -> None:
    """Duration, last-success stamp and (optionally) node counts after a successful MISP→Neo4j sync (2026-10).

    Shared by the scheduled sync and the baseline's full sync, so EdgeGuardNeo4jSyncStale counts the
    baseline as a sync. The baseline passes ``node_counts=False``: its graph is complete only after
    build_relationships and the enrichment (Campaign nodes are created there). Never raises: a
    metrics failure must not fail a sync that has completed.
    """
    try:
        if METRICS_SERVER_AVAILABLE:
            # record_neo4j_sync observes the duration histogram and stamps the last-success gauge.
            # The local record_neo4j_sync_duration writes the same histogram, so it runs only without
            # metrics_server; before 2026-10 both ran and every sync was observed twice.
            record_neo4j_sync(node_counts={}, duration=duration)
        else:
            record_neo4j_sync_duration(duration)
    except Exception as e:
        logger.warning("Neo4j sync duration / last-success metrics not recorded: %s", e)
    if node_counts:
        record_neo4j_node_counts()


def _record_neo4j_sync_task_limit(limit) -> None:
    """Export the limit of the run_neo4j_sync attempt that starts (``edgeguard_neo4j_sync_task_limit_seconds``).

    EdgeGuardNeo4jSyncStale adds three times the part of this limit above the default 8 h to its
    threshold, so the alert follows EDGEGUARD_NEO4J_SYNC_TIMEOUT_HOURS. ``limit`` is the task's
    ``execution_timeout``; anything else records nothing. Never raises: a metrics failure must not
    fail the sync.
    """
    if not (METRICS_SERVER_AVAILABLE and isinstance(limit, timedelta)):
        return
    try:
        record_neo4j_sync_task_limit(limit.total_seconds())
    except Exception as e:
        logger.warning("run_neo4j_sync task limit not recorded (edgeguard_neo4j_sync_task_limit_seconds): %s", e)


def record_error(task: str, error_type: str, source: str = ""):
    """Record a pipeline error."""
    if PROMETHEUS_AVAILABLE:
        PIPELINE_ERRORS.labels(task=task, error_type=error_type, source=source).inc()


if not METRICS_SERVER_AVAILABLE:

    def set_source_health(source: str, zone: str, healthy: bool):
        """Set source health status."""
        if PROMETHEUS_AVAILABLE:
            SOURCE_HEALTH.labels(source=source, zone=zone).set(1 if healthy else 0)


def set_circuit_state(service: str, is_open: bool):
    """Set circuit breaker state."""
    if PROMETHEUS_AVAILABLE and CIRCUIT_OPEN is not None:
        CIRCUIT_OPEN.labels(service=service).set(1 if is_open else 0)


def set_last_success_timestamp(source: str):
    """Set last successful collection timestamp."""
    if RESILIENCE_METRICS_AVAILABLE:
        LAST_SUCCESS.labels(source=source).set(time.time())


def log_circuit_breaker_status():
    """Log circuit breaker status for all services."""
    if not RESILIENCE_METRICS_AVAILABLE:
        return

    try:
        cb_status = get_all_circuit_breaker_status()
        logger.info("Circuit Breaker Status:")
        for name, status in cb_status.items():
            logger.info(
                f"  {name}: {status['state']} (failures: {status['failure_count']}/{status['failure_threshold']})"
            )
    except Exception as e:
        logger.warning(f"Failed to get circuit breaker status: {e}")


def reset_service_circuit_breaker(source: str):
    """Manually reset a circuit breaker (for admin/ops use)."""
    if RESILIENCE_METRICS_AVAILABLE:
        try:
            reset_circuit_breaker(source)
            logger.info(f"Circuit breaker '{source}' has been reset")
        except Exception as e:
            logger.warning(f"Failed to reset circuit breaker '{source}': {e}")


# ================================================================================
#  SLACK ALERTS - Only initialize if enabled
# ================================================================================


def send_slack_alert(message: str, channel: str = None):
    """Send alert to Slack if enabled."""
    if not ENABLE_SLACK_ALERTS:
        return

    try:
        import requests

        webhook_url = os.getenv("SLACK_WEBHOOK_URL") or os.getenv("AIRFLOW__SLACK__WEBHOOK_URL")
        if not webhook_url:
            logger.warning("Slack webhook URL not configured")
            return

        payload = {"text": f"🚨 *EdgeGuard Alert*\n{message}", "username": "EdgeGuard", "icon_emoji": ":warning:"}
        response = requests.post(webhook_url, json=payload, timeout=10)
        if response.status_code == 200:
            logger.info("Slack alert sent successfully")
        else:
            logger.warning(f"Failed to send Slack alert: {response.status_code}")
    except Exception as e:
        # Log the exception TYPE only — never str(e). requests/urllib3
        # connection errors embed the full request URL, and a Slack
        # incoming-webhook URL path IS the bearer credential; str(e) would
        # persist the secret into Airflow task logs on every send failure.
        logger.warning("Failed to send Slack alert: %s", type(e).__name__)


def _on_task_failure(context):
    """Callback on any task failure — logs prominently, updates metrics, sends Slack if enabled."""
    dag_id = context.get("dag").dag_id if context.get("dag") else "unknown"
    task_id = context.get("task_instance").task_id if context.get("task_instance") else "unknown"
    exc = context.get("exception", "")
    logger.error(f"[ALERT] Task FAILED: {dag_id}.{task_id} — {exc}")
    if ENABLE_SLACK_ALERTS:
        send_slack_alert(f"[CRITICAL] Task FAILED: {dag_id}.{task_id} — {exc}")
    if ENABLE_PROMETHEUS_METRICS and PROMETHEUS_AVAILABLE:
        try:
            PIPELINE_ERRORS.labels(task=task_id, error_type="task_failure", source=dag_id).inc()
        except Exception as e:
            logger.warning(f"Failed to record failure metric for {dag_id}.{task_id}: {e}")


def _on_task_success(context):
    """Callback on any task success — updates DAG activity timestamp.

    Sets DAG_LAST_SUCCESS on every task completion so the
    EdgeGuardDAGLastSuccessStale alert can detect DAGs where no task
    has succeeded recently (covers both partial and full failures).
    2026-10: it no longer touches the run start gauge. Refreshed on every task success and never
    cleared, that gauge made EdgeGuardDAGRunStuck fire from one hour after a run until the DAG's next
    run (permanently after the baseline). The run in progress is now marked by the listener plugin
    plugins/edgeguard_dag_run_state.py, from the scheduler's and the API server's DAG run hooks.
    """
    if not (ENABLE_PROMETHEUS_METRICS and PROMETHEUS_AVAILABLE):
        return
    dag_id = context.get("dag").dag_id if context.get("dag") else "unknown"
    try:
        DAG_LAST_SUCCESS.labels(dag_id=dag_id).set(time.time())
    except Exception as e:
        logger.warning(f"Failed to record success metric for {dag_id}: {e}")


# Airflow pool shared by every collector task of every DAG: bounds how many collectors run at once
# (MISP php-fpm workers and the airflow container's memory limit are the shared resources).
# The slot count is EDGEGUARD_COLLECTOR_POOL_SLOTS (docker-compose.yml creates the pool at start);
# a deployment without that step must create the pool by hand or the collector tasks never start.
COLLECTOR_POOL = "edgeguard_collectors"

# Default arguments
default_args = {
    "owner": "edgeguard",
    "depends_on_past": False,
    "email_on_failure": False,
    "email_on_retry": False,
    "retries": 2,
    "retry_delay": timedelta(minutes=5),
    "on_failure_callback": _on_task_failure,
    "on_success_callback": _on_task_success,
}

# ================================================================================
#  MAIN PIPELINE DAG - Runs every 30 minutes (high-frequency collectors)
# ================================================================================


def get_intervals():
    """The intervals logged at parse time: ``MISP_REFRESH_INTERVAL`` from its Airflow Variable
    (informational), and the spacing of the daily sync runs ``NEO4J_SYNC_EVERY`` in hours. 2026-10: the Airflow
    Variable ``NEO4J_SYNC_INTERVAL`` is no longer read; it set only the skip guard, never the schedule."""
    try:
        # Use positional default (second arg) so the call works on both
        # Airflow 2.x (kwarg is `default_var`) and 3.x (kwarg is `default`).
        # Bugbot caught that the keyword form would raise TypeError on 3.x
        # and silently fall through to the except, disabling all Variable
        # configuration on the upgraded runtime.
        misp_refresh = int(Variable.get("MISP_REFRESH_INTERVAL", 8))
    except (ImportError, ValueError, TypeError) as e:
        logger.warning(f"Failed to get interval variables, using defaults: {e}")
        misp_refresh = 8

    return misp_refresh, int(NEO4J_SYNC_EVERY.total_seconds() // 3600)


MISP_REFRESH_INTERVAL, NEO4J_SYNC_INTERVAL = get_intervals()

logger.info("EdgeGuard DAG configured:")
logger.info(f"  MISP Refresh Interval: {MISP_REFRESH_INTERVAL}h")
logger.info(
    f"  Neo4j Sync Interval: {NEO4J_SYNC_INTERVAL}h, daily at {NEO4J_SYNC_HOUR_UTC:02d}:00 UTC "
    f"(skipped when the last sync started after the {DAILY_COLLECTION_HOUR_UTC:02d}:00 UTC daily collection was due)"
)


# MISP preflight
#
# MISPHealthCheck.check_health() returns MISPHealthCheckResult (dict-like .get / [] / "checks" in result).
# result["healthy"] is API+DB (workers optional). With REQUIRE_WORKERS, preflight also requires workers.
# Set EDGEGUARD_SKIP_MISP_PREFLIGHT=true to bypass preflight (emergency only).


def check_misp_health(require_workers: Optional[bool] = None) -> bool:
    """Return True if MISP is OK for collection (see module docstring)."""
    if require_workers is None:
        require_workers = os.getenv("EDGEGUARD_MISP_HEALTH_REQUIRE_WORKERS", "").lower() in (
            "1",
            "true",
            "yes",
        )
    try:
        from misp_health import MISPHealthCheck

        checker = MISPHealthCheck()
        result = checker.check_health()

        logger.info(f"MISP Health Check: {result['status']}")
        if "checks" in result:
            logger.info(f"  API Connectivity: {'OK' if result['checks'].get('api_connectivity') else 'FAIL'}")
            logger.info(f"  Database: {'OK' if result['checks'].get('database') else 'FAIL'}")
            logger.info(f"  Workers: {'OK' if result['checks'].get('worker_status') else 'FAIL'}")

        if require_workers:
            return bool(
                result.get("healthy_for_collection", False) and result.get("checks", {}).get("worker_status", False)
            )
        return bool(result.get("healthy_for_collection", False))
    except (ImportError, AttributeError, KeyError) as e:
        logger.error(f"MISP health check failed: {e}")
        return False
    except Exception as e:
        logger.error(f"Unexpected error in MISP health check: {e}")
        return False


def assert_misp_preflight() -> None:
    """One-shot MISP gate for DAGs: fails fast instead of a PythonSensor waiting minutes."""
    if os.getenv("EDGEGUARD_SKIP_MISP_PREFLIGHT", "").lower() in ("1", "true", "yes"):
        logger.warning(
            "EDGEGUARD_SKIP_MISP_PREFLIGHT is set — skipping MISP preflight (not recommended for production)"
        )
        return
    if not check_misp_health():
        raise AirflowException(
            "MISP preflight failed (API/DB unreachable or unhealthy with current policy). "
            "From Docker, ensure MISP_URL reaches MISP (not host-only localhost). "
            "If workers are down but API/DB are fine, do not set REQUIRE_WORKERS. "
            "Docs: docs/AIRFLOW_DAGS.md, docs/ENVIRONMENTS.md"
        )

    # Warn about version compatibility
    try:
        from misp_health import MISPHealthCheck

        result = MISPHealthCheck().check_health()
        if hasattr(result, "details") and result.details.get("version_compatible") is False:
            issues = result.details.get("issues", [])
            compat_issues = [i for i in issues if "compatible" in i.lower() or "pymisp" in i.lower()]
            if compat_issues:
                logger.warning(f"MISP VERSION WARNING: {compat_issues[0]}")
                # No run_pipeline.py workaround: it only runs the collectors into MISP.
                logger.warning(
                    "Pipeline may work but Airflow DAG scheduler could hang; fix the version mismatch named above."
                )
    except Exception as e:
        logger.debug("Advisory version compatibility check failed: %s", e, exc_info=True)


# ================================================================================
#  COLLECTOR FUNCTIONS WITH METRICS
# ================================================================================


def _method_accepts_kwarg(callable_obj, name: str) -> bool:
    """
    True if ``name`` can be passed to ``callable_obj`` (explicit param or **kwargs).

    Used so baseline DAG does not pass ``baseline`` / ``baseline_days`` into
    ``collect()`` implementations that do not declare them (avoids TypeError).
    """
    try:
        sig = inspect.signature(callable_obj)
    except (TypeError, ValueError):
        return False
    for p in sig.parameters.values():
        if p.name == name:
            return True
        if p.kind == inspect.Parameter.VAR_KEYWORD:
            return True
    return False


# PR #35 commit 2: ``_is_transient_external_error`` and the transient-name
# frozenset moved to ``src/collector_failure_alerts.py`` so the CLI path
# (``src/run_pipeline.py``) can use the same classifier. The local names
# below are kept as backward-compatible aliases — existing tests + comments
# in this file still reference them.
from collector_failure_alerts import (  # noqa: E402
    _TRANSIENT_EXTERNAL_EXCEPTION_NAMES,
)
from collector_failure_alerts import (
    is_transient_external_error as _is_transient_external_error,
)


def run_collector_with_metrics(
    collector_name: str,
    collector_class,
    writer,
    limit: int = 100,
    baseline: bool = False,
    baseline_days: int = 365,
    baseline_holder: Optional[dict] = None,
    **collector_kwargs,
):
    """
    Run a collector with circuit breaker protection and graceful degradation.

    Args:
        collector_name: Name for metrics (e.g., 'otx', 'nvd')
        collector_class: The collector class to instantiate
        writer: MISPWriter instance
        limit: Number of items to collect
        baseline: If True, request baseline mode for collect() when the method accepts it;
            otherwise ``limit`` is pre-resolved with baseline semantics (unlimited vs incremental cap).
        baseline_days: Passed to collect() only when it accepts ``baseline_days`` (with baseline mode).
        baseline_holder: ``{"dag_id", "run_id"}`` of the ``edgeguard_baseline`` DAG run this task belongs
            to (set by ``run_baseline_collector``). The baseline lock held by that same run does not
            skip the task; any other holder still does. ``None`` for scheduled DAGs.
        **collector_kwargs: Additional arguments passed to the collector constructor only

    Returns:
        Result dict with count and status
    """
    import time

    start_time = time.time()

    # Ensure metrics server is running
    ensure_metrics_server()

    log_circuit_breaker_status()

    task_start = time.time()

    # Baseline mutex: if a baseline (the edgeguard_baseline DAG run) is
    # holding the sentinel lock, skip this scheduled run instead of racing against it for MISP/Neo4j
    # writes. The baseline is treated as authoritative — it's a long,
    # expensive, operator-driven run that shouldn't be undermined by
    # interleaved partial writes from the incremental DAGs.
    #
    # The baseline DAG's own collector tasks come through this function too
    # (``run_baseline_collector``). They pass ``baseline_holder`` so that the
    # sentinel written by their own run is not a reason to skip: since the DAG
    # takes the lock itself, an unconditional check made every collector of
    # the baseline stand down and the run collected nothing.
    try:
        from baseline_lock import baseline_skip_reason

        _baseline_skip = baseline_skip_reason(own_holder=baseline_holder)
    except Exception:
        # If the module can't load for any reason, fail-open (run as
        # before). Import errors must not break the whole DAG.
        logger.debug("baseline_lock import failed — proceeding without baseline mutex", exc_info=True)
        _baseline_skip = None

    if _baseline_skip is not None:
        from collectors.collector_utils import make_skipped_optional_source

        if baseline:
            # A baseline collector standing down means another baseline holds the lock.
            logger.error(
                "[BASELINE] %s NOT collected — the baseline lock is held by another run: %s",
                collector_name.upper(),
                _baseline_skip,
            )
        else:
            logger.warning("%s: %s", collector_name.upper(), _baseline_skip)
        result = make_skipped_optional_source(
            collector_name,
            skip_reason=_baseline_skip,
            skip_reason_class="baseline_in_progress",
        )
        duration = time.time() - start_time
        record_dag_run("edgeguard_pipeline", "success")
        if METRICS_SERVER_AVAILABLE:
            record_collection(collector_name, "global", 0, "skipped")
            record_collection_duration(collector_name, "global", duration)
            record_collector_skip(collector_name, "baseline_in_progress")
            record_collector_outcome(collector_name, "skipped")
        return result

    if not is_collector_enabled_by_allowlist(collector_name):
        from collectors.collector_utils import make_skipped_optional_source

        result = make_skipped_optional_source(
            collector_name,
            skip_reason="Collector not in EDGEGUARD_COLLECT_SOURCES allowlist (disabled by configuration)",
            skip_reason_class="collector_disabled_by_config",
        )
        duration = time.time() - start_time
        record_dag_run("edgeguard_pipeline", "success")
        if METRICS_SERVER_AVAILABLE:
            record_collection(collector_name, "global", 0, "skipped")
            record_collection_duration(collector_name, "global", duration)
            record_misp_push(collector_name, "global", result.get("event_count", 1), 0, duration)
            record_collector_skip(collector_name, "collector_disabled_by_config")
            record_collector_outcome(collector_name, "skipped")
            task_duration = time.time() - task_start
            record_task_duration(f"collect_{collector_name}", "edgeguard_pipeline", task_duration)
        set_source_health(collector_name, "global", True)
        logger.warning(
            f"{collector_name.upper()} skipped (allowlist) in {duration:.2f}s — "
            f"not listed in EDGEGUARD_COLLECT_SOURCES (task success; downstream continues)"
        )
        return result

    try:
        # Instantiate collector — only constructor-safe kwargs go here.
        # baseline/baseline_days are collect()-level flags, kept separate above.
        collector = collector_class(misp_writer=writer, **collector_kwargs)

        # Run collection — only pass baseline/baseline_days if collect() accepts them (or **kwargs),
        # so third-party or legacy collectors without those parameters do not raise TypeError.
        # If baseline mode is requested but collect() has no ``baseline`` param, resolve ``limit``
        # here so ``limit=None`` still means "no per-item cap" instead of the incremental default.
        collect_kwargs: dict = {"limit": limit, "push_to_misp": True}
        if baseline:
            collect_fn = collector.collect
            if _method_accepts_kwarg(collect_fn, "baseline"):
                collect_kwargs["baseline"] = True
                if _method_accepts_kwarg(collect_fn, "baseline_days"):
                    collect_kwargs["baseline_days"] = baseline_days
            else:
                collect_kwargs["limit"] = resolve_collection_limit(limit, collector_name, baseline=True)
                logger.info(
                    f"{collector_name}: baseline mode — collect() has no 'baseline' parameter; "
                    f"using resolved limit={collect_kwargs['limit']!r} (baseline cap semantics)"
                )
        result = collector.collect(**collect_kwargs)

        # Contract: with push_to_misp=True, collectors must return a status dict (make_status).
        # A list/None used to fall through and become a false Airflow "success" with count 0.
        if not isinstance(result, dict):
            msg = (
                f"{collector_name}: collect() returned {type(result).__name__}, expected a status dict "
                "when push_to_misp=True (see make_status in collector_utils)"
            )
            logger.error(msg)
            record_dag_run("edgeguard_pipeline", "failure")
            if METRICS_SERVER_AVAILABLE:
                record_collection(collector_name, "global", 0, "failed")
                record_collector_outcome(collector_name, "failed")
            set_source_health(collector_name, "global", False)
            raise AirflowException(msg)

        # Handle result — fail the Airflow task on any explicit collector failure.
        # Many collectors return make_status(..., success=False) without an "error" key
        # (e.g. MITRE when every MISP push fails); the old check required both, so tasks
        # could show "success" in the UI while nothing was ingested.
        if isinstance(result, dict) and result.get("success") is False:
            err = result.get("error") or (
                f"{collector_name}: success=false (failed={result.get('failed', 0)}, "
                f"count={result.get('count', 0)}) — check MISP logs and MISP_URL/API key"
            )
            logger.error(f"{collector_name.upper()} collection failed: {err}")
            record_dag_run("edgeguard_pipeline", "failure")
            if METRICS_SERVER_AVAILABLE:
                record_collection(collector_name, "global", 0, "failed")
                record_collector_outcome(collector_name, "failed")
            # Always 3-arg: matches metrics_server.set_source_health(source, zone, healthy)
            set_source_health(collector_name, "global", False)
            raise AirflowException(err)

        if isinstance(result, dict):
            # Record success metrics
            duration = time.time() - start_time
            record_dag_run("edgeguard_pipeline", "success")

            count = result.get("count", result.get("total", 0))
            zone = result.get("zone", "global")
            if isinstance(zone, list):
                zone = zone[0] if zone else "global"

            skipped = result.get("skipped") is True
            skip_reason = result.get("skip_reason", "optional source skipped")
            # 2026-10: a conditional GET answered with HTTP 304 (MITRE) is a successful run with
            # nothing new, not a run that collected nothing; it keeps its own status and outcome.
            not_modified = not skipped and result.get("not_modified") is True

            set_source_health(collector_name, zone, True)
            if not skipped:
                set_last_success_timestamp(collector_name)

            # Record enhanced metrics — use status=skipped for optional collectors without API keys
            collection_status = "skipped" if skipped else ("not_modified" if not_modified else "success")
            if METRICS_SERVER_AVAILABLE:
                # 2026-10: one increment of edgeguard_indicators_collected_total per run.
                # record_collection writes the same counter as the local record_indicators (and
                # record_misp_push the same histogram as record_misp_push_duration); both pairs ran
                # here before, so every collected count was added twice in the compose deployment.
                record_collection(collector_name, zone, count, collection_status)
                record_collection_duration(collector_name, zone, duration)
                record_misp_push(collector_name, zone, result.get("event_count", 1), count, duration)
                if skipped:
                    record_collector_skip(
                        collector_name,
                        result.get("skip_reason_class", "optional_source"),
                    )
                    outcome = "skipped"
                elif not_modified:
                    outcome = "not_modified"
                else:
                    outcome = "collected" if count else "empty"
                record_collector_outcome(collector_name, outcome)
            else:
                record_indicators(collector_name, zone, count, collection_status)
                record_misp_push_duration(collector_name, duration)

            if skipped and str(result.get("skip_reason_class", "")).endswith("_auth_denied"):
                # The provider refused the request (HTTP 401/403): a rejected or revoked API key, or a
                # blocked client. The task stays green so the pipeline continues, but nothing from this
                # source is collected until it is corrected — say so at ERROR, not as a routine skip.
                logger.error(
                    f"[SOURCE-ACCESS] {collector_name.upper()} NOT collected — the provider denied access "
                    f"({result.get('skip_reason_class')}): {skip_reason}. A rejected or revoked API key, or a "
                    f"blocked client; for a keyed source run `python src/source_key_check.py`. "
                    f"The task is marked skipped and downstream continues"
                )
            elif skipped:
                logger.warning(
                    f"{collector_name.upper()} skipped in {duration:.2f}s — {skip_reason} "
                    f"(task success; downstream continues)"
                )
            else:
                logger.info(f"{collector_name.upper()} collection completed in {duration:.2f}s")

        # Record task duration
        task_duration = time.time() - task_start
        if METRICS_SERVER_AVAILABLE:
            record_task_duration(f"collect_{collector_name}", "edgeguard_pipeline", task_duration)

        return result

    except AirflowException:
        # Already logged and metrics updated above (collector success=false path).
        raise
    except Exception as e:
        # PR-F6 follow-up (Bugbot Medium on commit 5f1f44d): the
        # orphan-process safeguard's clean-exit signal
        # (``AbortedByDagFailureException``) MUST NOT be classified
        # as catastrophic by the generic handler below — that would
        # emit a ``[CRITICAL] HARD-FAILED`` Slack alert + bump
        # ``pipeline_errors_total``, the OPPOSITE of "clean exit".
        # Caught here at the same level as AirflowException so the
        # orchestration short-circuits BEFORE the transient /
        # catastrophic split runs.
        #
        # Lazy import to avoid creating a hard dependency at module
        # load time — the parent_dag_liveness module is loaded lazily
        # inside run_baseline_collector for the same reason.
        try:
            from parent_dag_liveness import AbortedByDagFailureException
        except ImportError:
            AbortedByDagFailureException = None  # type: ignore[assignment,misc]

        if AbortedByDagFailureException is not None and isinstance(e, AbortedByDagFailureException):
            duration = time.time() - start_time
            from collectors.collector_utils import make_skipped_optional_source

            logger.info(
                "[%s] Aborted by parent-DAG safeguard (state=%r) after %.2fs: %s. "
                "Clean exit between batches per PR-F6 design — no half-write to MISP/Neo4j. "
                "Treating as task-success-skipped so downstream tier-1 collectors "
                "are not blocked by ALL_DONE; the parent DAG run is already terminal "
                "regardless.",
                collector_name,
                e.state,
                duration,
                e,
            )
            if METRICS_SERVER_AVAILABLE:
                try:
                    record_collection(collector_name, "global", 0, "skipped")
                except Exception as me:  # noqa: BLE001
                    logger.debug(f"metric emit failed (parent_dag_aborted skip): {me}")
                try:
                    record_collection_duration(collector_name, "global", duration)
                except Exception as me:  # noqa: BLE001
                    logger.debug(f"metric emit failed (parent_dag_aborted duration): {me}")
                try:
                    record_collector_skip(collector_name, "parent_dag_aborted")
                except Exception as me:  # noqa: BLE001
                    logger.debug(f"metric emit failed (parent_dag_aborted skip-reason): {me}")
                try:
                    record_collector_outcome(collector_name, "skipped")
                except Exception as me:  # noqa: BLE001
                    logger.debug(f"metric emit failed (parent_dag_aborted outcome): {me}")
            return make_skipped_optional_source(
                collector_name,
                skip_reason=f"parent dag_run state={e.state!r} — orphan-process safeguard aborted cleanly (PR-F6)",
                skip_reason_class="parent_dag_aborted",
            )

        # PR #35: distinguish TRANSIENT external errors (network, upstream
        # 5xx, DNS, SSL handshake, timeout) from CATASTROPHIC bugs
        # (TypeError, ImportError, programming mistakes). The user policy
        # is "if a feed fails for an external reason, log + continue;
        # don't block the whole pipeline." An outage on a feed
        # provider's end shouldn't keep the baseline DAG from running
        # build_relationships + enrichment + completion.
        #
        # Transient errors → log, record metric, send alert, return a
        # "skipped" status with success=True. Airflow task stays GREEN
        # (no upstream_failed propagation), failure remains visible via
        # logs + Prometheus + Slack alert.
        # Catastrophic errors → re-raise as before. A missing module or
        # type error indicates a real bug we want to surface loudly.
        duration = time.time() - start_time

        # PR #35 commit 8 (bugbot MED): ``record_error`` and
        # ``record_pipeline_error`` USED to fire here, BEFORE the
        # transient/catastrophic split. That meant a transient network
        # glitch — task returns SUCCESS-skipped — would still bump the
        # error counter, giving operators false-positive alerts on
        # ``rate(pipeline_errors_total) > 0``. The structured METRICS
        # log line for transient explicitly OMITS pipeline_errors_total,
        # confirming the increment was unintended. Moved both into the
        # catastrophic branch below; transient now only touches the
        # skip + collection counters + source-health (matching the log).
        # ``set_source_health`` stays here — degradation IS visible
        # regardless of classification (operators always want to know a
        # source is currently failing, even if "transient + auto-recovers
        # next run").
        #
        # PR #35 commit 9 (bugbot MED): every metric call in this handler
        # is now wrapped in ``_safe()``. Without this, a Prometheus client
        # error (e.g. label cardinality blow-up, registry contention) raised
        # from inside ``record_collection`` would propagate UP through the
        # ``except Exception as e:`` and the Airflow task would FAIL —
        # exactly the outcome PR #35 exists to prevent. Mirrors the
        # ``_safe`` wrapper in ``src.collector_failure_alerts.report_collector_failure``.
        def _safe(fn: Any, *args: Any) -> None:
            try:
                fn(*args)
            except Exception as me:
                logger.debug(f"metric emit failed ({getattr(fn, '__name__', fn)}): {me}")

        _safe(set_source_health, collector_name, "global", False)

        # PR #35 commit 6: route through the shared structured-log helper
        # so the operator-facing message is identical to the CLI path
        # (key=value fields + ACTION line + METRICS line). See
        # ``src/collector_failure_alerts.py::_format_failure_log_block``
        # for the format contract.
        from collector_failure_alerts import _format_failure_log_block

        if _is_transient_external_error(e):
            from collectors.collector_utils import make_skipped_optional_source

            _safe(record_dag_run, "edgeguard_pipeline", "success")
            if METRICS_SERVER_AVAILABLE:
                _safe(record_collection, collector_name, "global", 0, "skipped")
                _safe(record_collection_duration, collector_name, "global", duration)
                _safe(record_collector_skip, collector_name, "transient_external_error")
                _safe(record_collector_outcome, collector_name, "skipped")
            log_block = _format_failure_log_block(collector_name, e, classification="transient", duration_s=duration)
            logger.warning(log_block)
            try:
                send_slack_alert(
                    f"Collector {collector_name} SKIPPED (transient: {type(e).__name__}). "
                    f"Pipeline continued. Full triage in Airflow logs (grep -F '[{collector_name}] SKIPPED')."
                )
            except Exception as se:  # noqa: BLE001 - alerter must never block the skip path
                logger.debug(f"slack alert emit failed (transient skip): {se}")
            return make_skipped_optional_source(
                collector_name,
                skip_reason=f"transient external error: {type(e).__name__}: {e}",
                skip_reason_class="transient_external_error",
            )

        # Catastrophic — fail loudly. NOW emit the error counters (post-split,
        # so transient-skipped tasks no longer false-positive these metrics).
        # Same _safe() wrapping: a metric-emission error MUST NOT mask the
        # original catastrophic exception that we want to surface to operators.
        _safe(record_error, collector_name, type(e).__name__)
        _safe(record_dag_run, "edgeguard_pipeline", "failure")
        if METRICS_SERVER_AVAILABLE:
            _safe(record_pipeline_error, f"collect_{collector_name}", type(e).__name__, collector_name)
            _safe(record_collection, collector_name, "global", 0, "failed")
            _safe(record_collector_outcome, collector_name, "failed")
        log_block = _format_failure_log_block(collector_name, e, classification="catastrophic", duration_s=duration)
        logger.error(log_block)
        try:
            send_slack_alert(
                f"[CRITICAL] Collector {collector_name} HARD-FAILED ({type(e).__name__}). "
                f"Downstream tasks blocked. Full triage in Airflow logs (grep -F '[{collector_name}] FAILED')."
            )
        except Exception as se:  # noqa: BLE001 - alerter must never mask the original exception
            logger.debug(f"slack alert emit failed (catastrophic): {se}")
        raise


# ================================================================================
#  COLLECTOR RUNNER FUNCTIONS
# ================================================================================


def run_otx_collection(**context):
    """Run OTX collector with metrics.

    2026-11-07: the writer knows when the task's ``execution_timeout`` ends (``_task_ends_at``), so the pushes of
    the run's report records (``MISPWriter.push_reports``) start no record later than 10 minutes before it and the
    collector saves ``report_pending`` before Airflow kills the task; a failing streak of a push is bounded by the
    same point.
    """
    from collectors.misp_writer import MISPWriter
    from collectors.otx_collector import OTXCollector

    limit = get_effective_limit("otx")
    return run_collector_with_metrics("otx", OTXCollector, MISPWriter(task_ends_at=_task_ends_at(context)), limit=limit)


def run_nvd_collection(**context):
    """Run NVD collector with metrics."""
    from collectors.misp_writer import MISPWriter
    from collectors.nvd_collector import NVDCollector

    limit = get_effective_limit("nvd")
    return run_collector_with_metrics("nvd", NVDCollector, MISPWriter(), limit=limit)


def run_cisa_collection(**context):
    """Run CISA collector with metrics."""
    from collectors.cisa_collector import CISACollector
    from collectors.misp_writer import MISPWriter

    limit = get_effective_limit("cisa")
    return run_collector_with_metrics("cisa", CISACollector, MISPWriter(), limit=limit)


def run_mitre_collection(**context):
    """Run MITRE collector with metrics."""
    from collectors.misp_writer import MISPWriter
    from collectors.mitre_collector import MITRECollector

    limit = get_effective_limit("mitre")
    return run_collector_with_metrics("mitre", MITRECollector, MISPWriter(), limit=limit)


def run_cisa_ics_collection(**context):
    """Run the CISA ICS advisories collector with metrics (flag-guarded, on by default).

    ``EDGEGUARD_ENABLE_CISA_ICS=false`` → log "disabled by flag" and
    return a skipped status (success, 0 items) WITHOUT instantiating the
    collector or touching MISP — the task can never fail while the flag is
    off. Unset or true (the default) → it goes through ``run_collector_with_metrics`` exactly
    like the other collectors (transient upstream failure → skip + alert;
    code defects fail loudly).

    2026-11-07: the writer knows when the task's ``execution_timeout`` ends (``_task_ends_at``), so the pushes of
    the run's report records (``MISPWriter.push_reports``) start no record later than 10 minutes before it and the
    collector saves ``report_pending`` before Airflow kills the task. The CVE items' push (``push_items``) also
    stops a failing streak 10 minutes before that end (``MISPWriter._arm_push_cap``), besides
    ``EDGEGUARD_MISP_PUSH_MAX_FAILING_SEC``.
    """
    try:
        from config import ENABLE_CISA_ICS as _cisa_ics_enabled
    except Exception:  # noqa: BLE001 - a config import problem must not fail a flag-off task
        logger.warning("CISA_ICS: could not read EDGEGUARD_ENABLE_CISA_ICS from config — treating as disabled")
        _cisa_ics_enabled = False

    if not _cisa_ics_enabled:
        from collectors.collector_utils import make_skipped_optional_source

        logger.info(
            "CISA_ICS skipped — disabled by flag (EDGEGUARD_ENABLE_CISA_ICS is not true; unset it or set it to true "
            "to collect again); task success with 0 items"
        )
        return make_skipped_optional_source(
            "cisa_ics",
            skip_reason="disabled by flag EDGEGUARD_ENABLE_CISA_ICS",
            skip_reason_class="cisa_ics_disabled_by_flag",
        )

    from collectors.cisa_ics_collector import CISAICSCollector
    from collectors.misp_writer import MISPWriter

    limit = get_effective_limit("cisa_ics")
    writer = MISPWriter(task_ends_at=_task_ends_at(context))
    return run_collector_with_metrics("cisa_ics", CISAICSCollector, writer, limit=limit)


def run_vt_collection(**context):
    """Run VirusTotal collector (vt_collector.py) with metrics."""
    from collectors.misp_writer import MISPWriter
    from collectors.vt_collector import VTCollector

    limit = get_effective_limit("virustotal")
    return run_collector_with_metrics("virustotal", VTCollector, MISPWriter(), limit=limit)


def run_abuseipdb_collection(**context):
    """Run AbuseIPDB collector with metrics."""
    from collectors.abuseipdb_collector import AbuseIPDBCollector
    from collectors.misp_writer import MISPWriter

    limit = get_effective_limit("abuseipdb")
    return run_collector_with_metrics("abuseipdb", AbuseIPDBCollector, MISPWriter(), limit=limit)


def run_threatfox_collection(**context):
    """Run ThreatFox collector with metrics."""
    from collectors.global_feed_collector import ThreatFoxCollector
    from collectors.misp_writer import MISPWriter

    limit = get_effective_limit("threatfox")
    return run_collector_with_metrics("threatfox", ThreatFoxCollector, MISPWriter(), limit=limit)


def run_urlhaus_collection(**context):
    """Run URLhaus collector with metrics."""
    from collectors.global_feed_collector import URLhausCollector
    from collectors.misp_writer import MISPWriter

    limit = get_effective_limit("urlhaus")
    return run_collector_with_metrics("urlhaus", URLhausCollector, MISPWriter(), limit=limit)


def run_feodo_collection(**context):
    """Run Feodo Tracker collector with metrics."""
    from collectors.finance_feed_collector import FeodoCollector
    from collectors.misp_writer import MISPWriter

    limit = get_effective_limit("feodo")
    return run_collector_with_metrics("feodo", FeodoCollector, MISPWriter(), limit=limit)


def run_sslblacklist_collection(**context):
    """Run SSL Blacklist collector with metrics."""
    from collectors.finance_feed_collector import SSLBlacklistCollector
    from collectors.misp_writer import MISPWriter

    limit = get_effective_limit("sslbl")
    return run_collector_with_metrics("sslbl", SSLBlacklistCollector, MISPWriter(), limit=limit)


def run_malwarebazaar_collection(**context):
    """Run the MalwareBazaar (abuse.ch) collector with metrics (flag-guarded, default OFF).

    ``EDGEGUARD_ENABLE_MALWAREBAZAAR`` unset/false → log "disabled by flag" and
    return a skipped status (success, 0 items) WITHOUT instantiating the
    collector or touching MISP — the task can never fail while the flag is
    off. When enabled it goes through ``run_collector_with_metrics`` exactly
    like the other collectors (transient upstream failure → skip + alert;
    code defects fail loudly).
    """
    try:
        from config import ENABLE_MALWAREBAZAAR as _malwarebazaar_enabled
    except Exception:  # noqa: BLE001 - a config import problem must not fail a flag-off task
        logger.warning(
            "MALWAREBAZAAR: could not read EDGEGUARD_ENABLE_MALWAREBAZAAR from config — treating as disabled"
        )
        _malwarebazaar_enabled = False

    if not _malwarebazaar_enabled:
        from collectors.collector_utils import make_skipped_optional_source

        logger.info(
            "MALWAREBAZAAR skipped — disabled by flag (set EDGEGUARD_ENABLE_MALWAREBAZAAR=true to enable); "
            "task success with 0 items"
        )
        return make_skipped_optional_source(
            "malwarebazaar",
            skip_reason="disabled by flag EDGEGUARD_ENABLE_MALWAREBAZAAR",
            skip_reason_class="malwarebazaar_disabled_by_flag",
        )

    from collectors.global_feed_collector import MalwareBazaarCollector
    from collectors.misp_writer import MISPWriter

    limit = get_effective_limit("malwarebazaar")
    return run_collector_with_metrics("malwarebazaar", MalwareBazaarCollector, MISPWriter(), limit=limit)


# PR-F9 / multi-agent audit (Maintainer Medium): the old
# ``run_energy_placeholder`` and ``run_healthcare_placeholder`` functions
# lived here as no-op stubs — never wired into any PythonOperator task,
# never imported by any caller, always returned ``{"count": 0}``. Deleted
# to remove the "is this supposed to be called somewhere?" trap for new
# contributors. The zone-weighting logic for energy/healthcare lives in
# ``src/config.py::detect_zones_from_text`` and flows through every
# collector's attribute tags — no per-sector DAG task is needed (or
# was ever invoked). If a future PR wants per-sector collection, add a
# real collector class; don't reintroduce the empty stub pattern.


# ================================================================================
#  NEO4J SYNC FUNCTIONS
# ================================================================================


# 2026-11-28: the sync state file also names the report generation of the graph it stamped
# (``{"last_sync": ..., "report_nodes": 3}``). A state file without it was stamped by a sync that wrote no report
# nodes: an incremental run lists only the events changed since then, so the records of every other event would get
# no node. Generation 1 (report nodes) wrote the nodes but no link, generation 2 linked the ``ThreatReport`` records
# but no advisory: an incremental run links the records of the events it lists, and the re-link pass reads at most
# EDGEGUARD_REPORT_RELINK_MAX (500) of the others per run, so the 3,151 OTX records of a kept graph would take seven
# runs and its 1,030 CISA ICS advisories three. The first run after any of these upgrades is therefore a full sync
# (every record written and every link type of every record built once); it then stamps the marker. Both writers
# (``run_neo4j_sync``, the baseline's ``full_neo4j_sync``) write it.
SYNC_STATE_REPORT_NODES_KEY = "report_nodes"
# 1: report nodes; 2: report links (``ThreatReport`` links, build spec PR5); 3: advisory links (``VulnerabilityAdvisory``
# links, build spec PR6b).
SYNC_STATE_REPORT_NODES = 3


# 2026-12-24: per MISP event the digest of its tags at the last sync (``run_misp_to_neo4j.event_tag_digest``), so the next
# incremental sync finds an event whose own tags changed. A file without it: each event is read in full once.
SYNC_STATE_EVENT_TAGS_KEY = "event_tags"
# 2026-12-24: how many events that sync read and how many of them incompletely; read by the acceptance script only.
SYNC_STATE_EVENT_READS_KEY = "event_reads"


def sync_state_payload(sync_started_at: datetime, sync=None) -> dict:
    """What a successful sync writes to the state file: its start time, the report node marker and, from *sync*, the
    tag digests of the events and how completely they were read."""
    payload: dict = {"last_sync": sync_started_at.isoformat(), SYNC_STATE_REPORT_NODES_KEY: SYNC_STATE_REPORT_NODES}
    stats = getattr(sync, "stats", None)
    if isinstance(stats, dict) and "events_index_total" in stats:
        payload[SYNC_STATE_EVENT_READS_KEY] = {
            "read": int(stats.get("events_index_total") or 0),
            "incomplete": int(stats.get("events_incomplete") or 0),
        }
    tags = getattr(sync, "event_tags_after", None)
    digests = tags() if callable(tags) else None
    if isinstance(digests, dict):
        payload[SYNC_STATE_EVENT_TAGS_KEY] = digests
    return payload


def known_event_tags(state_file: str) -> dict:
    """The event tag digests of the state file; ``{}`` when it holds none or cannot be read."""
    from sync_state import event_tags

    return event_tags(state_file)


def state_predates_report_nodes(state_file: str) -> bool:
    """Whether the state file was stamped by a sync before the current report generation (no ``report_nodes``
    marker, or an older one: a sync before report nodes, or before report links). False for a file that cannot be
    read: the window code falls back to the fixed window then, as before."""
    import json

    try:
        with open(state_file, "r") as f:
            state = json.load(f)
    except (OSError, ValueError):
        return False
    if not isinstance(state, dict):
        return False
    marker = state.get(SYNC_STATE_REPORT_NODES_KEY)
    return not (isinstance(marker, int) and not isinstance(marker, bool) and marker >= SYNC_STATE_REPORT_NODES)


def get_state_file() -> str:
    """Get the state file path with secure permissions.

    Falls back to a 'state/' subdirectory of the project root so the sync
    interval survives server reboots.  Override with EDGEGUARD_STATE_DIR.
    """
    default_state_dir = os.path.join(BASE_DIR, "state")
    state_dir = os.getenv("EDGEGUARD_STATE_DIR", default_state_dir)
    os.makedirs(state_dir, mode=0o700, exist_ok=True)
    return os.path.join(state_dir, "edgeguard_last_neo4j_sync.json")


def _force_sync_requested(context: dict) -> bool:
    """True when a manual trigger passed ``dag_run.conf={"force_sync": true}``.

    A forced run skips the interval check and the ``SKIP_NEXT_NEO4J_SYNC`` flag (left
    unconsumed); the baseline mutex still applies. ``conf`` can be None in Airflow 3.
    """
    dag_run = context.get("dag_run")
    conf = getattr(dag_run, "conf", None) or {}
    return isinstance(conf, dict) and _is_truthy_conf_value(conf.get("force_sync"))


def _utcnow() -> datetime:
    """The wall clock of the sync guard and of the sync's start stamp and window (one function, so tests pin it)."""
    return datetime.now(timezone.utc)


def last_daily_collection_due(now: datetime) -> datetime:
    """The latest time the daily collection (``edgeguard_daily``) was due at or before ``now`` (an aware datetime):
    ``DAILY_COLLECTION_HOUR_UTC`` (02:00 UTC) of the same day when ``now`` is at or after it, else of the day before."""
    now = now.astimezone(timezone.utc)
    due = now.replace(hour=DAILY_COLLECTION_HOUR_UTC, minute=0, second=0, microsecond=0)
    return due if now >= due else due - timedelta(days=1)


def sync_needed_since(last_sync: datetime, now: datetime) -> bool:
    """Whether a run of ``edgeguard_neo4j_sync`` at ``now`` syncs after the successful sync that started at
    ``last_sync``: True when that sync started before the latest daily collection due time
    (``last_daily_collection_due``). The bound is justified at ``NEO4J_SYNC_SCHEDULE``."""
    return last_sync < last_daily_collection_due(now)


class _FutureSyncStamp(ValueError):
    """The state file's ``last_sync`` lies after now: both readers treat the file as unreadable."""


def _parse_last_sync(raw, now: datetime) -> datetime:
    """The state file's ``last_sync`` as an aware datetime (a time without a zone is UTC).

    Raises ``ValueError`` when it is no ISO time, and ``_FutureSyncStamp`` (a ``ValueError``) when it lies after
    ``now``: a clock that moved back, or a file copied from another host. The guard then syncs with a warning and the
    window falls back to the fixed ``EDGEGUARD_SYNC_INTERVAL_DAYS`` window; a window starting in the future would list
    no event, and ``EDGEGUARD_SYNC_MIN_EVENTS`` would fail every attempt until the clock caught up."""
    if not isinstance(raw, str):
        raise ValueError(f"last_sync is not a time: {raw!r}")
    last_sync = datetime.fromisoformat(raw if "+" in raw or "Z" in raw else raw + "+00:00")
    if last_sync > now:
        raise _FutureSyncStamp(f"last_sync {raw} is later than now ({now.isoformat()})")
    return last_sync


def _start_sync_failure_series_at_zero() -> None:
    """Create at 0 the failure series of every task of ``edgeguard_neo4j_sync`` (2026-11-28).

    ``EdgeGuardNeo4jSyncRunFailed`` reads ``edgeguard_pipeline_errors_total{source="edgeguard_neo4j_sync",
    error_type="task_failure"}`` (counted by ``_on_task_failure``) with ``increase()`` alone. With each series at 0
    before its task can fail, the first failure is a rise, and a gap in the scrapes raises nothing. ``check_sync_needed``
    calls this at its start, the first task of every run, at least 10 minutes before a task's last attempt can fail
    (two retries, 5 minutes apart). A series that exists keeps its value: the call adds 0."""
    if not (ENABLE_PROMETHEUS_METRICS and PROMETHEUS_AVAILABLE):
        return
    try:
        for task_id in neo4j_sync_dag.task_dict:
            PIPELINE_ERRORS.labels(task=task_id, error_type="task_failure", source=neo4j_sync_dag.dag_id).inc(0)
    except Exception as e:  # never let bookkeeping fail a task
        logger.warning("Sync failure series not created at 0 (a first failure may raise no alert): %s", e)


def should_run_neo4j_sync(**context):
    """Whether this run of ``edgeguard_neo4j_sync`` syncs: not while a baseline holds the lock, always
    with ``force_sync``, otherwise unless the last successful sync started at or after the latest daily
    collection due time (``sync_needed_since``, 02:00 UTC). It first creates the failure series of the DAG's tasks at 0
    (``_start_sync_failure_series_at_zero``)."""
    import json

    _start_sync_failure_series_at_zero()

    # Baseline mutex: the scheduled Neo4j sync must never run concurrently
    # with a baseline. The edgeguard_baseline DAG run runs its own full
    # MISP->Neo4j sync (full_neo4j_sync), and a parallel scheduled sync would
    # read MISP mid-push, producing partial data in Neo4j. ShortCircuit skips
    # the whole sync DAG run downstream. Fail-open: if baseline_lock
    # fails to import (e.g. module not on PYTHONPATH during a test),
    # log the error and proceed rather than blocking the sync.
    try:
        from baseline_lock import baseline_skip_reason

        _baseline_skip = baseline_skip_reason()
    except Exception:
        logger.debug("baseline_lock import failed — proceeding without baseline mutex", exc_info=True)
        _baseline_skip = None
    if _baseline_skip is not None:
        logger.warning("Neo4j sync ShortCircuit: %s", _baseline_skip)
        return False

    if _force_sync_requested(context):
        logger.info("force_sync=true — interval/skip guards bypassed")
        return True

    state_file = get_state_file()
    now = _utcnow()
    due = last_daily_collection_due(now)

    # 2026-11-28: the run is skipped only when the last successful sync started at or after the latest daily
    # collection due time (``sync_needed_since``; the bound is justified at NEO4J_SYNC_SCHEDULE). It replaces the
    # 24 h guard of the 72 h schedule (NEO4J_SYNC_MIN_GAP), which with a daily schedule skipped the run after a
    # forced sync in the afternoon. The state file stamps the sync START (run_neo4j_sync, the baseline's
    # full_neo4j_sync; 2026-06, see sync_started_at).
    try:
        if os.path.exists(state_file):
            with open(state_file, "r") as f:
                state = json.load(f)
            last_sync = _parse_last_sync(state.get("last_sync", "2000-01-01T00:00:00+00:00"), now)
            if not sync_needed_since(last_sync, now):
                logger.info(
                    "Skipping Neo4j sync - the last sync started at %s, at or after the daily collection was due "
                    "at %s (a baseline's full sync, a forced sync or a late run); records written after it started "
                    "are read by the next %02d:00 UTC run",
                    last_sync.isoformat(),
                    due.isoformat(),
                    NEO4J_SYNC_HOUR_UTC,
                )
                return False
            logger.info(
                "Running Neo4j sync - the last sync started at %s, before the daily collection was due at %s",
                last_sync.isoformat(),
                due.isoformat(),
            )
            return True
    except _FutureSyncStamp as e:
        logger.warning(
            "Sync state file %s: %s — treated as unreadable (a clock that moved back?): running sync; the sync "
            "window falls back to the fixed EDGEGUARD_SYNC_INTERVAL_DAYS window and the run stamps the current time",
            state_file,
            e,
        )
        return True
    except (json.JSONDecodeError, OSError, ValueError) as e:
        logger.error(f"Corrupted sync state file ({state_file}): {e} — running sync to be safe")
        return True

    logger.info("Running Neo4j sync - no sync state file (%s)", state_file)
    return True


def _skip_while_baseline_holds_lock(task: str, context: dict) -> None:
    """Skip a task that starts while a baseline holds the baseline lock (2026-10-16).

    ``check_sync_needed`` checks the lock once, at the start of a sync DAG run; ``run_neo4j_sync``
    (and its retries), ``build_relationships`` and ``run_enrichment_jobs`` start minutes to hours
    later and wrote to Neo4j even when a baseline had taken the lock in between, during its wipe or
    its collection. The task's own DAG-run identity is passed so that the baseline DAG's own
    ``build_relationships`` (``run_baseline_build_relationships``, which first requires that lock and
    then calls the same callable) is not skipped by the lock its run holds. A skip
    stamps no state file and leaves ``NEO4J_FULL_SYNC`` / ``SKIP_NEXT_NEO4J_SYNC`` set; the
    downstream tasks skip with it. Fail-open when the lock cannot be read, as
    ``should_run_neo4j_sync``.
    """
    try:
        from baseline_lock import baseline_skip_reason

        reason = baseline_skip_reason(own_holder=_baseline_run_holder(context))
    except Exception:
        logger.debug("baseline_lock check failed in %s — proceeding without the baseline mutex", task, exc_info=True)
        return
    if reason is not None:
        logger.warning("%s skipped: %s", task, reason)
        raise AirflowSkipException(f"{task}: {reason}")


def _clear_full_sync_request() -> None:
    """Reset the Airflow Variable ``NEO4J_FULL_SYNC`` after a requested full sync succeeded (2026-10).

    A failure to write the Variable is logged and does not fail the task: the sync itself
    succeeded, and the flag left set only makes the next scheduled run a full sync again.
    """
    try:
        Variable.set("NEO4J_FULL_SYNC", "false")
        logger.info("NEO4J_FULL_SYNC cleared after the requested full sync succeeded")
    except Exception as e:
        logger.warning(
            "Could not clear the Airflow Variable NEO4J_FULL_SYNC after a successful full sync (%s) — "
            "the next scheduled sync runs in full again unless it is set to false",
            e,
        )


def _on_neo4j_sync_failure(context):
    """``on_failure_callback`` of ``run_neo4j_sync`` (2026-10): the common failure handling
    (``_on_task_failure``), then an alert when the Airflow Variable ``NEO4J_FULL_SYNC`` is still set.

    Airflow calls it once the task has failed for good (its retries spent, a timeout included; a
    retry calls ``on_retry_callback`` instead). The Variable is cleared only after a successful full
    sync, so while it stays set every scheduled run is a full sync again and no incremental sync
    runs. The alert says so and how to clear it; it is logged at ERROR, sent to Slack when enabled
    and counted as ``edgeguard_pipeline_errors_total{error_type="full_sync_request_pending"}``.
    """
    _on_task_failure(context)
    try:
        pending = str(Variable.get("NEO4J_FULL_SYNC", "false")).strip().lower() == "true"
    except Exception as e:
        logger.warning("Could not read the Airflow Variable NEO4J_FULL_SYNC after the sync failed: %s", e)
        return
    if not pending:
        return
    message = (
        "NEO4J_FULL_SYNC is still true after the requested full sync failed on its last attempt: every "
        "scheduled run of edgeguard_neo4j_sync is a full sync again and no incremental sync runs until "
        "one succeeds. Fix the cause named in the run_neo4j_sync log, or resume incremental syncs with "
        "'airflow variables set NEO4J_FULL_SYNC false' (docs/RUNBOOK.md, 'Requesting a full MISP → Neo4j sync')"
    )
    logger.error("[ALERT] %s", message)
    if ENABLE_SLACK_ALERTS:
        send_slack_alert(f"[CRITICAL] {message}")
    if ENABLE_PROMETHEUS_METRICS and PROMETHEUS_AVAILABLE:
        dag_id = context.get("dag").dag_id if context.get("dag") else "unknown"
        try:
            PIPELINE_ERRORS.labels(task="run_neo4j_sync", error_type="full_sync_request_pending", source=dag_id).inc()
        except Exception as e:
            logger.warning(f"Failed to record the pending full sync request metric: {e}")


_SYNC_WINDOW_OVERLAP_DEFAULT = timedelta(hours=1)
_SYNC_WINDOW_OVERLAP_MIN = timedelta(seconds=60)
_SYNC_WINDOW_OVERLAP_MAX_HOURS = 720.0


def _sync_window_overlap() -> timedelta:
    """``EDGEGUARD_SYNC_WINDOW_OVERLAP_HOURS`` as a ``timedelta`` (default 1 h, 2026-10).

    The incremental sync reads from ``last_sync`` minus this overlap. MISP stamps attribute
    timestamps itself, so the margin covers clock skew between the Airflow and MISP hosts and a
    write that becomes visible after the sync read its event. That holds only while the sync reads
    the MISP the collectors write to and the two hosts keep their clocks synchronised (NTP): a
    clock difference larger than the overlap skips attributes. A copy filled by MISP-to-MISP
    synchronisation or import keeps the origin's timestamps and needs an overlap above the copy
    delay.

    - Unset or empty (or only whitespace): the default, without a warning (``docker-compose.yml``
      sets ``1`` when the variable is unset or empty, but a deployment outside compose may set it
      empty).
    - Not a number, negative, not finite or above 720 h: a warning and the default. The bound
      keeps the subtraction from ``last_sync`` inside the ``datetime`` range, where a huge value
      raised ``OverflowError`` and failed every run instead of falling back.
    - From 0 up to 60 s: raised to 60 s with a warning. MISP timestamps are whole seconds, so a
      smaller margin misses an attribute MISP stamped in the second the sync started (or a write
      still in flight then) and the next window starts after it: it would never be synced.
    """
    raw = (os.getenv("EDGEGUARD_SYNC_WINDOW_OVERLAP_HOURS") or "").strip()
    if not raw:
        return _SYNC_WINDOW_OVERLAP_DEFAULT
    try:
        hours = float(raw)
    except ValueError:
        hours = float("nan")
    # NaN fails both comparisons, so non-numeric and "nan" land here as well as "inf".
    if not 0 <= hours <= _SYNC_WINDOW_OVERLAP_MAX_HOURS:
        logger.warning(
            "Invalid EDGEGUARD_SYNC_WINDOW_OVERLAP_HOURS=%r (expected hours from 0 to %g) — using the default of 1 hour",
            raw,
            _SYNC_WINDOW_OVERLAP_MAX_HOURS,
        )
        return _SYNC_WINDOW_OVERLAP_DEFAULT
    overlap = timedelta(hours=hours)
    if overlap < _SYNC_WINDOW_OVERLAP_MIN:
        logger.warning(
            "EDGEGUARD_SYNC_WINDOW_OVERLAP_HOURS=%r is below the minimum of 60 s — using 60 s (MISP timestamps "
            "are whole seconds; a smaller overlap can skip an attribute written as the previous sync started)",
            raw,
        )
        return _SYNC_WINDOW_OVERLAP_MIN
    return overlap


def _sync_xcom(sync) -> dict:
    """The XCom of a successful MISP -> Neo4j sync task (2026-11-28): ``synced`` (True: the chain checks read the
    XCom as the task's marker, so it stays truthy), ``report_records`` (the report rows by source and outcome),
    ``report_items_unreadable`` (items of MISP's report answers that are no report rows, by source) and
    ``report_members_unresolved`` (members the report records name that the graph does not hold, by source and kind),
    copied from the run's stats; empty when the stats hold none."""
    stats = getattr(sync, "stats", None)
    stats = stats if isinstance(stats, dict) else {}

    def _counts(value) -> dict:
        if not isinstance(value, dict):
            return {}
        return {
            str(source): {str(k): int(v or 0) for k, v in inner.items()}
            for source, inner in value.items()
            if isinstance(inner, dict)
        }

    items = stats.get("report_items_unreadable")
    return {
        "synced": True,
        "report_records": _counts(stats.get("report_records")),
        "report_items_unreadable": (
            {str(source): int(n or 0) for source, n in items.items()} if isinstance(items, dict) else {}
        ),
        "report_members_unresolved": _counts(stats.get("report_members_unresolved")),
    }


def run_neo4j_sync(**context):
    """Run the Neo4j sync pipeline. On success it returns ``_sync_xcom`` (``check_neo4j_quality`` logs the report
    records from it)."""
    import json

    _skip_while_baseline_holds_lock("run_neo4j_sync", context)
    state_file = get_state_file()

    # Ensure metrics server is running
    ensure_metrics_server()
    # The limit in force for this attempt (EDGEGUARD_NEO4J_SYNC_TIMEOUT_HOURS when the DAG file was parsed),
    # exported at the start of every attempt for EdgeGuardNeo4jSyncStale.
    _limit = getattr(context.get("task"), "execution_timeout", None)
    _record_neo4j_sync_task_limit(_limit)

    try:
        import time

        start_time = time.time()
        task_start = start_time
        # Stamped into the state file on success INSTEAD of completion time (2026-06): a
        # completion stamp left the next run's elapsed time just under the former 72 h guard at
        # every run, so every other scheduled sync was skipped (should_run_neo4j_sync).
        sync_started_at = _utcnow()

        from run_misp_to_neo4j import MISPToNeo4jSync

        # Decide full vs incremental sync:
        # 1. First run ever (no state file) → full sync to catch all MISP history (e.g. after baseline)
        # 2. Airflow Variable NEO4J_FULL_SYNC="true" → operator-requested full sync
        # 3. All other runs → incremental (window derived from the state file below)
        # 2026-10: the Variable is cleared only after the full sync succeeded (``_clear_full_sync_request``
        # below). It used to be reset here, before ``sync.run()``: a failed or timed-out attempt then
        # retried (retries=2) as an incremental run, stamped the state file, and the requested repair
        # was silently incomplete. A first run needs no flag: the state file is written only on success.
        is_first_run = not os.path.exists(state_file)
        force_full = False
        try:
            force_full = Variable.get("NEO4J_FULL_SYNC", "false").lower() == "true"
        except Exception as e:
            logger.debug("Could not read NEO4J_FULL_SYNC Airflow Variable (non-Airflow context): %s", e)
        # 2026-11-28: a state file stamped before report nodes makes this run full (``state_predates_report_nodes``).
        predates_reports = not is_first_run and state_predates_report_nodes(state_file)

        incremental = not (is_first_run or force_full or predates_reports)

        # Operator-set skip flag: the next incremental run skips once. A full sync no
        # longer sets it (incremental runs write only changed attributes), and a manual
        # ``force_sync`` run neither honours nor consumes it.
        # Variable is imported at module scope (with 2.x/3.x compat shim).
        if incremental and not _force_sync_requested(context):
            try:
                skip = Variable.get("SKIP_NEXT_NEO4J_SYNC", "false").lower() == "true"
                if skip:
                    Variable.set("SKIP_NEXT_NEO4J_SYNC", "false")
                    logger.info("SKIP_NEXT_NEO4J_SYNC was set — skipping this incremental sync (not a failure)")
                    return  # Task completes as "success" — skip is intentional (post-baseline cooldown)
            except Exception as e:
                logger.debug("Could not check SKIP_NEXT_NEO4J_SYNC Variable: %s", e)

        _attempt = getattr(context.get("ti") or context.get("task_instance"), "try_number", None)
        _limit_note = f", task limit {_limit.total_seconds() / 3600:g} h" if isinstance(_limit, timedelta) else ""
        if is_first_run:
            logger.info(
                "Sync mode: FULL — first sync run (no state file %s); loading all MISP history (attempt %s)%s",
                state_file,
                _attempt,
                _limit_note,
            )
        elif force_full:
            logger.info(
                "Sync mode: FULL — requested by the Airflow Variable NEO4J_FULL_SYNC=true; the flag is "
                "cleared only after this full sync succeeds, so a retry runs in full again (attempt %s)%s",
                _attempt,
                _limit_note,
            )
        elif not incremental:
            logger.info(
                "Sync mode: FULL — the state file predates report nodes or report links (no %r marker %d): every "
                "report record is written and linked once; the run stamps the marker on success, so a retry runs in "
                "full again (attempt %s)%s",
                SYNC_STATE_REPORT_NODES_KEY,
                SYNC_STATE_REPORT_NODES,
                _attempt,
                _limit_note,
            )
        else:
            logger.info(
                "Sync mode: incremental — state file present and NEO4J_FULL_SYNC not set (attempt %s)%s",
                _attempt,
                _limit_note,
            )

        # Window fix (same bug family as the 2026-06 skip fix of
        # should_run_neo4j_sync): derive the incremental fetch window from the
        # state file's last successful sync (minus EDGEGUARD_SYNC_WINDOW_OVERLAP_HOURS,
        # default 1h, at least 60 s, at most 720 h — see _sync_window_overlap; a
        # day-long overlap made the first sync after a baseline re-write the whole
        # baseline, 2026-10) instead of relying only on the fixed
        # EDGEGUARD_SYNC_INTERVAL_DAYS default. This guarantees coverage of
        # everything since the last successful run — across skipped runs, paused
        # DAGs, or an Airflow outage — where the fixed 3d+1d window would silently
        # drop the excess. Falls back to the fixed window when the state file is
        # unreadable, its date lies after this sync's start (2026-11-28: a window
        # starting in the future lists no event and EDGEGUARD_SYNC_MIN_EVENTS fails
        # every attempt, see _parse_last_sync) or its date leaves the datetime range
        # once the overlap is subtracted (and a missing state file already forces a
        # full sync).
        since = None
        if incremental:
            _overlap = _sync_window_overlap()
            try:
                with open(state_file, "r") as f:
                    _raw = json.load(f).get("last_sync", "")
                _last_sync_dt = _parse_last_sync(_raw, sync_started_at)
                since = _last_sync_dt - _overlap
                logger.info(
                    "Incremental window derived from state file: since %s (last_sync %s − %d s overlap)",
                    since.isoformat(),
                    _raw,
                    int(_overlap.total_seconds()),
                )
            except (OSError, ValueError, OverflowError, json.JSONDecodeError) as e:
                logger.warning(
                    "Could not derive sync window from state file (%s) — "
                    "falling back to the fixed EDGEGUARD_SYNC_INTERVAL_DAYS window",
                    e,
                )

        sync = MISPToNeo4jSync()
        # 2026-12-24: a full sync reads every event and starts the digests anew.
        sync.known_event_tags = known_event_tags(state_file) if incremental else {}
        # Every mode: a run that fails must leave no digest there that the graph does not match (``sync_state``).
        sync.sync_state_file = state_file
        success = sync.run(incremental=incremental, since=since)

        if success:
            duration = time.time() - start_time
            # 2026-10: duration once, last-success stamp, and node counts read from the graph.
            _record_successful_sync_metrics(duration)
            if METRICS_SERVER_AVAILABLE:
                record_task_duration("run_neo4j_sync", "edgeguard_pipeline", time.time() - task_start)

            try:
                with open(state_file, "w") as f:
                    # START time, not completion time — see sync_started_at above
                    # (deterministic every-other-run skip fix). Also keeps the
                    # derived incremental window anchored at the moment the data
                    # fetch began, so nothing modified mid-run is ever skipped.
                    # 2026-11-28: with the report node marker (``sync_state_payload``).
                    json.dump(sync_state_payload(sync_started_at, sync), f)
                logger.info("Neo4j sync state persisted to %s", state_file)
            except OSError as e:
                logger.error(
                    "Failed to write sync state file %s: %s — sync succeeded but 'last sync' will show stale",
                    state_file,
                    e,
                )
            if force_full:
                _clear_full_sync_request()
            logger.info("Neo4j sync completed successfully")
            record_dag_run("edgeguard_pipeline", "success")
            # 2026-11-28: the report records of the run, for check_neo4j_quality.
            return _sync_xcom(sync)
        else:
            detail = (
                getattr(sync, "_last_sync_failure_reason", None)
                or "see task log (MISP/Neo4j preflight, APOC, or merge errors)"
            )
            logger.error("Neo4j sync failed — %s", detail)
            record_dag_run("edgeguard_pipeline", "failure")
            if METRICS_SERVER_AVAILABLE:
                record_pipeline_error("neo4j_sync", "SyncFailed", "neo4j")
            raise AirflowException(f"Neo4j sync failed: {detail}")

    except AirflowException:
        raise
    except Exception as e:
        logger.error(f"Neo4j sync error: {e}")
        record_error("neo4j_sync", type(e).__name__)
        if METRICS_SERVER_AVAILABLE:
            record_pipeline_error("neo4j_sync", type(e).__name__, "neo4j")
        raise


# ================================================================================
#  MAIN DAG DEFINITION - High Frequency (Every 30 min, OTX ONLY)
#
#  Only the OTX collector (high_freq_group) runs here.  All other collectors
#  run in dedicated DAGs at their correct rates:
#    edgeguard_medium_freq  → CISA, VirusTotal  (every 4 h)
#    edgeguard_low_freq     → NVD               (every 8 h)
#    edgeguard_daily        → MITRE, AbuseIPDB, ThreatFox, URLhaus,
#                             Feodo, SSLBlacklist  (daily @ 02:00)
#    edgeguard_neo4j_sync   → MISP → Neo4j      (daily @ 03:00, NEO4J_SYNC_SCHEDULE)
#
#  Having medium/low/daily task groups inside this DAG caused every API to
#  be called every 30 minutes, immediately exhausting rate limits.
# ================================================================================

dag = DAG(
    "edgeguard_pipeline",
    default_args=default_args,
    description="EdgeGuard High-Frequency Pipeline — OTX only (every 30 min)",
    schedule="*/30 * * * *",
    start_date=_DAG_START_DATE,
    catchup=False,
    max_active_runs=1,  # Prevent pile-up if a run is slow
    dagrun_timeout=timedelta(hours=5, minutes=30),  # Worst-case: 4h25m (OTX retries) + buffer
    tags=["threat-intel", "edgeguard", "misp", "high-frequency"],
)

# Task: Check Docker containers
check_containers = BashOperator(
    task_id="check_containers",
    bash_command="""
        echo "Checking Docker containers..."
        docker ps --filter "name=edgeguard" --filter "name=misp" --format "{% raw %}{{.Names}}: {{.Status}}{% endraw %}" 2>/dev/null || echo "Docker check skipped"
        echo "Done checking containers"
    """,
    execution_timeout=timedelta(minutes=5),
    dag=dag,
)

# Task: MISP preflight (PythonOperator — fails in one attempt; no 5–10 min sensor spin)
misp_health_check = PythonOperator(
    task_id="misp_health_check",
    python_callable=assert_misp_preflight,
    execution_timeout=timedelta(minutes=5),
    dag=dag,
)

# ================================================================================
#  TASK GROUP: High Frequency Collectors (Every 30 min — OTX ONLY)
#
#  Medium/low/daily collectors were previously duplicated here, causing them
#  to run every 30 min and blow through API rate limits.  They now live
#  exclusively in their dedicated DAGs (see below).
# ================================================================================

with TaskGroup("high_frequency_collectors", dag=dag) as high_freq_group:
    collect_otx = PythonOperator(
        task_id="collect_otx",
        pool=COLLECTOR_POOL,
        python_callable=run_otx_collection,
        execution_timeout=timedelta(hours=1),
        dag=dag,
    )

# Task: Log final summary (OTX only)
log_summary = BashOperator(
    task_id="log_summary",
    bash_command="""
        echo "=============================================="
        echo "EdgeGuard High-Freq Run Complete - $(date)"
        echo "  - OTX collection done"
        echo "  (CISA/VT/NVD/daily collectors run in"
        echo "   their own dedicated DAGs)"
        echo "=============================================="
    """,
    execution_timeout=timedelta(minutes=5),
    dag=dag,
)

# ================================================================================
#  TASK DEPENDENCIES (main DAG — OTX pipeline only)
# ================================================================================

check_containers >> misp_health_check >> high_freq_group >> log_summary


# ================================================================================
#  ADDITIONAL DAGS FOR SPECIFIC SCHEDULES
# ================================================================================

# ================================================================================
#  DAG: Medium Frequency (Every 4 hours) - CISA & VirusTotal
# ================================================================================

medium_freq_dag = DAG(
    "edgeguard_medium_freq",
    default_args=default_args,
    description="EdgeGuard Medium Frequency Collectors (CISA, VirusTotal)",
    schedule="0 */4 * * *",  # Every 4 hours
    start_date=_DAG_START_DATE,
    catchup=False,
    max_active_runs=1,
    dagrun_timeout=timedelta(hours=5),  # Worst-case: 4h (CISA/VT retries) + buffer
    tags=["threat-intel", "edgeguard", "misp", "medium-frequency"],
)

misp_health_medium = PythonOperator(
    task_id="misp_health_check",
    python_callable=assert_misp_preflight,
    execution_timeout=timedelta(minutes=5),
    dag=medium_freq_dag,
)

collect_cisa_medium = PythonOperator(
    task_id="collect_cisa",
    pool=COLLECTOR_POOL,
    python_callable=run_cisa_collection,
    execution_timeout=timedelta(hours=1),
    dag=medium_freq_dag,
)

collect_vt_medium = PythonOperator(
    task_id="collect_virustotal",
    pool=COLLECTOR_POOL,
    python_callable=run_vt_collection,
    execution_timeout=timedelta(hours=1),
    dag=medium_freq_dag,
)

log_medium_summary = BashOperator(
    task_id="log_summary",
    bash_command='echo "Medium Frequency Collectors Complete - $(date)"',
    execution_timeout=timedelta(minutes=5),
    trigger_rule=TriggerRule.ALL_DONE,
    dag=medium_freq_dag,
)

misp_health_medium >> [collect_cisa_medium, collect_vt_medium] >> log_medium_summary


# ================================================================================
#  DAG: Low Frequency (Every 8 hours) - NVD
# ================================================================================

low_freq_dag = DAG(
    "edgeguard_low_freq",
    default_args=default_args,
    description="EdgeGuard Low Frequency Collectors (NVD)",
    schedule="0 */8 * * *",  # Every 8 hours
    start_date=_DAG_START_DATE,
    catchup=False,
    max_active_runs=1,
    dagrun_timeout=timedelta(hours=8, minutes=30),  # Worst-case: 7h (NVD retries) + buffer
    tags=["threat-intel", "edgeguard", "misp", "low-frequency"],
)

misp_health_low = PythonOperator(
    task_id="misp_health_check",
    python_callable=assert_misp_preflight,
    execution_timeout=timedelta(minutes=5),
    dag=low_freq_dag,
)

collect_nvd_low = PythonOperator(
    task_id="collect_nvd",
    pool=COLLECTOR_POOL,
    python_callable=run_nvd_collection,
    execution_timeout=timedelta(hours=2),
    dag=low_freq_dag,
)

log_low_summary = BashOperator(
    task_id="log_summary",
    bash_command='echo "Low Frequency Collectors Complete - $(date)"',
    execution_timeout=timedelta(minutes=5),
    dag=low_freq_dag,
)

misp_health_low >> collect_nvd_low >> log_low_summary


# ================================================================================
#  DAG: Daily Collectors (Once per day)
# ================================================================================

daily_dag = DAG(
    "edgeguard_daily",
    default_args=default_args,
    description="EdgeGuard Daily Collectors (MITRE, AbuseIPDB, ThreatFox, etc.)",
    schedule=DAILY_COLLECTION_SCHEDULE,  # Daily at 02:00 UTC; the MISP → Neo4j sync follows at 03:00 UTC
    start_date=_DAG_START_DATE,
    catchup=False,
    max_active_runs=1,
    # Sized as 7h (8 collectors in parallel, each with its retries) + buffer. Since 2026-10 the
    # collectors share the collector pool (EDGEGUARD_COLLECTOR_POOL_SLOTS, default 4), so they no
    # longer all start together: if every attempt reached its 2h execution_timeout they would need two
    # rounds (~12h 45m) and the scheduler would mark the collectors still running or waiting for a
    # slot at this timeout skipped, without a task failure callback (EdgeGuardCollectionStale reports
    # the source). Real daily runs take minutes, so the timeout is kept.
    dagrun_timeout=timedelta(hours=8, minutes=30),
    tags=["threat-intel", "edgeguard", "misp", "daily"],
)

misp_health_daily = PythonOperator(
    task_id="misp_health_check",
    python_callable=assert_misp_preflight,
    execution_timeout=timedelta(minutes=5),
    dag=daily_dag,
)

collect_mitre_daily = PythonOperator(
    task_id="collect_mitre",
    pool=COLLECTOR_POOL,
    python_callable=run_mitre_collection,
    execution_timeout=timedelta(hours=2),
    dag=daily_dag,
)

# CISA ICS advisories: flag-guarded by EDGEGUARD_ENABLE_CISA_ICS, on by default
# (false → task logs "disabled by flag" and succeeds with 0 items).
collect_cisa_ics_daily = PythonOperator(
    task_id="collect_cisa_ics",
    pool=COLLECTOR_POOL,
    python_callable=run_cisa_ics_collection,
    execution_timeout=timedelta(hours=2),
    dag=daily_dag,
)

collect_abuseipdb_daily = PythonOperator(
    task_id="collect_abuseipdb",
    pool=COLLECTOR_POOL,
    python_callable=run_abuseipdb_collection,
    execution_timeout=timedelta(hours=2),
    dag=daily_dag,
)

collect_threatfox_daily = PythonOperator(
    task_id="collect_threatfox",
    pool=COLLECTOR_POOL,
    python_callable=run_threatfox_collection,
    execution_timeout=timedelta(hours=2),
    dag=daily_dag,
)

collect_urlhaus_daily = PythonOperator(
    task_id="collect_urlhaus",
    pool=COLLECTOR_POOL,
    python_callable=run_urlhaus_collection,
    execution_timeout=timedelta(hours=2),
    dag=daily_dag,
)

collect_feodo_daily = PythonOperator(
    task_id="collect_feodo",
    pool=COLLECTOR_POOL,
    python_callable=run_feodo_collection,
    execution_timeout=timedelta(hours=2),
    dag=daily_dag,
)

collect_sslblacklist_daily = PythonOperator(
    task_id="collect_sslblacklist",
    pool=COLLECTOR_POOL,
    python_callable=run_sslblacklist_collection,
    execution_timeout=timedelta(hours=2),
    dag=daily_dag,
)

# MalwareBazaar (abuse.ch, 2026-10): flag-guarded by EDGEGUARD_ENABLE_MALWAREBAZAAR
# (default OFF → task logs "disabled by flag" and succeeds with 0 items).
collect_malwarebazaar_daily = PythonOperator(
    task_id="collect_malwarebazaar",
    pool=COLLECTOR_POOL,
    python_callable=run_malwarebazaar_collection,
    execution_timeout=timedelta(hours=2),
    dag=daily_dag,
)

log_daily_summary = BashOperator(
    task_id="log_summary",
    bash_command="""
        echo "Daily Collectors Complete - $(date)"
        echo "  - MITRE ATT&CK"
        echo "  - CISA ICS Advisories (on by default; EDGEGUARD_ENABLE_CISA_ICS=false turns it off)"
        echo "  - AbuseIPDB"
        echo "  - ThreatFox"
        echo "  - URLhaus"
        echo "  - Feodo Tracker"
        echo "  - SSL Blacklist"
        echo "  - MalwareBazaar (flag-guarded: EDGEGUARD_ENABLE_MALWAREBAZAAR)"
    """,
    execution_timeout=timedelta(minutes=5),
    trigger_rule=TriggerRule.ALL_DONE,
    dag=daily_dag,
)

(
    misp_health_daily
    >> [
        collect_mitre_daily,
        collect_cisa_ics_daily,
        collect_abuseipdb_daily,
        collect_threatfox_daily,
        collect_urlhaus_daily,
        collect_feodo_daily,
        collect_sslblacklist_daily,
        collect_malwarebazaar_daily,
    ]
    >> log_daily_summary
)


# ================================================================================
#  DAG: Neo4j Sync (Daily at 03:00 UTC)
# ================================================================================

neo4j_sync_dag = DAG(
    "edgeguard_neo4j_sync",
    default_args=default_args,
    description="EdgeGuard MISP to Neo4j Synchronization",
    # 2026-11-28: daily at 03:00 UTC, one hour after the daily collection (was every 72 h, a timedelta schedule);
    # semantics and reasons at NEO4J_SYNC_SCHEDULE.
    schedule=NEO4J_SYNC_SCHEDULE,
    start_date=_DAG_START_DATE,
    catchup=False,
    max_active_runs=1,
    # 2026-10 (was 22 h): worst case as for the other DAGs, every task of the chain failing on all
    # three attempts (execution_timeout × 3 + 2 retry delays of 5 min): check_sync_needed and
    # neo4j_health_check 16 min each, run_neo4j_sync 24 h 10 min (default 8 h limit), build_relationships
    # and run_enrichment_jobs 15 h 10 min each, check_neo4j_quality 55 min; 55 h 57 min plus 20% ≈ 67 h.
    # run_neo4j_sync's limit is EDGEGUARD_NEO4J_SYNC_TIMEOUT_HOURS, whole hours, at most 22 (a larger
    # value uses 22); this arithmetic is derived from the default 8 h (EdgeGuardNeo4jSyncStale follows
    # the limit through edgeguard_neo4j_sync_task_limit_seconds). Above
    # 12 h a run in which every task of the chain fails on all attempts exceeds 68 h, so a late
    # build_relationships or run_enrichment_jobs is then cut (marked skipped, without a failure
    # callback), while the 22 h cap keeps all three sync attempts inside it (see _NEO4J_SYNC_TIMEOUT_MAX_HOURS).
    # A requested full sync keeps its flag until it succeeds, so it may need all three attempts. 2026-11-28: 68 h is
    # longer than the 24 h between two runs (run_neo4j_sync alone may need 24 h 10 min at the default limit), so it is
    # not cut to fit the interval: with max_active_runs=1 the run due meanwhile starts as soon as this one ends, missed
    # 03:00 UTC slots collapse into that one run (catchup=False), and EdgeGuardNeo4jSyncStale counts that wait.
    dagrun_timeout=timedelta(hours=68),
    tags=["threat-intel", "edgeguard", "neo4j", "sync"],
)

check_neo4j_sync_needed = ShortCircuitOperator(
    task_id="check_sync_needed",
    python_callable=should_run_neo4j_sync,
    execution_timeout=timedelta(minutes=2),
    dag=neo4j_sync_dag,
)


def assert_neo4j_preflight(**kwargs):
    """Verify Neo4j is reachable and healthy before sync."""
    from neo4j_client import Neo4jClient

    client = Neo4jClient()
    try:
        try:
            connected = client.connect()
        except Exception as e:
            raise AirflowException(
                f"Neo4j preflight FAILED — connect raised after retries: {e}. "
                "Check: docker compose ps neo4j / docker compose logs neo4j"
            ) from e
        if not connected:
            raise AirflowException(
                "Neo4j preflight FAILED — cannot connect. Check: docker compose ps neo4j / docker compose logs neo4j"
            )
        try:
            result = client.run("RETURN 1 AS ok")
        except Exception as e:
            raise AirflowException(f"Neo4j connected but health query raised: {e}") from e
        if not result:
            raise AirflowException("Neo4j connected but query returned empty")
        logger.info("Neo4j preflight: connected and healthy")
    finally:
        client.close()


neo4j_preflight_task = PythonOperator(
    task_id="neo4j_health_check",
    python_callable=assert_neo4j_preflight,
    execution_timeout=timedelta(minutes=2),
    dag=neo4j_sync_dag,
)


# The limit of one run_neo4j_sync attempt. 22 h at most: three attempts, two 5 min retry delays and the
# worst case of check_sync_needed and neo4j_health_check (32 min) must end inside the 68 h dagrun_timeout
# (3 × 22 h + 10 min + 32 min = 66 h 42 min; 23 h would need 69 h 42 min). 2026-11-28: a run whose successful attempt
# started at or after the next 02:00 UTC makes the next run skip (``sync_needed_since``): from 11 h 9 min on also a run
# that started on time, and at the default 8 h a run that started 6 h 18 min or more late (NEO4J_SYNC_SCHEDULE); the
# data then waits at most one more day.
_NEO4J_SYNC_TIMEOUT_DEFAULT_HOURS = 8
_NEO4J_SYNC_TIMEOUT_MAX_HOURS = 22


def _timeout_hours(name: str, default: int, maximum: int, why: str) -> int:
    """The task limit the environment variable *name* sets, in whole hours.

    - Unset or empty (or only whitespace): *default*, without a warning.
    - Not a whole number or below 1: a warning and *default*.
    - Above *maximum*: a warning (*why* names the reason) and *maximum*. The cap is applied before
      ``timedelta``, so a huge value cannot raise ``OverflowError`` while the DAG file is parsed.
    """
    raw = (os.getenv(name) or "").strip()
    if not raw:
        return default
    try:
        hours = int(raw)
    except ValueError:
        hours = 0
    if hours < 1:
        logger.warning("Invalid %s=%r (expected whole hours from 1 to %d) — using %d", name, raw, maximum, default)
        return default
    if hours > maximum:
        logger.warning("%s=%r is above %d — using %d (%s)", name, raw, maximum, maximum, why)
        return maximum
    return hours


def _neo4j_sync_timeout_hours() -> int:
    """``EDGEGUARD_NEO4J_SYNC_TIMEOUT_HOURS`` in whole hours (default 8, at most 22; ``_timeout_hours``)."""
    return _timeout_hours(
        "EDGEGUARD_NEO4J_SYNC_TIMEOUT_HOURS",
        _NEO4J_SYNC_TIMEOUT_DEFAULT_HOURS,
        _NEO4J_SYNC_TIMEOUT_MAX_HOURS,
        "three attempts must end inside the 68 h dagrun_timeout",
    )


run_neo4j_sync_task = PythonOperator(
    task_id="run_neo4j_sync",
    python_callable=run_neo4j_sync,
    # 2026-10: 8 h (was 4 h). This task runs a full sync too (first run, or NEO4J_FULL_SYNC=true), which
    # has to fit the limit of the baseline DAG's ``full_neo4j_sync`` (6 h by default, see the baseline dagrun_timeout
    # comment). At 4 h such a sync timed out and its retries ran incrementally; now the request is kept
    # until a full sync succeeds, so a limit at the full sync's duration could fail every attempt of every
    # scheduled run. 8 h is the 6 h plus a third. 2026-11: the sync writes CVEs in batches; with one
    # ``merge_cve`` call per CVE the full sync of a 730-day MISP was estimated at about 5.7 h from the
    # 7-day baseline of 2026-11-01, and its duration with the batches is to be measured on the next
    # 730-day run. An incremental run against a remote Neo4j with many changed events took hours with
    # per-CVE writes (a prod sync at about 0.9 NVD CVE/s, one event with 21,887 changed CVEs, took
    # 8 h 37 min), so the limit is EDGEGUARD_NEO4J_SYNC_TIMEOUT_HOURS, whole hours, at most 22 (a larger
    # value uses 22, an invalid one 8, both with a warning). The 68 h arithmetic is derived from the default 8 h (the stale-sync alert
    # follows the limit); above 12 h a run in which every task of the chain fails on all attempts exceeds 68 h, so a
    # late build_relationships or run_enrichment_jobs is then cut (marked skipped, without a failure
    # callback), while the 22 h cap keeps all three sync attempts inside it.
    execution_timeout=timedelta(hours=_neo4j_sync_timeout_hours()),
    # 2026-10: after the last attempt, alert when NEO4J_FULL_SYNC is still set (incremental syncs suspended).
    on_failure_callback=_on_neo4j_sync_failure,
    dag=neo4j_sync_dag,
)


# 2026-10: reads through ``Neo4jClient`` (``NEO4J_URI``), like the sync tasks, so it reports on the
# database the sync wrote. It was a curl to ``NEO4J_HTTP`` that printed nothing and exited 0 when that
# address was not the synced instance (a ``NEO4J_URI`` pointed at a remote Neo4j). Credentials no
# longer go through curl at all (the PR-F9 argv / curl-config escaping is gone with it). The counts
# come from ``count_nodes_by_label``, which raises on any failure: ``Neo4jClient.run`` returns [] on a
# terminal error (a Cypher syntax error, a non-retryable DatabaseError), which would pass with no count.
# The labels ``check_neo4j_quality`` counts: the core threat-intelligence labels and (2026-11-28) the report nodes.
_QUALITY_CHECK_LABELS = (
    "Indicator",
    "Vulnerability",
    "CVE",
    "Malware",
    "ThreatActor",
    "Technique",
    "Tactic",
    "Campaign",
    "ThreatReport",
    "VulnerabilityAdvisory",
)


def check_neo4j_quality(**kwargs):
    """Log the node count per core label. Fails when Neo4j is unreachable (the sync just used it) or
    when the count query fails."""
    from neo4j_client import Neo4jClient

    client = Neo4jClient()
    try:
        try:
            connected = client.connect()
        except Exception as e:
            raise AirflowException(f"Neo4j quality check FAILED — connect raised after retries: {e}") from e
        if not connected:
            raise AirflowException("Neo4j quality check FAILED — cannot connect")
        try:
            counts = client.count_nodes_by_label(_QUALITY_CHECK_LABELS)
        except Exception as e:
            raise AirflowException(f"Neo4j quality check FAILED — node count query raised: {e}") from e
        logger.info("Neo4j sync complete - %s", datetime.now(timezone.utc).isoformat())
        for label, count in counts.items():
            logger.info("%s: %s", label, count)
        _log_sync_report_records(kwargs.get("ti") or kwargs.get("task_instance"))
    finally:
        client.close()


def _log_sync_report_records(ti) -> None:
    """Log the report records of the run's sync from the ``run_neo4j_sync`` XCom (``_sync_xcom``, 2026-11-28); nothing
    when the sync skipped or the XCom cannot be read."""
    if ti is None:
        return
    try:
        xcom = ti.xcom_pull(task_ids="run_neo4j_sync")
    except Exception as e:  # never fail the quality check on its log line
        logger.debug("run_neo4j_sync XCom not readable: %s", e)
        return
    records = xcom.get("report_records") if isinstance(xcom, dict) else None
    if not isinstance(records, dict):
        return
    for source, outcomes in sorted(records.items()):
        if isinstance(outcomes, dict):
            logger.info(
                "Report records %s: %s",
                source,
                ", ".join(f"{outcome} {count}" for outcome, count in outcomes.items()),
            )


check_neo4j_quality_task = PythonOperator(
    task_id="check_neo4j_quality",
    python_callable=check_neo4j_quality,
    execution_timeout=timedelta(minutes=15),
    dag=neo4j_sync_dag,
)

# ================================================================================
#  POST-SYNC ENRICHMENT TASKS — added to the Neo4j sync DAG
#  Runs after every MISP→Neo4j sync to enrich and maintain graph quality.
#
#  Order matters:
#    1. build_relationships  — link IOCs to malware/CVEs (needs fresh data)
#    2. run_enrichment_jobs  — merges, the indicator aging (one rule at the database's current
#                              time, or a node's later aging_evaluated_at; 2026-10-16), campaigns
#                              (active indicators), EPSS
#                              (enrichment_jobs.run_all_enrichment_jobs)
# ================================================================================


# The limit of both ``build_relationships`` tasks. The script inside has to be stopped before it: Airflow's clock starts
# first, and a task Airflow kills leaves the script writing to Neo4j, beside the next attempt (2026-12-25; the two
# limits were equal).
BUILD_RELATIONSHIPS_LIMIT = timedelta(hours=5)
BUILD_RELATIONSHIPS_SCRIPT_LIMIT = BUILD_RELATIONSHIPS_LIMIT - timedelta(minutes=5)


def run_build_relationships(**context):
    """Run build_relationships.py after sync to create/refresh graph links.

    PR-K3 §1-4: use the streaming helper so the child's 5-hour output
    is logged line-by-line as it arrives instead of buffered in
    parent memory until exit. On a 344K-node graph with 12 APOC
    link queries each emitting progress logs, the old
    ``capture_output=True`` path accumulated tens of MB of buffered
    text — a real OOM risk on 8 GB Airflow workers, especially when
    ``NEO4J_TX_MEMORY_MAX`` is also bumped to 8 g. The streaming
    helper caps memory at ``DEFAULT_TAIL_LINES`` (200 lines
    retained for error-context) and enforces ``BUILD_RELATIONSHIPS_SCRIPT_LIMIT``
    with a SIGTERM-then-SIGKILL escalation so APOC transactions get a
    chance to roll back cleanly.
    """
    _skip_while_baseline_holds_lock("build_relationships", context)
    from subprocess_streaming import (
        SubprocessStreamTimeout,
        run_with_streaming_output,
    )

    try:
        returncode, tail = run_with_streaming_output(
            ["python3", os.path.join(BASE_DIR, "src", "build_relationships.py")],
            timeout=BUILD_RELATIONSHIPS_SCRIPT_LIMIT.total_seconds(),
            child_logger=logger,
            line_prefix="[build_relationships] ",
        )
    except SubprocessStreamTimeout as exc:
        # The helper already logged the SIGTERM/SIGKILL escalation;
        # fail the task loudly so Airflow surfaces the timeout.
        raise AirflowException(f"build_relationships.py exceeded deadline: {exc}") from exc

    if returncode != 0:
        # PR-K3: tail is a pre-bounded list of the last 200 lines,
        # already streamed to the Airflow task log above. Re-emit a
        # concise summary so the exception message includes enough
        # context for operators eyeballing the task view. Full stderr
        # is in the task log as INFO lines from the streaming reader.
        logger.error(
            "build_relationships failed with exit code %d. Tail (last %d lines streamed above):\n%s",
            returncode,
            len(tail),
            "\n".join(tail),
        )
        raise AirflowException(f"build_relationships.py exited with code {returncode}")
    # Success: output already streamed to the task log line-by-line
    # by the helper; no final stdout dump needed.
    logger.info("[build_relationships] complete (exit 0)")
    # XCom marker read by assert_baseline_postconditions on Airflow 3 (2026-10-12).
    return {"built": True, "returncode": returncode}


def _connect_or_fail(client) -> None:
    """Connect *client*, or fail the task (2026-12-25).

    ``Neo4jClient.connect`` raises when the server cannot be reached and returns ``False`` for every other
    failure (a rejected password, a missing database). The tasks ignored the ``False``: the jobs then found no
    driver, did nothing and the task could end green."""
    if not client.connect():
        raise AirflowException("cannot connect to Neo4j (see the error above): nothing was read or written")


def run_enrichment_jobs(**context):
    """Run the post-sync enrichment jobs (merges, indicator aging, campaigns, EPSS).

    2026-12-21: when a link compile after a merge failed (``LinkCompileFailed``), the task fails without its retries
    (``AirflowFailException``): the merge is committed, so a retry would find nothing to merge, compile nothing and
    succeed, and the failure alert would never fire.
    """
    _skip_while_baseline_holds_lock("run_enrichment_jobs", context)
    from enrichment_jobs import LinkCompileFailed, run_all_enrichment_jobs
    from neo4j_client import Neo4jClient

    client = Neo4jClient()
    try:
        _connect_or_fail(client)
        summary = run_all_enrichment_jobs(client)
        logger.info(f"Enrichment summary: {summary}")
    except LinkCompileFailed as e:
        raise AirflowFailException(f"Enrichment failed: {e}") from e
    except Exception as e:
        logger.error(f"Enrichment failed: {e}")
        raise AirflowException(f"Enrichment failed: {e}")
    finally:
        client.close()
    # 2026-10: refresh the node counts recorded after the sync with the Campaign nodes the
    # enrichment creates.
    record_neo4j_node_counts()


build_relationships_task = PythonOperator(
    task_id="build_relationships",
    python_callable=run_build_relationships,
    execution_timeout=BUILD_RELATIONSHIPS_LIMIT,
    dag=neo4j_sync_dag,
)

enrichment_task = PythonOperator(
    task_id="run_enrichment_jobs",
    python_callable=run_enrichment_jobs,
    execution_timeout=timedelta(hours=5),
    dag=neo4j_sync_dag,
)

# Updated dependency chain: check interval → Neo4j preflight → sync → build rels → enrich → quality
(
    check_neo4j_sync_needed
    >> neo4j_preflight_task
    >> run_neo4j_sync_task
    >> build_relationships_task
    >> enrichment_task
    >> check_neo4j_quality_task
)


# ================================================================================
#  DAG: Baseline (Manual trigger only — run ONCE before going to production)
#
#  This DAG performs a deep historical collection from all sources using
#  extended lookback windows, followed by a full Neo4j sync and enrichment.
#
#  HOW TO USE:
#    1. Run this DAG once via the Airflow UI (trigger manually)
#    2. It will collect all available history from each source
#    3. After completion, the incremental cron DAGs take over
#
#  DO NOT schedule this DAG — it is intentionally schedule=None (Airflow 3.x API;
#  the 2.x kwarg schedule_interval= was removed in 3.x).
# ================================================================================

baseline_dag = DAG(
    "edgeguard_baseline",
    default_args={**default_args, "retries": 1},  # fewer retries — slow is expected
    description="EdgeGuard Baseline — full historical collection (manual trigger only)",
    schedule=None,  # MANUAL TRIGGER ONLY
    start_date=_DAG_START_DATE,
    catchup=False,
    max_active_runs=1,  # Only one baseline at a time
    # Worst-case wall time: tier1 sequential (cisa 14s + mitre 28s + otx ~3h
    # + nvd ~5h ≈ 8h) + tier2 (~2h) + full_sync (~6h, its default limit) +
    # build_rels (~5h) + enrich (~5h) = ~26h realistic. 2026-12-21: at the
    # largest full_sync limit (EDGEGUARD_BASELINE_SYNC_TIMEOUT_HOURS=12) ~32h, no headroom.
    # 2026-10: the tier2 collectors take slots of the shared collector pool
    # (EDGEGUARD_COLLECTOR_POOL_SLOTS, default 4) instead of all running at
    # once. On 13 Oct 2026 they ran in 49 min all together, so the pool adds
    # less than one feed's run time; in the worst case (every attempt reaching
    # its timeout) tier2 grows from 4h 05m to 8h 10m, which uses up to 4h of
    # the ~6h headroom below.
    #
    # PR-N29 (Holistic H1, pre-baseline audit 2026-04-23): each of the
    # critical-chain tasks (full_neo4j_sync, build_relationships,
    # run_enrichment_jobs) now has retries=0 — see their task definitions
    # for the rationale. Pre-N29 a single retry on ANY of those tasks
    # would have blown through the 32h dagrun_timeout mid-enrichment,
    # leaving the graph in a partially-mutated state. With retries=0,
    # 26h realistic + ~6h headroom = 32h is safe. Collectors still have
    # retries=1 (inherited from default_args) — they're short and
    # transient-flake-prone, so a single retry is cheap and well-justified.
    dagrun_timeout=timedelta(hours=32),
    is_paused_upon_creation=False,  # Must be unpaused so manual triggers execute immediately
    tags=["threat-intel", "edgeguard", "baseline", "manual"],
)


# ─────────────────────────────────────────────────────────────────────────────
# PR-F5 (Issue #58 follow-up + Bravo's overnight-baseline investigation):
# baseline DAG conf typo / unknown-key validation.
#
# **Why this exists.** On 2026-04-19 an operator triggered a fresh baseline
# via the Airflow UI with ``{"days": 730}`` instead of ``{"baseline_days":
# 730}`` AND missing ``fresh_baseline: true`` entirely. Both consumers
# (``get_baseline_config`` and ``_baseline_clean``) silently fell through
# to defaults — additive mode (no wipe), default 730-day window. The
# operator believed they had triggered a destructive run with custom
# depth; in reality they had triggered an additive run with the default
# depth and no destructive guard. The misconfiguration was only caught
# in postmortem hours later when Bravo's investigation surfaced it.
#
# Silent fallthrough is the worst possible UX for a destructive command:
# the operator gets NO signal that they typo'd. PR-F5 closes that gap by
# emitting a WARNING for every key in ``dag_run.conf`` that isn't on the
# known-good list. Common typos get a "did you mean?" suggestion.
#
# **Why WARNING and not ERROR.** Refusing to run on an unknown key would
# break operators who add forward-compat keys (e.g. a future
# ``EXPERIMENTAL_NEW_FEATURE_FLAG`` key being set ahead of code that
# consumes it). WARNING surfaces the issue without blocking the run.
# Operators reading the log will see the warning; CI/scripted operators
# can grep for the marker ``[BASELINE_CONF]`` to fail loudly on typos.
# ─────────────────────────────────────────────────────────────────────────────

_KNOWN_BASELINE_CONF_KEYS = frozenset(
    {
        "fresh_baseline",  # destructive flag (consumed by _baseline_clean)
        "baseline_days",  # historical depth (consumed by get_baseline_config)
        "baseline_collection_limit",  # legacy per-source cap (back-compat)
        "collection_limit",  # current per-source cap (SSoT)
        # Backup-timestamp gate on the DAG wipe path (2026-06; closes the
        # bypass where UI/API triggers skipped the CLI-side PR-F2 gate):
        "backup_check_passed_cli",  # set by `edgeguard fresh-baseline` AFTER its own gate ran
        # The wipe scope that gate applied (2026-12-03); wipe_scope=all trusts the attestation only for "all".
        "backup_check_wipe_scope",
        "skip_backup_check",  # explicit, audited operator bypass (mirrors the CLI flag)
        # Neo4j wipe scope of the destructive step (2026-10, shared-database contract):
        # "edgeguard" (default) deletes only EdgeGuard-managed nodes; "all" deletes every node.
        "wipe_scope",
        # PR-K1 Bugbot round-2 (Medium): the ``clear_checkpoints`` key
        # used to be consumed by ``_baseline_start_summary`` to choose
        # between baseline-only and full wipe. PR-K1 §1-8 removed that
        # consumption (additive baselines must preserve checkpoints
        # for resume), so the key is now a no-op everywhere — including
        # the fresh-baseline path, since ``baseline_clean.py::_wipe_checkpoints``
        # always wipes unconditionally with ``include_incremental=True``.
        # Removing the key from the allowlist surfaces stale operator
        # docs as a typo-warning instead of silently accepting it.
    }
)

# Common typo patterns — Bravo's investigation 2026-04-20 found the
# {"days": 730} vs {"baseline_days": 730} slip; this map turns that
# silent fallthrough into a "did you mean?" warning. Add new entries
# here as future typo patterns surface in operator postmortems.
_BASELINE_CONF_TYPO_MAP = {
    "days": "baseline_days",
    "history_days": "baseline_days",
    "fresh": "fresh_baseline",
    "destructive": "fresh_baseline",
    "wipe": "fresh_baseline",
    "limit": "collection_limit",
    "max_items": "collection_limit",
    "items_per_source": "collection_limit",
}


# Critical-chain task IDs for the postcheck sentinel (PR-N27).
#
# Audit history that led here:
# * PR-N21/N24/N27 originally used a hardcoded list inside the callable.
# * PR-N26 multi-agent audit (Cross-Checker LOW-2 + Maintainer M2 + Bug
#   Hunter implied — 3-agent corroboration) flagged the hardcoded list as
#   a "bit-rot risk" and recommended switching to
#   ``ti.task.get_flat_relatives(upstream=True)`` for dynamic enumeration.
# * Bugbot round 2 (2026-04-23, HIGH) caught the overcorrection:
#   ``get_flat_relatives(upstream=True)`` traverses ALL transitive
#   ancestors, including Tier 1/Tier 2 collector tasks. Those use
#   ``trigger_rule=ALL_DONE`` on purpose (non-blocking collectors —
#   individual API flakes must NOT cascade). Under the dynamic-enumeration
#   fix, a single collector failure → sentinel raises AirflowSkipException
#   → baseline_complete skipped → DAG marked FAILED even though the
#   critical chain succeeded. Alert fatigue + potentially aborted baselines.
# * Second PR-N26 multi-agent audit (2026-04-23, 7 agents, 6-of-7
#   corroboration including Bug Hunter BLOCK-MERGE, Cross-Checker HIGH-1,
#   Prod Readiness HIGH-1, Test Coverage BLOCK-MERGE): revert to a
#   hardcoded list at the module level. The bit-rot risk is real but
#   theoretical (adding a 4th critical task is discoverable via grep for
#   ``_BASELINE_CRITICAL_CHAIN``); the dynamic-enumeration regression is
#   concrete and would fire on EVERY 730d baseline where at least one of
#   10 collectors hits a transient error.
#
# Shape decision (from Maintainer L2): module-level frozenset (not
# function-local) so:
#   (a) tests can introspect via import
#   (b) it lives next to the DAG topology it describes
#   (c) the comment carries the WHY permanently
#   (d) it's greppable — a future PR adding a 4th critical task
#       will hit this constant via ``grep -r _BASELINE_CRITICAL_CHAIN``.
_BASELINE_CRITICAL_CHAIN: frozenset[str] = frozenset(
    {
        "full_neo4j_sync",
        "build_relationships",
        "run_enrichment_jobs",
    }
)

# The collector tasks of the baseline DAG (2026-11-02): collector name, as EDGEGUARD_COLLECT_SOURCES and
# EDGEGUARD_BASELINE_REQUIRED_SOURCES name it, -> task id. The postcheck reads their states and the status
# dicts they return (``collector_utils.make_status``) for INV-4 to INV-6; a test pins the map against the
# DAG's tasks.
_BASELINE_COLLECTOR_TASKS: dict[str, str] = {
    "cisa": "tier1_core.collect_cisa",
    "mitre": "tier1_core.collect_mitre",
    "otx": "tier1_core.collect_otx",
    "nvd": "tier1_core.collect_nvd",
    "abuseipdb": "tier2_feeds.collect_abuseipdb",
    "threatfox": "tier2_feeds.collect_threatfox",
    "urlhaus": "tier2_feeds.collect_urlhaus",
    "feodo": "tier2_feeds.collect_feodo",
    "sslbl": "tier2_feeds.collect_sslblacklist",
    "cisa_ics": "tier2_feeds.collect_cisa_ics",
    "malwarebazaar": "tier2_feeds.collect_malwarebazaar",
}


def _validate_baseline_dag_conf(conf: object, *, source_label: str = "dag_run.conf") -> None:
    """Emit a WARNING for each unrecognized key in the baseline DAG conf.

    Defensive: silently no-ops when ``conf`` isn't a dict (the same
    coalescing pattern used by every consumer in this DAG). Each warning
    line is prefixed with ``[BASELINE_CONF]`` so CI/scripted operators
    can grep for it as a fail signal even though we don't fail the task.

    Per-call cost is negligible (membership tests on a tiny set); safe
    to call from every consumer that reads ``dag_run.conf``.
    """
    if not isinstance(conf, dict) or not conf:
        return
    for key in conf:
        if key in _KNOWN_BASELINE_CONF_KEYS:
            continue
        suggestion = _BASELINE_CONF_TYPO_MAP.get(str(key).strip().lower())
        if suggestion:
            logger.warning(
                "[BASELINE_CONF] %s: unknown key %r — did you mean %r? "
                "Unknown keys are SILENTLY IGNORED, which can cause an intended "
                "fresh-baseline to run as additive (no wipe) or an intended --days "
                "override to fall through to defaults. See docs/AIRFLOW_DAGS.md "
                "for the full list of accepted conf keys.",
                source_label,
                key,
                suggestion,
            )
        else:
            logger.warning(
                "[BASELINE_CONF] %s: unknown key %r (known keys: %s). "
                "Unknown keys are SILENTLY IGNORED — verify your conf payload "
                "before assuming the value took effect.",
                source_label,
                key,
                sorted(_KNOWN_BASELINE_CONF_KEYS),
            )


def _is_truthy_conf_value(value: object) -> bool:
    """Return True when ``value`` matches the same truthy semantics
    ``_baseline_clean`` applies to ``fresh_baseline`` (``True``, int 1,
    and str forms ``true``/``1``/``yes``/``on`` — case-insensitive).

    Extracted so the pre-consumption fail-fast check can mirror the
    parse logic at the actual consumption site, preventing drift between
    the two.
    """
    if value is True:
        return True
    if isinstance(value, int) and not isinstance(value, bool) and value == 1:
        return True
    if isinstance(value, str) and value.strip().lower() in ("true", "1", "yes", "on"):
        return True
    return False


def _fail_fast_on_typo_d_fresh_baseline(conf: object) -> None:
    """Raise ``AirflowException`` when a typo'd key in ``conf``
    unambiguously maps to ``fresh_baseline`` in the typo map AND has a
    truthy value.

    PR-F8 (Logic Tracker audit HIGH): the PR-F5 validator logs WARN
    but the DAG continues, so the 2026-04-19 incident (operator typo →
    silent additive mode) repeats. For the destructive-vs-additive
    distinction specifically, "log and continue" is wrong — the
    consequence of running additive when destructive was intended is
    days of missing wipe. Fail-fast ONLY for ``fresh_baseline`` typos
    (non-destructive-key typos still fall through to the WARN path,
    because those defaults are recoverable).

    No-op if:
      - ``conf`` is not a dict
      - no typo'd key maps to ``fresh_baseline``
      - the typo'd value is falsy (operator explicitly set false →
        they're confirming additive)
      - the canonical ``fresh_baseline`` key is ALSO present (operator
        used both — they know what they want)
    """
    if not isinstance(conf, dict) or not conf:
        return
    # If the canonical key is present, respect the operator's explicit
    # intent — even if a typo is also present, the canonical wins.
    if "fresh_baseline" in conf:
        return
    for key in conf:
        norm = str(key).strip().lower()
        suggestion = _BASELINE_CONF_TYPO_MAP.get(norm)
        if suggestion != "fresh_baseline":
            continue
        if not _is_truthy_conf_value(conf[key]):
            # Typo'd AND falsy — operator was trying to say "additive";
            # the canonical key is missing anyway, so the default
            # behavior (additive) is already what they wanted.
            continue
        raise AirflowException(
            f"[BASELINE_CONF] Detected typo'd destructive key {key!r}={conf[key]!r} "
            f"— did you mean 'fresh_baseline'? Refusing to run: additive-when-destructive-was-intended "
            f"is the exact 2026-04-19 incident pattern (operator typed '{{\"fresh\": true}}' and the "
            f"DAG silently ran additive). Re-trigger with the corrected conf "
            f'(``{{"fresh_baseline": true, "baseline_days": N}}``). See docs/AIRFLOW_DAGS.md § '
            f"'Baseline DAG conf — accepted keys' for the canonical key list. "
            f"If you really want additive-with-a-typo, set {key!r}=false OR add "
            f"'fresh_baseline: false' explicitly."
        )


def get_baseline_config(context=None) -> tuple:
    """
    Read baseline collection settings from Airflow Variables, then apply optional
    environment overrides (handy for Docker Compose / .env smoke tests).

    PR-C v2 audit fix (Maintainer H1 + Cross-Checker B1, comprehensive
    7-agent audit): the precedence math (explicit > dag_run.conf > env >
    Airflow Variable > default) used to be re-implemented inline here.
    Now delegates to ``baseline_config.resolve_baseline_days`` /
    ``resolve_baseline_collection_limit`` — the SSoT this DAG was
    bypassing despite the PR description's claim to consolidate.

    Airflow Variables
    -----------------
    BASELINE_COLLECTION_LIMIT : int  (default 0)
        0 or absent  → None  (unlimited)
        N > 0        → cap at N items per source

    BASELINE_DAYS : int  (default 730)
        History window for NVD, OTX, etc.

    Environment overrides (optional, applied after Variables)
    ---------------------------------------------------------
    EDGEGUARD_BASELINE_DAYS / EDGEGUARD_BASELINE_COLLECTION_LIMIT — see
    ``src/baseline_config.py`` for the full precedence ladder.

    Returns
    -------
    (limit, baseline_days) where limit is None (unlimited) or an int.
    """
    # SSoT: import the resolver helpers. Wrapped in try/except so a
    # missing import (shouldn't happen — lives next door in src/) doesn't
    # take the DAG down; we'd fall back to documented defaults.
    try:
        from baseline_config import (
            DEFAULT_BASELINE_COLLECTION_LIMIT,
            DEFAULT_BASELINE_DAYS,
            resolve_baseline_collection_limit,
            resolve_baseline_days,
        )
    except ImportError as e:
        logger.warning("baseline_config import failed (%s) — using local fallbacks 730 / 0", e)
        return (None, 730)

    # Read Airflow Variables; the resolver does the precedence math. The default is positional:
    # Airflow 2.x names it ``default_var`` and the 3.x Task SDK ``default``, and the keyword form
    # raised TypeError on 3.x, so both Variables were ignored (2026-10).
    var_days_raw: object = None
    try:
        var_days_raw = Variable.get("BASELINE_DAYS", None)
    except Exception as e:
        logger.debug("Could not read BASELINE_DAYS Variable: %s", e)

    var_limit_raw: object = None
    try:
        var_limit_raw = Variable.get("BASELINE_COLLECTION_LIMIT", None)
    except Exception as e:
        logger.debug("Could not read BASELINE_COLLECTION_LIMIT Variable: %s", e)

    # Pull dag_run.conf for per-trigger overrides.
    # PR-C v3 audit fix (Bugbot MED on commit 500b823, operator-precedence
    # bug): the previous ``getattr(dag_run, "conf", None) or {} if dag_run
    # else {}`` parses as ``getattr(...) or ({} if dag_run else {})``, not
    # ``(getattr(...) or {}) if dag_run else {}`` — when ``dag_run`` is
    # None, ``getattr(None, "conf", None)`` runs unnecessarily before
    # returning ``None or {}``. Output happened to be correct due to
    # truthiness, but the logic diverged from the safe ``isinstance``
    # idiom used in ``_baseline_clean`` and ``baseline_start_summary``
    # below. Mirror that pattern so all 3 dag_run.conf reads in this
    # file use the same defensive shape.
    dag_run = context.get("dag_run") if context else None
    raw_conf = getattr(dag_run, "conf", None) if dag_run else None
    dag_conf: dict = raw_conf if isinstance(raw_conf, dict) else {}

    # PR-F5: surface typo / unknown-key warnings BEFORE the conf is
    # consumed. See ``_validate_baseline_dag_conf`` for rationale.
    _validate_baseline_dag_conf(dag_conf, source_label="get_baseline_config")

    # Resolve via SSoT — handles env > variable > default and validation
    baseline_days = resolve_baseline_days(
        dag_run_conf=dag_conf,
        airflow_variable_value=var_days_raw,
    )
    limit_int = resolve_baseline_collection_limit(
        dag_run_conf=dag_conf,
        airflow_variable_value=var_limit_raw,
    )

    # Convert "0 = unlimited" sentinel back to None for the legacy caller
    limit = None if limit_int == 0 else limit_int

    # The remaining inline DAG-conf handling that's NOT in the SSoT:
    # (only one extra: legacy ``baseline_collection_limit`` key — kept
    # for back-compat; the SSoT uses ``collection_limit``.)
    if dag_conf:
        if "baseline_collection_limit" in dag_conf:
            try:
                limit = int(dag_conf["baseline_collection_limit"])
                logger.info(f"[BASELINE] dag_run.conf override → limit={limit}")
            except (ValueError, TypeError):
                logger.warning(
                    f"[BASELINE] Invalid dag_run.conf baseline_collection_limit={dag_conf['baseline_collection_limit']!r}"
                )

    # 0 or negative → no cap (pass None to collectors). ``limit`` may already
    # be None from the SSoT; coerce defensively.
    if limit is None or (isinstance(limit, int) and limit <= 0):
        effective_limit = None
    else:
        effective_limit = limit
    logger.info(f"[BASELINE] Config — limit={effective_limit or 'unlimited'}, baseline_days={baseline_days}")
    return effective_limit, baseline_days


def _live_task_states(context, task_ids) -> Optional[dict[str, Optional[str]]]:
    """Current states of *task_ids* in this DAG run, as Airflow holds them (2026-10); None when unavailable.

    Airflow 3's Task SDK answers ``RuntimeTaskInstance.get_task_states`` with
    ``{run_id: {task_id: state}}``. The chain guards read these states first: an XCom marker
    alone can be stale, because clearing a task leaves its XComs in place until the task runs
    again. After an operator clears ``baseline_clean`` and the clean fails again,
    ``baseline_start`` is ``upstream_failed`` but still holds the marker of its earlier success.
    None without the API (Airflow 2, unit tests) or when the call fails; the callers then read
    the XCom markers.
    """
    ti = (context or {}).get("ti") or (context or {}).get("task_instance")
    get_states = getattr(ti, "get_task_states", None)
    dag_id, run_id = getattr(ti, "dag_id", None), getattr(ti, "run_id", None)
    if not callable(get_states) or not isinstance(dag_id, str) or not isinstance(run_id, str):
        return None
    try:
        result = get_states(dag_id=dag_id, task_ids=list(task_ids), run_ids=[run_id])
    except Exception as e:  # API drift must not turn into a false refusal
        logger.warning("[BASELINE] task states unavailable (%s: %s); reading the XCom markers", type(e).__name__, e)
        return None
    per_run = result.get(run_id) if isinstance(result, dict) else None
    if not isinstance(per_run, dict):
        return None
    states: dict[str, Optional[str]] = {}
    for task_id in task_ids:
        state = getattr(per_run.get(task_id), "value", per_run.get(task_id))
        states[task_id] = str(state) if state is not None else None
    return states


def _require_baseline_start(context, step: str) -> None:
    """Refuse to run a baseline step whose ``baseline_start`` did not succeed (2026-10-12).

    The tier groups and ``full_neo4j_sync`` use ``trigger_rule=ALL_DONE`` so that one failed
    source does not skip the others, but ALL_DONE also fires on ``upstream_failed``: on the
    2026-10-12 smoke run a failed ``baseline_clean`` was followed by every collector and by
    ``full_neo4j_sync`` on the un-wiped graph. ``baseline_start`` runs only after
    ``baseline_clean`` succeeded. Its state in this run decides (``_live_task_states``); where
    Airflow does not report states, its XCom marker does: the marker exists only when it ran to
    completion. A refusal raises ``AirflowFailException``, so the task fails without its retry
    (a retry would refuse again).
    """
    states = _live_task_states(context, ["baseline_start"])
    if states is not None:
        state = states.get("baseline_start")
        if state == "success":
            return
        raise AirflowFailException(
            f"[BASELINE] {step}: baseline_start is {state or 'not run'} in this run — refusing to run after a "
            "failed baseline_clean / baseline_start; clear the failed task to resume the run"
        )
    ti = (context or {}).get("ti")
    if ti is None:
        return
    try:
        marker = ti.xcom_pull(task_ids="baseline_start")
    except Exception as e:  # API drift must not turn into a false refusal
        logger.warning("[BASELINE] %s: could not read the baseline_start XCom (%s); proceeding", step, e)
        return
    if not marker:
        raise AirflowFailException(
            f"[BASELINE] {step}: baseline_start did not succeed (no XCom marker) — refusing to run after a "
            "failed baseline_clean / baseline_start; clear the failed task to resume the run"
        )


def _require_baseline_lock(context, step: str, *, own: bool = False) -> None:
    """Refuse a baseline step that would write while no baseline holds the baseline lock (2026-10-16).

    A refusal of ``baseline_clean`` before the wipe releases the lock, and ``baseline_clean`` and
    ``baseline_start`` take it again when they run. A ``baseline_start`` marked success by hand does
    not run, yet ``_require_baseline_start`` accepts it, and the collectors' own check
    (``baseline_skip_reason``) finds no sentinel: the collectors and ``full_neo4j_sync`` would write
    beside the scheduled DAGs, which the lock exists to prevent. Before 2026-10-16 the refused run
    kept its lock, so this path did not exist. The check only verifies: the tier-2 collectors run in
    parallel and would race on the sentinel's atomic create if each took the lock.

    ``own=False`` (the collectors): a lock held by another baseline is left to the collectors' own
    check, which stands them down (a skip, not a failure). ``own=True`` (``full_neo4j_sync``, the
    baseline's ``build_relationships`` and ``run_enrichment_jobs``): the step also refuses unless the
    live sentinel names this DAG run. These tasks run whatever the collectors' outcome
    (``ALL_DONE`` / ``NONE_FAILED_MIN_ONE_SUCCESS``) and the full sync and the enrichment have no
    check of their own, so with another baseline's lock (or a legacy process-held sentinel) a run whose
    ``baseline_start`` was marked success by hand ran a full MISP→Neo4j write during that baseline's
    wipe or refill. No check without a run id (no Airflow DAG run, as in ``_retake_baseline_lock``);
    fail-open when the lock cannot be read, as the collectors' own check.
    """
    holder = _baseline_run_holder(context or {})
    if not holder["run_id"]:
        return
    try:
        from baseline_lock import baseline_lock_path, describe_holder, is_baseline_running, is_own_dag_run_sentinel

        held = is_baseline_running()
        path = baseline_lock_path()
        held_by = describe_holder(held) if held is not None else ""
        held_by_this_run = is_own_dag_run_sentinel(held, holder)
    except Exception:
        logger.warning("[BASELINE] %s: the baseline lock could not be read; proceeding", step, exc_info=True)
        return
    if held is None:
        raise AirflowFailException(
            f"[BASELINE] {step}: no baseline holds the baseline lock ({path}), so this run would write beside "
            "the scheduled DAGs (a refusal of baseline_clean released it, or it was reaped at the age cap or "
            "removed by hand). Clear baseline_start, which takes the lock again for this run, then this task."
        )
    if own and not held_by_this_run:
        raise AirflowFailException(
            f"[BASELINE] {step}: the baseline lock ({path}) is held by {held_by}, not by this run "
            f"({holder['dag_id']}/{holder['run_id']}), so this run would write during that baseline's wipe or "
            "collection. Let that baseline finish (remove the sentinel only if it is stale); to go on with this "
            "run, clear baseline_start, which takes the lock again for this run, then this task."
        )


def _task_ends_at(context) -> Optional[float]:
    """When this task's ``execution_timeout`` ends (a ``time.time()`` value; 2026-11-03), or None without one.

    The task's start is the task instance's ``start_date`` when the context gives a timezone-aware one, otherwise
    now (the callable runs at the start of the task), plus the task's ``execution_timeout``. The baseline's writer
    gives a failing streak at most the time until ``PUSH_TASK_END_MARGIN_SEC`` before this end, and at least 60 s
    (``MISPWriter``'s ``task_ends_at``), so a push it stops lets the collector return its status; requests the cap
    does not cut short can still run to the end.
    """
    limit = getattr((context or {}).get("task"), "execution_timeout", None)
    if not isinstance(limit, timedelta) or limit.total_seconds() <= 0:
        return None
    ti = (context or {}).get("ti") or (context or {}).get("task_instance")
    started = getattr(ti, "start_date", None)
    start = started.timestamp() if isinstance(started, datetime) and started.tzinfo is not None else time.time()
    return start + limit.total_seconds()


def run_baseline_collector(collector_name: str, collector_class, context=None, **kwargs):
    """
    Run a single collector in baseline mode.

    Reads BASELINE_COLLECTION_LIMIT and BASELINE_DAYS from (in priority order):
    1. dag_run.conf (from Airflow UI trigger or API)
    2. Environment variables (EDGEGUARD_BASELINE_DAYS, etc.)
    3. Airflow Variables (BASELINE_DAYS, etc.)
    4. Defaults (730 days, unlimited items)

    Parameters
    ----------
    collector_name  : label for logging / metrics
    collector_class : the collector class to instantiate
    context         : Airflow task context (for dag_run.conf overrides)
    **kwargs        : passed through to the collector constructor
    """
    _require_baseline_start(context, collector_name)
    _require_baseline_lock(context, collector_name)

    from collectors.misp_writer import MISPWriter

    limit, baseline_days = get_baseline_config(context=context)

    # PR-F6 (Issue #65, orphan-process safeguard): install a parent-DAG
    # liveness callback so the collector exits cleanly if its parent
    # dag_run is marked failed mid-flight. Without this, a
    # ``collect_nvd`` subprocess from a failed run can keep pushing to
    # MISP for hours after Airflow has marked the run dead — the exact
    # failure mode that produced Event 19 / 72K-CVE duplication on
    # 2026-04-19. Callback is None when the env flag
    # EDGEGUARD_PARENT_DAG_LIVENESS_CHECK is disabled OR when context
    # doesn't carry dag_id/run_id (e.g., direct CLI invocation
    # bypassing Airflow) — in either case, push_items behaves as
    # before. See ``src/parent_dag_liveness.py`` for the full design.
    liveness_cb = None
    try:
        from parent_dag_liveness import make_liveness_callback

        dag_id_for_check = ""
        run_id_for_check = ""
        if context:
            dag_obj = context.get("dag")
            run_obj = context.get("dag_run")
            if dag_obj is not None:
                dag_id_for_check = getattr(dag_obj, "dag_id", "") or ""
            if run_obj is not None:
                run_id_for_check = getattr(run_obj, "run_id", "") or ""
        liveness_cb = make_liveness_callback(dag_id_for_check, run_id_for_check)
    except ImportError as e:
        logger.warning(
            "[BASELINE] parent_dag_liveness import failed (%s) — orphan-process safeguard "
            "INACTIVE for this run. Failed-DAG cleanup falls back to manual `edgeguard dag kill`.",
            e,
        )

    # 2026-11-03: the baseline's writer stops a push on a failing MISP after
    # EDGEGUARD_MISP_PUSH_MAX_FAILING_SEC_BASELINE, a failing streak at most until 10 minutes before this task's
    # execution_timeout ends (at least 60 s; requests the cap does not cut short can run past that).
    writer = MISPWriter(liveness_callback=liveness_cb, baseline=True, task_ends_at=_task_ends_at(context))
    logger.info(f"[BASELINE] Starting {collector_name} — limit={limit or 'unlimited'}, baseline_days={baseline_days}")

    # Identity of this DAG run: the baseline lock it holds must not skip its own collectors.
    own_holder = _baseline_run_holder(context) if context else None
    return run_collector_with_metrics(
        collector_name,
        collector_class,
        writer,
        limit=limit,
        baseline=True,
        baseline_days=baseline_days,
        baseline_holder=own_holder if own_holder and own_holder.get("run_id") else None,
        **kwargs,
    )


def run_baseline_otx(**context):
    from collectors.otx_collector import OTXCollector

    return run_baseline_collector("otx", OTXCollector, context=context)


def run_baseline_nvd(**context):
    from collectors.nvd_collector import NVDCollector

    return run_baseline_collector("nvd", NVDCollector, context=context)


def run_baseline_cisa(**context):
    from collectors.cisa_collector import CISACollector

    return run_baseline_collector("cisa", CISACollector, context=context)


def run_baseline_cisa_ics(**context):
    """Baseline load of CISA ICS advisories (flag-guarded like the daily task, on by default).

    Without this task the 24-month advisory history would only ever arrive through
    the daily ``changes.csv`` increments — i.e. never on a fresh re-feed.
    """
    try:
        from config import ENABLE_CISA_ICS as _cisa_ics_enabled
    except Exception:  # noqa: BLE001 - a config import problem must not fail a flag-off task
        logger.warning("CISA_ICS baseline: could not read EDGEGUARD_ENABLE_CISA_ICS — treating as disabled")
        _cisa_ics_enabled = False
    if not _cisa_ics_enabled:
        from collectors.collector_utils import make_skipped_optional_source

        logger.info(
            "CISA_ICS baseline skipped — disabled by flag (EDGEGUARD_ENABLE_CISA_ICS is not true; unset it or set it "
            "to true to collect again)"
        )
        return make_skipped_optional_source(
            "cisa_ics",
            skip_reason="disabled by flag EDGEGUARD_ENABLE_CISA_ICS",
            skip_reason_class="cisa_ics_disabled_by_flag",
        )
    from collectors.cisa_ics_collector import CISAICSCollector

    return run_baseline_collector("cisa_ics", CISAICSCollector, context=context)


def run_baseline_mitre(**context):
    from collectors.mitre_collector import MITRECollector

    return run_baseline_collector("mitre", MITRECollector, context=context)


def run_baseline_abuseipdb(**context):
    from collectors.abuseipdb_collector import AbuseIPDBCollector

    return run_baseline_collector("abuseipdb", AbuseIPDBCollector, context=context)


def run_baseline_threatfox(**context):
    from collectors.global_feed_collector import ThreatFoxCollector

    return run_baseline_collector("threatfox", ThreatFoxCollector, context=context)


def run_baseline_urlhaus(**context):
    from collectors.global_feed_collector import URLhausCollector

    return run_baseline_collector("urlhaus", URLhausCollector, context=context)


def run_baseline_feodo(**context):
    from collectors.finance_feed_collector import FeodoCollector

    return run_baseline_collector("feodo", FeodoCollector, context=context)


def run_baseline_sslblacklist(**context):
    from collectors.finance_feed_collector import SSLBlacklistCollector

    return run_baseline_collector("sslbl", SSLBlacklistCollector, context=context)


def run_baseline_malwarebazaar(**context):
    """Baseline run of the MalwareBazaar collector (2026-10; flag-guarded like the daily task).

    The recent export is the only key-free export, so a baseline loads the same 48-hour
    window as a daily run; the history then builds up over the daily runs.
    """
    try:
        from config import ENABLE_MALWAREBAZAAR as _malwarebazaar_enabled
    except Exception:  # noqa: BLE001 - a config import problem must not fail a flag-off task
        logger.warning("MALWAREBAZAAR baseline: could not read EDGEGUARD_ENABLE_MALWAREBAZAAR — treating as disabled")
        _malwarebazaar_enabled = False
    if not _malwarebazaar_enabled:
        from collectors.collector_utils import make_skipped_optional_source

        logger.info("MALWAREBAZAAR baseline skipped — disabled by flag (EDGEGUARD_ENABLE_MALWAREBAZAAR)")
        return make_skipped_optional_source(
            "malwarebazaar",
            skip_reason="disabled by flag EDGEGUARD_ENABLE_MALWAREBAZAAR",
            skip_reason_class="malwarebazaar_disabled_by_flag",
        )
    from collectors.global_feed_collector import MalwareBazaarCollector

    return run_baseline_collector("malwarebazaar", MalwareBazaarCollector, context=context)


def run_baseline_full_sync(**context):
    """Run a FULL (non-incremental) MISP→Neo4j sync after baseline collection."""
    _require_baseline_start(context, "full_neo4j_sync")
    # 2026-10-16: only under this run's own lock; another baseline's lock does not suffice.
    _require_baseline_lock(context, "full_neo4j_sync", own=True)

    from run_misp_to_neo4j import MISPToNeo4jSync

    # 2026-11-28: the counter series the sync adds to (the rejected report rows) exist at 0 before it runs.
    ensure_metrics_server()
    logger.info("[BASELINE] Starting full MISP→Neo4j sync (all history)")
    sync_started_at = datetime.now(timezone.utc)
    sync = MISPToNeo4jSync()
    sync.sync_state_file = get_state_file()
    success = sync.run(incremental=False)
    if not success:
        detail = (
            getattr(sync, "_last_sync_failure_reason", None)
            or "see task log (MISP/Neo4j preflight, APOC, or merge errors)"
        )
        raise AirflowException(f"Baseline full MISP→Neo4j sync failed: {detail}")
    logger.info("[BASELINE] Full sync complete")
    # 2026-10: the full sync is a successful sync for the monitoring as well: duration and the
    # last-success stamp read by EdgeGuardNeo4jSyncStale. The node counts wait for the end of the
    # enrichment (run_baseline_enrichment): after a fresh baseline the graph has no Campaign nodes
    # yet at this point, and a 0 recorded here would fire EdgeGuardNeo4jLabelDropBig.
    _record_successful_sync_metrics((datetime.now(timezone.utc) - sync_started_at).total_seconds(), node_counts=False)
    # 2026-10: the scheduled sync derives its window from this file. Without a stamp it ran a full
    # sync after the baseline (no file) or treated every attribute since the previous baseline as
    # changed (a stale file): the baseline's full sync (up to the limit of full_neo4j_sync) again, within the
    # scheduled task's own limit (EDGEGUARD_NEO4J_SYNC_TIMEOUT_HOURS, 8 h by default; 4 h before 2026-10).
    import json

    state_file = get_state_file()
    try:
        with open(state_file, "w") as f:
            json.dump(sync_state_payload(sync_started_at, sync), f)
        logger.info("[BASELINE] Neo4j sync state persisted to %s", state_file)
    except OSError as e:
        logger.error(
            "[BASELINE] Failed to write sync state file %s: %s — the next scheduled sync runs in full", state_file, e
        )
    # XCom marker read by assert_baseline_postconditions on Airflow 3 (2026-10-12); since 2026-11-28 with the run's
    # report records (``_sync_xcom``), which stays truthy for the chain check.
    return _sync_xcom(sync)


def run_baseline_build_relationships(**context):
    """``build_relationships`` of the baseline DAG: ``run_build_relationships`` under this run's own lock (2026-10-16).

    The callable it shares with ``edgeguard_neo4j_sync`` skips while another baseline holds the lock
    and runs while none does. In the baseline DAG the skip left the run's graph without its
    relationships (the enrichment skipped with it), and the run without a lock wrote beside the
    scheduled DAGs. Here the task refuses unless the lock names this DAG run (``_require_baseline_lock``).
    """
    _require_baseline_lock(context, "build_relationships", own=True)
    return run_build_relationships(**context)


def run_baseline_enrichment(**context):
    """Run all enrichment jobs after baseline sync. A failed link compile after a merge fails the task as in
    ``run_enrichment_jobs`` (``AirflowFailException``, 2026-12-21)."""
    # 2026-10-16: only under this run's own lock (``_require_baseline_lock``).
    _require_baseline_lock(context, "run_enrichment_jobs", own=True)
    from enrichment_jobs import LinkCompileFailed, run_all_enrichment_jobs
    from neo4j_client import Neo4jClient

    client = Neo4jClient()
    try:
        _connect_or_fail(client)
        summary = run_all_enrichment_jobs(client)
        logger.info(f"[BASELINE] Enrichment complete: {summary}")
    except LinkCompileFailed as e:
        raise AirflowFailException(f"Baseline enrichment failed: {e}") from e
    except Exception as e:
        logger.error(f"[BASELINE] Enrichment failed: {e}")
        raise AirflowException(f"Baseline enrichment failed: {e}")
    finally:
        client.close()
    # 2026-10: the baseline's node counts, taken when the graph is complete (after the full sync,
    # build_relationships and the enrichment). A failed enrichment records none and the gauges keep
    # their previous values.
    record_neo4j_node_counts()
    # XCom marker read by assert_baseline_postconditions on Airflow 3 (2026-10-12).
    return {"enriched": True}


# Where the recovery from a postcheck violation is described.
_POSTCHECK_RUNBOOK = "docs/RUNBOOK.md § 7d"
# How a run goes on after a task of the critical chain failed (2026-12-21). After the enrichment the build runs again too:
# a merge the task committed closes links that only a compile opens, and a second enrichment run has nothing to merge.
_POSTCHECK_RESUME = (
    "the baseline is incomplete; fix the cause, then clear the failed task (build_relationships when run_enrichment_jobs "
    "failed: a second enrichment run does not compile the links a merge closed) with its downstream tasks to resume the run"
)


def _baseline_collector_outcomes(context) -> dict[str, dict]:
    """What each collector task of this run did (2026-11-02): ``{collector: {"task_id", "state", "status"}}``.

    ``state`` is the task's state in this run as Airflow 3 reports it (``_live_task_states``): ``not run``
    for a task without a state, ``unknown`` where Airflow reports none (Airflow 2, a failed call).
    ``status`` is the status dict the task returned (``collector_utils.make_status``), read only when the
    state is ``success`` or ``unknown``: a cleared task keeps the XCom of its earlier run until it runs again.
    """
    ti = context.get("ti") or context.get("task_instance")
    states = _live_task_states(context, list(_BASELINE_COLLECTOR_TASKS.values()))
    outcomes: dict[str, dict] = {}
    for name, task_id in _BASELINE_COLLECTOR_TASKS.items():
        state = "unknown" if states is None else (states.get(task_id) or "not run")
        status = None
        if ti is not None and state in ("success", "unknown"):
            try:
                pulled = ti.xcom_pull(task_ids=task_id)
            except Exception as e:  # API drift: the collector then counts as without a status
                logger.warning("[BASELINE-POSTCHECK] XCom pull for %s failed: %s", task_id, e)
                pulled = None
            status = pulled if isinstance(pulled, dict) else None
        outcomes[name] = {"task_id": task_id, "state": state, "status": status}
    return outcomes


def _delivered_items(outcome: Optional[dict]) -> int:
    """The items a collector delivered in this run: the ``count`` of its status (read only for a task that
    succeeded or whose state Airflow does not report, ``_baseline_collector_outcomes``) when the status says
    ``success`` and not ``skipped``; else 0."""
    status = (outcome or {}).get("status") or {}
    if status.get("success") is not True or status.get("skipped") is True:
        return 0
    count = status.get("count")
    return count if isinstance(count, int) and not isinstance(count, bool) and count > 0 else 0


def _undelivered_reason(outcome: Optional[dict]) -> Optional[str]:
    """Why a collector delivered nothing (the postcheck's table): its task state, a missing status, a skip
    with its ``skip_reason_class`` or a failed status. None for a collector that ran and was not skipped."""
    if not outcome:
        return "task not run"
    state, status = outcome.get("state"), outcome.get("status")
    if state not in ("success", "unknown"):
        return f"task {state}"
    if not status:
        return "no status returned"
    if status.get("skipped") is True:
        return f"skipped ({status.get('skip_reason_class') or 'no reason class'})"
    if status.get("success") is not True:
        return "failed (status success=false)"
    return None


def _row(session, query: str, parameters: Optional[dict] = None) -> dict:
    """The one row of a statement of ``graph_shape_checks``, as a dict (empty without a row)."""
    record = session.run(query, parameters=parameters).single()
    return dict(record) if record else {}


def _num(row: dict, key: str) -> int:
    value = row.get(key)
    return int(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else 0


def _examples(row: dict, key: str = "examples") -> str:
    return ", ".join(str(x) for x in (row.get(key) or [])[:5]) or "none listed"


def _otx_technique_pair_rows(session) -> dict:
    """INV-4's clause (2026-11-30, build spec L2-11): check 19a's row per start label
    (``link_tlp.otx_technique_complete_query``, the statement the acceptance script runs), read with an empty levels
    map: the clause reads the OTX report nodes, the stated pairs and the pairs without their link, not the levels.
    Its examples are ``unlinked_examples``: ``examples`` also names links that miss a stating record, which this clause
    does not count."""
    import link_tlp

    params = link_tlp.otx_technique_check_params(link_tlp.EMPTY_LINK_LEVELS)
    return {
        label: _row(session, link_tlp.otx_technique_complete_query(label), params)
        for label in link_tlp.OTX_TECHNIQUE_KINDS
    }


def _attack_shape_violations(session, *, unlimited: bool, mitre_items: int) -> list[str]:
    """INV-4 (2026-11-02): the ATT&CK links ``build_relationships`` derives from the claims on the nodes (the link
    compiler in step 2d, on the nodes with an ATT&CK record).

    The statements of ``graph_shape_checks``, as the acceptance script runs them. A claim whose target exists
    and has no link (``edge_missing``: a kill-chain phase without its ``IN_TACTIC``, a ``uses_techniques``
    claim of a ThreatActor without its ``EMPLOYS_TECHNIQUE`` or of a Malware or Tool without its
    ``IMPLEMENTS_TECHNIQUE``, ``match_type`` ``mitre_explicit``) fails every run. On an unlimited run
    (``collection_limit`` 0) the claims are judged too, as the acceptance verdicts judge them: techniques
    with phases reach their Tactic and some phase reaches one (``in_tactic_verdict``: a phase whose Tactic is
    closed in MISP is no defect), the open MITRE nodes of a label carry ``uses_techniques`` claims, and the
    graph holds a Technique when the MITRE collector delivered. A collection limit cuts the ATT&CK actors and
    software and leaves claims without their nodes, so a limited run is judged on the links alone. Since 2026-11-30 every technique pair an OTX report states through its
    report links has its ``EMPLOYS_TECHNIQUE`` or ``IMPLEMENTS_TECHNIQUE`` link (check 19a's count of pairs without
    their link, ``_otx_technique_pair_rows``), on every run; not judged while the graph holds no OTX report node.
    """
    import link_tlp
    from attack_revoked import technique_successors
    from graph_shape_checks import (
        EMPLOYS_TECHNIQUE_COMPLETE_QUERY,
        IMPLEMENTS_TECHNIQUE_COMPLETE_QUERIES,
        IN_TACTIC_COMPLETE_QUERY,
        in_tactic_verdict,
        technique_params,
    )

    violations: list[str] = []
    recovery_links = (
        "build_relationships did not link them: clear build_relationships with its downstream tasks "
        f"({_POSTCHECK_RUNBOOK})"
    )
    recovery_claims = (
        "They were lost between collect_mitre and the graph: read the collect_mitre and full_neo4j_sync logs "
        f"({_POSTCHECK_RUNBOOK})"
    )
    tactics = _row(session, IN_TACTIC_COMPLETE_QUERY)
    techniques, edge_missing = _num(tactics, "techniques"), _num(tactics, "edge_missing")
    with_target, tactic_missing = _num(tactics, "claims_with_target"), _num(tactics, "tactic_missing")
    summary = [
        f"IN_TACTIC {techniques:,} techniques, {_num(tactics, 'with_phases'):,} with phases, {with_target:,} "
        f"phases with a Tactic, {edge_missing:,} missing, {tactic_missing:,} techniques without a Tactic"
    ]
    if techniques == 0:
        if unlimited and mitre_items > 0:
            violations.append(
                f"[INV-4] ATT&CK shape: the MITRE collector delivered {mitre_items:,} items in this run and the "
                f"graph holds no Technique. {recovery_claims}."
            )
    else:
        if edge_missing:
            violations.append(
                f"[INV-4] IN_TACTIC: {edge_missing:,} of the {with_target:,} kill-chain phases whose Tactic exists "
                f"have no IN_TACTIC link (e.g. {_examples(tactics)}). {recovery_links}."
            )
        if unlimited and in_tactic_verdict({**tactics, "edge_missing": 0}) is False:
            violations.append(
                f"[INV-4] tactic claims: of {techniques:,} techniques {_num(tactics, 'with_phases'):,} carry "
                f"tactic_phases, {with_target:,} phases reach a Tactic and {tactic_missing:,} techniques with "
                "phases reach none; an unlimited run collects every technique with its phases and every tactic. "
                f"{recovery_claims}."
            )

    revoked = technique_params(technique_successors())
    claim_rows = {("ThreatActor", "EMPLOYS_TECHNIQUE"): _row(session, EMPLOYS_TECHNIQUE_COMPLETE_QUERY, revoked)}
    for label, query in IMPLEMENTS_TECHNIQUE_COMPLETE_QUERIES.items():
        claim_rows[(label, "IMPLEMENTS_TECHNIQUE")] = _row(session, query, revoked)
    for (label, rel_type), row in claim_rows.items():
        claims, mitre_nodes = _num(row, "claims"), _num(row, "mitre_nodes")
        unrecorded = _num(row, "without_attack_record")  # claims of nodes that lost their ATT&CK record: not judged
        with_target, edge_missing = _num(row, "claims_with_target"), _num(row, "edge_missing")
        summary.append(
            f"{rel_type} from {label} {claims:,} claims, {with_target:,} with a Technique, {edge_missing:,} "
            f"missing, {mitre_nodes:,} MITRE nodes"
        )
        if edge_missing:
            violations.append(
                f"[INV-4] {rel_type} (mitre_explicit): {edge_missing:,} of the {with_target:,} uses_techniques "
                f"claims of {label} nodes whose Technique exists have no link (e.g. {_examples(row)}). "
                f"{recovery_links}."
            )
        if unlimited and claims <= unrecorded and mitre_nodes:
            violations.append(
                f"[INV-4] {label} claims: {mitre_nodes:,} MITRE {label} nodes and not one uses_techniques claim"
                f"{' on a node with an ATT&CK record' if claims else ''}; "
                f"an unlimited run collects every claim. {recovery_claims}."
            )
    # 2026-11-30 (build spec L2-11): every technique pair an OTX report states through its report links has its
    # link (check 19a's count, the same statement); not judged while the graph holds no OTX report node.
    for label, row in _otx_technique_pair_rows(session).items():
        rel_type = link_tlp.OTX_TECHNIQUE_KINDS[label][0]
        if not _num(row, "report_nodes"):
            summary.append(f"{rel_type} from OTX reports: not judged (no OTX report node)")
            continue
        pairs, without = _num(row, "pairs"), _num(row, "pairs_without_link")
        summary.append(f"{rel_type} from OTX reports {pairs:,} stated pairs, {without:,} without their link")
        if without or "pairs_without_link" not in row:
            # 2026-12-27: the start nodes only: a pair says what a report, perhaps a restricted one, states.
            nodes = sorted({str(e).split(" -> ")[0] for e in row.get("unlinked_examples") or []})
            violations.append(
                f"[INV-4] {rel_type} (otx_pulse): {without:,} of the {pairs:,} technique pairs OTX reports state have "
                f"no link (e.g. of the nodes {', '.join(nodes) or '-'}; check 19a names the pairs). {recovery_links}."
            )
    logger.info(
        "[BASELINE-POSTCHECK] INV-4 ATT&CK shape (%s; MITRE delivered %d items): %s",
        "unlimited run" if unlimited else "limited run: links only",
        mitre_items,
        "; ".join(summary),
    )
    return violations


def _cve_score_violations(session, *, nvd_items: int) -> list[str]:
    """INV-5 (2026-11-02): the share of NVD's non-rejected CVEs with a CVSS sub-node, judged when the NVD
    collector delivered in this run and the graph holds at least ``CVE_CVSS_COVERAGE_MIN_CVES`` of them
    (``graph_shape_checks.cvss_coverage_verdict``, the acceptance verdict)."""
    from graph_shape_checks import CVE_CVSS_COVERAGE_MIN_SHARE, CVE_CVSS_COVERAGE_QUERY, cvss_coverage_verdict

    if nvd_items <= 0:
        logger.info("[BASELINE-POSTCHECK] INV-5 CVE score coverage: not judged, the NVD collector delivered nothing")
        return []
    row = _row(session, CVE_CVSS_COVERAGE_QUERY)
    judged, scored = _num(row, "nvd_cves_not_rejected"), _num(row, "nvd_cves_with_cvss")
    share = scored / judged if judged else 0.0
    verdict = cvss_coverage_verdict(row)
    logger.info(
        "[BASELINE-POSTCHECK] INV-5 CVE score coverage: %d of %d non-rejected NVD CVEs have a CVSS sub-node (%.3f)%s",
        scored,
        judged,
        share,
        "; not judged, too few CVEs" if verdict is None else "",
    )
    if verdict is not False:
        return []
    return [
        f"[INV-5] CVE score coverage: {scored:,} of the {judged:,} non-rejected NVD CVEs have a CVSS sub-node "
        f"({share:.3f}; at least {CVE_CVSS_COVERAGE_MIN_SHARE} required) after the NVD collector delivered "
        f"{nvd_items:,} items in this run. The scores were not written: read the full_neo4j_sync log (CVE batch "
        f"errors) and the collect_nvd log, then clear full_neo4j_sync with its downstream tasks "
        f"({_POSTCHECK_RUNBOOK})."
    ]


def _source_delivery_violations(session, outcomes: dict[str, dict]) -> list[str]:
    """INV-6 (2026-11-02): what this run's collectors delivered reached the graph.

    (a) A collector task that succeeded with a status of ``success``, not ``skipped``, and a ``count`` above 0
        leaves at least ``SOURCE_DELIVERY_MIN_SHARE`` of that count in SOURCED_FROM edges at its Source node
        (the canonical id of the status's ``source``, ``source_registry.get_source``).
    (b) A source named in ``EDGEGUARD_BASELINE_REQUIRED_SOURCES`` (the keyed sources ``source_key_check``
        accepts) that has a collector task in this DAG holds a SOURCED_FROM edge; VirusTotal has none and is
        not judged. A source not named there may be skipped or fail without failing the run.
    (c) One WARNING table lists the collectors that were skipped (with ``skip_reason_class``) or failed.

    2026-11-28: (a) and (b) count the edges of the source's items (``item_sourced_from``); the report nodes' own
    edges (one per OTX pulse or CISA ICS advisory record) are left out, so they cannot hide lost items, and the
    summary shows them as ``(+R report)``.
    """
    from graph_shape_checks import SOURCE_DELIVERY_MIN_SHARE, SOURCE_SOURCED_FROM_QUERY, source_delivery_verdict
    from source_key_check import KEYED_SOURCES, required_sources
    from source_registry import get_source

    source_rows = session.run(SOURCE_SOURCED_FROM_QUERY).data()
    # A row without its item count reads 0 edges: the source then fails as undelivered rather than pass unjudged.
    sourced_from = {r.get("source_id"): int(r.get("item_sourced_from") or 0) for r in source_rows}
    report_edges = {r.get("source_id"): int(r.get("report_sourced_from") or 0) for r in source_rows}
    undelivered = [(o["task_id"], reason) for o in outcomes.values() if (reason := _undelivered_reason(o))]
    if undelivered:
        logger.warning(
            "[BASELINE-POSTCHECK] collectors that delivered nothing in this run (a failure of the run only for a "
            "source named in EDGEGUARD_BASELINE_REQUIRED_SOURCES):\n%s",
            "\n".join(f"  {task_id:<36} {reason}" for task_id, reason in undelivered),
        )

    violations: list[str] = []
    summary: list[str] = []
    for name, outcome in outcomes.items():
        items = _delivered_items(outcome)
        if not items:
            continue
        task_id, source_name = outcome["task_id"], str(outcome["status"].get("source") or name)
        src = get_source(source_name)
        if src is None:
            violations.append(
                f"[INV-6] {task_id} delivered {items:,} items under the source name '{source_name}', which "
                f"src/source_registry.py does not know: no Source node holds them ({_POSTCHECK_RUNBOOK})."
            )
            continue
        edges = sourced_from.get(src.canonical_id, 0)
        reports = report_edges.get(src.canonical_id, 0)
        summary.append(f"{src.canonical_id} {edges:,}/{items:,}" + (f" (+{reports:,} report)" if reports else ""))
        if source_delivery_verdict(items, edges) is False:
            violations.append(
                f"[INV-6] {src.canonical_id}: {edges:,} SOURCED_FROM edges for the {items:,} items {task_id} "
                f"delivered in this run ({edges / items:.3f}; at least {SOURCE_DELIVERY_MIN_SHARE} required). Items "
                "were lost in the MISP push or in full_neo4j_sync: compare the collector's count with the source's "
                "MISP events, clear the collector task alone when MISP lacks them, then full_neo4j_sync with its "
                f"downstream tasks ({_POSTCHECK_RUNBOOK})."
            )

    keyed = {source for keyed_source in KEYED_SOURCES for source in keyed_source.sources}
    named = sorted(name for name in required_sources() if name in keyed)  # source_key_check ignores the rest
    for name in named:
        if name not in _BASELINE_COLLECTOR_TASKS:
            logger.info(
                "[BASELINE-POSTCHECK] INV-6: %s (EDGEGUARD_BASELINE_REQUIRED_SOURCES) is not judged: the baseline "
                "DAG has no collector for it",
                name,
            )
    required = [name for name in named if name in _BASELINE_COLLECTOR_TASKS]
    for name in required:
        outcome = outcomes.get(name)
        if _delivered_items(outcome):
            continue  # judged by (a)
        src = get_source(name)
        canonical = src.canonical_id if src else name
        edges = sourced_from.get(canonical, 0)
        if edges == 0:
            task_id = _BASELINE_COLLECTOR_TASKS[name]
            violations.append(
                f"[INV-6] {name} is named in EDGEGUARD_BASELINE_REQUIRED_SOURCES and {canonical} holds no "
                f"SOURCED_FROM edge ({task_id}: {_undelivered_reason(outcome) or 'delivered 0 items'}). Correct the "
                f"cause (key, outage), clear {task_id} alone, then full_neo4j_sync with its downstream tasks "
                f"({_POSTCHECK_RUNBOOK})."
            )
    logger.info(
        "[BASELINE-POSTCHECK] INV-6 delivery (SOURCED_FROM edges / items delivered): %s; required sources: %s",
        ", ".join(summary) or "no collector delivered",
        ", ".join(required) or "none",
    )
    return violations


# INV-7 (2026-11-28): the collectors that push report records, by their name in ``_BASELINE_COLLECTOR_TASKS``, and the
# report source of their records; the limit of each statement (seconds, as the acceptance script's HTTP statements).
_REPORT_COLLECTORS: dict[str, str] = {"otx": "alienvault_otx", "cisa_ics": "cisa_ics"}
_POSTCHECK_STATEMENT_TIMEOUT = 180


def _postcheck_rows(session, query: str, parameters: Optional[dict] = None) -> list[dict]:
    """The rows of a report statement, read in full (the result is consumed), under the postcheck's limit."""
    return [
        dict(r) for r in session.run(query, parameters=parameters or {}, timeout=_POSTCHECK_STATEMENT_TIMEOUT).data()
    ]


def _postcheck_row(session, query: str, parameters: Optional[dict] = None) -> dict:
    rows = _postcheck_rows(session, query, parameters)
    return rows[0] if rows else {}


def _whole(value) -> Optional[int]:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _report_record_violations(session, context, outcomes: dict[str, dict]) -> tuple[list[str], str]:
    """INV-7 (2026-11-28): the report records the collectors pushed to MISP in this run reached the graph as report
    nodes. Judged only for a report collector (OTX, CISA ICS) whose status says it pushed records
    (``report_counts.records`` above 0); returns the violations and the text the all-OK line shows.

    Per judged source (its label ``ThreatReport`` / ``VulnerabilityAdvisory``), with the ``report_records`` of the
    ``full_neo4j_sync`` XCom (``_sync_xcom``) and the collector's ``report_counts``:
    (a) the XCom holds no ``report_records`` (the sync did not read the reports): a violation;
    (b) the label's nodes are not the records the sync wrote or found unchanged: a violation on a fresh baseline,
        a WARNING on an additive one (the graph keeps what earlier runs wrote);
    (c) rejected or invalid report rows on a fresh baseline: a violation (EdgeGuard wrote every record itself). An
        item of MISP's report answer that is no report row (``report_items_unreadable``) is no row EdgeGuard wrote:
        a WARNING, as is a row whose record another listed row also holds (``duplicate``: one node, never written
        or unchanged twice); a record either hides is judged by (d) and (g);
    (d) fewer nodes than the records the collector settled in MISP (added + updated + unchanged) less the rejected
        rows: a violation; more nodes are legitimate after a resumed collector;
    (g) record references cited by the source's items that resolve to no report node and are on neither of the
        collectors' lists (``report_pending``, ``report_not_in_misp``, read from the checkpoint): a violation on a
        fresh baseline, a WARNING on an additive one.
    Over the whole graph: (e) a text over its cap or raw text on a report node or an edge incident to one, and
    (f) text, a sector label or an edge with stated text on a restricted report: violations (the statements of
    acceptance checks 17e and 17f, ``report_graph_checks``). The records still pending and those given up are
    listed in a WARNING, and a check whose set is empty ("not exercised") is a WARNING. One INFO line gives the
    counts per source."""
    import report_graph_checks as rgc

    judged: dict[str, dict] = {}
    for name, source in _REPORT_COLLECTORS.items():
        outcome = outcomes.get(name) or {}
        counts = (outcome.get("status") or {}).get("report_counts")
        records = _whole(counts.get("records")) if isinstance(counts, dict) else None
        if records:
            judged[source] = {"task_id": outcome.get("task_id"), "counts": counts}
    if not judged:
        logger.info(
            "[BASELINE-POSTCHECK] INV-7 report records: not judged, no report collector pushed records in this run"
        )
        return [], "INV-7 not judged"

    dag_run = context.get("dag_run")
    raw_conf = getattr(dag_run, "conf", None) if dag_run else None
    fresh = _is_truthy_conf_value((raw_conf if isinstance(raw_conf, dict) else {}).get("fresh_baseline"))
    ti = context.get("ti") or context.get("task_instance")
    try:
        sync_xcom = ti.xcom_pull(task_ids="full_neo4j_sync") if ti is not None else None
    except Exception as e:  # API drift: the XCom then counts as missing
        logger.warning("[BASELINE-POSTCHECK] XCom pull for full_neo4j_sync failed: %s", type(e).__name__)
        sync_xcom = None
    synced_records = sync_xcom.get("report_records") if isinstance(sync_xcom, dict) else None
    unreadable_items = sync_xcom.get("report_items_unreadable") if isinstance(sync_xcom, dict) else None
    unreadable_items = unreadable_items if isinstance(unreadable_items, dict) else {}
    try:
        from baseline_checkpoint import load_checkpoint

        state = rgc.report_state_refs(load_checkpoint())
        state_read = True
    except Exception as e:  # the lists then exclude nothing, and (g) only warns
        logger.warning(
            "[BASELINE-POSTCHECK] INV-7: the collectors' record lists could not be read: %s", type(e).__name__
        )
        state, state_read = rgc.report_state_refs({}), False

    violations: list[str] = []
    warnings: list[str] = []
    strict = violations if fresh else warnings
    counts_row = _postcheck_row(session, rgc.REPORT_NODE_COUNTS_QUERY)
    refs_rows = {
        r.get("source"): r
        for r in _postcheck_rows(session, rgc.REFS_RESOLVE_QUERY, rgc.refs_resolve_params(rgc.excluded_refs(state)))
    }
    xcom_missing = not isinstance(synced_records, dict)
    if xcom_missing:
        violations.append(
            "[INV-7] full_neo4j_sync returned no report_records although "
            + ", ".join(sorted(str(j["task_id"]) for j in judged.values()))
            + " pushed report records in this run: the sync that ran did not read MISP's Event Reports. Deploy the "
            f"current code, then clear full_neo4j_sync with its downstream tasks ({_POSTCHECK_RUNBOOK})."
        )
        synced_records = {}

    summary: list[str] = []
    for source, info in sorted(judged.items()):
        label = rgc.REPORT_LABELS[source]
        task_id, counts = info["task_id"], info["counts"]
        nodes = _whole(counts_row.get(label))
        rows = synced_records.get(source) if isinstance(synced_records.get(source), dict) else {}
        written, unchanged = _whole(rows.get("written")), _whole(rows.get("unchanged"))
        rejected, invalid = _whole(rows.get("rejected")) or 0, _whole(rows.get("invalid")) or 0
        settled = sum(_whole(counts.get(k)) or 0 for k in ("reports_added", "reports_updated", "reports_unchanged"))
        lists = state.get(source) or {}
        pending, not_in_misp = lists.get("pending") or [], lists.get("not_in_misp") or []
        synced = (written or 0) + (unchanged or 0)
        summary.append(
            f"{source} nodes {nodes if nodes is not None else 'unknown'} / synced {synced} / settled {settled}, "
            f"pending {len(pending)}, not in MISP {len(not_in_misp)}"
        )
        if nodes is None:
            violations.append(f"[INV-7] {source}: the count of {label} nodes could not be read ({_POSTCHECK_RUNBOOK}).")
            continue
        if not xcom_missing and (written is None or unchanged is None):
            violations.append(
                f"[INV-7] {source}: the sync's report_records give no written / unchanged count for it "
                f"({_POSTCHECK_RUNBOOK})."
            )
        elif not xcom_missing and nodes != synced:
            strict.append(
                f"[INV-7] {source}: {nodes:,} {label} nodes and {synced:,} records the sync wrote or found unchanged "
                f"({written:,} written, {unchanged:,} unchanged): grep -F '[REPORT-SYNC' in the full_neo4j_sync log, "
                f"then clear full_neo4j_sync with its downstream tasks ({_POSTCHECK_RUNBOOK})."
            )
        if fresh and rejected + invalid > 0:
            violations.append(
                f"[INV-7] {source}: {rejected:,} rejected and {invalid:,} invalid report rows in the sync of a fresh "
                "baseline, whose records EdgeGuard wrote itself: grep -F '[REPORT-SYNC-REJECTED]' and "
                f"grep -F '[REPORT-SYNC-INVALID]' in the full_neo4j_sync log ({_POSTCHECK_RUNBOOK})."
            )
        duplicate = _whole(rows.get("duplicate")) or 0
        if duplicate:
            warnings.append(
                f"[INV-7] {source}: {duplicate:,} report row(s) whose record another listed row also holds (one node "
                "each, not counted as written or unchanged): grep -F '[REPORT-SYNC-DUPLICATE]' in the "
                "full_neo4j_sync log names the records and their events."
            )
        items = _whole(unreadable_items.get(source)) or 0
        if items:
            warnings.append(
                f"[INV-7] {source}: {items:,} item(s) of MISP's report answers are no report rows and were not read "
                "(no row EdgeGuard wrote; a record one hides counts against the settled records and the cited refs): "
                f"grep -F '[REPORT-SYNC-ITEM]' in the full_neo4j_sync log names the events ({_POSTCHECK_RUNBOOK})."
            )
        if nodes < settled - rejected:
            violations.append(
                f"[INV-7] {source}: {nodes:,} {label} nodes for the {settled:,} records {task_id} settled in MISP in "
                f"this run (added, updated or unchanged), less {rejected:,} rejected rows: records MISP holds did not "
                f"reach the graph. Clear full_neo4j_sync with its downstream tasks ({_POSTCHECK_RUNBOOK})."
            )
        ref_row = refs_rows.get(source) or {}
        unresolved = _whole(ref_row.get("unresolved")) if ref_row else 0
        if unresolved is None:
            violations.append(f"[INV-7] {source}: the record references could not be counted ({_POSTCHECK_RUNBOOK}).")
        elif unresolved:
            message = (
                f"[INV-7] {source}: {unresolved:,} record refs cited by the source's items have no {label} node and "
                "are on neither report_pending nor report_not_in_misp (e.g. "
                + ", ".join(str(x) for x in (ref_row.get("examples") or [])[:5])
                + f"): their records did not reach the graph ({_POSTCHECK_RUNBOOK})."
            )
            (strict if state_read else warnings).append(message)
        if pending or lists.get("given_up"):
            logger.warning(
                "[BASELINE-POSTCHECK] INV-7 %s: %d record(s) on report_pending (%s), %d given up (%s)",
                source,
                len(pending),
                ", ".join(pending[:20]) or "none",
                len(lists.get("given_up") or []),
                ", ".join((lists.get("given_up") or [])[:20]) or "none",
            )

    params = {label: rgc.node_params(label) for label in rgc.REPORT_NODE_LABELS}
    text_nodes = {lb: _postcheck_row(session, rgc.TEXT_NODES_QUERIES[lb], params[lb]) for lb in rgc.REPORT_NODE_LABELS}
    text_edges = {lb: _postcheck_row(session, rgc.TEXT_EDGES_QUERIES[lb], params[lb]) for lb in rgc.REPORT_NODE_LABELS}
    restricted = {lb: _postcheck_row(session, rgc.RESTRICTED_QUERIES[lb], params[lb]) for lb in rgc.REPORT_NODE_LABELS}
    over_cap = rgc.text_defects(text_nodes, text_edges)
    if over_cap is None or over_cap:
        violations.append(
            f"[INV-7] report text: {over_cap if over_cap is not None else 'uncounted'} values over their cap or raw text "
            "on report nodes or their edges (acceptance check report_text_within_cap lists them). A report's text must "
            f"never reach the graph uncut ({_POSTCHECK_RUNBOOK})."
        )
    restricted_defects = rgc.restricted_defects(restricted)
    if restricted_defects is None or restricted_defects:
        violations.append(
            f"[INV-7] restricted reports: {restricted_defects if restricted_defects is not None else 'uncounted'} "
            "defects (keys outside the restricted schema, sector labels, edges with stated text; acceptance check "
            f"restricted_reports_carry_no_text lists them). Amber or red text must not reach the graph "
            f"({_POSTCHECK_RUNBOOK})."
        )
    if not any((_whole(text_nodes[lb].get("cut_descriptions")) or 0) for lb in rgc.REPORT_NODE_LABELS):
        warnings.append("[INV-7] the text cap is not exercised: no report node's description is over 500 characters.")
    if not any((_whole(restricted[lb].get("restricted_nodes")) or 0) for lb in rgc.REPORT_NODE_LABELS):
        warnings.append("[INV-7] the restricted report rule is not exercised: no report is amber or red.")
    for source in judged:
        if not _whole((refs_rows.get(source) or {}).get("refs")):
            warnings.append(
                f"[INV-7] {source}: the record references are not exercised: no item cites a report record."
            )
    if not state_read:
        warnings.append("[INV-7] the collectors' record lists could not be read: nothing was excluded from the refs.")
    for line in warnings:
        logger.warning("[BASELINE-POSTCHECK] %s", line)
    logger.info("[BASELINE-POSTCHECK] INV-7 report records: %s%s", "; ".join(summary), "" if fresh else " (additive)")
    return violations, "INV-7 " + "; ".join(summary)


def assert_baseline_postconditions(**context):
    """PR-N21: post-baseline data-integrity assertion.

    After enrichment_jobs runs, certain invariants MUST hold or the
    baseline is silently broken (the 2026-04-22 cloud Campaign = 0
    incident shape). Pre-N21, exit-code-only success checks let an
    empty Campaign label slip through with the DAG status green; ops
    discovered the gap only via manual Cypher inspection.

    Invariants checked (each fails the DAG with an actionable message):

      [INV-1] Campaign > 0 IFF there are qualifying actors.
        If the graph carries actors with campaign evidence (a malware attributed
        to them or, since 2026-10-16, used by them, and an active indicator of that
        malware; since 2026-11-06 an indicator of a shared malware only through a
        link a record reporting it cites; ``campaign_evidence.QUALIFYING_ACTORS_QUERY``)
        but no Campaigns materialized, ``build_campaign_nodes`` raised an exception
        that was swallowed before PR-N21 (now re-raised).

      [INV-2] Indicator > 0.
        Sync produced data. Zero Indicators means the sync silently
        wrote nothing — either MISP empty, allowlist mismatch, or
        per-batch silent drop.

      [INV-3] Source > 0.
        Bootstrap created the Source nodes. Zero Sources means
        ``ensure_sources()`` never ran.

      [INV-4] ATT&CK shape (2026-11-02, ``_attack_shape_violations``).
        Every kill-chain phase whose Tactic exists has its IN_TACTIC, every
        ``uses_techniques`` claim whose Technique exists its mitre_explicit
        EMPLOYS_TECHNIQUE (ThreatActor) or IMPLEMENTS_TECHNIQUE (Malware, Tool);
        on an unlimited run the claims themselves are present as well. Since
        2026-11-30 every technique pair an OTX report states has its link
        (check 19a's count; not judged without OTX report nodes).

      [INV-5] CVE score coverage (2026-11-02, ``_cve_score_violations``).
        When NVD delivered in this run: at least half of NVD's non-rejected
        CVEs (from 100) have a CVSS sub-node.

      [INV-6] Delivery (2026-11-02, ``_source_delivery_violations``).
        What each collector of this run delivered reached its Source node
        (SOURCED_FROM >= 0.9 x its count), and every source named in
        ``EDGEGUARD_BASELINE_REQUIRED_SOURCES`` holds data; the collectors
        that delivered nothing are listed in one WARNING table. Since
        2026-11-28 the edges of the source's items only, never those of
        its report nodes.

      [INV-7] Report records (2026-11-28, ``_report_record_violations``).
        When the OTX or CISA ICS collector pushed report records in this
        run: the sync read them (its XCom holds ``report_records``), the
        report nodes are the records it wrote (fresh baseline; a WARNING
        on an additive one), no row was rejected or invalid (fresh), no
        fewer nodes than the records MISP settled, every record an item
        cites has its node unless a collector listed it as pending or
        not in MISP (fresh; a WARNING on an additive one), no report
        text over its cap and no text on a restricted report.

    INV-4 to INV-6 run the statements of ``graph_shape_checks`` that the
    acceptance script runs, INV-7 those of ``report_graph_checks``. A failed run keeps the baseline lock
    (``baseline_release_lock`` runs only after a successful run);
    docs/RUNBOOK.md § 7d gives the recovery of each invariant.

    PR-N27 (Bravo's 2026-04-23 post-mortem follow-up): pre-N27 the task
    was gated by ``trigger_rule=NONE_FAILED_MIN_ONE_SUCCESS`` (PR-N24 H2)
    which works for partial enrichment failures BUT NOT for upstream sync
    failures. When ``full_neo4j_sync`` failed entirely, ALL downstream
    tasks were ``upstream_failed`` and postcheck was silently skipped —
    operators couldn't tell "Campaign=0 because invariant violated" from
    "Campaign=0 because enrichment never ran". Now ``ALL_DONE`` + the
    sentinel below: postcheck always runs, detects upstream-failed state,
    emits a clean diagnostic, and exits without double-firing.
    """
    from campaign_evidence import QUALIFYING_ACTORS_QUERY, SHARED_MALWARE_QUERY, shared_malware_names
    from campaign_evidence import params as campaign_params
    from config import campaign_shared_malware_actors
    from neo4j_client import Neo4jClient

    # PR-N27 sentinel: detect upstream-failed state and emit a clean
    # operator-facing diagnostic instead of running invariants on a
    # half-filled graph (which would trivially fire INV-1/2/3 with
    # misleading messages — the cause is upstream, not a real breach).
    ti = context.get("task_instance")
    if ti is not None:
        try:
            dag_run = ti.get_dagrun()
            # PR-N26 multi-agent audit ROUND 2 (2026-04-23, 6-of-7 agent
            # corroboration): inspect ONLY the critical-chain tasks, NOT
            # the full transitive upstream. See the
            # ``_BASELINE_CRITICAL_CHAIN`` constant at the top of this
            # module for the full history of why (short version: Bugbot
            # round 2 caught that ``get_flat_relatives(upstream=True)``
            # catches Tier 1/2 collector failures, which use
            # ``trigger_rule=ALL_DONE`` on purpose and must NOT cascade).
            upstream_states: dict[str, str] = {}
            for upstream_task_id in _BASELINE_CRITICAL_CHAIN:
                try:
                    upstream_ti = dag_run.get_task_instance(upstream_task_id)
                    upstream_states[upstream_task_id] = getattr(upstream_ti, "state", None) or "<missing>"
                except Exception as _ti_err:
                    upstream_states[upstream_task_id] = f"<lookup-failed:{type(_ti_err).__name__}>"

            failed_or_skipped = {
                k: v for k, v in upstream_states.items() if v in ("failed", "upstream_failed", "skipped")
            }
            if failed_or_skipped:
                logger.error(
                    "[BASELINE-POSTCHECK-SKIPPED] upstream task(s) did not succeed — "
                    "invariants would be trivially violated for upstream reasons, NOT "
                    "a real data-integrity breach. State table: %s. The run ends success "
                    "(a skipped leaf counts): this line shows the failure. "
                    "To debug: inspect the failed upstream task's log first.",
                    upstream_states,
                )
                # PR-N27 Bugbot round 1 (2026-04-23, HIGH): bare ``return``
                # lands postcheck in state=SUCCESS, which DEFEATS PR-N26
                # Fix A's intent. ``baseline_complete`` uses
                # ``NONE_FAILED_MIN_ONE_SUCCESS`` which evaluates ONLY its
                # direct parent (postcheck). If postcheck is SUCCESS,
                # baseline_complete runs and echoes "BASELINE Complete!"
                # on top of an upstream-failed run — the exact silent-
                # success regression Fix A was supposed to eliminate.
                #
                # Fix: raise ``AirflowSkipException`` so postcheck lands
                # as ``skipped``. Then baseline_complete's
                # NONE_FAILED_MIN_ONE_SUCCESS evaluates: "no direct parent
                # failed (skipped ≠ failed), at least one succeeded
                # (skipped ≠ success — FALSE)" → baseline_complete also
                # gets skipped. 2026-10-16: the run ends success, not
                # failed (a skipped leaf counts; RUNBOOK § 7c, Airflow 2).
                raise AirflowSkipException(
                    f"[BASELINE-POSTCHECK-SKIPPED] upstream failure propagation: "
                    f"{upstream_states}. Postcheck skipped so downstream "
                    "baseline_complete also skips; the run ends success, see the state table."
                )
        except AirflowSkipException:
            # Let the skip propagate through Airflow's state machine —
            # don't swallow it in the broad ``except`` below.
            raise
        except Exception as _ctx_err:
            # Context introspection is best-effort — if Airflow internals
            # change shape we don't want to BLOCK the invariant check that
            # would have run anyway.
            # Airflow 3's RuntimeTaskInstance has no get_dagrun(): on the 2026-10-12 smoke run
            # this branch logged "running invariants anyway", the invariants passed on the synced
            # graph and the run ended success with run_enrichment_jobs failed. The chain tasks'
            # states in this run decide (``_live_task_states``); without them, the XCom markers the
            # chain tasks return on success. FAIL (not skip) when one did not succeed: Airflow
            # derives the run state from the leaf tasks, and a skipped leaf counts as success.
            logger.warning(
                "[BASELINE-POSTCHECK] upstream-state introspection failed (%s: %s); checking the chain's task states instead.",
                type(_ctx_err).__name__,
                _ctx_err,
            )
            chain_states = _live_task_states(context, sorted(_BASELINE_CRITICAL_CHAIN))
            if chain_states is not None:
                not_succeeded = {task: state for task, state in chain_states.items() if state != "success"}
                if not_succeeded:
                    raise AirflowException(
                        f"[BASELINE-POSTCHECK] upstream task(s) did not succeed: {not_succeeded} — {_POSTCHECK_RESUME}"
                    )
            missing: list[str] = []
            for upstream_task_id in sorted(_BASELINE_CRITICAL_CHAIN) if chain_states is None else []:
                try:
                    marker = ti.xcom_pull(task_ids=upstream_task_id)
                except Exception as _xcom_err:
                    logger.warning("[BASELINE-POSTCHECK] XCom pull for %s failed: %s", upstream_task_id, _xcom_err)
                    marker = None
                if not marker:
                    missing.append(upstream_task_id)
            if missing:
                raise AirflowException(
                    f"[BASELINE-POSTCHECK] upstream task(s) {missing} did not succeed (no XCom marker) — {_POSTCHECK_RESUME}"
                )

    client = Neo4jClient()
    violations = []
    try:
        _connect_or_fail(client)
        with client.driver.session() as session:
            # INV-1: Campaign > 0 iff there are QUALIFYING ThreatActors.
            #
            # History:
            # - Bugbot round 1 (PR #105, HIGH): pre-fix version chained
            #   ``MATCH (m)-[:ATTRIBUTED_TO]->(a) WITH count(*) MATCH
            #   (c:Campaign)`` which returned ZERO ROWS when Campaign=0
            #   (second MATCH on empty label eliminated all tuples).
            #   Violation silently skipped — exact bug the invariant
            #   exists to catch.
            # - Bugbot round 2 (PR #105, MEDIUM): naive
            #   ``count(ATTRIBUTED_TO edges) > 0`` was a FALSE-POSITIVE
            #   risk. ``build_campaign_nodes`` only creates Campaigns for
            #   actors with BOTH a Malware attribution AND at least one
            #   active Indicator linked via INDICATES (enrichment_jobs.py:
            #   296: ``WHERE size(malware_list) > 0 AND indicator_total > 0``).
            #   A graph with ATTRIBUTED_TO edges but no active Indicators
            #   is a LEGITIMATE zero-Campaign outcome — INV-1 firing on
            #   that state would falsely block the DAG.
            #
            # Fix: mirror ``build_campaign_nodes``'s exact qualifying-actor
            # condition. Independent count queries (one row each, no
            # silent-skip risk).
            # 2026-10-16: the condition is read from ``campaign_evidence``, the module the builder
            # reads it from: an actor qualifies with an ATTRIBUTED_TO or a USES_MALWARE link to a
            # malware that an active indicator INDICATES. An actor with only USES_MALWARE has a
            # campaign since then; the inline query, which read ATTRIBUTED_TO only, missed it.
            # 2026-11-06: the shared malware come from the builder's query and setting
            # (``EDGEGUARD_CAMPAIGN_SHARED_MALWARE_ACTORS``), so the count is the builder's.
            row = session.run(SHARED_MALWARE_QUERY, min_actors=campaign_shared_malware_actors()).single()
            shared_malware = shared_malware_names(row["malware"] if row else None)
            row = session.run(QUALIFYING_ACTORS_QUERY, **campaign_params(shared_malware)).single()
            qualifying = int((row["qualifying_actors"] if row else 0) or 0)

            # 2026-12-24: only EdgeGuard's own; one another system created says nothing of the builder.
            row = session.run(
                "MATCH (c:Campaign) WHERE c.edgeguard_managed = true RETURN count(c) AS campaigns"
            ).single()
            camps = int((row["campaigns"] if row else 0) or 0)

            if qualifying > 0 and camps == 0:
                violations.append(
                    f"[INV-1] {qualifying} qualifying ThreatActors exist (a Malware ATTRIBUTED_TO "
                    "or USES_MALWARE + active Indicator via INDICATES) but Campaign count = 0. "
                    "build_campaign_nodes silently produced no campaigns. "
                    "Check Airflow log for the underlying exception (PR-N21 made enrichment_jobs re-raise)."
                )

            # INV-2: Indicator > 0
            row = session.run("MATCH (i:Indicator) RETURN count(i) AS n").single()
            ind_count = int((row["n"] if row else 0) or 0)
            if ind_count == 0:
                violations.append(
                    "[INV-2] Indicator count = 0. Sync silently wrote no data — check MISP "
                    "allowlist (EDGEGUARD_TRUSTED_MISP_ORG_UUIDS) and `[MERGE-INEFFECTIVE]` log lines."
                )

            # INV-3: Source > 0
            row = session.run("MATCH (s:Source) RETURN count(s) AS n").single()
            src_count = int((row["n"] if row else 0) or 0)
            if src_count == 0:
                violations.append(
                    "[INV-3] Source count = 0. ensure_sources() never bootstrapped. "
                    "Run `python -m src.neo4j_client --bootstrap-sources` and re-trigger enrichment."
                )

            # INV-4 to INV-6 (2026-11-02): the links the writers derive from the claims on the nodes, the
            # CVE scores and what this run's collectors delivered. INV-3 holds once the sync connects
            # (``ensure_sources`` creates every Source node before an event is read).
            outcomes = _baseline_collector_outcomes(context)
            unlimited = get_baseline_config(context=context)[0] is None
            violations.extend(
                _attack_shape_violations(session, unlimited=unlimited, mitre_items=_delivered_items(outcomes["mitre"]))
            )
            violations.extend(_cve_score_violations(session, nvd_items=_delivered_items(outcomes["nvd"])))
            violations.extend(_source_delivery_violations(session, outcomes))
            # INV-7 (2026-11-28): the report records the collectors pushed reached the graph as report nodes.
            report_violations, report_summary = _report_record_violations(session, context, outcomes)
            violations.extend(report_violations)

        if violations:
            joined = "\n  - " + "\n  - ".join(violations)
            logger.error("[BASELINE-POSTCHECK] %d invariant violation(s):%s", len(violations), joined)
            invariants = sorted({v[1 : v.index("]")] for v in violations if v.startswith("[") and "]" in v})
            raise AirflowException(
                f"Baseline post-check failed ({len(violations)} violations) — {', '.join(invariants)}. "
                "DAG marked FAILED so the operator sees this immediately. Details above. The baseline lock stays "
                "held (baseline_release_lock runs only after a successful run): "
                f"{_POSTCHECK_RUNBOOK} gives the recovery of each invariant."
            )

        logger.info(
            "[BASELINE-POSTCHECK] all invariants OK — Indicator=%d Source=%d (plus Campaign>0 iff qualifying "
            "actors>0); %s",
            ind_count,
            src_count,
            report_summary,
        )
    finally:
        client.close()


# ---- Baseline tasks ----

baseline_misp_health = PythonOperator(
    task_id="misp_health_check",
    python_callable=assert_misp_preflight,
    execution_timeout=timedelta(minutes=5),
    dag=baseline_dag,
)


def _baseline_source_key_check(**context) -> None:
    """Report which keyed sources will deliver, before anything is locked or wiped.

    A key the provider rejects otherwise shows up hours into the run as skipped tasks
    (OTX, VirusTotal, AbuseIPDB, and ThreatFox, URLhaus and MalwareBazaar, which share the
    abuse.ch key) or as a failed NVD task after ``baseline_clean`` wiped the stores. The
    report is one line per key in the task log. The run stops here
    only for a key state that would stop it later anyway (a rejected NVD key) or for a
    source the operator declared mandatory (``EDGEGUARD_BASELINE_REQUIRED_SOURCES``); a
    missing or rejected key of an optional source never blocks, and neither does a provider
    that cannot be reached.

    2026-12-21: it also loads the canonical threat-actor reference. Without it the run's full sync
    refuses to start (``MISPToNeo4jSync.run``), which would be hours after the wipe.
    """
    from canonical_threat_actors import ReferenceUnavailable, load_canonical_reference
    from source_key_check import LOG_PREFIX, baseline_blockers, check_source_keys, log_report

    statuses = check_source_keys()
    log_report(statuses, logger)
    blockers = baseline_blockers(statuses)
    for blocker in blockers:
        logger.error("%s BLOCKER %s", LOG_PREFIX, blocker)
    try:
        reference = load_canonical_reference()
    except ReferenceUnavailable as e:
        raise AirflowException(
            f"The canonical threat-actor reference is unavailable ({e}), so this baseline could not sync to Neo4j; "
            "nothing was locked or wiped. Restore the file (EDGEGUARD_CANONICAL_THREAT_ACTORS; unset or empty: the "
            "shipped src/reference/canonical_threat_actors.json) and trigger the baseline again."
        ) from e
    logger.info("Canonical threat-actor reference %s: %d actors", reference.version, reference.actor_count)
    if blockers:
        raise AirflowException(
            f"{len(blockers)} source API key problem(s) would stop or hollow this baseline; nothing was locked or "
            "wiped. Correct the key(s) listed above and trigger the baseline again."
        )


baseline_source_keys = PythonOperator(
    task_id="source_key_check",
    python_callable=_baseline_source_key_check,
    execution_timeout=timedelta(minutes=5),
    retries=0,
    dag=baseline_dag,
)


def _baseline_run_holder(context) -> dict:
    """``{"dag_id", "run_id"}`` of the current DAG run, for the baseline lock."""
    dag_run = context.get("dag_run")
    run_id = getattr(dag_run, "run_id", None) or context.get("run_id") or ""
    dag_id = getattr(dag_run, "dag_id", None) or getattr(context.get("dag"), "dag_id", None) or "edgeguard_baseline"
    return {"dag_id": str(dag_id), "run_id": str(run_id)}


def _baseline_acquire_lock(**context) -> None:
    """Acquire ``checkpoints/baseline_in_progress.lock`` for this DAG run (Issue #57).

    Runs before the destructive ``baseline_clean`` step. The scheduled DAGs check the
    sentinel at task start (``baseline_skip_reason``) and skip while it is held; the
    holder's liveness is the DAG-run state through the Airflow REST API, with the sentinel
    age as fallback (see ``src/baseline_lock.py``). Idempotent for the same run id, so a
    retry or a manual re-run of this task succeeds. A task of a scheduled DAG that is
    already running when the lock is taken keeps running to its end; preflight check [5]
    (scripts/preflight_baseline.sh) fails while one of the five scheduled DAGs has a running run.
    """
    from baseline_lock import acquire_baseline_lock, baseline_lock_path, is_baseline_running

    holder = _baseline_run_holder(context)
    if not holder["run_id"]:
        raise AirflowException("baseline_acquire_lock: the task context carries no run_id")
    if acquire_baseline_lock(holder=holder):
        logger.info(
            "[BASELINE] Baseline lock acquired for DAG run %s/%s at %s",
            holder["dag_id"],
            holder["run_id"],
            baseline_lock_path(),
        )
        # Self-check before the destructive step: the collectors of this run ask the same
        # question with the same identity. If the lock just taken would make them stand
        # down, fail here — before ``baseline_clean`` wipes anything — instead of running
        # a baseline that collects nothing.
        from baseline_lock import baseline_skip_reason

        blocked = baseline_skip_reason(own_holder=holder)
        if blocked is not None:
            raise AirflowException(
                "baseline_acquire_lock: the lock held by this run would skip this run's own collectors "
                f"({blocked}). Refusing to continue to the destructive step."
            )
        return
    existing = is_baseline_running()
    raise AirflowException(
        f"Another baseline holds {baseline_lock_path()} ({existing}). Wait for it to finish; "
        "if it is stale, remove the sentinel and re-trigger."
    )


def _baseline_release_lock(**context) -> None:
    """Release the sentinel written by ``_baseline_acquire_lock``; never fails the run."""
    try:
        from baseline_lock import release_baseline_lock

        release_baseline_lock(holder=_baseline_run_holder(context))
    except Exception:
        logger.warning("[BASELINE] Releasing the baseline lock failed", exc_info=True)


def _retake_baseline_lock(holder: dict, step: str, before: str) -> None:
    """Take the baseline lock again for this DAG run before ``step`` goes on to ``before`` (2026-10-16).

    A refusal of ``baseline_clean`` before the wipe releases the lock
    (``_release_lock_on_pre_wipe_refusal``), so a run that goes on afterwards must hold it again:
    ``baseline_clean``, cleared after an environment fix, takes it before the wipe, and
    ``baseline_start`` takes it before the collectors and the full sync, which also covers a
    ``baseline_clean`` marked success by hand. A ``baseline_start`` marked success by hand takes
    nothing; the collectors then refuse while no baseline holds the lock, and ``full_neo4j_sync``,
    ``build_relationships`` and ``run_enrichment_jobs`` unless this run holds it
    (``_require_baseline_lock``).
    Idempotent while this run holds the lock; refuses while another DAG run or a legacy
    process-held sentinel holds it. ``baseline_acquire_lock`` refuses a context without a run id, so no such run
    reaches this step; it is a no-op there.
    """
    if not holder["run_id"]:
        return
    from baseline_lock import acquire_baseline_lock, is_baseline_running

    if not acquire_baseline_lock(holder=holder):
        raise AirflowException(
            f"{step}: another baseline holds the baseline lock ({is_baseline_running()}); this run stops "
            f"before {before}. Wait for that baseline to finish (or remove a stale sentinel), then clear this task."
        )


baseline_acquire_lock_task = PythonOperator(
    task_id="baseline_acquire_lock",
    python_callable=_baseline_acquire_lock,
    execution_timeout=timedelta(minutes=2),
    dag=baseline_dag,
)

baseline_release_lock_task = PythonOperator(
    task_id="baseline_release_lock",
    python_callable=_baseline_release_lock,
    execution_timeout=timedelta(minutes=2),
    # Only after a successful chain: a failed run keeps the lock so that clearing the failed task
    # resumes the same run under the mutex (see src/baseline_lock.py for how the sentinel is reaped).
    trigger_rule=TriggerRule.ALL_SUCCESS,
    dag=baseline_dag,
)


def _baseline_start_summary(**context):
    """Print baseline config at run-time so it shows clearly in the Airflow log.

    PR-K1 §1-8: the old contract cleared baseline checkpoints on EVERY
    run — including additive ones. That killed the resume path that
    ``update_source_checkpoint`` was designed to provide: if a tier-1
    collector fails at page 50 of a 730-day run, the next retry
    should start from page 51, NOT page 1. Unconditional clearing
    meant operators paid the full baseline cost again on every
    interruption + resume.

    The fix: only wipe checkpoints on **fresh-baseline** runs. The
    fresh-baseline path's own ``_baseline_clean`` task already wipes
    via ``_wipe_checkpoints()`` *before* this task runs, so
    ``_baseline_start_summary`` is now **read-only on checkpoint
    state** (never writes to it). Additive baselines preserve
    whatever checkpoint state is on disk, enabling proper resume.

    Operators who WANT to wipe on an additive run can do so by hand
    (``rm checkpoints/baseline_checkpoint.json``) before triggering
    the DAG. The DAG will no longer silently wipe on their behalf.

    Incremental state (OTX modified_since cursor, MITRE ETag) is
    never touched by this task. On a fresh-baseline run,
    ``baseline_clean.py::_wipe_checkpoints()`` wipes EVERYTHING
    unconditionally (baseline + incremental) — there is no opt-in
    to preserve incremental cursors on the fresh-baseline path
    today. PR-K1 §2-8 (the cursor-handoff design) is deferred to a
    follow-up PR; the existing "fresh-baseline = true clean slate"
    operator invariant is preserved here.

    2026-10-16: the task first takes the baseline lock again for this run (``_retake_baseline_lock``):
    after a refusal of ``baseline_clean`` before the wipe the lock is released, and a
    ``baseline_clean`` marked success by hand would otherwise start the collectors without it.
    """
    _retake_baseline_lock(_baseline_run_holder(context), "baseline_start", "the collectors")
    limit, baseline_days = get_baseline_config(context)

    # PR-C v2 audit fix (Bugbot HIGH on commit 951b163, same-pattern as
    # _baseline_clean below): ``dag_run.conf`` can be ``None`` in Airflow 3.x
    # when triggered without config. Coalesce defensively.
    dag_run = context.get("dag_run")
    raw_conf = getattr(dag_run, "conf", None) if dag_run else None
    conf = raw_conf if isinstance(raw_conf, dict) else {}

    # PR-F5: validate (already run by get_baseline_config above for the
    # same dag_run, but the duplicate marker line in the log helps
    # operators trace the full sequence of conf-consumption sites).
    _validate_baseline_dag_conf(conf, source_label="_baseline_start_summary")

    # PR-K1 §1-8: NO checkpoint clearing here. Fresh-baseline runs
    # already had their checkpoints wiped by ``_baseline_clean``.
    # Additive runs must preserve checkpoint state for resume.
    #
    # PR-K1 Bugbot round-1 (Medium): use the shared
    # ``_is_truthy_conf_value`` helper (line ~1890) instead of inline
    # ``str(...).lower() in (...)``. The helper accepts ``"on"``,
    # strips whitespace, and handles ``True`` / ``int(1)`` explicitly
    # — mirroring ``_baseline_clean``'s parse exactly. PR-F8 extracted
    # this helper SPECIFICALLY to prevent drift between the two
    # truthy-parse sites; re-introducing inline parsing here would
    # reproduce the exact class of bug the helper was built to prevent
    # (operator passes ``{"fresh_baseline": "on"}``, ``_baseline_clean``
    # wipes correctly, but ``_baseline_start_summary`` logs misleading
    # "preserving checkpoints").
    is_fresh_baseline = _is_truthy_conf_value(conf.get("fresh_baseline"))
    if is_fresh_baseline:
        logger.info("[BASELINE] Fresh-baseline: checkpoints already cleared by _baseline_clean task (PR-K1 §1-8)")
    else:
        logger.info(
            "[BASELINE] Additive baseline: preserving checkpoints for resume (PR-K1 §1-8). "
            "To wipe checkpoints, trigger with dag_run.conf={'fresh_baseline': 'true'}."
        )

    logger.info("=" * 55)
    logger.info("EdgeGuard BASELINE Collection Started")
    logger.info(f"  Started at    : {datetime.now(timezone.utc).isoformat()} UTC")
    logger.info(f"  Item limit    : {limit or 'UNLIMITED (collecting everything)'}")
    logger.info(f"  History window: {baseline_days} days")
    if baseline_days < 365:
        logger.warning(
            "  WARNING: baseline_days=%s is below recommended 730. "
            "This will collect significantly fewer items. "
            "Check EDGEGUARD_BASELINE_DAYS env var and BASELINE_DAYS Airflow Variable.",
            baseline_days,
        )
    logger.info("")
    logger.info("To change before triggering:")
    logger.info("  Airflow UI → Admin → Variables")
    logger.info("  BASELINE_COLLECTION_LIMIT = 0   (unlimited) or N")
    logger.info("  BASELINE_DAYS             = 730 (2 years, recommended)")
    logger.info("  Or set env on Airflow container (overrides Variables):")
    logger.info("  EDGEGUARD_BASELINE_DAYS=7  EDGEGUARD_BASELINE_COLLECTION_LIMIT=1000")
    # PR-K1 Bugbot round-2 (Medium): the previous hint
    #   ``To wipe incremental cursors too: {"clear_checkpoints": "all"}``
    # was misleading after PR-K1 §1-8 removed the only consumer of
    # the ``clear_checkpoints`` key. The fresh-baseline path always
    # wipes everything via ``_wipe_checkpoints(include_incremental=True)``
    # in baseline_clean.py — there is no per-key control today.
    # Surface the actual mechanism instead so operators don't follow
    # a no-op instruction.
    logger.info('  Fresh-baseline (wipe Neo4j + MISP + checkpoints): {"fresh_baseline": "true"}')
    logger.info("=" * 55)
    # XCom marker read by _require_baseline_start: present only when this task ran to the end,
    # which (ALL_SUCCESS) only happens after baseline_clean succeeded.
    return {"started": True, "limit": limit, "baseline_days": baseline_days, "fresh_baseline": is_fresh_baseline}


baseline_start = PythonOperator(
    task_id="baseline_start",
    python_callable=_baseline_start_summary,
    execution_timeout=timedelta(minutes=2),
    dag=baseline_dag,
)


def _enforce_dag_backup_gate(conf: dict, wipe_scope: str = "edgeguard") -> None:
    """Backup-timestamp gate for the destructive DAG path (2026-06).

    The PR-F2 gate (refuse a fresh-baseline wipe without a recent backup
    recorded in ``EDGEGUARD_LAST_BACKUP_AT``) used to run ONLY inside the
    CLI wrapper ``edgeguard fresh-baseline``. Anyone triggering the DAG
    directly (Airflow UI "Trigger w/ Config", REST API, ``airflow dags
    trigger``) bypassed it entirely — the documented trigger path in this
    DAG's own docstring was ungated. This helper closes that hole while
    keeping every legitimate path working:

      - ``backup_check_passed_cli`` conf key → the CLI wrapper already ran
        the gate client-side before triggering; honor it. The container env
        may legitimately lack ``EDGEGUARD_LAST_BACKUP_AT`` in that flow.
        Under ``wipe_scope="all"`` it is honored only together with
        ``backup_check_wipe_scope: "all"``, which the CLI sends when its gate
        applied the whole-database rule below (2026-12-03); otherwise the gate
        runs here.
      - ``skip_backup_check`` conf key → explicit operator bypass for
        UI/API triggers, mirroring the CLI flag. Logged loudly.
      - clean-install auto-skip (PR-F3 parity): when the wipe of
        ``wipe_scope`` has nothing to lose, no backup is required
        (``baseline_clean.clean_install_skips_backup_gate``): all probes
        succeeded, no EdgeGuard node in Neo4j and no EdgeGuard event in MISP,
        and under ``wipe_scope="all"`` no node at all in Neo4j (a database
        holding only nodes of other producers is not a clean install). A
        FAILED probe, or an unreadable total node count under
        ``wipe_scope="all"``, does NOT auto-skip — fail-closed.
      - otherwise: enforce ``baseline_clean.check_recent_backup_timestamp``
        against the container environment (compose passes
        ``EDGEGUARD_LAST_BACKUP_AT`` through ``x-common-env``).

    Raises ``AirflowException`` when the gate refuses.
    """
    attested = _is_truthy_conf_value(conf.get("backup_check_passed_cli", False))
    attested_scope = str(conf.get("backup_check_wipe_scope") or "").strip().lower()
    if attested and wipe_scope == "all" and attested_scope != "all":
        # 2026-12-03: an attestation without the whole-database scope came from a gate that applied
        # the EdgeGuard-only clean-install rule (or was written by hand), which lets a database holding
        # only nodes of other producers through; the wipe under wipe_scope=all deletes those nodes.
        logger.warning(
            "BACKUP GATE: conf attestation backup_check_passed_cli=true does not cover wipe_scope=all "
            "(backup_check_wipe_scope=%r) — running the backup gate here.",
            attested_scope or None,
        )
        attested = False
    if attested:
        # WARNING (not INFO) on purpose: this is an UNVERIFIABLE attestation —
        # a bare conf key the gate must take on faith. The legitimate setter is
        # `edgeguard fresh-baseline` after its host-side gate ran, but the key
        # is replayable from any past dag_run's conf in the Airflow UI, so the
        # bypass must be visible to log-level-based audit review just like
        # skip_backup_check below.
        logger.warning(
            "BACKUP GATE SKIPPED on conf attestation backup_check_passed_cli=true "
            "(normally set by `edgeguard fresh-baseline` after its host-side gate "
            "ran — NOT verifiable here). If this trigger was hand-crafted or a "
            "replayed conf, make sure a recent backup actually exists (docs/BACKUP.md)."
        )
        return
    if _is_truthy_conf_value(conf.get("skip_backup_check", False)):
        logger.warning(
            "BACKUP GATE BYPASSED via dag_run.conf {'skip_backup_check': true}. "
            "Proceeding WITHOUT a verified backup — this is an audited operator "
            "decision; make sure a restore path exists (docs/BACKUP.md)."
        )
        return

    from baseline_clean import (
        check_recent_backup_timestamp,
        clean_install_skips_backup_gate,
        probe_baseline_state,
    )

    # Clean-install auto-skip (PR-F3 parity with the CLI path,
    # src/edgeguard.py cmd_fresh_baseline): nothing the wipe deletes exists
    # → a backup gate would only block first-time setup. The CLI and this
    # gate share one rule (baseline_clean.clean_install_skips_backup_gate):
    # every probe succeeded (probe_baseline_state() reports failed probes
    # via ok=False with count=0 rather than raising, and a failed probe is
    # NOT evidence of a clean install — fail-closed), neo4j_count==0 and
    # misp_count==0, with the checkpoint COUNT deliberately NOT considered
    # (leftover cursor files on an emptied graph are exactly the case to
    # allow without ceremony). 2026-12-03: under wipe_scope=all the wipe
    # deletes every node, so the whole database must be empty too — the
    # EdgeGuard-only counts let a database holding only ResilMesh nodes
    # through as a "clean install" and wipe it without a backup.
    try:
        state = probe_baseline_state()
        if clean_install_skips_backup_gate(state, wipe_scope):
            logger.info(
                "BACKUP GATE: clean install detected (all probes succeeded; Neo4j and MISP empty%s) "
                "— EDGEGUARD_LAST_BACKUP_AT not required.",
                ", no node at all in Neo4j" if wipe_scope == "all" else "",
            )
            return
        if wipe_scope == "all" and state.neo4j_ok and state.neo4j_count == 0 and state.misp_count == 0:
            logger.info(
                "BACKUP GATE: no EdgeGuard data, but wipe_scope=all deletes every Neo4j node and the "
                "database holds %s — not a clean install, enforcing the gate.",
                f"{state.neo4j_total_count:,} node(s)" if state.neo4j_total_ok else "an unreadable number of nodes",
            )
    except Exception as e:
        # Backstop only — probe failures normally surface via ok-flags, not
        # exceptions. Either way: probe failure ≠ clean install (fail-closed).
        logger.warning("BACKUP GATE: clean-install probe failed (%s) — enforcing the gate.", e)

    gate_error = check_recent_backup_timestamp()
    if gate_error is not None:
        raise AirflowException(
            "BASELINE_CLEAN refused: the destructive wipe requires a recent backup.\n"
            f"{gate_error}\n"
            "Options: set EDGEGUARD_LAST_BACKUP_AT in .env and RECREATE the "
            "container (`docker compose up -d airflow` — plain `restart` does "
            "NOT re-read .env interpolations; see docs/BACKUP.md), trigger via "
            "`edgeguard fresh-baseline` (which runs this gate with blast-radius "
            "display + typed confirmation), or — only if you accept the risk — "
            're-trigger with conf {"fresh_baseline": true, "skip_backup_check": true}.'
        )


@contextlib.contextmanager
def _release_lock_on_pre_wipe_refusal(holder: dict):
    """Release this run's baseline lock when a check of ``baseline_clean`` refuses before the wipe (2026-10-16).

    The checks (a ``fresh_baseline`` typo, ``wipe_scope``, the backup gate) run after
    ``baseline_acquire_lock``. A refusal wipes nothing, and the fix for a conf mistake is a new run
    (``dag_run.conf`` is fixed per run); but a failed run keeps its sentinel until the 48 h age cap,
    so the lock refused the corrected run and stood the scheduled DAGs down meanwhile.
    ``source_key_check`` stops before the lock for the same reason. A run that goes on after the
    refusal takes the lock again: ``baseline_clean`` before the wipe, ``baseline_start`` before the
    collectors (``_retake_baseline_lock``).
    """
    try:
        yield
    except AirflowException as exc:
        try:
            from baseline_lock import release_baseline_lock

            release_baseline_lock(holder=holder)
        except Exception:
            logger.warning("[BASELINE] Releasing the baseline lock after a refusal failed", exc_info=True)
        raise AirflowException(
            f"{exc}\nNothing was wiped and this run released the baseline lock: correct the cause and "
            "trigger the baseline again. After an environment fix (the backup timestamp), clearing "
            "baseline_clean in this run also works: it takes the lock again before the wipe."
        ) from exc


def _baseline_clean(**context):
    """Optional baseline_clean step — runs the destructive 3-step wipe
    (Neo4j + MISP + checkpoints) IFF ``dag_run.conf={"fresh_baseline": true}``.

    Default behavior: no-op + log "baseline mode is additive (fresh_baseline
    not set)". This preserves the existing baseline DAG semantics for
    operators who trigger via the Airflow UI without a conf — the previous
    behavior (only checkpoints cleared) becomes the explicit "additive
    baseline" path.

    To trigger a true fresh baseline:
        airflow dags trigger edgeguard_baseline --conf '{"fresh_baseline": true}'
        # OR via Airflow UI → Trigger DAG w/ Config → paste the JSON above

    The CLI wrapper ``edgeguard fresh-baseline`` (added in PR-C) sets this
    conf automatically so operators don't have to remember the JSON.

    PR-C audit fix (Cross-Checker HIGH H3): closed the CLI ↔ DAG drift
    where the in-process ``--fresh-baseline`` (retired 2026-11-02) did the
    destructive clean and the DAG had no equivalent. This task is the one
    caller of ``baseline_clean.reset_baseline_data``.
    """
    # PR-C v2 audit fix (Bugbot HIGH on commit 951b163): ``dag_run.conf``
    # can be ``None`` in Airflow 3.x when the DAG is triggered via the UI
    # without providing configuration (the common additive-mode path).
    # The previous expression
    #   ``context.get("dag_run").conf if context.get("dag_run") else {}``
    # evaluated ``.conf`` even when ``.conf is None`` — which is a valid
    # value for an unconfigured trigger — and then ``conf.get("fresh_baseline")``
    # raised ``AttributeError: 'NoneType' object has no attribute 'get'``,
    # crashing the baseline_clean task on every additive-mode invocation.
    # Coalesce ``None`` to ``{}`` so the additive-mode path returns cleanly.
    dag_run = context.get("dag_run")
    raw_conf = getattr(dag_run, "conf", None) if dag_run else None
    conf = raw_conf if isinstance(raw_conf, dict) else {}

    # PR-F5: validate conf keys BEFORE consuming fresh_baseline. The
    # 2026-04-19 incident (operator typo'd ``{"days": 730}`` and the
    # missing ``fresh_baseline: true`` was silently ignored, running
    # additive instead of destructive) is the exact failure mode this
    # warning catches. See ``_validate_baseline_dag_conf`` for rationale.
    _validate_baseline_dag_conf(conf, source_label="_baseline_clean")

    # PR-F8 / Logic Tracker audit (HIGH): the PR-F5 validator LOGS a
    # warning but the DAG still runs. The 2026-04-19 incident will
    # repeat: operator types ``{"fresh": true, "days": 730}``, gets
    # 3 warning log lines nobody reads, the DAG runs ADDITIVE (green,
    # no wipe, no error), and the typo goes undiagnosed for days.
    #
    # Fix: when a typo'd key UNAMBIGUOUSLY maps to ``fresh_baseline``
    # in the typo map AND the typo'd value is truthy, refuse to run.
    # Destructive-vs-additive ambiguity is exactly the case where
    # "log and continue" is wrong — forcing the operator to re-trigger
    # with corrected JSON prevents silent mis-classification.
    #
    # We ONLY fail-fast on ``fresh_baseline`` typos. Other typos
    # (e.g., ``days`` → ``baseline_days``) fall through to the
    # existing WARN — non-destructive defaults are safe to recover
    # from, but a skipped wipe is not (operator MAY have intended
    # additive; cannot distinguish automatically).
    #
    # 2026-10-16: a refusal before the wipe releases this run's baseline lock (see
    # ``_release_lock_on_pre_wipe_refusal``), so the corrected trigger is not refused by it.
    holder = _baseline_run_holder(context)
    with _release_lock_on_pre_wipe_refusal(holder):
        _fail_fast_on_typo_d_fresh_baseline(conf)

    # PR-C v2 audit fix (Bug Hunter B1, comprehensive 7-agent audit):
    # ``bool(conf.get("fresh_baseline", False))`` is wrong for the Airflow
    # Trigger-DAG-with-Config UI — operators commonly type quoted bools
    # like ``{"fresh_baseline": "false"}`` or ``{"fresh_baseline": "0"}``,
    # both of which are truthy under Python's ``bool(str)``. That would
    # silently perform a destructive Neo4j+MISP wipe on a single typo,
    # nuking ~350K nodes on a baseline-loaded graph.
    #
    # Explicit parse: only Python ``True`` or the string forms
    # ``"true"`` / ``"1"`` / ``"yes"`` / ``"on"`` (case- and whitespace-
    # insensitive) are accepted. Everything else — including the
    # explicit-falsy strings — is treated as additive.
    # PR-C v3.6 audit fix (Bugbot MED on commit fdf14c1, type-symmetry):
    # the previous parse accepted string ``"1"`` but rejected integer
    # ``1`` because ``1 is True`` evaluates to False in Python (identity
    # vs equality). The asymmetry was surprising — operators using the
    # Airflow REST API to trigger with ``{"fresh_baseline": 1}`` got
    # silent additive mode instead of the expected destructive wipe.
    # Accept ``1`` (int) symmetric with ``"1"`` (str) by checking for
    # ``True`` OR ``int 1`` explicitly.
    #
    # PR-F8 Bugbot Medium (commit d356112): the inline parse was
    # DUPLICATED in ``_is_truthy_conf_value`` (which the fail-fast
    # guard uses). Two copies risks drift — if one is updated without
    # the other, the fail-fast guard and the actual fresh_baseline
    # parse disagree on what's "truthy", silently re-enabling the
    # destructive-vs-additive mismatch this PR exists to prevent.
    # Fix: use ``_is_truthy_conf_value`` at the consumption site so
    # both paths share a single source of truth.
    fresh_baseline = _is_truthy_conf_value(conf.get("fresh_baseline", False))

    if not fresh_baseline:
        logger.info("=" * 70)
        logger.info("BASELINE_CLEAN: skipped (fresh_baseline conf not set — additive mode).")
        logger.info('To trigger a destructive clean: dag_run.conf = {"fresh_baseline": true}')
        logger.info("Or via the CLI wrapper: edgeguard fresh-baseline --days <N>")
        logger.info("=" * 70)
        return

    # 2026-10-16: the wipe_scope check runs before the backup gate (it ran after it, inside the
    # wipe's try block) so that both refusals release the lock like the typo check above.
    wipe_scope = str(conf.get("wipe_scope") or "edgeguard").strip().lower()
    with _release_lock_on_pre_wipe_refusal(holder):
        if wipe_scope not in ("edgeguard", "all"):
            raise AirflowException(f"wipe_scope must be 'edgeguard' or 'all', got {wipe_scope!r}")
        # Backup-timestamp gate (2026-06): UI/API-triggered destructive wipes
        # used to bypass the PR-F2 gate that the CLI wrapper enforces. Raises
        # AirflowException when no recent backup is recorded (see helper).
        # 2026-12-03: the scope decides what a clean install is (wipe_scope=all
        # deletes every node, not only EdgeGuard's).
        _enforce_dag_backup_gate(conf, wipe_scope)

    # Lazy import — keep DAG-parse-time minimal, only load the destructive
    # helper when actually used.
    try:
        from baseline_clean import BaselineCleanError, reset_baseline_data
    except ImportError as e:
        raise AirflowException(f"baseline_clean module unavailable: {e}") from e

    # 2026-10-16: a refusal above released the lock; this task cleared after an environment fix
    # takes it again before anything is wiped (idempotent while this run holds it).
    _retake_baseline_lock(holder, "baseline_clean", "the wipe")

    try:
        if wipe_scope == "all":
            logger.warning(
                "[BASELINE] wipe_scope=all — deleting EVERY node in the database, including nodes created by "
                "other producers on a shared database"
            )
        result = reset_baseline_data(wipe_scope=wipe_scope)
        # 2026-11-02: the counts the wipe reported (the Neo4j clear of the scope, the MISP deletes), not
        # the pre-wipe probe's, which counted the EdgeGuard-managed nodes only (also under
        # wipe_scope=all) and every MISP event once per index page.
        logger.info("BASELINE_CLEAN: %s", result.deleted_summary())
    except BaselineCleanError as e:
        # Fail the DAG hard — collectors MUST NOT run on a half-cleaned state.
        # The downstream tasks (baseline_start + tier1_core onward) will be
        # marked upstream_failed by Airflow's default trigger rule. Operator
        # sees one red task with the actual error.
        raise AirflowException(f"BASELINE_CLEAN failed: {e}") from e


baseline_clean_task = PythonOperator(
    task_id="baseline_clean",
    python_callable=_baseline_clean,
    # Generous timeout: a 730-day baseline can have ~8K MISP events; deletes
    # are paginated 500/round at ~50ms/delete, but MISP deletes an event's
    # attributes inside the request, and the OTX event of a 730-day baseline
    # holds ~150K attributes (other sources' events are split; one delete may wait
    # EDGEGUARD_MISP_DELETE_TIMEOUT_SEC, 900 s); the batched Neo4j wipe of
    # ~2.7M relationships takes ~5 min, plus the verify poll (2026-10).
    execution_timeout=timedelta(minutes=60),
    # PR-C v2 audit fix (Prod Readiness F1, comprehensive 7-agent audit):
    # baseline_dag's default_args set retries=1, which would re-execute the
    # destructive wipe on a verify-poll timeout. The wipe is idempotent
    # (re-wiping an empty graph is a no-op), but burns ~12-15 min and
    # obscures the original failure in the log. Override to 0 — operators
    # who need a re-wipe should re-trigger the DAG explicitly.
    retries=0,
    # Explicit trigger rule: do not race a flaky baseline_misp_health retry.
    # Only run after misp_health has fully succeeded.
    trigger_rule=TriggerRule.ALL_SUCCESS,
    dag=baseline_dag,
)


# Tier 1 — Core intelligence (rate-limited APIs).
#
# **trigger_rule = ALL_DONE (deliberate, preserved across PR-F4):** each
# tier-1 collector hits a DIFFERENT external API (CISA's, MITRE's, OTX's,
# NVD's). When one source's API has a transient outage, the OTHER three
# should still run — losing 1/4 of a baseline is much better than losing
# all of it. ALL_DONE is what gives us that multi-source resilience.
# Do NOT change to ALL_SUCCESS without explicit discussion: that would
# cascade-skip downstream collectors on any single-source flake.
#
# PR-F4 (2026-04-20, Vanko's overnight baseline observation): collectors
# now run **SEQUENTIALLY** (cisa → mitre → otx → nvd) instead of in
# parallel. Rationale:
#
#   The 2026-04-19 overnight 730-day baseline run hit ~14.7% MISP push
#   failure rate on NVD (13,620 of 92,620 attributes lost as silent HTTP
#   500s) when all four tier1 collectors hammered MISP simultaneously.
#   Bravo's investigation (Slack 2026-04-20 01:09 UTC) traced this to
#   PHP-FPM worker exhaustion in MISP's AppModel.php under concurrent
#   write load — symptom is ``Cannot use a scalar value as an array``
#   warnings + 500s on edit-event calls.
#
#   The push-batch chunking (``EDGEGUARD_MISP_PUSH_BATCH_SIZE``, default
#   500) and inter-batch throttle (``EDGEGUARD_MISP_BATCH_THROTTLE_SEC``,
#   default 5s) were already in place — they bound per-request size but
#   not per-event total size, and don't address concurrent writers.
#
#   Sequencing tier1 cuts the simultaneous-writer count from 4 → 1
#   without any MISP server changes (the upstream image is fragile and
#   not under our control). Trade-off: total runtime grows by ~30-60min
#   (CISA + MITRE no longer overlap with OTX/NVD), but those small
#   collectors complete in <1min combined, so the real cost is OTX+NVD
#   no longer overlapping (~3h+5h = 8h vs. previous max(3h, 5h) = 5h).
#
# **Order rationale (cisa → mitre → otx → nvd):** the order is mostly
# aesthetic — small-first reads more naturally in the Airflow grid view.
# It does NOT give us automatic fast-fail because the ALL_DONE trigger
# rule (correctly preserved for multi-source resilience above) means
# downstream tasks run regardless of upstream success/failure. Operators
# monitoring a live run can intervene manually if CISA fails fast and
# the failure looks chain-wide (MISP completely down), but this is an
# operator-discretion benefit, not a DAG-automatic one. The real value
# of PR-F4 is halved MISP write concurrency; the order is incidental.
#
# **What this DOES NOT fix:** the per-event-grows-with-size cost on a
# single oversized event (MISP edit-event loads the entire event for
# dedup; cost grows linearly with existing attribute count). MISPWriter
# bounds it: past EDGEGUARD_MISP_EVENT_SPLIT_ABOVE (20000) attributes a
# source/date event continues in -part2, -part3 ... (not OTX; Issue #61).
#
# Tier2 has no order inside the group. Its feeds write small events except
# URLhaus's first push after a wipe (~63,000 URLs, ~4 parts). 2026-10: all 7 at
# once pushed MISP php-fpm past its memory limit (HTTP 502), and a daily
# catch-up run plus OTX, VT and NVD hit the airflow container's limit, so
# every collector of every DAG takes a slot of COLLECTOR_POOL: at most
# EDGEGUARD_COLLECTOR_POOL_SLOTS (default 4) run at once. Tier1 runs one
# collector at a time, so it holds one slot.
with TaskGroup("tier1_core", dag=baseline_dag, default_args={"trigger_rule": TriggerRule.ALL_DONE}) as baseline_tier1:
    bl_otx = PythonOperator(
        task_id="collect_otx",
        pool=COLLECTOR_POOL,
        python_callable=run_baseline_otx,
        execution_timeout=timedelta(hours=5),
        dag=baseline_dag,
    )
    bl_nvd = PythonOperator(
        task_id="collect_nvd",
        pool=COLLECTOR_POOL,
        python_callable=run_baseline_nvd,
        execution_timeout=timedelta(hours=5),
        dag=baseline_dag,
    )
    bl_cisa = PythonOperator(
        task_id="collect_cisa",
        pool=COLLECTOR_POOL,
        python_callable=run_baseline_cisa,
        execution_timeout=timedelta(hours=2),
        dag=baseline_dag,
    )
    bl_mitre = PythonOperator(
        task_id="collect_mitre",
        pool=COLLECTOR_POOL,
        python_callable=run_baseline_mitre,
        execution_timeout=timedelta(hours=2),
        dag=baseline_dag,
    )

    # PR-F4: sequential dependency chain inside the TaskGroup.
    # cisa (~14s) → mitre (~28s) → otx (~3h) → nvd (~5h). The order is
    # mostly aesthetic; the real value is halving the MISP write
    # concurrency that triggered the 14.7% NVD loss. ALL_DONE trigger
    # rule (set on the TaskGroup default_args above) is preserved so a
    # single-source API flake doesn't cascade-skip the rest of tier1 —
    # see the comment block above the TaskGroup for full reasoning.
    bl_cisa >> bl_mitre >> bl_otx >> bl_nvd

# Tier 2 — Reputation & bulk feeds (after Tier 1; as many at once as the collector pool has free slots).
# ALL_DONE: Tier 1 tasks have no data dependency on each other; OTX (or NVD) failure must not
# skip Tier 2 as upstream_failed (see baseline DAG notes in docs/AIRFLOW_DAGS.md).
with TaskGroup(
    "tier2_feeds",
    dag=baseline_dag,
    default_args={"trigger_rule": TriggerRule.ALL_DONE},
) as baseline_tier2:
    bl_abuseipdb = PythonOperator(
        task_id="collect_abuseipdb",
        pool=COLLECTOR_POOL,
        python_callable=run_baseline_abuseipdb,
        execution_timeout=timedelta(hours=2),
        dag=baseline_dag,
    )
    bl_threatfox = PythonOperator(
        task_id="collect_threatfox",
        pool=COLLECTOR_POOL,
        python_callable=run_baseline_threatfox,
        execution_timeout=timedelta(hours=2),
        dag=baseline_dag,
    )
    bl_urlhaus = PythonOperator(
        task_id="collect_urlhaus",
        pool=COLLECTOR_POOL,
        python_callable=run_baseline_urlhaus,
        execution_timeout=timedelta(hours=2),
        dag=baseline_dag,
    )
    bl_feodo = PythonOperator(
        task_id="collect_feodo",
        pool=COLLECTOR_POOL,
        python_callable=run_baseline_feodo,
        execution_timeout=timedelta(hours=2),
        dag=baseline_dag,
    )
    bl_sslblacklist = PythonOperator(
        task_id="collect_sslblacklist",
        pool=COLLECTOR_POOL,
        python_callable=run_baseline_sslblacklist,
        execution_timeout=timedelta(hours=2),
        dag=baseline_dag,
    )
    # CISA ICS advisories — flag-guarded (EDGEGUARD_ENABLE_CISA_ICS, on by default); the
    # wrapper returns a skipped status when the flag is false, so the task is inert.
    bl_cisa_ics = PythonOperator(
        task_id="collect_cisa_ics",
        pool=COLLECTOR_POOL,
        python_callable=run_baseline_cisa_ics,
        execution_timeout=timedelta(hours=2),
        dag=baseline_dag,
    )
    # 2026-10: MalwareBazaar — flag-guarded (EDGEGUARD_ENABLE_MALWAREBAZAAR); the wrapper
    # returns a skipped status when the flag is off, so the task is inert.
    bl_malwarebazaar = PythonOperator(
        task_id="collect_malwarebazaar",
        pool=COLLECTOR_POOL,
        python_callable=run_baseline_malwarebazaar,
        execution_timeout=timedelta(hours=2),
        dag=baseline_dag,
    )

# 2026-12-21: the limit of the baseline's full sync is a setting. 12 h at most: with the collection (tier1 ~8 h, tier2
# ~2 h) and build_relationships and run_enrichment_jobs at their 5 h limits it uses the whole 32 h dagrun_timeout, with
# nothing left for the wipe and the short tasks; the default 6 h leaves the ~6 h of headroom counted at baseline_dag.
_BASELINE_SYNC_TIMEOUT_DEFAULT_HOURS = 6
_BASELINE_SYNC_TIMEOUT_MAX_HOURS = 12


def _baseline_sync_timeout_hours() -> int:
    """``EDGEGUARD_BASELINE_SYNC_TIMEOUT_HOURS`` in whole hours (default 6, at most 12; ``_timeout_hours``)."""
    return _timeout_hours(
        "EDGEGUARD_BASELINE_SYNC_TIMEOUT_HOURS",
        _BASELINE_SYNC_TIMEOUT_DEFAULT_HOURS,
        _BASELINE_SYNC_TIMEOUT_MAX_HOURS,
        "the tasks after it must end inside the 32 h dagrun_timeout",
    )


baseline_full_sync_task = PythonOperator(
    task_id="full_neo4j_sync",
    python_callable=run_baseline_full_sync,
    execution_timeout=timedelta(hours=_baseline_sync_timeout_hours()),
    # PR-N29 (Holistic H1, pre-baseline audit 2026-04-23): inherit
    # baseline_dag's ``retries: 1`` → override to 0 on the long, slow,
    # idempotent critical-chain tasks. A 6h task retrying once eats
    # 12h of the 32h dagrun_timeout — leaving insufficient headroom
    # for build_rels (5h) + enrich (5h) + the rest of the chain. The
    # sync task is idempotent (MERGEs with composite keys), so a
    # retry doesn't meaningfully raise the chance of eventual success
    # — it just doubles the wall-time cost. Better to fail cleanly
    # and have the operator investigate than to silently re-run and
    # crash the dagrun cap mid-enrichment.
    retries=0,
    trigger_rule=TriggerRule.ALL_DONE,
    dag=baseline_dag,
)

baseline_build_rels_task = PythonOperator(
    task_id="build_relationships",
    python_callable=run_baseline_build_relationships,
    # 2026-04-19 (Vanko's overnight baseline regression):
    # 45min was way too short for the 730-day baseline against an
    # already-populated graph (344K nodes + 555K edges). Both the
    # primary attempt AND the retry were killed by Airflow at exactly
    # 45min while Neo4j was simultaneously hitting
    # MemoryLimitExceededException — the subprocess never made
    # progress past the first batches.
    # The same 5h as the daily DAG's build_relationships: the baseline has at least as much to link.
    # Pair this bump with the NEO4J_TX_MEMORY_MAX 4g→8g default
    # bump in this same PR — without both, build_relationships
    # would still stall on transaction-memory exhaustion.
    execution_timeout=BUILD_RELATIONSHIPS_LIMIT,
    # PR-N29 (Holistic H1): retries=0 on the critical chain. See
    # full_neo4j_sync's retries=0 comment above for rationale.
    retries=0,
    # PR #35: NONE_FAILED_MIN_ONE_SUCCESS — run if the upstream
    # full_neo4j_sync didn't crash (success OR skipped, but not failed).
    # Default ALL_SUCCESS would block this task even when the sync
    # succeeded but a sibling collector failed and somehow propagated
    # upstream_failed through the group boundary. NONE_FAILED_MIN_ONE_SUCCESS
    # is the safe choice: still respects real sync failures, but no
    # false-positive blocks from collector glitches.
    trigger_rule=TriggerRule.NONE_FAILED_MIN_ONE_SUCCESS,
    dag=baseline_dag,
)

baseline_enrichment_task = PythonOperator(
    task_id="run_enrichment_jobs",
    python_callable=run_baseline_enrichment,
    execution_timeout=timedelta(hours=5),
    # PR-N29 (Holistic H1): retries=0 — same rationale as the two
    # upstream critical-chain tasks.
    retries=0,
    # PR #35: same rationale as build_relationships above.
    trigger_rule=TriggerRule.NONE_FAILED_MIN_ONE_SUCCESS,
    dag=baseline_dag,
)

# PR-N21: post-baseline data-integrity check. Asserts the invariants
# operators expect after a successful enrichment run. Without this, a
# silent ``Campaign = 0`` (the 2026-04-22 incident shape) shows the
# DAG green and the operator only finds out via manual Cypher days
# later.
#
# PR-N24 audit HIGH H2 (proactive 2026-04-22 Prod Readiness): pre-N24
# this used ``trigger_rule=ALL_SUCCESS`` with the rationale "if
# enrichment failed the postcheck is meaningless, so don't run." But
# the postcheck's INV-2 (Indicator > 0) and INV-3 (Source > 0) are
# UPSTREAM diagnostics — they answer "did sync produce data at all?"
# which is exactly what an operator needs to triage WHY enrichment
# failed (e.g. enrichment failed because Source=0 → mark_inactive
# silent skip → bootstrap_sources never ran). Skipping postcheck on
# enrichment failure hides the upstream cause.
#
# Fix: ``NONE_FAILED_MIN_ONE_SUCCESS`` matches the upstream
# ``baseline_full_sync_task`` and ``baseline_build_rels_task`` pattern.
# Postcheck runs whenever AT LEAST ONE upstream succeeded and NO
# upstream had a true failure → we get the diagnostic signal even
# when enrichment is the failed task. If everything upstream failed
# (no successes), the postcheck task is also skipped — correct.
baseline_postcheck_task = PythonOperator(
    task_id="baseline_postcheck",
    python_callable=assert_baseline_postconditions,
    execution_timeout=timedelta(minutes=10),
    # PR-N24 H2 used NONE_FAILED_MIN_ONE_SUCCESS — handles partial enrichment
    # failure (some sibling task failed but at least one succeeded). PR-N27
    # (Bravo's 2026-04-23 post-mortem follow-up) discovered that semantics
    # STILL silently skipped postcheck when ``full_neo4j_sync`` failed
    # entirely (downstream all upstream_failed → no upstream succeeded →
    # postcheck skipped). Operators couldn't distinguish "Campaign=0 because
    # invariant violated" from "Campaign=0 because enrichment never ran".
    #
    # ALL_DONE makes postcheck always run; the new sentinel inside
    # ``assert_baseline_postconditions`` detects upstream-failed state, emits
    # a clean diagnostic ([BASELINE-POSTCHECK-SKIPPED] log token), and exits
    # cleanly without double-firing AirflowException on top of an already-
    # failed upstream. Net: operators always get a postcheck log line for
    # every baseline run, regardless of upstream outcome.
    trigger_rule=TriggerRule.ALL_DONE,
    dag=baseline_dag,
)

baseline_complete = BashOperator(
    task_id="baseline_complete",
    bash_command="""
        echo "=========================================="
        echo "EdgeGuard BASELINE Complete!"
        echo "Finished at: $(date)"
        echo ""
        echo "Next steps:"
        echo "  - Run the acceptance check (scripts/verify_fresh_baseline.py)"
        echo "  - Unpause the scheduled DAGs that were paused for the baseline:"
        echo "  - edgeguard_pipeline    runs every 30min (OTX)"
        echo "  - edgeguard_medium_freq runs every 4h   (CISA, VT)"
        echo "  - edgeguard_low_freq    runs every 8h   (NVD)"
        echo "  - edgeguard_daily       runs at 02:00 UTC (all daily feeds)"
        echo "  - edgeguard_neo4j_sync  runs at 03:00 UTC (MISP→Neo4j+Enrich)"
        echo "=========================================="
    """,
    execution_timeout=timedelta(minutes=5),
    # PR #35 ORIGINALLY used ``ALL_DONE`` — the rationale was "the 'complete'
    # marker should always run so the operator gets a clear end-of-run signal
    # in the logs even if some upstream task failed." That rationale was
    # reasonable in isolation but turned out to DIRECTLY UNDERMINE the
    # PR-N21 invariant-check contract: ``baseline_postcheck_task`` uses
    # ``raise AirflowException`` on Campaign=0 / Indicator=0 etc. to FAIL
    # the DAG on silent data loss. With ``ALL_DONE`` on ``baseline_complete``,
    # the final task still emitted "BASELINE Complete!" to stdout even on
    # invariant violation, producing the exact "silent success" pattern we
    # had audited to eliminate.
    #
    # PR-N26 follow-up (Bravo's 2026-04-23 post-mortem on the 2026-04-22
    # 21:56 UTC run): the cloud-Neo4j Campaign=0 finding was diagnosed as
    # an upstream ``full_neo4j_sync`` failure (4 alienvault_otx placeholder
    # MERGE-REJECTs bubbled up as a task exception) that left every
    # downstream task in ``upstream_failed`` state — but ``baseline_complete``
    # fired anyway under ALL_DONE, making the whole DAG run look green in
    # one common monitoring view (final-task-state dashboards).
    #
    # Fix: ``NONE_FAILED_MIN_ONE_SUCCESS``. The task now only runs when
    # everything upstream succeeded — so:
    #   * Happy path: postcheck SUCCESS → baseline_complete runs → DAG SUCCESS
    #   * Sync failed: downstream upstream_failed → baseline_complete SKIPPED → DAG FAILED
    #   * Invariant failed: postcheck FAILED → baseline_complete SKIPPED → DAG FAILED
    #
    # Trade-off: on failed runs the bash echo is no longer emitted. Operators
    # should rely on the Airflow UI (task-state view) for "did it finish?",
    # not on grepping for the echo. The UI makes failure visible; the echo
    # was just a nice-to-have that turned out to be a correctness regression.
    trigger_rule=TriggerRule.NONE_FAILED_MIN_ONE_SUCCESS,
    dag=baseline_dag,
)


# ─────────────────────────────────────────────────────────────────────────────
# Baseline lock (Issue #57, closed 2026-10): ``baseline_acquire_lock`` writes the
# ``baseline_in_progress.lock`` sentinel with this DAG run as holder before the destructive
# ``baseline_clean`` step; ``baseline_release_lock`` removes it after a successful run. A failed run
# keeps the lock so that clearing the failed task resumes under the mutex (the liveness check keeps a
# failed run's sentinel until the age cap and prunes it once the run state is success). A refusal of
# ``baseline_clean`` before the wipe releases it instead; ``baseline_clean`` and ``baseline_start``
# take it again before the run goes on. The collectors refuse while no baseline holds it (another
# run's lock stands them down), and ``full_neo4j_sync``, ``build_relationships`` and
# ``run_enrichment_jobs`` refuse unless this run holds it (2026-10-16).
# The scheduled DAGs skip while the sentinel is held; in ``edgeguard_neo4j_sync`` every task that
# writes checks it at its start, not only ``check_sync_needed`` (2026-10-16). The earlier PID-based
# attempt failed because the task process that writes the sentinel exits while the DAG run
# continues; the holder's liveness is now the DAG-run state (Airflow REST API) with the sentinel
# age as fallback — see ``src/baseline_lock.py``.
# ─────────────────────────────────────────────────────────────────────────────


# Dependency chain (PR-C audit fix Cross-Checker HIGH H3,
# updated PR-F4 — tier1 is now sequential, see TaskGroup comment above):
# health → source keys (report; stops only on a blocker) → lock → clean (no-op unless
# fresh_baseline=true conf) → start → tier1
# (cisa→mitre→otx→nvd serial) → tier2 (collector pool) → full_sync → build_rels
# → enrich → done
(
    baseline_misp_health
    >> baseline_source_keys
    >> baseline_acquire_lock_task
    >> baseline_clean_task
    >> baseline_start
    >> baseline_tier1
    >> baseline_tier2
    >> baseline_full_sync_task
    >> baseline_build_rels_task
    >> baseline_enrichment_task
    >> baseline_postcheck_task  # PR-N21: invariant check, fails DAG on Campaign=0 etc.
    >> baseline_complete
)
# Released only after a successful run. A failed or timed-out run keeps the sentinel: clearing the
# failed task resumes the run under the mutex; an abandoned run's sentinel is reaped by the liveness
# check at the age cap (48 h default) or removed by the operator. Exception (2026-10-16): a refusal of
# ``baseline_clean`` before the wipe releases it (``_release_lock_on_pre_wipe_refusal``).
baseline_complete >> baseline_release_lock_task
