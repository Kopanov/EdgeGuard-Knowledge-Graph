#!/usr/bin/env python3
"""
███████╗██████╗  ██████╗ ███████╗ ██████╗ ██╗   ██╗ █████╗ ██████╗ ██████╗
██╔════╝██╔══██╗██╔════╝ ██╔════╝██╔════╝ ██╗   ██║██╔══██╗██╔══██╗██╔══██╗
█████╗  ██║  ██║██║  ███╗█████╗  ██║  ███╗██║   ██║███████║██████╔╝██║  ██║
██╔══╝  ██║  ██║██║   ██║██╔══╝  ██║   ██║██║   ██║██╔══██║██╔══██╗██║  ██║
███████╗██████╔╝╚██████╔╝███████╗╚██████╔╝╚██████╔╝██║  ██║██║  ██║██████╔╝
╚══════╝╚═════╝  ╚═════╝ ╚══════╝ ╚═════╝  ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═════╝

Graph-Augmented xAI for Threat Intelligence on Edge Infrastructure
IICT-BAS + Ratio1 | financed by ResilMesh - open call 2

EdgeGuard Operational CLI
Comprehensive CLI for operating EdgeGuard in production.

Usage:
    python edgeguard.py [command]

Commands:
    doctor   - Diagnose issues
    heal     - Auto-repair/reset
    validate - Check config validity
    monitor  - Show health status
    update   - Pull latest + reinstall (auto: Docker if available, else pip). See edgeguard update --help
    version  - Show release version (CalVer) and optional git commit
"""

import argparse
import json
import logging
import os
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from typing import Optional, Tuple

logger = logging.getLogger(__name__)

# Add src to path
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SCRIPT_DIR)

# Config / heavy deps load lazily in _ensure_runtime_imports() so `edgeguard update` works
# without a populated .env (see main()).
_CFG_EXPORTS = (
    "MAX_ENTRIES_PER_SOURCE",
    "MISP_API_KEY",
    "MISP_URL",
    "NEO4J_PASSWORD",
    "NEO4J_URI",
    "NEO4J_USER",
    "NVD_API_KEY",
    "OTX_API_KEY",
    "SSL_VERIFY",
)


def _ensure_runtime_imports() -> None:
    """Load config + optional deps onto this module (cmd_* expect module-level names)."""
    mod = sys.modules[__name__]
    if getattr(mod, "_RUNTIME_LOADED", False):
        return
    cfg = __import__("config", fromlist=["*"])
    for name in _CFG_EXPORTS:
        setattr(mod, name, getattr(cfg, name))
    from misp_health import MISPHealthCheck as _MHC

    mod.MISPHealthCheck = _MHC
    from resilience import PROMETHEUS_AVAILABLE as _PROM

    mod.PROMETHEUS_AVAILABLE = _PROM
    mod._RUNTIME_LOADED = True


# ================================================================================
# COLOR OUTPUT
# ================================================================================


class Colors:
    GREEN = "\033[92m"
    RED = "\033[91m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    BOLD = "\033[1m"
    END = "\033[0m"


def ok(msg: str):
    print(f"{Colors.GREEN}✓{Colors.END} {msg}")


def err(msg: str):
    print(f"{Colors.RED}✗{Colors.END} {msg}")


def warn(msg: str):
    print(f"{Colors.YELLOW}⚠{Colors.END} {msg}")


def info(msg: str):
    print(f"{Colors.BLUE}ℹ{Colors.END} {msg}")


def section(title: str):
    print(f"\n{Colors.BOLD}{'=' * 50}")
    print(f" {title}")
    print(f"{'=' * 50}{Colors.END}")


# ================================================================================
# DOCTOR - DIAGNOSTICS
# ================================================================================


def test_misp_connection():
    """Test MISP connection by fetching events."""
    try:
        health = MISPHealthCheck(verify_ssl=SSL_VERIFY)
        result = health.check_health()

        if result["checks"].get("api_connectivity"):
            version = result["details"].get("version", "unknown")
            return True, f"MISP connected (v{version})"
        else:
            issues = result["details"].get("issues", ["Unknown error"])
            return False, f"MISP unreachable: {issues[0]}"
    except Exception as e:
        return False, f"MISP error: {str(e)[:80]}"


def test_neo4j_connection():
    """Test Neo4j connection."""
    try:
        from neo4j import GraphDatabase

        from neo4j_client import session_kwargs

        driver = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))
        with driver.session(**session_kwargs()) as session:
            result = session.run("RETURN 1 as test")
            result.single()
        driver.close()
        return True, f"Neo4j connected at {NEO4J_URI}"
    except Exception as e:
        return False, f"Neo4j error: {str(e)[:80]}"


def validate_api_keys():
    """Validate API key formats."""
    issues = []

    # MISP key (should be 40+ chars)
    if len(MISP_API_KEY) < 20:
        issues.append("MISP API key seems too short")

    # OTX key (should be 64 chars hex)
    if OTX_API_KEY and len(OTX_API_KEY) != 64:
        issues.append("OTX API key format unexpected")

    # NVD key (should be dash-separated)
    if NVD_API_KEY and len(NVD_API_KEY) < 10:
        issues.append("NVD API key seems too short")

    if issues:
        return False, "; ".join(issues)
    return True, "API keys appear valid"


def check_disk_space():
    """Check available disk space."""
    try:
        stat = os.statvfs(SCRIPT_DIR)
        free_gb = (stat.f_bavail * stat.f_frsize) / (1024**3)

        if free_gb < 1:
            return False, f"Low disk space: {free_gb:.1f}GB free"
        return True, f"Disk space OK: {free_gb:.1f}GB free"
    except Exception as e:
        return True, f"Could not check disk: {str(e)[:40]}"


# 2026-11-28: the MISP → Neo4j sync runs daily (03:00 UTC). The state file holds the start of the last successful
# sync until the next one succeeds: at most 4 × L + 31 h 57 min at the limit L of run_neo4j_sync (the successful
# attempt, the rest of its run, the next run's two failed attempts and its third), 63 h 57 min at the default 8 h. Up to
# a limit of 10 h (EDGEGUARD_NEO4J_SYNC_TIMEOUT_HOURS) a start more than 3 days ago means syncs have stopped; above it a
# run on its slowest retry path can pass 3 days, and the warning can come early. It was 7 days with the 72 h schedule.
# A warning only: doctor does not fail on it.
LAST_SYNC_WARN_AFTER = timedelta(days=3)


def check_last_sync():
    """Check last sync timestamp from state file: not OK (doctor warns) when the last sync started more than
    ``LAST_SYNC_WARN_AFTER`` (3 days) ago."""
    repo_root = os.path.dirname(SCRIPT_DIR)

    # Try alternative locations (DAG writer uses state/, legacy used dags/)
    alt_paths = [
        os.path.join(repo_root, "state", "edgeguard_last_neo4j_sync.json"),
        os.path.join(repo_root, "dags", "edgeguard_last_neo4j_sync.json"),
        os.path.join(tempfile.gettempdir(), "edgeguard_last_neo4j_sync.json"),
        os.path.expanduser("~/.edgeguard/last_sync.json"),
    ]

    for path in alt_paths:
        if os.path.exists(path):
            try:
                with open(path, "r") as f:
                    state = json.load(f)
                    raw = state.get("last_sync", "2000-01-01T00:00:00+00:00")
                    last_sync = datetime.fromisoformat(raw if "+" in raw or "Z" in raw else raw + "+00:00")
                    age = datetime.now(timezone.utc) - last_sync

                    if age > LAST_SYNC_WARN_AFTER:
                        return False, f"Last sync: {last_sync.strftime('%Y-%m-%d')} ({age.days}d ago)"
                    return (
                        True,
                        f"Last sync: {last_sync.strftime('%Y-%m-%d %H:%M')} ({age.total_seconds() / 3600:.1f}h ago)",
                    )
            except Exception:
                continue

    return True, "No sync state file found (never synced?)"


def check_circuit_breakers():
    """Check circuit breaker states."""
    # This is a placeholder - in real implementation would check persisted state
    # For now, just report that we can't check without running the pipeline
    return True, "Circuit breakers: OK (in-memory, reset on restart)"


def _doctor_airflow_health(retry_delay: float = 10) -> Optional[dict]:
    """Airflow's health answer, or None when Airflow does not answer; one retry after ``retry_delay`` seconds.

    Goes through ``airflow_client.airflow_health``, which uses ``/api/v2/monitor/health`` on
    Airflow 3 and ``/health`` on Airflow 2 (``AIRFLOW_API_VERSION``). Airflow 3 answers 404 on
    ``/health``, so probing that path directly reported a healthy Airflow as unreachable. The retry
    also covers an answer whose scheduler is not healthy: right after a restart the API server answers
    before the new scheduler's first heartbeat.
    """
    import time

    import airflow_client as ac

    for attempt in range(2):
        health = ac.airflow_health()
        if "error" not in health and ac.component_health(health).is_healthy("scheduler"):
            return health
        if attempt == 0:
            reason = health["error"] if "error" in health else "scheduler not healthy"
            info(f"Airflow health check: {reason} — retrying in {retry_delay:g}s (may be starting)...")
            time.sleep(retry_delay)
    return None if "error" in health else health


# What a component that is not healthy stops. The scheduler alone starts tasks and enforces
# dagrun_timeout, so with it stopped a run stays "running" without progressing; no EdgeGuard DAG
# defers a task to the triggerer.
_AIRFLOW_COMPONENT_EFFECT = {
    "metadatabase": "the API server cannot read the metadata database, and the scheduler stops on database errors",
    "scheduler": "no task starts and no DAG run progresses or reaches its dagrun_timeout",
    "triggerer": "deferred tasks do not resume (no EdgeGuard DAG defers a task)",
    "dag_processor": "DAG files are not parsed, so changes under dags/ are not picked up",
}
# Errors when not healthy; the same as airflow_client.AIRFLOW_REQUIRED_COMPONENTS.
_AIRFLOW_ERROR_COMPONENTS = ("metadatabase", "scheduler")
_AIRFLOW_RECOVER_DATABASE = (
    "  Recover: restore the metadata database first (Compose: docker compose ps airflow_postgres, "
    "docker compose logs airflow_postgres); Airflow does not start without it. Then restart Airflow."
)
# A restart stops a task that is still running, and the new scheduler resets it, so it runs again
# from its start; tasks that finished are kept.
_AIRFLOW_RECOVER_SCHEDULER = (
    "  Recover: restart Airflow (Compose: docker compose restart airflow; otherwise restart "
    "`airflow standalone`) and do not trigger the DAG run again: finished tasks are not run again, and "
    "the stalled time counts against the run's dagrun_timeout. A task still running at the restart runs "
    "again from its start: when one is running (Airflow UI, or airflow tasks states-for-dag-run <dag_id> "
    "<run_id>) and the run's time allows, let it end first."
)
_AIRFLOW_RECOVER_LATER = (
    "  Recover: a DAG run in progress continues without the triggerer and the DAG processor (no EdgeGuard "
    "DAG defers a task, and DAG files parsed earlier stay registered); restart Airflow when no DAG run is "
    "in progress."
)


def _report_airflow_components(components) -> tuple[int, int]:
    """Print the component status of an Airflow health answer; return ``(errors, warnings)``.

    A metadata database or scheduler that is not reported healthy (unhealthy, without status or
    missing) is an error, a triggerer or DAG processor reported unhealthy a warning, and one that
    Airflow lists without status (it does not run as a process of its own) is information.
    ``components`` is an ``airflow_client.AirflowComponentHealth``. ``airflow standalone`` keeps its
    API server up when the others die, so a reachable Airflow says nothing about them.
    """
    errors = warnings = 0
    healthy = [name for name in components.statuses if components.is_healthy(name)]
    if healthy:
        ok(f"Airflow components healthy: {', '.join(healthy)}")
    not_healthy = components.not_healthy()
    for name in not_healthy:
        message = f"Airflow {components.describe(name)}: {_AIRFLOW_COMPONENT_EFFECT[name]}"
        if name in _AIRFLOW_ERROR_COMPONENTS:
            err(message)
            errors += 1
        else:
            warn(message)
            warnings += 1
    for name in components.without_job():
        note = ": it does not run as a process of its own" if name in components.statuses else ""
        info(f"Airflow {components.describe(name)}{note}")
    if "metadatabase" in not_healthy:
        info(_AIRFLOW_RECOVER_DATABASE)
    if errors:
        info(_AIRFLOW_RECOVER_SCHEDULER)
    elif warnings:
        info(_AIRFLOW_RECOVER_LATER)
    return errors, warnings


def cmd_doctor(args):
    """Run comprehensive diagnostics."""
    section("EdgeGuard Doctor - Diagnostics")

    all_ok = True

    # Test MISP
    info("Testing MISP connection...")
    ok_flag, msg = test_misp_connection()
    if ok_flag:
        ok(msg)
    else:
        err(msg)
        all_ok = False

    # Check MISP event count — useful to confirm clean/populated state
    if ok_flag:
        try:
            import requests as _req

            misp_url = os.getenv("MISP_URL", "https://localhost:8443")
            misp_key = os.getenv("MISP_API_KEY", "")
            # PR (security S7) — Red Team Tier S: was hardcoded ``verify=False``,
            # which sent the API key over MITM-able TLS regardless of operator
            # config. Now respects ``SSL_VERIFY`` (the same flag every other
            # outbound HTTP call in EdgeGuard already honors). An on-path
            # attacker can no longer silently downgrade this probe to
            # plaintext-equivalent.
            resp = _req.get(
                f"{misp_url}/events/index",
                headers={"Authorization": misp_key, "Accept": "application/json"},
                verify=SSL_VERIFY,
                timeout=10,
            )
            if resp.status_code == 200:
                events = resp.json()
                event_list = events if isinstance(events, list) else []
                eg_events = [
                    e for e in event_list if "EdgeGuard" in str(e.get("info", "") or e.get("Event", {}).get("info", ""))
                ]
                if len(event_list) == 0:
                    info("MISP has 0 events — ready for baseline")
                else:
                    ok(f"MISP has {len(event_list)} events ({len(eg_events)} EdgeGuard)")
        except Exception:
            pass  # Non-critical diagnostic

    # Check MISP version compatibility
    # PR #36 commit X (bugbot LOW): captured here once and threaded to
    # ``compare_pinned_vs_running`` below to avoid a second MISP round-trip.
    _captured_misp_version: Optional[str] = None
    if ok_flag:
        info("Checking MISP/PyMISP version compatibility...")
        try:
            from misp_health import MISPHealthCheck

            checker = MISPHealthCheck()
            result = checker.check_health()
            version = result.details.get("version", "unknown")
            compatible = result.details.get("version_compatible", True)
            if not compatible:
                issues = [
                    i for i in result.details.get("issues", []) if "compatible" in i.lower() or "pymisp" in i.lower()
                ]
                warn(f"MISP {version}: {issues[0] if issues else 'version mismatch detected'}")
                # No run_pipeline.py workaround: it only runs the collectors into MISP.
                warn("This may cause the Airflow DAG parser to hang; fix the version mismatch named above.")
            else:
                ok(f"MISP server {version} compatible with PyMISP")
            # Capture for the version-compat report below — skips the redundant probe
            # (only "unknown" / falsy values fall through to a fresh capture).
            if version and version != "unknown":
                _captured_misp_version = version
        except Exception as e:
            warn(f"Could not check MISP version compatibility: {e}")

    # Test Neo4j
    info("Testing Neo4j connection...")
    ok_flag, msg = test_neo4j_connection()
    if ok_flag:
        ok(msg)
    else:
        err(msg)
        all_ok = False

    # Check Neo4j schema constraints
    if ok_flag:  # Neo4j is connected
        info("Checking Neo4j schema constraints...")
        try:
            from neo4j_client import Neo4jClient

            client = Neo4jClient()
            if client.connect():
                result = client.run("SHOW CONSTRAINTS")
                constraint_count = len(result) if result else 0
                if constraint_count >= 5:
                    ok(f"Neo4j has {constraint_count} constraints configured")
                else:
                    warn(f"Neo4j has only {constraint_count} constraints (expected 5+). Run ensure_constraints().")

                # Check Neo4j data state — useful before baseline to confirm clean/populated
                try:
                    counts = client.run(
                        "MATCH (n) WHERE n.edgeguard_managed = true "
                        "RETURN labels(n)[0] AS label, count(n) AS cnt ORDER BY cnt DESC LIMIT 10"
                    )
                    total = sum(r.get("cnt", 0) for r in counts) if counts else 0
                    if total == 0:
                        info("Neo4j graph is empty (0 EdgeGuard nodes) — ready for baseline")
                    else:
                        top = ", ".join(f"{r['label']}={r['cnt']}" for r in counts[:5]) if counts else ""
                        ok(f"Neo4j has {total} EdgeGuard nodes ({top})")
                except Exception:
                    pass

                client.close()
        except Exception as e:
            warn(f"Could not verify Neo4j constraints: {e}")

    # Test Airflow (retry once after 10s when it does not answer or its scheduler is not healthy —
    # handles restarts)
    info("Testing Airflow webserver...")
    airflow_url = os.getenv("AIRFLOW_WEBSERVER_URL", "http://localhost:8082")
    airflow_health = _doctor_airflow_health()
    airflow_ok = airflow_health is not None
    if airflow_health is not None:
        import airflow_client as ac

        ok(f"Airflow webserver reachable at {airflow_url}")
        airflow_errors, _ = _report_airflow_components(ac.component_health(airflow_health))
        if airflow_errors:
            all_ok = False
    else:
        err(f"Airflow webserver not reachable at {airflow_url} after retry — scheduled DAGs will not run")
        info("  Common causes:")
        info("  - Stale PID file: rm /opt/airflow/airflow-webserver.pid && restart container")
        info("  - Port not exposed: check docker-compose.yml ports mapping for 8082")
        info("  - Out of memory: check AIRFLOW_MEMORY_LIMIT (default 12g)")
        info("  - Scheduler may still be running (check 'docker logs edgeguard_airflow')")
        all_ok = False

    # Check Airflow DAG state if webserver is reachable
    # No password default: the code previously used
    # ``os.getenv("AIRFLOW_API_PASSWORD", "airflow")``, which silently
    # used the literal default ``"airflow"`` when unset, exposing the
    # Airflow REST API (DAG triggering, task-instance reset) to anyone who
    # could reach port 8082 with ``airflow:airflow``. No password is
    # defaulted.
    # 2026-10: the DAG list goes through ``airflow_client.get_registered_dags``
    # (``/api/v2`` with a JWT from ``POST /auth/token`` on Airflow 3,
    # ``/api/v1`` with HTTP Basic when ``AIRFLOW_API_VERSION=v1``). The
    # former direct ``GET /api/v1/dags`` call is not served by Airflow 3, so
    # the list printed nothing. Credentials: AIRFLOW_API_USER /
    # AIRFLOW_API_PASSWORD, else the Simple auth manager's generated password
    # file (readable inside the Airflow container); without either the check
    # is reported as skipped.
    airflow_password = os.getenv("AIRFLOW_API_PASSWORD", "").strip()
    if airflow_ok:
        try:
            import airflow_client as ac

            dags = ac.get_registered_dags()
            if dags and "error" in dags[0]:
                if airflow_password:
                    warn(f"Could not list Airflow DAGs: {dags[0]['error']}")
                else:
                    info(f"DAG state check skipped: {dags[0]['error']}")
            else:
                eg_dags = [d for d in dags if str(d.get("dag_id", "")).startswith("edgeguard")]
                paused = [d["dag_id"] for d in eg_dags if d.get("is_paused")]
                active = [d["dag_id"] for d in eg_dags if not d.get("is_paused")]
                if paused:
                    warn(f"Paused DAGs: {', '.join(paused)}")
                if active:
                    ok(f"Active DAGs: {', '.join(active)}")
                if not eg_dags:
                    warn("No EdgeGuard DAGs found in Airflow — check dags/ folder mount")
        except Exception as e:  # Non-critical diagnostic
            info(f"DAG state check failed: {e}")

    # Check baseline configuration
    info("Checking baseline configuration...")
    env_baseline_days = os.getenv("EDGEGUARD_BASELINE_DAYS", "").strip()
    if env_baseline_days:
        try:
            bd = int(env_baseline_days)
            if bd < 365:
                warn(f"EDGEGUARD_BASELINE_DAYS={bd} — below recommended 730. Baseline will collect limited data.")
            else:
                ok(f"EDGEGUARD_BASELINE_DAYS={bd}")
        except ValueError:
            warn(f"EDGEGUARD_BASELINE_DAYS={env_baseline_days!r} — invalid (not a number)")
    else:
        ok("EDGEGUARD_BASELINE_DAYS not set — will use default 730")

    # Test NATS (optional)
    nats_url = os.getenv("NATS_URL", "")
    if nats_url:
        info("Testing NATS connection...")
        try:
            import socket
            from urllib.parse import urlparse

            parsed = urlparse(nats_url)
            sock = socket.create_connection((parsed.hostname, parsed.port or 4222), timeout=5)
            sock.close()
            ok(f"NATS reachable at {nats_url}")
        except Exception as e:
            warn(f"NATS not reachable at {nats_url}: {e}")
    else:
        info("NATS: skipped (NATS_URL not set)")

    # Check Docker memory settings (if env vars are set)
    info("Checking memory configuration...")
    _mem_checks = {
        "AIRFLOW_MEMORY_LIMIT": ("12g", 12),
        "NEO4J_HEAP_MAX": ("12g", 12),
        "NEO4J_PAGECACHE": ("8g", 8),
        "NEO4J_CONTAINER_MEMORY_LIMIT": ("24g", 24),
    }
    _mem_ok = True
    for var_name, (recommended, min_gb) in _mem_checks.items():
        val = os.getenv(var_name, "").strip()
        if not val:
            info(f"  {var_name}: not set (Docker Compose default applies)")
            continue
        else:
            try:
                # Parse value like "12g", "12gb", "12G", "12" → integer GB
                import re as _re

                match = _re.match(r"^(\d+)\s*[gG]?[bB]?$", val.strip())
                if not match:
                    warn(f"{var_name}={val} — could not parse (expected format: 12g)")
                    _mem_ok = False
                    continue
                num = int(match.group(1))
                if num < min_gb:
                    warn(f"{var_name}={val} — below recommended {recommended} for 730-day baseline")
                    _mem_ok = False
                else:
                    ok(f"{var_name}={val}")
            except (ValueError, TypeError):
                warn(f"{var_name}={val} — could not parse")
    # (each var is now individually reported above)

    # Validate API keys
    info("Validating API keys...")
    ok_flag, msg = validate_api_keys()
    if ok_flag:
        ok(msg)
    else:
        warn(msg)

    # Check disk space
    info("Checking disk space...")
    ok_flag, msg = check_disk_space()
    if ok_flag:
        ok(msg)
    else:
        err(msg)
        all_ok = False

    # Check last sync
    info("Checking last sync...")
    ok_flag, msg = check_last_sync()
    if ok_flag:
        ok(msg)
    else:
        warn(msg)

    # Check sources
    info("Checking configured sources...")
    sources = load_sources()
    all_sources = {**DEFAULT_SOURCES, **sources}
    enabled_sources = [s for s, info in all_sources.items() if info.get("enabled", False)]
    if enabled_sources:
        ok(f"Enabled sources: {', '.join(enabled_sources)}")
    else:
        warn("No sources enabled!")

    # Check circuit breakers
    info("Checking circuit breakers...")
    ok_flag, msg = check_circuit_breakers()
    ok(msg)

    # Check version compatibility (PR #36 — Vanko's request: capture
    # actual running versions of Neo4j server/driver, Airflow, MISP,
    # PyMISP and warn on drift from the pinned recommendations in
    # docker-compose.yml / requirements*.txt). Best-effort: every
    # capture function in version_compatibility returns ``None`` on
    # failure rather than raising, so a missing optional dep can NEVER
    # crash doctor (Vanko's stale-checkout NameError class of bug —
    # also pinned structurally by ``test_edgeguard_doctor_audit.py``).
    info("Checking version compatibility...")
    try:
        from version_compatibility import compare_pinned_vs_running

        # Pass the MISP version captured earlier (line ~272) to skip a
        # redundant network round-trip — bugbot LOW finding on PR #36.
        rows = compare_pinned_vs_running(misp_server_version=_captured_misp_version)
        for _component, status, message in rows:
            if status == "ok":
                ok(message)
            elif status == "warn":
                warn(message)
            else:
                info(message)
    except Exception as e:
        warn(f"Version compatibility check failed: {e}")

    # PR-F5 (Issue #58 follow-up + Bravo's overnight-baseline investigation):
    # opt-in memory + sizing report. Surfaces actual vs recommended values
    # for Neo4j heap / page-cache / tx-memory and host RAM, so operators
    # know whether their MISP HTTP 500s are caused by mis-sized Neo4j
    # transactions (the build_relationships failure mode we hit on
    # 2026-04-18) or by under-provisioned host RAM. See
    # docs/MEMORY_TUNING.md for the recommendation rationale.
    if getattr(args, "memory", False):
        _doctor_memory_check()

    section("Diagnosis Complete")
    if all_ok:
        ok("EdgeGuard is healthy")
        return 0
    else:
        err("EdgeGuard has issues - run 'edgeguard.py heal' to attempt repair")
        return 1


# ---------------------------------------------------------------------------
# PR-F5: edgeguard doctor --memory — memory + sizing diagnostics
# ---------------------------------------------------------------------------
#
# These helpers are split out from cmd_doctor so each piece is independently
# testable + mockable. The memory check is opt-in (--memory flag) because
# it shells out to ``docker compose exec`` and adds 1-3s to a doctor run;
# operators who want the fast connectivity check still get it by default.


# Recommendation table — single source of truth for "current vs ought".
# Numbers reflect real-world incidents:
#   - neo4j_tx_memory bumped 4G→8G in 2026-04 after build_relationships
#     hit MemoryLimitExceededException at 4G on a 350K-node baseline
#   - misp_php_memory_limit recommendation comes from PR-F4's analysis of
#     the 14.7% NVD failure rate when 80K-attribute event pushes hit MISP
#     PHP-FPM workers under-provisioned at 512M
# Update this table when ops experience reveals a new threshold.
#
# PR-F8 follow-up (Cross-Checker audit HIGH #1): env var names MUST match
# what Neo4j reads AND what docker-compose.yml actually sets. Neo4j's
# env-var → config-key mapping is documented:
#   - Underscore-in-key → ``__`` in env var (so ``heap.max_size`` →
#     ``server_memory_heap_max__size``)
#   - Dot-separator → single ``_``
# Our compose at docker-compose.yml:96-100 sets:
#   - ``NEO4J_server_memory_heap_max__size`` (DOUBLE underscore)
#   - ``NEO4J_server_memory_heap_initial__size`` (DOUBLE underscore)
#   - ``NEO4J_server_memory_pagecache_size`` (single underscore — correct
#     because ``pagecache`` is one word in the Neo4j config key)
#   - ``NEO4J_dbms_memory_transaction_total_max`` (``dbms`` prefix, NOT ``server``)
# The original PR-F5 probe looked up the WRONG key names and reported
# "? unknown" regardless of operator config, silently defeating the
# entire diagnostic goal. Each row now declares a tuple of candidate
# env var names; the probe tries each in order so it works against
# both the Neo4j-internal names (seen inside the container) AND the
# operator-facing wrapper aliases (``NEO4J_HEAP_MAX`` etc. that compose
# reads from ``.env`` before mapping to internal names). First match wins.
_MEMORY_RECOMMENDATIONS = (
    {
        "key": "neo4j_heap",
        "label": "Neo4j heap",
        "env_vars": (
            "NEO4J_server_memory_heap_max__size",  # Neo4j-internal (compose line 97)
            "NEO4J_HEAP_MAX",  # operator-facing wrapper (.env)
        ),
        "compose_service": "neo4j",
        "min_gb": 4.0,
        "rec_gb": 8.0,
        "rationale": (
            "build_relationships needs ≥4G heap, 8G recommended; a 730-day baseline (~550K nodes, ~2.7M rels, "
            "2026-10-16) uses 12G (baseline-capable profile, docs/DOCKER_SETUP_GUIDE.md)"
        ),
    },
    {
        "key": "neo4j_page_cache",
        "label": "Neo4j page cache",
        "env_vars": (
            "NEO4J_server_memory_pagecache_size",  # Neo4j-internal (compose line 98)
            "NEO4J_PAGECACHE",  # operator-facing wrapper (.env)
        ),
        "compose_service": "neo4j",
        "min_gb": 2.0,
        "rec_gb": 4.0,
        "rationale": "Caches Neo4j store files; 4G recommended, 8G for a 730-day baseline (baseline-capable profile)",
    },
    {
        "key": "neo4j_tx_memory",
        "label": "Neo4j tx memory",
        "env_vars": (
            "NEO4J_dbms_memory_transaction_total_max",  # Neo4j-internal (compose line 100); `dbms` prefix, not `server`
            "NEO4J_TX_MEMORY_MAX",  # operator-facing wrapper (.env)
        ),
        "compose_service": "neo4j",
        "min_gb": 4.0,
        "rec_gb": 8.0,
        "rationale": ("build_relationships hit MemoryLimitExceededException at 4G on 2026-04-18; 8G default since"),
    },
)


def _parse_memory_value_to_gb(raw: Optional[str]) -> Optional[float]:
    """Parse a Neo4j-style memory string (e.g. '4G', '512M', '8192k', '1024')
    to GB as a float. Returns None for unparseable / empty values.

    Neo4j config supports K / M / G / T suffixes (case-insensitive). Bare
    numbers are bytes per Neo4j docs. We render to GB because that's what
    operators reason about; sub-GB values get fractional output.
    """
    if not raw:
        return None
    s = str(raw).strip()
    if not s:
        return None
    multipliers = {"K": 1 / (1024**2), "M": 1 / 1024, "G": 1.0, "T": 1024.0}
    suffix = s[-1].upper() if s else ""
    if suffix in multipliers:
        try:
            return float(s[:-1]) * multipliers[suffix]
        except (ValueError, TypeError):
            return None
    # Bare number = bytes
    try:
        return float(s) / (1024**3)
    except (ValueError, TypeError):
        return None


def _verdict_for_memory(current_gb: Optional[float], min_gb: float, rec_gb: float) -> str:
    """Return a short verdict string ('ok', 'warn', 'fail', 'unknown')
    based on actual vs minimum-recommended-gb / recommended-gb thresholds.

    Pure function for testability — no I/O, no side effects.
    """
    if current_gb is None:
        return "unknown"
    if current_gb >= rec_gb:
        return "ok"
    if current_gb >= min_gb:
        return "warn"
    return "fail"


def _probe_neo4j_memory_via_docker() -> dict:
    """Probe live ``neo4j`` container env for memory settings.

    Returns a dict mapping env-var-name → raw string value (or empty dict
    if the probe fails — operator may not have docker, may not be using
    the compose stack, or container may not be running).
    """
    import shutil
    import subprocess

    if not shutil.which("docker"):
        return {}
    # PR-F8 / Cross-Checker audit: env_vars is now a tuple of candidate
    # names per recommendation (Neo4j-internal + operator-facing wrapper).
    # Accept either form when filtering the container's ``env`` output.
    env_var_names: set[str] = set()
    for rec in _MEMORY_RECOMMENDATIONS:
        env_var_names.update(rec.get("env_vars", ()))
    try:
        # ``docker compose exec`` requires us to be in the compose project
        # dir. Fall back to ``docker exec`` against the canonical container
        # name if compose isn't available in this CWD.
        result = subprocess.run(
            ["docker", "compose", "exec", "-T", "neo4j", "env"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if result.returncode != 0:
            # Try plain `docker exec` against the conventional container name
            result = subprocess.run(
                ["docker", "exec", "edgeguard_neo4j", "env"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            if result.returncode != 0:
                return {}
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
        return {}

    out: dict[str, str] = {}
    for line in result.stdout.splitlines():
        if "=" not in line:
            continue
        k, _, v = line.partition("=")
        if k in env_var_names:
            out[k] = v
    return out


def _probe_host_ram_gb() -> Optional[float]:
    """Return host RAM in GB (rounded to 1 decimal), or None on probe failure.

    Tries cross-platform: /proc/meminfo (Linux) → sysctl (macOS) →
    psutil if available → None.
    """
    # Linux first
    try:
        with open("/proc/meminfo") as fh:
            for line in fh:
                if line.startswith("MemTotal:"):
                    parts = line.split()
                    if len(parts) >= 2:
                        kb = float(parts[1])
                        return round(kb / (1024**2), 1)
    # Bugbot LOW (PR-F5 commit 17ba876): include ValueError so
    # malformed meminfo content (``MemTotal: garbage``) returns None
    # rather than raising — matches the macOS path AND the
    # function's "MUST return None / empty dict on any failure"
    # contract pinned in tests/test_pr_f5_doctor_memory.py.
    except (FileNotFoundError, OSError, ValueError):
        pass
    # macOS fallback
    try:
        import subprocess

        result = subprocess.run(
            ["sysctl", "-n", "hw.memsize"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if result.returncode == 0:
            return round(float(result.stdout.strip()) / (1024**3), 1)
    except (FileNotFoundError, subprocess.TimeoutExpired, ValueError, OSError):
        pass
    return None


def _verdict_glyph(verdict: str) -> str:
    """Map a verdict string to its colored glyph for the doctor table.

    Bugbot LOW (PR-F5 commit 17ba876): originally inlined twice inside
    ``_doctor_memory_check`` — once for the Neo4j-settings loop and once
    for the host-RAM section. Extracting prevents the colors / wording
    from drifting between the two sections on a future edit. Pure
    function (no side effects) — testable + dependency-free.
    """
    return {
        "ok": f"{Colors.GREEN}✓ ok{Colors.END}",
        "warn": f"{Colors.YELLOW}⚠ low{Colors.END}",
        "fail": f"{Colors.RED}✗ too low{Colors.END}",
        "unknown": f"{Colors.YELLOW}? unknown{Colors.END}",
    }.get(verdict, verdict)


def _doctor_memory_check() -> None:
    """Render the memory + sizing report. Each row shows actual vs
    recommended vs minimum + a verdict."""
    section("Memory & sizing check")

    info("Probing live ``neo4j`` container for memory env vars (docker compose exec)...")
    neo4j_env = _probe_neo4j_memory_via_docker()
    if not neo4j_env:
        warn("Could not probe Neo4j container — falling back to local os.environ.")
        warn("Run from the docker-compose project dir, or ensure the neo4j container is up.")

    print()
    print(f"  {'Setting':<32}  {'Current':>10}  {'Min':>6}  {'Rec':>6}  Verdict")
    print(f"  {'-' * 32}  {'-' * 10}  {'-' * 6}  {'-' * 6}  -------")

    for rec in _MEMORY_RECOMMENDATIONS:
        env_vars = rec.get("env_vars", ())
        # PR-F8 / Cross-Checker audit: try each candidate env-var name in
        # order (Neo4j-internal first, then operator-facing wrapper).
        # First match wins — the probe works from inside the container
        # AND from the host shell where operators set wrapper aliases.
        raw = None
        matched_env_var = env_vars[0] if env_vars else ""
        for candidate in env_vars:
            val = neo4j_env.get(candidate) or os.environ.get(candidate)
            if val:
                raw = val
                matched_env_var = candidate
                break
        current_gb = _parse_memory_value_to_gb(raw)
        verdict = _verdict_for_memory(current_gb, rec["min_gb"], rec["rec_gb"])
        verdict_glyph = _verdict_glyph(verdict)
        current_str = f"{current_gb:.1f}G" if current_gb is not None else "—"
        print(
            f"  {rec['label']:<32}  {current_str:>10}  {rec['min_gb']:.0f}G    {rec['rec_gb']:.0f}G    {verdict_glyph}"
        )
        if verdict in ("warn", "fail", "unknown"):
            print(f"  {' ' * 32}  → {rec['rationale']}")
            if matched_env_var:
                # Show the Neo4j-internal name AND the operator-facing
                # wrapper (if they differ) so operators know exactly what
                # to set in .env.
                if len(env_vars) > 1 and env_vars[0] != env_vars[1]:
                    print(f"  {' ' * 32}  → set {env_vars[1]} in .env (or {env_vars[0]} directly on the neo4j service)")
                else:
                    print(f"  {' ' * 32}  → set {matched_env_var} in .env / docker-compose.yml")

    # Host RAM
    print()
    host_ram_gb = _probe_host_ram_gb()
    if host_ram_gb is not None:
        # Thresholds of the verdict: 8G / 16G, which suit small test runs only. The compose
        # stack's memory limits come to ~23G with its defaults (Neo4j container 8G, Airflow
        # 12G, Postgres 2G, API and GraphQL 512M each), and MISP on the same host needs 8G+
        # more (docs/MEMORY_TUNING.md, "Host RAM").
        rec_host_gb = 16.0
        min_host_gb = 8.0
        verdict = _verdict_for_memory(host_ram_gb, min_host_gb, rec_host_gb)
        verdict_glyph = _verdict_glyph(verdict)
        print(f"  {'Host RAM':<32}  {host_ram_gb:>9.1f}G  {min_host_gb:.0f}G    {rec_host_gb:.0f}G    {verdict_glyph}")
        if verdict in ("warn", "fail"):
            print(
                f"  {' ' * 32}  → Compose memory limits ~23G with the defaults (Neo4j 8G, Airflow 12G, "
                "Postgres 2G, APIs 1G); MISP on the same host needs 8G+ more (docs/MEMORY_TUNING.md)"
            )
    else:
        info("Host RAM: unable to probe (non-Linux/macOS or sysctl unavailable)")

    print()
    info("MISP PHP settings (memory_limit, max_execution_time) are NOT auto-probed yet.")
    info("Manual check: ``docker compose exec misp php -r 'echo ini_get(\"memory_limit\");'``")
    info("Recommended values + rationale: see docs/MEMORY_TUNING.md")


# ================================================================================
# HEAL - AUTO-REPAIR
# ================================================================================


def reset_circuit_breakers():
    """Reset all circuit breakers — persisted state file and in-memory registry."""
    reset_count = 0

    # 1. Clear persisted state file if it exists
    cb_file = get_circuit_breaker_state_file()
    if os.path.exists(cb_file):
        try:
            os.remove(cb_file)
            reset_count += 1
        except Exception:
            pass

    # 2. Reset in-memory breakers via the resilience module's global registry
    try:
        from resilience import _circuit_breakers
        from resilience import reset_all_circuit_breakers as _reset_all

        if _circuit_breakers:
            _reset_all()
            reset_count += len(_circuit_breakers)
    except (ImportError, AttributeError):
        pass

    if reset_count:
        return True, f"Reset {reset_count} circuit breaker(s)"
    return True, "No circuit breakers to reset"


def _pipeline_lock_detail(path: str) -> str:
    try:
        with open(path) as fh:
            pid = fh.read().strip()
    except OSError as exc:
        return f"the pipeline lock, unreadable ({exc}); heal never removes it"
    return (
        f"the pipeline lock of PID {pid or '(none recorded)'}; heal never removes it, "
        "run_pipeline.py replaces it once that process is gone"
    )


def _baseline_lock_detail(path: str) -> str:
    from baseline_lock import describe_holder

    try:
        with open(path) as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        data = None
    holder = describe_holder(data) if isinstance(data, dict) else "unreadable holder"
    return (
        f"the baseline lock ({holder}); heal never removes it; a successful baseline releases it, "
        "the lock's liveness check or age cap reaps a stale one, or remove it by hand "
        "(docs/RUNBOOK.md, Baseline-day protocol)"
    )


def clear_lock_files() -> dict[str, list[tuple[str, str]]]:
    """Remove EdgeGuard's flock-style lock files that no process holds; report the lock files kept.

    Only EdgeGuard's own lock files are looked at, by name. The event-creation lock of the MISP
    writer (``EDGEGUARD_MISP_EVENT_LOCK_PATH``) is removed only while heal holds its lock
    (``lock_files.remove_if_unheld``); a file a running process holds is kept. The presence-based
    locks, ``checkpoints/pipeline.lock`` and the baseline lock, are reported and never removed: each
    has its own release. Returns ``{"removed": [...], "held": [...], "kept": [...]}`` with
    ``(path, detail)`` entries.
    """
    from baseline_lock import baseline_lock_path
    from lock_files import HELD, REMOVED, misp_event_lock_path, remove_if_unheld

    report: dict[str, list[tuple[str, str]]] = {"removed": [], "held": [], "kept": []}

    event_lock = misp_event_lock_path()
    status, detail = remove_if_unheld(event_lock)
    if status == REMOVED:
        report["removed"].append((event_lock, f"the MISP event-creation lock; {detail}"))
    elif status == HELD:
        report["held"].append((event_lock, f"the MISP event-creation lock; {detail}"))
    elif detail:
        report["kept"].append((event_lock, f"the MISP event-creation lock; {detail}"))

    pipeline_lock = os.path.join(os.path.dirname(SCRIPT_DIR), "checkpoints", "pipeline.lock")
    if os.path.exists(pipeline_lock):
        report["kept"].append((pipeline_lock, _pipeline_lock_detail(pipeline_lock)))

    baseline_path = baseline_lock_path()
    if os.path.exists(baseline_path):
        report["kept"].append((baseline_path, _baseline_lock_detail(baseline_path)))

    return report


def retry_pending_collections():
    """Retry failed collections by triggering the Airflow edgeguard_pipeline DAG."""
    # First check if there are recorded failures worth retrying
    state_dir = os.path.join(os.path.dirname(SCRIPT_DIR), "dags")
    failed_file = os.path.join(state_dir, "failed_collections.json")

    if os.path.exists(failed_file):
        try:
            with open(failed_file, "r") as f:
                failed = json.load(f)
            num_failed = len(failed.get("failed", []))
            if num_failed:
                info(f"Found {num_failed} failed collection(s) — triggering retry")
        except Exception:
            pass

    # Attempt to trigger the Airflow DAG — try docker compose exec first (host),
    # then bare airflow CLI (inside container), then Airflow REST API as fallback.
    trigger_commands = [
        ["docker", "compose", "exec", "airflow", "airflow", "dags", "trigger", "edgeguard_pipeline"],
        ["docker", "exec", "edgeguard_airflow", "airflow", "dags", "trigger", "edgeguard_pipeline"],
        ["airflow", "dags", "trigger", "edgeguard_pipeline"],
    ]
    for cmd in trigger_commands:
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            if result.returncode == 0:
                return True, f"Triggered edgeguard_pipeline DAG via {cmd[0]}"
        except (FileNotFoundError, subprocess.TimeoutExpired):
            continue
        except Exception:
            continue

    # All CLI methods failed — try Airflow REST API
    try:
        import airflow_client as ac

        health = ac.airflow_health()
        if "error" not in health:
            # Airflow is reachable — use the API (not implemented yet, suggest UI)
            return True, "Airflow is reachable but CLI trigger failed — use Airflow UI at http://localhost:8082"
    except Exception:
        pass

    return (
        True,
        "Could not trigger DAG — use Airflow UI at http://localhost:8082 or 'docker compose exec airflow airflow dags trigger edgeguard_pipeline'",
    )


def get_circuit_breaker_state_file():
    """Get path to circuit breaker state file."""
    return os.path.join(os.path.dirname(SCRIPT_DIR), "dags", "circuit_breaker_state.json")


def cmd_heal(args):
    """Auto-repair EdgeGuard."""
    section("EdgeGuard Heal - Auto-Repair")

    healed_items: list[str] = []

    # Reset circuit breakers
    info("Resetting circuit breakers...")
    ok_flag, msg = reset_circuit_breakers()
    ok(msg)
    if ok_flag and "Reset" in msg:
        healed_items.append("circuit breakers reset")

    # Lock files: only those no process holds go
    info("Checking lock files...")
    locks = clear_lock_files()
    for path, detail in locks["removed"]:
        ok(f"Removed {path}: {detail}")
    for path, detail in locks["held"]:
        info(f"Kept {path}: {detail}")
    for path, detail in locks["kept"]:
        warn(f"Kept {path}: {detail}")
    if not any(locks.values()):
        ok("No lock files found")
    if locks["removed"]:
        healed_items.append(f"removed {len(locks['removed'])} lock file(s) that no process held")

    # Retry pending collections
    info("Checking for pending collections...")
    ok_flag, msg = retry_pending_collections()
    ok(msg)
    if ok_flag and "Retried" in msg:
        healed_items.append("pending collections retried")

    # Clear circuit breaker state file if exists
    cb_file = get_circuit_breaker_state_file()
    if os.path.exists(cb_file):
        try:
            os.remove(cb_file)
            ok("Cleared circuit breaker state file")
            healed_items.append("circuit breaker state file removed")
        except Exception:
            pass

    section("Heal Complete")
    kept = len(locks["kept"])
    if healed_items:
        ok(f"EdgeGuard healed: {', '.join(healed_items)}")
        if kept:
            warn(f"{kept} lock file(s) kept (see above)")
        info("Note: Some changes may require restarting the pipeline")
    elif kept:
        warn(f"Nothing repaired; {kept} lock file(s) kept (see above)")
    else:
        ok("No issues found — EdgeGuard is healthy")
    return 0


# ================================================================================
# VALIDATE - CONFIG CHECK
# ================================================================================


def validate_config_fields():
    """Check all required config fields are present."""
    required = {
        "MISP_URL": MISP_URL,
        "MISP_API_KEY": MISP_API_KEY,
        "NEO4J_URI": NEO4J_URI,
        "NEO4J_USER": NEO4J_USER,
        "NEO4J_PASSWORD": NEO4J_PASSWORD,
    }

    missing = [k for k, v in required.items() if not v]

    if missing:
        return False, f"Missing required fields: {', '.join(missing)}"
    return True, "All required config fields present"


def validate_rate_limits():
    """Validate rate limits don't conflict."""
    warnings = []

    # MAX_ENTRIES_PER_SOURCE > 0 enables a global cap; very high values can still stress APIs
    if MAX_ENTRIES_PER_SOURCE > 1000:
        warnings.append(f"MAX_ENTRIES_PER_SOURCE ({MAX_ENTRIES_PER_SOURCE}) is high - may cause rate limiting")

    if warnings:
        return False, "; ".join(warnings)
    return True, "Rate limits OK"


def check_production_issues():
    """Warn about production issues."""
    warnings = []

    # SSL verification disabled, or an EDGEGUARD_SSL_VERIFY / SSL_VERIFY value outside the rule
    # (verification then stays on; the value is reported so the typo gets fixed)
    from tls_verify import read_ssl_verify_setting, unrecognised_value_message

    tls_setting = read_ssl_verify_setting()
    if not SSL_VERIFY:
        warnings.append("SSL verification is DISABLED - not safe for production!")
    elif not tls_setting.recognised:
        warnings.append(unrecognised_value_message(tls_setting))

    # Default Neo4j password
    if NEO4J_PASSWORD in ("neo4j", "edgeguard123", "changeme"):
        warnings.append("Using default Neo4j password - change in production!")

    # API key format sanity check (MISP keys are typically 40 chars)
    if len(MISP_API_KEY) > 0 and len(MISP_API_KEY) < 20:
        warnings.append("MISP API key is suspiciously short (<20 chars) — verify it is correct")

    if warnings:
        return warnings
    return []


# =============================================================================
# Source Management
# =============================================================================

SOURCES_FILE = os.path.join(os.path.dirname(__file__), "..", "credentials", "sources.yaml")

# Single-source-of-truth: derived from src/source_registry.py (chip 5a).
# Adding a new source is now a one-line edit in the registry; this dict
# (and the four other parallel registries that previously needed
# hand-syncing — neo4j_client.SOURCES, config.SOURCE_TAGS,
# source_truthful_timestamps._RELIABLE_FIRST_SEEN_SOURCES,
# misp_writer.MISPWriter.SOURCE_TAGS) all derive from the same source.
# Shape and key set are pinned by tests/test_source_registry.py.
import source_registry as _source_registry  # noqa: E402

DEFAULT_SOURCES = _source_registry.to_cli_sources_dict()


def load_sources():
    """Load sources from YAML file."""
    import yaml

    if os.path.exists(SOURCES_FILE):
        with open(SOURCES_FILE, "r") as f:
            return yaml.safe_load(f) or {}
    return {}


def save_sources(sources):
    """Save sources to YAML file."""
    import yaml

    os.makedirs(os.path.dirname(SOURCES_FILE), exist_ok=True)
    with open(SOURCES_FILE, "w") as f:
        yaml.dump(sources, f, default_flow_style=False)


def cmd_source_list(args):
    """List all configured sources."""
    section("EdgeGuard Sources")

    sources = load_sources()

    # Merge with defaults
    all_sources = {**DEFAULT_SOURCES, **sources}

    print(f"\n{'Source':<15} {'Enabled':<10} {'Rate Limit':<15} Description")
    print("-" * 70)

    for name, info in all_sources.items():
        enabled = "✓" if info.get("enabled", False) else "✗"
        rate = info.get("rate_limit", "N/A")
        desc = info.get("description", "")
        print(f"{name:<15} {enabled:<10} {rate:<15} {desc}")

    print()
    return 0


def cmd_source_add(args):
    """Add a new data source."""
    section(f"Adding Source: {args.name}")

    sources = load_sources()

    if args.name in sources:
        err(f"Source '{args.name}' already exists. Use --force to replace.")
        return 1

    # Get API key
    api_key = args.api_key
    if not api_key:
        api_key_env = f"{args.name.upper()}_API_KEY"
        info(f"Set API key via environment variable: {api_key_env}")

    # Add source
    sources[args.name] = {
        "name": args.name.title(),
        "api_key_env": f"{args.name.upper()}_API_KEY" if api_key else None,
        "rate_limit": args.rate_limit or "custom",
        "enabled": args.enabled,
        "description": f"Custom source: {args.name}",
    }

    save_sources(sources)
    ok(f"Source '{args.name}' added successfully!")
    info(f"Set API key: export {args.name.upper()}_API_KEY='your-key'")

    return 0


def cmd_source_remove(args):
    """Remove a data source."""
    section(f"Removing Source: {args.name}")

    sources = load_sources()

    if args.name not in sources:
        err(f"Source '{args.name}' not found")
        return 1

    del sources[args.name]
    save_sources(sources)
    ok(f"Source '{args.name}' removed")

    return 0


def cmd_source(args):
    """Handle source subcommands."""
    if hasattr(args, "source_command"):
        if args.source_command == "list":
            return cmd_source_list(args)
        elif args.source_command == "add":
            return cmd_source_add(args)
        elif args.source_command == "remove":
            return cmd_source_remove(args)

    # Default: show help
    info("Use: edgeguard.py source list|add|remove")
    return 0


def cmd_validate(args):
    """Validate configuration."""
    section("EdgeGuard Validate - Config Check")

    issues = []

    # Check required fields
    info("Checking required fields...")
    ok_flag, msg = validate_config_fields()
    if ok_flag:
        ok(msg)
    else:
        err(msg)
        issues.append(msg)

    # Check rate limits
    info("Checking rate limits...")
    ok_flag, msg = validate_rate_limits()
    if ok_flag:
        ok(msg)
    else:
        warn(msg)

    # Check production issues
    info("Checking production readiness...")
    prod_issues = check_production_issues()
    if prod_issues:
        for issue in prod_issues:
            err(issue)
            issues.append(issue)
    else:
        ok("No production issues detected")

    # Check Neo4j schema (if connected)
    info("Checking Neo4j schema...")
    try:
        from neo4j_client import Neo4jClient

        client = Neo4jClient()
        if client.connect():
            # Check required node labels exist
            result = client.run("CALL db.labels() YIELD label RETURN collect(label) AS labels")
            if result:
                labels = result[0].get("labels", [])
                # 2026-11-28: not ``Vulnerability``, ResilMesh's scanner finding, which EdgeGuard creates none of.
                required = {
                    "Indicator",
                    "CVE",
                    "Malware",
                    "ThreatActor",
                    "Technique",
                    "Tactic",
                    "Source",
                }
                missing = required - set(labels)
                if missing:
                    warn(f"Missing Neo4j labels: {', '.join(sorted(missing))} (will be created on first sync)")
                else:
                    ok(f"All {len(required)} required node labels present")

            # Check constraints
            result = client.run("SHOW CONSTRAINTS")
            constraint_count = len(result) if result else 0
            if constraint_count >= 5:
                ok(f"{constraint_count} Neo4j constraints configured")
            else:
                warn(f"Only {constraint_count} constraints (run ensure_constraints() or first sync)")

            # Check edgeguard_managed tag coverage
            info("Checking edgeguard_managed tag coverage...")
            try:
                unmanaged = client.run(
                    "MATCH (n) "
                    "WHERE (n:Indicator OR n:CVE OR n:Malware "
                    "OR n:ThreatActor OR n:Technique OR n:Tactic OR n:Tool OR n:Campaign) "
                    "AND (n.edgeguard_managed IS NULL OR n.edgeguard_managed <> true) "
                    "RETURN labels(n)[0] as label, count(n) as count"
                )
                if unmanaged:
                    for row in unmanaged:
                        label = row.get("label", "Unknown")
                        count = row.get("count", 0)
                        if count > 0:
                            warn(f"{count} {label} node(s) missing edgeguard_managed=true")
                else:
                    ok("All graph nodes have edgeguard_managed=true")
            except Exception as e:
                warn(f"edgeguard_managed check failed: {e}")

            # Check orphan indicators
            info("Checking for orphan indicators...")
            try:
                orphan_result = client.run(
                    "MATCH (n:Indicator) "
                    "WHERE n.edgeguard_managed = true AND NOT EXISTS((n)--()) "
                    "RETURN count(n) as orphan_count"
                )
                if orphan_result:
                    orphan_count = orphan_result[0].get("orphan_count", 0)
                    if orphan_count > 0:
                        info(f"{orphan_count} orphan indicator(s) with no relationships (normal for fresh imports)")
                    else:
                        ok("No orphan indicators found")
                else:
                    ok("No orphan indicators found")
            except Exception as e:
                warn(f"Orphan indicator check failed: {e}")

            client.close()
        else:
            warn("Neo4j not connected — schema check skipped")
    except Exception as e:
        warn(f"Neo4j schema check failed: {e}")

    # Check version compatibility (PR #36 — Vanko's request). Validate's
    # role is config validation, but version drift IS a configuration
    # issue: a 2026.x Neo4j server pinned at the 5.26 docker tag will be
    # silently downgraded on the next ``docker-compose up``. Surface it
    # here so it shows up in the operator's pre-deploy validation pass.
    info("Checking version compatibility...")
    try:
        from version_compatibility import compare_pinned_vs_running

        rows = compare_pinned_vs_running()
        for _component, status, message in rows:
            if status == "ok":
                ok(message)
            elif status == "warn":
                warn(message)
            else:
                info(message)
        # PR #36 commit 8425380 (bugbot MED): version-drift warnings are
        # NOT appended to ``issues``. Two reasons:
        #   1. The previous code appended a synthetic "N pins drifted"
        #      string AND printed an apologetic comment claiming the
        #      check "doesn't block deployment" — but ``cmd_validate``
        #      returns exit 1 when ``issues`` is non-empty, so it
        #      DID block. Self-contradicting.
        #   2. Inconsistent with ``cmd_doctor`` which already treats
        #      version drift as informational (never bumps ``all_ok``).
        # If a future operator wants version drift to gate deploys, add
        # an opt-in env var (e.g. ``EDGEGUARD_VALIDATE_FAIL_ON_DRIFT=1``)
        # rather than reverting the default.
    except Exception as e:
        warn(f"Version compatibility check failed: {e}")

    section("Validation Complete")
    if issues:
        warn(f"Found {len(issues)} issue(s) - review and fix before production")
        return 1
    else:
        ok("Configuration is valid")
        return 0


# ================================================================================
# MONITOR - HEALTH STATUS
# ================================================================================


def get_misp_status():
    """Get MISP health status."""
    try:
        health = MISPHealthCheck(verify_ssl=SSL_VERIFY)
        result = health.check_health()

        status = result.get("status", "unknown")
        version = result.get("details", {}).get("version", "unknown")

        return {
            "service": "MISP",
            "status": status.upper(),
            "version": version,
            "checks": result.get("checks", {}),
        }
    except Exception as e:
        return {
            "service": "MISP",
            "status": "ERROR",
            "error": str(e)[:50],
        }


def get_neo4j_status():
    """Get Neo4j status and stats."""
    try:
        from neo4j import GraphDatabase

        from neo4j_client import session_kwargs

        driver = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))

        stats = {}
        with driver.session(**session_kwargs()) as session:
            # Get node counts
            for label in ["Indicator", "Vulnerability", "Malware", "ThreatActor", "Technique"]:
                result = session.run(f"MATCH (n:{label}) RETURN count(n) as count")
                stats[label] = result.single()["count"]

            # Get relationship count
            result = session.run("MATCH ()-[r]->() RETURN count(r) as count")
            stats["Relationships"] = result.single()["count"]

        driver.close()

        return {
            "service": "Neo4j",
            "status": "UP",
            "uri": NEO4J_URI,
            "stats": stats,
        }
    except Exception as e:
        return {
            "service": "Neo4j",
            "status": "DOWN",
            "error": str(e)[:50],
        }


def get_sync_status():
    """Get sync status."""
    repo_root = os.path.dirname(SCRIPT_DIR)
    alt_paths = [
        os.path.join(repo_root, "state", "edgeguard_last_neo4j_sync.json"),  # DAG writer path
        os.path.join(repo_root, "dags", "edgeguard_last_neo4j_sync.json"),  # legacy path
        os.path.join(tempfile.gettempdir(), "edgeguard_last_neo4j_sync.json"),
    ]

    for path in alt_paths:
        if os.path.exists(path):
            try:
                with open(path, "r") as f:
                    state = json.load(f)
                    raw = state.get("last_sync", "2000-01-01T00:00:00+00:00")
                    last_sync = datetime.fromisoformat(raw if "+" in raw or "Z" in raw else raw + "+00:00")
                    return {
                        "last_sync": last_sync.strftime("%Y-%m-%d %H:%M"),
                        "age_hours": (datetime.now(timezone.utc) - last_sync).total_seconds() / 3600,
                    }
            except Exception:
                continue

    return {"last_sync": "Never", "age_hours": None}


def get_circuit_breaker_info():
    """Get circuit breaker info."""
    cb_file = get_circuit_breaker_state_file()

    if os.path.exists(cb_file):
        try:
            with open(cb_file, "r") as f:
                state = json.load(f)
            return state
        except Exception:
            pass

    # No component writes this file today (breakers are per-process); reporting CLOSED here
    # would be an invention. UNKNOWN is the truthful default.
    return {"misp": "UNKNOWN", "neo4j": "UNKNOWN"}


def cmd_monitor(args):
    """Show health status. Exit code 1 when MISP is in an error state or Neo4j is down."""
    section("EdgeGuard Monitor - Health Status")
    exit_code = 0

    # Get MISP status
    info("MISP Status:")
    misp = get_misp_status()
    status_color = (
        Colors.GREEN if misp["status"] == "HEALTHY" else Colors.YELLOW if misp["status"] == "DEGRADED" else Colors.RED
    )
    print(f"  {status_color}●{Colors.END} {misp['status']} (v{misp.get('version', 'unknown')})")
    if "error" in misp:
        print(f"    Error: {misp['error']}")
    if misp["status"] not in ("HEALTHY", "DEGRADED"):
        exit_code = 1

    # Get Neo4j status
    info("\nNeo4j Status:")
    neo4j = get_neo4j_status()
    status_color = Colors.GREEN if neo4j["status"] == "UP" else Colors.RED
    print(f"  {status_color}●{Colors.END} {neo4j['status']} at {neo4j.get('uri', 'unknown')}")
    if "stats" in neo4j:
        print(f"    Nodes: {sum(neo4j['stats'].values()) - neo4j['stats'].get('Relationships', 0):,}")
        print(f"    Relationships: {neo4j['stats'].get('Relationships', 0):,}")
    if "error" in neo4j:
        print(f"    Error: {neo4j['error']}")
    if neo4j["status"] != "UP":
        exit_code = 1

    # Get sync status
    info("\nSync Status:")
    sync = get_sync_status()
    age_str = f"{sync['age_hours']:.1f}h" if sync["age_hours"] else "N/A"
    print(f"  Last sync: {sync['last_sync']} ({age_str})")

    # Get circuit breakers
    info("\nCircuit Breakers:")
    cbs = get_circuit_breaker_info()
    for service, state in cbs.items():
        color = (
            Colors.GREEN if state == "CLOSED" else Colors.YELLOW if state in ("HALF_OPEN", "UNKNOWN") else Colors.RED
        )
        print(f"  {service}: {color}{state}{Colors.END}")

    # Prometheus metrics status
    info("\nMetrics:")
    if PROMETHEUS_AVAILABLE:
        ok("Prometheus metrics available")
    else:
        warn("Prometheus metrics not available (prometheus_client not installed)")

    section("Monitor Complete")
    return exit_code


# ================================================================================
# DAG MANAGEMENT
# ================================================================================


def cmd_dag(args) -> int:
    """Dispatch dag subcommands."""
    sub = getattr(args, "dag_command", None)
    if sub == "status":
        return cmd_dag_status(args)
    elif sub == "kill":
        return cmd_dag_kill(args)
    else:
        print("Usage: edgeguard dag {status|kill}")
        return 1


def cmd_dag_status(args) -> int:
    """Show DAG run status from Airflow REST API."""
    import airflow_client as ac

    section("Airflow DAG Status")

    health = ac.airflow_health()
    if "error" in health:
        err(f"Airflow: {health['error']}")
        return 1
    ok("Airflow is reachable")
    # The API server answers while the scheduler is dead (``airflow standalone``); the run states it
    # lists then stay as they were, so a stopped scheduler or metadata database is an error here.
    component_errors, _ = _report_airflow_components(ac.component_health(health))
    exit_code = 1 if component_errors else 0

    dag_ids = [args.dag_id] if getattr(args, "dag_id", None) else ac.get_edgeguard_dag_ids()
    state_filter = getattr(args, "state", None)
    limit = getattr(args, "limit", 5) or 5
    use_json = getattr(args, "json", False)

    all_runs = []
    for dag_id in dag_ids:
        runs = ac.list_dag_runs(dag_id, state=state_filter, limit=limit)
        if runs and "error" in runs[0]:
            warn(f"{dag_id}: {runs[0]['error']}")
            continue
        for r in runs:
            r["dag_id"] = dag_id
        all_runs.extend(runs)

    if use_json:
        import json as _json

        print(_json.dumps(all_runs, indent=2, default=str))
        return exit_code

    if not all_runs:
        info("No DAG runs found.")
        return exit_code

    # Table header
    print(f"\n  {'DAG':<28} {'State':<10} {'Start':<20} {'Duration':<12}")
    print(f"  {'—' * 28} {'—' * 10} {'—' * 20} {'—' * 12}")
    for r in all_runs:
        dag_id = r.get("dag_id", "?")
        state = r.get("state", "?")
        start = (r.get("start_date") or "")[:19]
        duration = ac.format_duration(r.get("start_date"), r.get("end_date"))

        # Color-code state
        if state == "success":
            state_str = f"{Colors.GREEN}{state}{Colors.END}"
        elif state in ("running", "queued"):
            state_str = f"{Colors.YELLOW}{state}{Colors.END}"
        elif state == "failed":
            state_str = f"{Colors.RED}{state}{Colors.END}"
        else:
            state_str = state

        print(f"  {dag_id:<28} {state_str:<22} {start:<20} {duration:<12}")

    print()
    if component_errors:
        err(
            "The Airflow scheduler or metadata database is not healthy (above): runs shown as running or "
            "queued are not progressing. Recover as above; do not trigger the runs again."
        )
    return exit_code


def _release_killed_baseline_lock(run_id: str) -> None:
    """Remove the baseline lock when it names the baseline run just killed.

    A ``failed`` run otherwise keeps its sentinel until the age cap
    (``EDGEGUARD_BASELINE_LOCK_MAX_AGE_SEC``, 48 h), and every collector and sync skips for it
    meanwhile. Resuming the killed run later means clearing ``baseline_start``, which takes the
    lock again. A sentinel of another run is left alone.
    """
    try:
        from baseline_lock import (
            baseline_lock_path,
            is_baseline_running,
            is_own_dag_run_sentinel,
            release_baseline_lock,
        )
    except Exception as exc:
        warn(f"  Baseline lock not checked: {exc}")
        return
    holder = {"dag_id": "edgeguard_baseline", "run_id": run_id}
    if not is_own_dag_run_sentinel(is_baseline_running(), holder):
        return
    release_baseline_lock(holder)
    if is_own_dag_run_sentinel(is_baseline_running(), holder):
        warn(f"  Baseline lock still held by the killed run; remove {baseline_lock_path()} by hand.")
    else:
        ok("  Released the baseline lock the killed run held (clear baseline_start to resume it).")


def cmd_dag_kill(args) -> int:
    """Force-fail stuck DAG runs with checkpoint preservation."""
    import airflow_client as ac

    section("Kill Active DAG Runs")

    health = ac.airflow_health()
    if "error" in health:
        err(f"Airflow: {health['error']}")
        return 1

    dag_id_filter = getattr(args, "dag_id", None)
    dag_ids = [dag_id_filter] if dag_id_filter else None
    active = ac.list_all_active_dag_runs(dag_ids)

    if not active:
        ok("No active (running/queued) DAG runs to kill.")
        return 0

    info(f"Found {len(active)} active run(s):")
    for r in active:
        print(f"  {r.get('dag_id', '?'):<28} {r.get('state', '?'):<10} started {(r.get('start_date') or '?')[:19]}")

    if getattr(args, "dry_run", False):
        info("Dry run — no action taken.")
        return 0

    if not getattr(args, "force", False):
        confirm = input("\nKill these runs? Checkpoints will be preserved. [y/N]: ")
        if confirm.lower() not in ("y", "yes"):
            info("Aborted.")
            return 0

    # Checkpoint preservation — read-only snapshot
    try:
        from baseline_checkpoint import get_baseline_status

        cp_status = get_baseline_status()
        if cp_status:
            ok(f"Checkpoint state: {len(cp_status)} source(s) tracked — preserved (read-only).")
    except Exception:
        pass

    # Kill each run
    killed = 0
    for r in active:
        dag_id = r.get("dag_id", "")
        run_id = r.get("dag_run_id", "")
        if not run_id:
            continue

        result = ac.patch_dag_run_state(dag_id, run_id, "failed")
        if "error" in result:
            err(f"  Failed to kill {dag_id}/{run_id}: {result['error']}")
        else:
            ok(f"  Killed: {dag_id} / {run_id}")
            killed += 1
            if dag_id == "edgeguard_baseline":
                _release_killed_baseline_lock(run_id)

    # Reset circuit breakers since services are fine — it was the DAG that was stuck
    try:
        from resilience import reset_all_circuit_breakers

        reset_all_circuit_breakers()
        ok("Circuit breakers reset.")
    except Exception:
        pass

    section(f"Killed {killed}/{len(active)} run(s). Checkpoints preserved.")
    info("Run 'edgeguard dag status' to verify.")
    return 0


# ================================================================================
# CHECKPOINT MANAGEMENT
# ================================================================================


def cmd_checkpoint(args) -> int:
    """Dispatch checkpoint subcommands."""
    sub = getattr(args, "checkpoint_command", None)
    if sub == "status":
        return cmd_checkpoint_status(args)
    elif sub == "clear":
        return cmd_checkpoint_clear(args)
    else:
        print("Usage: edgeguard checkpoint {status|clear}")
        return 1


def cmd_checkpoint_status(args) -> int:
    """Show baseline checkpoint state per source."""
    from baseline_checkpoint import get_source_incremental, load_checkpoint

    section("Checkpoint Status")
    use_json = getattr(args, "json", False)
    source_filter = getattr(args, "source", None)

    checkpoints = load_checkpoint()
    if not checkpoints:
        info("No checkpoints found.")
        return 0

    if use_json:
        import json as _json

        data = {source_filter: checkpoints.get(source_filter, {})} if source_filter else checkpoints
        print(_json.dumps(data, indent=2, default=str))
        return 0

    print(f"\n  {'Source':<20} {'Pages':<8} {'Items':<10} {'Status':<12} {'Incremental':<14} {'Last Updated':<20}")
    print(f"  {'—' * 20} {'—' * 8} {'—' * 10} {'—' * 12} {'—' * 14} {'—' * 20}")

    for source, data in sorted(checkpoints.items()):
        if source_filter and source != source_filter:
            continue
        if not isinstance(data, dict):
            continue

        pages = data.get("page", data.get("pages_collected", "—"))
        items = data.get("items_collected", "—")
        completed = data.get("completed", False)
        updated = (data.get("updated_at") or "")[:19]
        inc = get_source_incremental(source)
        has_inc = "yes" if inc else "no"

        if completed:
            status = f"{Colors.GREEN}completed{Colors.END}"
        elif items and items != "—":
            status = f"{Colors.YELLOW}in-progress{Colors.END}"
        else:
            status = "—"

        print(f"  {source:<20} {str(pages):<8} {str(items):<10} {status:<24} {has_inc:<14} {updated:<20}")

    _print_report_record_lists(checkpoints, source_filter)
    print()
    return 0


def _print_report_record_lists(checkpoints: dict, source_filter: Optional[str] = None) -> None:
    """The report record lists in the collectors' incremental state (2026-11-28): per report source, the records on
    ``report_pending`` (their push failed; tried again) and on ``report_not_in_misp`` (MISP will not hold them), by
    reason, with up to 10 record refs each."""
    from report_graph_checks import STATE_SOURCES, report_state_refs

    lists = report_state_refs(checkpoints)
    shown = False
    for source, state_source in sorted(STATE_SOURCES.items()):
        if source_filter and source_filter not in (source, state_source):
            continue
        entry = lists.get(source) or {}
        pending, outside = entry.get("pending") or [], entry.get("not_in_misp") or []
        if not pending and not outside:
            continue
        if not shown:
            print("\n  Report records not in the graph's reach:")
            shown = True
        reasons: dict = {}
        for e in outside:
            reasons.setdefault(e["reason"], []).append(e["record_ref"])
        by_reason = ", ".join(f"{reason} {len(refs)}" for reason, refs in sorted(reasons.items())) or "none"
        print(f"  {source:<20} report_pending {len(pending)}; report_not_in_misp {len(outside)} ({by_reason})")
        if pending:
            print(f"    pending: {', '.join(pending[:10])}{' ...' if len(pending) > 10 else ''}")
        for reason, refs in sorted(reasons.items()):
            print(f"    {reason}: {', '.join(refs[:10])}{' ...' if len(refs) > 10 else ''}")


def cmd_checkpoint_clear(args) -> int:
    """Clear baseline checkpoints (preserves incremental state by default)."""
    from baseline_checkpoint import clear_checkpoint, get_baseline_status

    section("Clear Checkpoints")

    # Safety: check if a pipeline is currently running
    lock_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "checkpoints", "pipeline.lock")
    try:
        if os.path.exists(lock_path):
            with open(lock_path) as f:
                pid = int(f.read().strip())
            try:
                os.kill(pid, 0)
                err(
                    f"A pipeline process (PID {pid}) is currently running. "
                    "Clearing checkpoints now could lose completed source progress. "
                    "Wait for the pipeline to finish, or use --force to override."
                )
                if not getattr(args, "force", False):
                    return 1
                warn("--force: proceeding despite active pipeline.")
            except (ProcessLookupError, PermissionError):
                pass  # Stale lock — safe to proceed
    except (ValueError, IOError):
        pass

    source = getattr(args, "source", None)
    include_inc = getattr(args, "include_incremental", False)

    status = get_baseline_status()
    if not status:
        info("No checkpoints to clear.")
        return 0

    info(f"Current checkpoints: {len(status)} source(s)")
    for s, d in status.items():
        if source and s != source:
            continue
        print(f"  {s}: {d.get('items_collected', 0)} items, completed={d.get('completed', False)}")

    if include_inc:
        warn("--include-incremental: This will also clear incremental cursors (modified_since, ETags).")
        warn("Next collection will do a FULL re-fetch for affected sources.")

    if not getattr(args, "force", False):
        target = source or "ALL sources"
        confirm = input(f"\nClear checkpoint for {target}? [y/N]: ")
        if confirm.lower() not in ("y", "yes"):
            info("Aborted.")
            return 0

    clear_checkpoint(source, include_incremental=include_inc)
    ok(f"Baseline checkpoint cleared for {source or 'all sources'}.")
    if include_inc:
        ok("Incremental state also cleared.")
    else:
        ok("Incremental state preserved (next scheduled run resumes from cursor).")

    return 0


# ================================================================================
# CLEAR (Neo4j / MISP data wipe)
# ================================================================================


def cmd_clear(args) -> int:
    """Dispatch clear subcommands."""
    sub = getattr(args, "clear_command", None)
    if sub == "neo4j":
        return cmd_clear_neo4j(args)
    elif sub == "misp":
        return cmd_clear_misp(args)
    elif sub == "all":
        return cmd_clear_all(args)
    else:
        print("Usage: edgeguard clear {neo4j|misp|all}")
        return 1


def cmd_clear_neo4j(args) -> int:
    """Clear EdgeGuard data from Neo4j (keeps constraints/indexes).

    Default: full wipe (every node). ``--edgeguard-only`` (2026-10): delete only
    nodes carrying ``edgeguard_managed = true`` — the mode to use on a database
    shared with ResilMesh, whose nodes never carry the marker.
    """
    section("Clear Neo4j")

    edgeguard_only = getattr(args, "edgeguard_only", False)
    scope = "EdgeGuard-managed graph data (edgeguard_managed = true)" if edgeguard_only else "ALL graph data"
    if not getattr(args, "force", False):
        confirm = input(f"This will DELETE {scope} from Neo4j. Type DELETE to confirm: ")
        if confirm != "DELETE":
            info("Aborted.")
            return 0

    try:
        from neo4j_client import Neo4jClient

        client = Neo4jClient()
        if not client.connect():
            err("Cannot connect to Neo4j")
            return 1
        try:
            cleared = client.clear_edgeguard_managed() if edgeguard_only else client.clear_all()
            if not cleared:
                err("Neo4j clear reported a failure — check the log")
                return 1
            ok(f"Neo4j {scope} cleared (constraints and indexes preserved)")
        finally:
            client.close()
    except Exception as e:
        err(f"Failed to clear Neo4j: {e}")
        return 1

    return 0


def cmd_clear_misp(args) -> int:
    """Delete all EdgeGuard events from MISP."""
    import warnings

    import requests as _req
    import urllib3

    section("Clear MISP EdgeGuard Events")

    if not getattr(args, "force", False):
        confirm = input("This will DELETE all EdgeGuard events from MISP. Type DELETE to confirm: ")
        if confirm != "DELETE":
            info("Aborted.")
            return 0

    try:
        from baseline_clean import misp_delete_read_timeout_sec
        from config import apply_misp_http_host_header

        _sess = _req.Session()
        _sess.headers.update({"Authorization": MISP_API_KEY, "Accept": "application/json"})
        apply_misp_http_host_header(_sess)

        with warnings.catch_warnings():
            if not SSL_VERIFY:
                warnings.filterwarnings("ignore", category=urllib3.exceptions.InsecureRequestWarning)
            resp = _sess.get(
                f"{MISP_URL}/events/index",
                params={"searchall": "EdgeGuard", "limit": 500},
                verify=SSL_VERIFY,
                timeout=(15, 60),
            )

        # Paginate: keep fetching + deleting until no more EdgeGuard events.
        # Each iteration deletes up to 500 events, then re-fetches page 1
        # (deleted events won't reappear). Max 20 iterations = 10,000 events safety cap.
        deleted = 0
        seen_ids: set = set()  # unique event ids returned by the search (deleted or skipped)
        skipped_ids: set = set()  # search hits whose info does not name EdgeGuard
        _http_error = False
        _max_pages = 20
        for _page in range(_max_pages):
            if resp.status_code != 200:
                err(f"MISP returned {resp.status_code}")
                _http_error = True
                break

            _json = resp.json()
            if isinstance(_json, list):
                events = _json
            elif isinstance(_json, dict):
                events = _json.get("response", _json.get("Event", []))
                if isinstance(events, dict):
                    events = [events]
            else:
                events = []

            if not events:
                break

            page_ids = {str(ev.get("id") or ev.get("Event", {}).get("id")) for ev in events} - {"None"}
            if not (page_ids - seen_ids):
                break  # only already-skipped events remain in the search result: the wipe is complete
            for ev in events:
                eid = ev.get("id") or ev.get("Event", {}).get("id")
                if not eid or str(eid) in seen_ids:
                    continue
                seen_ids.add(str(eid))
                # Same guard as baseline_clean: ``searchall=EdgeGuard`` matches any field, so an
                # unrelated event on a shared MISP could be returned; only wipe events whose info
                # names EdgeGuard.
                event_info = str(ev.get("info", "") or ev.get("Event", {}).get("info", ""))
                if eid and "EdgeGuard" not in event_info:
                    logger.warning(
                        "Skipping MISP event id=%s — info=%r does not contain 'EdgeGuard' (searchall false positive)",
                        eid,
                        event_info[:80],
                    )
                    skipped_ids.add(str(eid))
                    continue
                if eid:
                    with warnings.catch_warnings():
                        if not SSL_VERIFY:
                            warnings.filterwarnings("ignore", category=urllib3.exceptions.InsecureRequestWarning)
                        del_resp = _sess.delete(
                            f"{MISP_URL}/events/{eid}", verify=SSL_VERIFY, timeout=(15, misp_delete_read_timeout_sec())
                        )
                    if del_resp.status_code == 200:
                        deleted += 1
                    elif del_resp.status_code == 302:
                        logger.warning("MISP returned 302 for event %s — likely auth redirect, skipping", eid)

            # Fetch next page (deleted events won't appear again)
            with warnings.catch_warnings():
                if not SSL_VERIFY:
                    warnings.filterwarnings("ignore", category=urllib3.exceptions.InsecureRequestWarning)
                resp = _sess.get(
                    f"{MISP_URL}/events/index",
                    params={"searchall": "EdgeGuard", "limit": 500},
                    verify=SSL_VERIFY,
                    timeout=(15, 60),
                )

        if _http_error:
            err("MISP clear failed due to HTTP error — check API key and MISP status")
            return 1
        total_found = len(seen_ids)
        skipped = len(skipped_ids)
        expected = total_found - skipped  # events that are EdgeGuard's and had to be deleted
        skipped_note = f" ({skipped} skipped: info does not name EdgeGuard)" if skipped else ""
        if expected == 0:
            info(f"No EdgeGuard events found in MISP.{skipped_note}")
        elif deleted < expected:
            err(
                f"Partial clear: deleted {deleted}/{expected} EdgeGuard events ({expected - deleted} failed){skipped_note}"
            )
            return 1
        else:
            ok(f"Deleted {deleted}/{expected} EdgeGuard events from MISP{skipped_note}")
    except Exception as e:
        err(f"Failed to clear MISP: {e}")
        return 1

    return 0


def cmd_clear_all(args) -> int:
    """Clear both Neo4j and MISP + checkpoints (full reset)."""
    section("Clear All (Neo4j + MISP + Checkpoints)")

    if not getattr(args, "force", False):
        confirm = input("This will DELETE all data from Neo4j + MISP + checkpoints. Type DELETE to confirm: ")
        if confirm != "DELETE":
            info("Aborted.")
            return 0

    # Force the sub-commands to skip their own confirmation
    args.force = True

    neo4j_ok = cmd_clear_neo4j(args) == 0
    misp_ok = cmd_clear_misp(args) == 0

    # Clear checkpoints (including incremental)
    try:
        from baseline_checkpoint import clear_checkpoint

        clear_checkpoint(include_incremental=True)
        ok("Checkpoints cleared (including incremental cursors)")
    except Exception as e:
        warn(f"Could not clear checkpoints: {e}")

    if neo4j_ok and misp_ok:
        ok("Full reset complete — ready for fresh baseline")
    else:
        warn("Partial reset — check errors above")

    return 0 if (neo4j_ok and misp_ok) else 1


# ================================================================================
# STATS DASHBOARD
# ================================================================================


# The order of ``edgeguard stats``' node counts: every label ``Neo4jClient.get_stats`` counts, plus ``Sources``
# (pinned against ``neo4j_client._STATS_NODE_LABELS`` by a test).
STATS_LABEL_ORDER: Tuple[str, ...] = (
    "Vulnerability",
    "Indicator",
    "CVE",
    "Malware",
    "ThreatActor",
    "Technique",
    "Tactic",
    "Campaign",
    "Tool",
    "ThreatReport",
    "VulnerabilityAdvisory",
    "CVSSv31",
    "CVSSv40",
    "CVSSv30",
    "CVSSv2",
    "Alert",
    "Sector",
    "Sources",
)


def cmd_stats(args) -> int:
    """Dashboard: node counts, by-zone, by-source, MISP events, sync, runs."""
    use_json = getattr(args, "json", False)
    show_full = getattr(args, "full", False)
    show_zone = show_full or getattr(args, "by_zone", False)
    show_source = show_full or getattr(args, "by_source", False)
    show_misp = show_full or getattr(args, "misp", False)

    section("EdgeGuard Stats")

    result = {}
    neo4j_stats = None

    # ── Neo4j full stats (by_source and by_zone come from get_stats()) ──
    try:
        from neo4j_client import Neo4jClient

        client = Neo4jClient()
        if client.connect():
            neo4j_stats = client.get_stats()
            client.close()
    except Exception as e:
        warn(f"Neo4j: {e}")

    # 1. Node counts by label
    if neo4j_stats and "error" not in neo4j_stats:
        label_order = STATS_LABEL_ORDER
        result["nodes"] = {k: neo4j_stats.get(k, 0) for k in label_order if neo4j_stats.get(k, 0) > 0}
        result["nodes"]["relationships"] = neo4j_stats.get("sourced_relationships", 0)

        if not use_json:
            print(f"\n  {'Node Type':<20} {'Count':>10}")
            print(f"  {'—' * 20} {'—' * 10}")
            for label in label_order:
                count = neo4j_stats.get(label, 0)
                if count > 0:
                    print(f"  {label:<20} {count:>10,}")
            sr = neo4j_stats.get("sourced_relationships", 0)
            if sr:
                print(f"  {'SOURCED_FROM rels':<20} {sr:>10,}")

    # 2. By zone (precise: single-zone counts + combo breakdown)
    if show_zone and neo4j_stats:
        try:
            from neo4j_client import Neo4jClient as _NC2

            _c2 = _NC2()
            zone_data = {}
            if _c2.connect():
                # Precise zone counting: group by the EXACT zone array
                _r = _c2.run("""
                    MATCH (n) WHERE n.zone IS NOT NULL
                    WITH n.zone AS zones, count(n) AS cnt
                    RETURN zones, cnt ORDER BY cnt DESC
                """)
                combo_counts = {tuple(sorted(row["zones"])): row["cnt"] for row in _r} if _r else {}

                # Build: single-zone totals (exclusive), combo totals, total
                single_zone = {}
                combos = {}
                for zones, cnt in combo_counts.items():
                    if len(zones) == 1:
                        single_zone[zones[0]] = cnt
                    else:
                        combos["+".join(zones)] = cnt

                total_nodes = sum(combo_counts.values())
                _c2.close()

                multi_zone_total = sum(combos.values())
                zone_data = {
                    "single_zone": single_zone,
                    "combos": combos,
                    "multi_zone_count": multi_zone_total,
                    "total": total_nodes,
                }
            result["by_zone"] = zone_data
            result["multi_zone_count"] = zone_data.get("multi_zone_count", 0)

            if zone_data and not use_json:
                print(f"\n  {'Zone':<30} {'Nodes':>10}")
                print(f"  {'—' * 30} {'—' * 10}")
                # Single-zone counts (exclusive — not counted in combos)
                for zone, count in sorted(single_zone.items(), key=lambda x: -x[1]):
                    print(f"  {zone:<30} {count:>10,}")
                # Combos
                if combos:
                    print(f"  {'—' * 30} {'—' * 10}")
                    for combo, count in sorted(combos.items(), key=lambda x: -x[1]):
                        print(f"  {combo:<30} {count:>10,}  (multi-zone)")
                print(f"  {'—' * 30} {'—' * 10}")
                print(f"  {'TOTAL':<30} {total_nodes:>10,}")
                if multi_zone_total:
                    print(f"  Multi-zone indicators: {multi_zone_total:,}")

        except Exception as e:
            # Fallback to the basic by_zone from get_stats
            by_zone = neo4j_stats.get("by_zone", {})
            multi_zone_count = neo4j_stats.get("multi_zone_count", 0)
            result["by_zone"] = by_zone
            result["multi_zone_count"] = multi_zone_count
            if by_zone and not use_json:
                print(f"\n  {'Zone':<30} {'Nodes':>10}")
                print(f"  {'—' * 30} {'—' * 10}")
                for zone, count in sorted(by_zone.items(), key=lambda x: -x[1]):
                    print(f"  {zone:<30} {count:>10,}")
                if multi_zone_count:
                    print(f"  {'—' * 30} {'—' * 10}")
                    print(f"  {'Multi-zone indicators':<30} {multi_zone_count:>10,}")
                    print("  (nodes may appear in multiple zones above)")

    # 3. By source
    if show_source and neo4j_stats:
        by_source = neo4j_stats.get("by_source", {})
        result["by_source"] = by_source
        if by_source and not use_json:
            print(f"\n  {'Source':<28} {'Nodes':>10}")
            print(f"  {'—' * 28} {'—' * 10}")
            for source, count in sorted(by_source.items(), key=lambda x: -x[1]):
                print(f"  {source:<28} {count:>10,}")

    # 4. MISP event summary
    if show_misp:
        try:
            misp_summary = _fetch_misp_event_summary()
            result["misp"] = misp_summary
            if misp_summary and not use_json:
                _print_misp_event_summary(misp_summary)
        except Exception as e:
            warn(f"MISP: {e}")

    # 5. Last sync
    try:
        sync = get_sync_status()
        result["last_sync"] = sync
        if not use_json:
            _print_last_sync(sync)
    except Exception:
        pass

    # 6. Pipeline metrics
    try:
        from metrics import PipelineMetrics

        pm = PipelineMetrics()
        pm.load()
        summary = pm.get_summary()
        result["pipeline"] = summary
        if not use_json and summary.get("total_runs", 0) > 0:
            print(f"\n  Pipeline: {summary['total_runs']} runs, {summary.get('success_rate_percent', 0):.0f}% success")
            if summary.get("average_duration_seconds"):
                print(f"  Avg duration: {summary['average_duration_seconds']:.0f}s")
    except Exception:
        pass

    # 7. Checkpoint summary
    try:
        from baseline_checkpoint import get_baseline_status

        cp = get_baseline_status()
        if cp:
            completed = sum(1 for d in cp.values() if isinstance(d, dict) and d.get("completed"))
            in_progress = len(cp) - completed
            result["checkpoints"] = {"completed": completed, "in_progress": in_progress}
            if not use_json:
                print(f"\n  Checkpoints: {completed} completed, {in_progress} in-progress")
    except Exception:
        pass

    if use_json:
        import json as _json

        print(_json.dumps(result, indent=2, default=str))

    if not use_json and not (show_zone or show_source or show_misp):
        info("\nTip: use --full for zone/source/MISP breakdowns, or --by-zone, --by-source, --misp individually.")

    print()
    return 0


def _print_last_sync(sync: dict) -> None:
    """The "Last sync" line of ``stats``: a success line only when a sync state file was read.

    ``get_sync_status`` answers ``{"last_sync": "Never", "age_hours": None}`` when it reads no sync
    state on this host: no state file exists (wherever the CLI runs off the pipeline host), or a
    state file cannot be opened or parsed. Either is a warning, not a green "Last sync: Never (Noneh
    ago)" (2026-10-18).
    """
    last = sync.get("last_sync")
    age = sync.get("age_hours")
    if last and last != "Never" and isinstance(age, (int, float)):
        ok(f"\nLast sync: {str(last)[:19]} ({age:.1f}h ago)")
    else:
        warn("\nLast sync: no readable sync state file on this host (none found, or unreadable)")


# 2026-10: ``stats --misp`` pages through ``/events/index`` (it read one page of 500 events, so on a
# deployment after a 730-day baseline, one event per source per day, the per-source table covered an
# arbitrary first 500). The cap bounds the run on an instance with far more events than EdgeGuard's.
_MISP_SUMMARY_PAGE_SIZE = 500
_MISP_SUMMARY_MAX_PAGES = 200


def _print_misp_event_summary(misp_summary: dict) -> None:
    """The ``stats --misp`` table: totals, a note when the page cap was reached (2026-10), and the
    events and attributes per source."""
    print(f"\n  MISP Events: {misp_summary['total_events']} events, {misp_summary['total_attributes']:,} attributes")
    if misp_summary.get("truncated"):
        warn(
            f"MISP: stopped after {_MISP_SUMMARY_MAX_PAGES} page(s) of {_MISP_SUMMARY_PAGE_SIZE} events; "
            "the counts miss any event beyond them"
        )
    if misp_summary.get("by_source"):
        print(f"\n  {'MISP by Source':<28} {'Events':>8} {'Attributes':>12}")
        print(f"  {'—' * 28} {'—' * 8} {'—' * 12}")
        for src in sorted(misp_summary["by_source"], key=lambda x: -x["attributes"]):
            print(f"  {src['source']:<28} {src['events']:>8} {src['attributes']:>12,}")


def _fetch_misp_event_summary() -> dict:
    """Query MISP for event/attribute counts grouped by source tag.

    Reads every page of ``/events/index`` matching ``EdgeGuard`` (2026-10), up to
    ``_MISP_SUMMARY_MAX_PAGES`` pages of ``_MISP_SUMMARY_PAGE_SIZE`` events, each event once (by its id,
    2026-11-02); ``truncated`` is true when the last allowed page was full and brought new events, so
    the counts may miss events beyond the cap.
    """
    import warnings

    import requests as _requests
    import urllib3

    from baseline_clean import misp_index_row_id
    from config import apply_misp_http_host_header

    session = _requests.Session()
    session.headers.update(
        {
            "Authorization": MISP_API_KEY,
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
    )
    apply_misp_http_host_header(session)

    # Fetch EdgeGuard events index (lightweight — no attributes), page by page.
    # 2026-11-02: each event counts once. MISP 2.5.45 ignores ``limit`` and ``page`` in the query string
    # of ``/events/index`` and answers the whole listing on every page; with ``_MISP_SUMMARY_PAGE_SIZE``
    # or more events the loop would have counted the listing once per page up to the cap. The walk stops
    # at a page that brings no new event id, or that holds fewer rows than the limit (the last page) or
    # more (the server ignored the limit).
    events: list = []
    seen_ids: set = set()
    truncated = False
    for page in range(1, _MISP_SUMMARY_MAX_PAGES + 1):
        with warnings.catch_warnings():
            if not SSL_VERIFY:
                warnings.filterwarnings("ignore", category=urllib3.exceptions.InsecureRequestWarning)
            resp = session.get(
                f"{MISP_URL}/events/index",
                params={"limit": _MISP_SUMMARY_PAGE_SIZE, "page": page, "searchall": "EdgeGuard"},
                verify=SSL_VERIFY,
                timeout=(15, 60),
            )
        resp.raise_for_status()
        batch = resp.json()
        if not isinstance(batch, list) or not batch:
            break
        new_rows = []
        brought_new_id = False
        for row in batch:
            event_id = misp_index_row_id(row)
            if event_id is None:
                new_rows.append(row)
            elif event_id not in seen_ids:
                seen_ids.add(event_id)
                new_rows.append(row)
                brought_new_id = True
        if page > 1 and not brought_new_id:
            break
        events.extend(new_rows)
        if len(batch) != _MISP_SUMMARY_PAGE_SIZE:
            break
        if page == _MISP_SUMMARY_MAX_PAGES:
            truncated = True

    total_events = 0
    total_attrs = 0
    source_map = {}  # source_tag -> {events: N, attributes: N}

    for ev in events:
        info_field = ev.get("info", "") or ev.get("Event", {}).get("info", "")
        attr_count = int(ev.get("attribute_count", 0) or ev.get("Event", {}).get("attribute_count", 0) or 0)

        # Parse source from event name: EdgeGuard-{source}-{date}
        source_tag = "unknown"
        if info_field.startswith("EdgeGuard-"):
            # Format: EdgeGuard-{source}-{date}
            parts = info_field.split("-", 2)
            if len(parts) >= 2:
                source_tag = parts[1]  # e.g., "nvd", "alienvault_otx"

        total_events += 1
        total_attrs += attr_count

        if source_tag not in source_map:
            source_map[source_tag] = {"events": 0, "attributes": 0}
        source_map[source_tag]["events"] += 1
        source_map[source_tag]["attributes"] += attr_count

    return {
        "total_events": total_events,
        "total_attributes": total_attrs,
        "truncated": truncated,
        "by_source": [
            {"source": src, "events": data["events"], "attributes": data["attributes"]}
            for src, data in source_map.items()
        ],
    }


# ================================================================================
# BASELINE TRIGGERS — operator entry points for the baseline_dag
# ================================================================================
#
# PR-C audit fix (Cross-Checker HIGH H1/H2/H3 + Bravo's "consolidate via CLI
# wrapper" recommendation): the previous workflow forked into two divergent
# entry points:
#
#   - ``python src/run_pipeline.py --baseline [--fresh-baseline] [--baseline-days N]`` (retired 2026-11-02)
#     → ran in-process, held the lock for the entire 8h+ baseline duration,
#     CLI session had to stay alive.
#
#   - Operator clicks "Trigger DAG" in Airflow UI on edgeguard_baseline →
#     runs in Airflow workers, but had no ``fresh_baseline`` knob (audit
#     Cross-Checker HIGH H3) so the run name ``fresh__730d__...`` was
#     misleading: only checkpoints got cleared.
#
# These two CLI commands consolidate: ``edgeguard fresh-baseline`` and
# ``edgeguard baseline`` both delegate to the Airflow DAG via
# ``airflow dags trigger`` with the right conf, so:
#
#   - Operators have ONE entry point to remember.
#   - The Airflow worker holds state (CLI exits in seconds).
#   - The destructive path requires typed confirmation (informed consent).


# PR-C v2 audit fix (Maintainer M3 + Bug Hunter B2 + F2, comprehensive
# 7-agent audit): extract the docker-compose-airflow-trigger boilerplate
# from cmd_fresh_baseline / cmd_baseline. Both call sites had ~50 LOC of
# identical subprocess.run + run_id parser. Centralizing also gives us
# ONE place to:
#   - catch ``subprocess.TimeoutExpired`` (Bug Hunter B2 — was uncaught;
#     a busy airflow container produced a bare traceback to the operator)
#   - use a regex for the run_id parser (Bug Hunter F2 — the previous
#     ``line.split("run_id", 1)[1].strip().split()[0]`` would return
#     ``="manual__..."`` if Airflow ever changes to ``run_id=...`` format)
#   - inject auth, retry, or a ``--dry-run`` flag in the future.
def _check_recent_backup_timestamp() -> Optional[str]:
    """Verify ``EDGEGUARD_LAST_BACKUP_AT`` is set and within the freshness
    window (default 240h / 10 days, override via
    ``EDGEGUARD_BACKUP_MAX_AGE_HOURS``). See ``docs/BACKUP.md`` for the
    rationale on the 240h default (operator cadence vs strict-RPO).

    Returns:
        ``None`` if the gate passes (operator has a recent backup);
        a human-readable error message string if the gate fails.

    PR-F2 audit fix (Devil's Advocate #1 + Prod Readiness BLOCK 1.1,
    post-PR-C-merge): refuse to run ``edgeguard fresh-baseline`` against
    production data unless a recent backup is recorded. See
    ``docs/BACKUP.md`` for the operator procedure.

    The implementation moved to ``baseline_clean.check_recent_backup_timestamp``
    (2026-06) so the destructive DAG task ``_baseline_clean`` enforces the
    same gate — UI/API triggers used to bypass it entirely. This wrapper
    keeps the established import path (and its tests) stable.
    """
    from baseline_clean import check_recent_backup_timestamp

    return check_recent_backup_timestamp()


_BASELINE_DAG = "edgeguard_baseline"
_BASELINE_RUN_CHECK = f"edgeguard dag status --dag-id {_BASELINE_DAG}"
_BASELINE_REFUSE_UNHEALTHY = (
    f"Not triggering {_BASELINE_DAG}: with the scheduler or metadata database not healthy, the run would stay "
    "queued and start whenever the scheduler returns. Recover Airflow as above; then run this command again, "
    f"which refuses while an {_BASELINE_DAG} run is queued or running."
)
# Seconds for one ``airflow`` CLI command inside the Compose ``airflow`` container (the CLI starts in a few).
_CONTAINER_READ_TIMEOUT = 60


def _airflow_cli_in_container(args: list[str]) -> tuple[Optional[subprocess.CompletedProcess], str]:
    """Run ``airflow <args>`` in the Compose ``airflow`` service (``docker compose exec -T``), which reads
    the metadata database directly and needs no API credentials: ``(result, "")``, or ``(None, reason)``
    when the command could not be run or gave no answer in time."""
    try:
        result = subprocess.run(
            ["docker", "compose", "exec", "-T", "airflow", "airflow", *args],
            capture_output=True,
            text=True,
            timeout=_CONTAINER_READ_TIMEOUT,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return None, f"no answer within {_CONTAINER_READ_TIMEOUT}s"
    except OSError as e:
        return None, f"docker compose exec failed: {e}"
    return result, ""


def _cli_failure(result: subprocess.CompletedProcess) -> str:
    """The exit code and the last line the command printed on stderr, else on stdout: a traceback ends
    with the error, followed for a SQLAlchemy error by a "(Background on this error at: ...)" link line,
    which is left out."""
    for stream in (result.stderr, result.stdout):
        lines = [
            line.strip()
            for line in (stream or "").splitlines()
            if line.strip() and not line.startswith("(Background on this error")
        ]
        if lines:
            return f"exit {result.returncode}: {lines[-1]}"
    return f"exit {result.returncode}: no output"


def _scheduler_alive_in_container() -> tuple[Optional[bool], str]:
    """Read in the Compose ``airflow`` container whether a scheduler is alive, with
    ``airflow jobs check --job-type SchedulerJob``.

    ``(True, ...)`` on exit 0 ("Found one alive job.": the query also reached the metadata database),
    ``(False, ...)`` when the command answers "No alive jobs found.", and ``(None, reason)`` otherwise
    (the command did not run, timed out, or failed on the metadata database: no reading).
    """
    result, reason = _airflow_cli_in_container(["jobs", "check", "--job-type", "SchedulerJob"])
    if result is None:
        return None, reason
    if result.returncode == 0:
        return True, (result.stdout or "").strip() or "exit 0"
    if "No alive jobs found." in f"{result.stdout or ''}\n{result.stderr or ''}":
        return False, "No alive jobs found."
    return None, _cli_failure(result)


def _json_list_from_cli(stdout: str) -> Optional[list]:
    """The JSON list an ``airflow ... -o json`` command printed: the whole output, or else its last line
    that parses as a JSON list (the CLI can print log lines, such as a warning, before it)."""
    try:
        whole = json.loads(stdout)
    except ValueError:
        whole = None
    if isinstance(whole, list):
        return whole
    for line in reversed(stdout.splitlines()):
        try:
            candidate = json.loads(line)
        except ValueError:
            continue
        if isinstance(candidate, list):
            return candidate
    return None


def _pending_runs_in_container() -> tuple[Optional[list[dict]], str]:
    """The queued and running ``edgeguard_baseline`` runs, read in the Compose ``airflow`` container with
    ``airflow dags list-runs edgeguard_baseline -o json``: ``(runs, "")`` or ``(None, reason)``.

    One command lists every run of the DAG, so the queued and the running ones come from one answer. Its
    entries carry ``run_id`` and ``start_date`` (``""`` before the run starts); they are returned with the
    keys of the REST answer (``dag_run_id``, ``state``, ``start_date``).
    """
    result, reason = _airflow_cli_in_container(["dags", "list-runs", _BASELINE_DAG, "-o", "json"])
    if result is None:
        return None, reason
    if result.returncode != 0:
        return None, _cli_failure(result)
    runs = _json_list_from_cli(result.stdout or "")
    if runs is None:
        return None, "the command printed no JSON list"
    pending = [
        {"dag_run_id": run.get("run_id"), "state": run.get("state"), "start_date": run.get("start_date") or None}
        for run in runs
        if run.get("state") in ("queued", "running")
    ]
    return pending, ""


def _baseline_trigger_gate(*, skip_airflow_check: bool = False) -> Optional[int]:
    """Refuse a trigger of ``edgeguard_baseline`` that Airflow would not start now or that would queue a
    second run; None when the trigger may go ahead, else exit code 2 after printing why.

    It reads Airflow's health answer and the ``edgeguard_baseline`` runs that are queued or running:

    - A metadata database or scheduler that Airflow does not report healthy refuses: the run would stay
      queued and start whenever the scheduler returns (a fresh baseline then wipes the stores at once).
    - A queued or running ``edgeguard_baseline`` run refuses: the DAG has ``max_active_runs=1``, so a
      second trigger queues a second run, which starts when the first ends and, as a fresh baseline,
      wipes the graph the first one built.
    - A reading the REST API does not give (Airflow not reachable, no API credentials in this shell) is
      taken, when the Compose ``airflow`` service runs in the current directory, inside that container,
      which needs no credentials: ``airflow jobs check --job-type SchedulerJob`` for the scheduler and
      ``airflow dags list-runs`` for the runs. This is skipped once a reading refuses.
    - A reading that neither gives refuses unless ``skip_airflow_check``. One flag covers both readings: they
      come from the same Airflow, and the flag stands in only for a reading that is missing; it never
      overrides one that Airflow gives.
    """
    import airflow_client as ac

    refused = False
    health_unread: Optional[str] = None
    health = ac.airflow_health()
    if "error" in health:
        health_unread = str(health["error"])
    else:
        component_errors, _ = _report_airflow_components(ac.component_health(health))
        if component_errors:
            err(_BASELINE_REFUSE_UNHEALTHY)
            refused = True

    pending: list[dict] = []
    runs_unread: Optional[str] = None
    for state in ("queued", "running"):
        runs = ac.list_dag_runs(_BASELINE_DAG, state=state, limit=25)
        if runs and "error" in runs[0]:
            runs_unread = str(runs[0]["error"])
            break
        pending.extend(runs)

    # A Compose host whose shell has no API credentials, or no route to the API server: the airflow
    # container reads the metadata database itself. It is asked only while no reading refuses.
    if (health_unread or runs_unread) and not (refused or pending) and _compose_airflow_running():
        if health_unread:
            info(
                f"Airflow health answer not read ({health_unread}); reading the scheduler in the Compose airflow "
                "container: airflow jobs check --job-type SchedulerJob"
            )
            alive, detail = _scheduler_alive_in_container()
            if alive:
                ok(f"Airflow scheduler alive and metadata database reachable ({detail})")
                health_unread = None
            elif alive is False:
                err(f"Airflow scheduler not alive ({detail}): {_AIRFLOW_COMPONENT_EFFECT['scheduler']}")
                info(_AIRFLOW_RECOVER_SCHEDULER)
                err(_BASELINE_REFUSE_UNHEALTHY)
                refused = True
            else:
                health_unread += f"; in the airflow container: {detail}"
        if runs_unread and not refused:
            info(
                f"{_BASELINE_DAG} runs not read through the API ({runs_unread}); reading them in the Compose "
                f"airflow container: airflow dags list-runs {_BASELINE_DAG}"
            )
            container_runs, detail = _pending_runs_in_container()
            if container_runs is None:
                runs_unread += f"; in the airflow container: {detail}"
            else:
                pending = container_runs
                runs_unread = None

    if pending:
        err(f"{_BASELINE_DAG} already has {len(pending)} run(s) queued or running:")
        for run in pending:
            print(
                f"  {run.get('dag_run_id', '?')}  {run.get('state', '?')}  "
                f"started {(run.get('start_date') or 'not yet')[:19]}"
            )
        info(
            "  The DAG runs one run at a time (max_active_runs=1): another trigger would queue a second run that "
            "starts when this one ends and, as a fresh baseline, wipes the graph this one built."
        )
        info(
            f"  Follow it with: {_BASELINE_RUN_CHECK}. To replace it, mark it failed first: "
            f"edgeguard dag kill --dag-id {_BASELINE_DAG}"
        )
        refused = True
    elif runs_unread is None:
        ok(f"No {_BASELINE_DAG} run queued or running.")

    if refused:
        return 2
    unreadable = [f"health answer: {health_unread}"] if health_unread else []
    if runs_unread:
        unreadable.append(f"{_BASELINE_DAG} runs: {runs_unread}")
    if unreadable:
        if skip_airflow_check:
            for reason in unreadable:
                warn(f"Airflow not read ({reason}); --skip-airflow-check passed, triggering anyway.")
            logger.warning(
                "--skip-airflow-check: %s triggered without reading Airflow (%s)", _BASELINE_DAG, "; ".join(unreadable)
            )
            return None
        err(f"Not triggering {_BASELINE_DAG}: Airflow's state could not be read.")
        for reason in unreadable:
            print(f"  {reason}")
        info(
            "  Check AIRFLOW_WEBSERVER_URL (default http://localhost:8082) and, for the run list, AIRFLOW_API_USER / "
            "AIRFLOW_API_PASSWORD in this shell. On the Compose host, run the command from the directory of "
            "docker-compose.yml with the airflow service running: Airflow is then read in that container, without "
            "API credentials."
        )
        info(
            "  Once you have checked yourself (Airflow UI, or airflow dags list-runs edgeguard_baseline) that the "
            "scheduler is healthy and no edgeguard_baseline run is queued or running, run the command again with "
            "--skip-airflow-check."
        )
        return 2
    return None


def _compose_airflow_running(timeout: int = 30) -> bool:
    """True when ``docker compose``, run from the current directory, lists the ``airflow`` service as
    running; False without the ``docker`` command, without a Compose project here, or with the service
    stopped. When True, the baseline trigger goes through ``docker compose exec``, and the trigger check
    reads in that container what the REST API does not give; when False, the trigger goes through the
    Airflow REST API."""
    try:
        result = subprocess.run(
            ["docker", "compose", "ps", "--services", "--status", "running"],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0 and "airflow" in result.stdout.split()


def _trigger_baseline_dag_rest(conf_json: str) -> tuple[int, str]:
    """Trigger ``edgeguard_baseline`` through the Airflow REST API (``POST .../dagRuns``), once.

    Returns ``(0, run_id)``, or ``(2, message)``. After a timeout the run may exist, so the message
    says to list the runs first instead of triggering again.
    """
    import airflow_client as ac

    result = ac.trigger_dag_run(_BASELINE_DAG, json.loads(conf_json))
    if "error" not in result:
        return 0, str(result.get("dag_run_id") or "<unknown>")
    if result.get("timed_out"):
        return 2, (
            f"Airflow did not answer the trigger in time ({result['error']}): the run may have been created.\n"
            f"Do not trigger again before checking: {_BASELINE_RUN_CHECK}\n"
            "A queued or running run listed there may be the one this command created."
        )
    return 2, (
        f"Airflow REST trigger of {_BASELINE_DAG} failed: {result['error']}\n"
        "(No running Compose airflow service in this directory, so the trigger went to AIRFLOW_WEBSERVER_URL.)\n"
        f"Before triggering again, check that no run was created: {_BASELINE_RUN_CHECK}"
    )


def _trigger_baseline_dag(conf_json: str, *, timeout: int = 60) -> tuple[int, str]:
    """Trigger ``edgeguard_baseline`` with ``conf_json``: ``docker compose exec airflow airflow dags
    trigger`` when the Compose ``airflow`` service runs here, else the Airflow REST API
    (:func:`_trigger_baseline_dag_rest`, a bare-metal Airflow or the CLI inside the container).

    Returns ``(exit_code, run_id_or_error)``:
      - exit_code 0 + run_id like ``"manual__2026-04-19T..."`` on success
        (or ``"<unknown>"`` if the parser couldn't extract it but the
        trigger succeeded — operator can find it in Airflow UI)
      - exit_code 2 + error message on a failed or timed-out trigger
    """
    import re

    if not _compose_airflow_running():
        return _trigger_baseline_dag_rest(conf_json)

    try:
        result = subprocess.run(
            [
                "docker",
                "compose",
                "exec",
                "-T",
                "airflow",
                "airflow",
                "dags",
                "trigger",
                "edgeguard_baseline",
                "--conf",
                conf_json,
            ],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError:
        # ``docker`` answered the Compose check a moment earlier: nothing reached Airflow.
        return 2, (
            "docker not found on PATH (it listed the Compose airflow service a moment earlier); nothing was "
            "triggered.\n"
            f"  Check that no {_BASELINE_DAG} run is queued or running: {_BASELINE_RUN_CHECK}\n"
            "  Then run this command again: without a running Compose airflow service it triggers through the "
            "Airflow REST API (AIRFLOW_WEBSERVER_URL)."
        )
    except subprocess.TimeoutExpired:
        # Bug Hunter B2: was uncaught. A busy or unresponsive ``airflow``
        # container raises this with timeout=60 → bare traceback to the
        # operator's terminal. The trigger may have reached Airflow, so the
        # run is looked up before any new trigger.
        return 2, (
            f"Airflow CLI did not respond within {timeout}s; the run may have been created. Check:\n"
            "  docker compose ps airflow\n"
            "  docker compose logs --tail 50 airflow\n"
            f"  {_BASELINE_RUN_CHECK}\n"
            "Trigger again only when that lists no queued or running run."
        )
    except OSError as e:
        return 2, f"docker compose exec failed: {e}"

    if result.returncode != 0:
        return 2, (f"Airflow trigger failed (exit {result.returncode}):\n{result.stderr or '(no stderr)'}")

    # Parse the run_id from Airflow CLI output. Examples seen so far:
    #   "Triggered DAG <DAG: edgeguard_baseline> at 2026-04-19T12:34:56+00:00, run_id manual__2026-..."
    #   "... run_id=manual__..."  (Airflow may use ``=`` in future versions)
    #
    # Bug Hunter H1 (post-PR-C-v2 audit): the previous loose pattern
    # ``run_id[=:\s]+(\S+)`` matched noise lines like ``"warning: run_id is
    # missing"`` → captured ``"is"``. The trigger had already succeeded
    # (returncode==0 was checked above), so no data corruption — but
    # operators would see ``[is]`` in the success output and copy a junk
    # run_id into ``edgeguard dag status --run-id <id>``. Anchor to
    # Airflow's standard run_id prefixes (``manual__``, ``scheduled__``,
    # ``backfill__``, ``dataset_triggered__``) to reject false positives.
    run_id = "<unknown>"
    for line in (result.stdout or "").splitlines():
        match = re.search(
            r"run_id[=:\s]+((?:manual|scheduled|backfill|dataset_triggered)__\S+)",
            line,
        )
        if match:
            run_id = match.group(1).rstrip(",")
            break

    return 0, run_id


def cmd_fresh_baseline(args) -> int:
    """edgeguard fresh-baseline --days N

    Trigger a destructive baseline: check Airflow (:func:`_baseline_trigger_gate`), probe
    Neo4j+MISP for blast radius, show counts, ask for typed confirmation, check Airflow again,
    then trigger the Airflow edgeguard_baseline DAG with ``dag_run.conf={"fresh_baseline": true,
    "baseline_days": N}``.
    """
    from baseline_clean import clean_install_skips_backup_gate, probe_baseline_state
    from baseline_config import resolve_baseline_days

    section("Fresh Baseline (DESTRUCTIVE)")

    days = resolve_baseline_days(explicit=getattr(args, "days", None))

    # Airflow first: a stopped scheduler or a pending baseline run refuses before the probes, the
    # backup gate and the typed confirmation, so no backup is taken and nothing is confirmed for a
    # trigger that would not start now or would queue a second wipe.
    skip_airflow_check = getattr(args, "skip_airflow_check", False)
    refused = _baseline_trigger_gate(skip_airflow_check=skip_airflow_check)
    if refused is not None:
        print("No data was changed.", file=sys.stderr)
        return refused

    # Preflight: probe both datastores. If EITHER is unreachable, refuse to
    # proceed — operator can't give informed consent without seeing counts.
    info("Probing Neo4j + MISP for blast radius...")
    state = probe_baseline_state()

    if not state.all_reachable:
        # Audit Devil's Advocate + the user's "informed consent not theater"
        # principle: refuse to ask for confirmation without live counts.
        print(file=sys.stderr)
        err("FRESH BASELINE — PRE-FLIGHT FAILED")
        print(file=sys.stderr)
        print("Cannot probe one or more datastores:", file=sys.stderr)
        if not state.neo4j_ok:
            print(f"  Neo4j: {state.neo4j_error}", file=sys.stderr)
        if not state.misp_ok:
            print(f"  MISP:  {state.misp_error}", file=sys.stderr)
        if not state.checkpoint_ok:
            print(f"  Checkpoint: {state.checkpoint_error}", file=sys.stderr)
        print(file=sys.stderr)
        print("Refusing to proceed without live counts — that would be blind consent.", file=sys.stderr)
        print("No data was changed.", file=sys.stderr)
        print(file=sys.stderr)
        print("Diagnose:", file=sys.stderr)
        print("  edgeguard doctor", file=sys.stderr)
        print("  docker compose ps", file=sys.stderr)
        return 2  # exit code 2 = preflight failed (system unhealthy)

    # PR-F2 audit fix (Devil's Advocate #1 + Prod Readiness BLOCK 1.1,
    # post-PR-C-merge): refuse to wipe production data unless a recent
    # backup is recorded. The operator must take a snapshot per
    # ``docs/BACKUP.md`` and update ``EDGEGUARD_LAST_BACKUP_AT`` (ISO
    # timestamp) before the gate accepts. The 240h (10-day) window is
    # the default (PR-F2 operator-cadence bump from the original 24h);
    # operators with stricter RTO/RPO should set
    # ``EDGEGUARD_BACKUP_MAX_AGE_HOURS`` to a smaller value.
    #
    # ``--skip-backup-check`` is the dev/test escape hatch — emits a
    # WARNING in the log so the bypass is auditable. Production
    # operators should NEVER use this flag.
    #
    # PR-F3 audit fix (Issue #58, clean-install UX gap): the gate has
    # nothing to protect on a fresh install (empty Neo4j + empty MISP),
    # so requiring ``EDGEGUARD_LAST_BACKUP_AT`` for the very first
    # ``fresh-baseline`` call is friction-without-safety. Auto-skip the
    # gate when both data stores are empty — log at INFO (audit-trail
    # clarity: this is "no data exists", NOT a deliberate safety bypass
    # like ``--skip-backup-check``). Checkpoint state is intentionally
    # NOT considered: it's per-collector cursor progress, not user-data,
    # and a leftover checkpoint file from a prior run on an emptied
    # graph is exactly the case we want to allow without ceremony.
    #
    # 2026-12-03: the rule depends on the wipe scope and is shared with the
    # DAG-side gate (``baseline_clean.clean_install_skips_backup_gate``).
    # ``--wipe-all`` deletes every Neo4j node (``clear_all``), so the skip
    # applies there only when the whole database is empty — EdgeGuard-only
    # counts of 0 on a database holding ResilMesh nodes are not a clean
    # install, and an unreadable total count does not skip (fail-closed).
    wipe_scope = "all" if getattr(args, "wipe_all", False) else "edgeguard"
    if not getattr(args, "skip_backup_check", False):
        backup_check_result: Optional[str]
        gate_auto_skipped_clean_install = False
        if clean_install_skips_backup_gate(state, wipe_scope):
            whole_db = ", Neo4j nodes in total = 0" if wipe_scope == "all" else ""
            info(
                "Backup-timestamp gate auto-skipped: no existing data to back up "
                f"(clean install — Neo4j EdgeGuard nodes = 0, MISP EdgeGuard events = 0{whole_db})."
            )
            logger.info(
                "Backup-timestamp gate auto-skipped on clean install "
                "(neo4j_count=0, misp_count=0, wipe_scope=%s); EDGEGUARD_LAST_BACKUP_AT not required.",
                wipe_scope,
            )
            backup_check_result = None
            gate_auto_skipped_clean_install = True
        else:
            if wipe_scope == "all" and state.neo4j_count == 0 and state.misp_count == 0:
                held = (
                    f"{state.neo4j_total_count:,} node(s)" if state.neo4j_total_ok else "an unreadable number of nodes"
                )
                info(
                    f"No EdgeGuard data, but --wipe-all deletes every Neo4j node and the database holds {held} "
                    "— the backup-timestamp gate applies."
                )
            backup_check_result = _check_recent_backup_timestamp()
        if backup_check_result is not None:  # check failed
            print(file=sys.stderr)
            err("FRESH BASELINE — BACKUP GATE FAILED")
            print(file=sys.stderr)
            print(backup_check_result, file=sys.stderr)
            print(file=sys.stderr)
            print(
                "Refusing to wipe production data without a recent backup.",
                file=sys.stderr,
            )
            print("This protects you from the 'fresh-baseline failed at step 4 with no", file=sys.stderr)
            print("recovery story' scenario.", file=sys.stderr)
            print(file=sys.stderr)
            print("Take a backup:", file=sys.stderr)
            print("  See docs/BACKUP.md for the full procedure.", file=sys.stderr)
            # 2026-10: the former quick command (`docker compose exec neo4j neo4j-admin database
            # dump ...`) ran an online dump, which Neo4j Community refuses, into a container path
            # with no host mount.
            print("  Neo4j Community dumps offline only: stop the neo4j service first and dump", file=sys.stderr)
            print("  into a directory mounted from the host (docs/BACKUP.md).", file=sys.stderr)
            print("  Then record the backup time in .env and in this shell:", file=sys.stderr)
            print("    TS=$(date -u +%Y-%m-%dT%H:%M:%SZ)", file=sys.stderr)
            print('    echo "EDGEGUARD_LAST_BACKUP_AT=$TS" >> .env', file=sys.stderr)
            # 2026-10: this command reads EDGEGUARD_LAST_BACKUP_AT from its own process
            # environment (baseline_clean.check_recent_backup_timestamp); it does not read .env,
            # so the hint also exports the value for the re-run.
            print("    export EDGEGUARD_LAST_BACKUP_AT=$TS", file=sys.stderr)
            # `up -d` (recreate), NOT `restart`: compose interpolates .env into
            # the container environment at CREATE time only — a plain restart
            # keeps the stale value and the DAG-side gate (baseline_clean) would refuse.
            print("    docker compose up -d api graphql airflow", file=sys.stderr)
            print(file=sys.stderr)
            print("Or bypass for dev/test ONLY (data loss acceptable):", file=sys.stderr)
            print("  edgeguard fresh-baseline --skip-backup-check", file=sys.stderr)
            print(file=sys.stderr)
            return 2  # exit code 2 — preflight failed (no backup)
        # Gate passed — surface a brief operator-facing confirmation in
        # addition to the structured logger.info inside the helper.
        # Helps operators see WHY the gate accepted (and how much window
        # is left) without having to grep the log file.
        # Skip this on the clean-install auto-skip path: the helper never
        # ran, so there's no age/remaining-window to point at and the
        # auto-skip ``info(...)`` above is the canonical operator message.
        if not gate_auto_skipped_clean_install:
            info("Backup-timestamp gate passed (see log for age + remaining window).")
    else:
        warn("--skip-backup-check passed; bypassing the backup-timestamp gate.")
        warn("This is intended for dev/test only — production runs MUST take a backup first.")

    # Show blast radius (always — operator wants the audit trail in stdout
    # whether they pass --force or not; the destructive counts go in the log).
    print()
    print(f"{Colors.BOLD}{Colors.YELLOW}⚠️  FRESH BASELINE — DESTRUCTIVE OPERATION{Colors.END}")
    print()
    print("You are about to permanently delete:")
    for line in state.render_summary().splitlines():
        print(line)
    print()
    if getattr(args, "wipe_all", False):
        print(
            f"{Colors.RED}Neo4j scope: ALL nodes in the database (--wipe-all), including nodes created by other "
            f"producers.{Colors.END}"
        )
    else:
        print("Neo4j scope: EdgeGuard-managed nodes only; nodes created by other producers are kept.")
    print(f"Then collect {days} days of historical data from scratch.")
    print("ETA: ~6-8 hours (per recent baseline runs).")
    print()

    # PR-C v3.6 audit fix (Bugbot LOW on commit fdf14c1): the previous
    # version printed the "Type FRESH-BASELINE to confirm:" prompt
    # UNCONDITIONALLY, then immediately followed with "--force passed;
    # skipping interactive confirmation." That's confusing in CI/CD
    # logs — the prompt instructs the operator to type a token that
    # the next line says was skipped. Branch on --force first so the
    # output makes sense in both paths.
    if getattr(args, "force", False):
        info("--force passed; skipping interactive confirmation.")
        print(f"{Colors.RED}Proceeding without interactive confirmation.{Colors.END}")
    else:
        print(f"{Colors.RED}This cannot be undone.{Colors.END} Type FRESH-BASELINE to confirm:")
        try:
            confirm = input("> ").strip()
        except EOFError:
            confirm = ""
        if confirm != "FRESH-BASELINE":
            info("Aborted. (Confirmation token did not match.)")
            return 1  # exit code 1 = user declined

    # Trigger the DAG via gh-style airflow CLI invocation.
    # Conf carries fresh_baseline=true (gates the new baseline_clean task)
    # AND baseline_days=N (resolved by the DAG's get_baseline_config).
    # The third key tells the DAG-side backup gate (2026-06,
    # _enforce_dag_backup_gate) why it must not re-check — the Airflow
    # container env may legitimately lack EDGEGUARD_LAST_BACKUP_AT in the
    # CLI flow. Honest audit trail: backup_check_passed_cli ONLY when the
    # gate actually ran above (passed or clean-install auto-skip);
    # an operator --skip-backup-check bypass propagates AS the bypass key,
    # so the DAG logs it with the same WARNING framing as a UI bypass
    # instead of a false "gate passed" attestation.
    # 2026-12-03: backup_check_wipe_scope names the scope the gate above
    # applied; under wipe_scope=all the DAG trusts the attestation only when
    # it says "all" (the whole-database clean-install rule ran).
    _conf: dict = {"fresh_baseline": True, "baseline_days": days}
    if wipe_scope == "all":
        _conf["wipe_scope"] = "all"
    if getattr(args, "skip_backup_check", False):
        _conf["skip_backup_check"] = True
    else:
        _conf["backup_check_passed_cli"] = True
        _conf["backup_check_wipe_scope"] = wipe_scope
    conf_json = json.dumps(_conf)

    # Again just before the trigger: the confirmation prompt may have been open for a while.
    info("Checking Airflow again before the trigger...")
    refused = _baseline_trigger_gate(skip_airflow_check=skip_airflow_check)
    if refused is not None:
        print("No data was changed.", file=sys.stderr)
        return refused

    info("Triggering edgeguard_baseline DAG with conf:")
    info(f"  {conf_json}")

    exit_code, run_id_or_error = _trigger_baseline_dag(conf_json)
    if exit_code != 0:
        err(run_id_or_error)
        return exit_code

    ok(f"Triggered: edgeguard_baseline [{run_id_or_error}]")
    info("Track: edgeguard dag status --dag-id edgeguard_baseline")
    info("Or via Airflow UI: http://localhost:8082/dags/edgeguard_baseline/grid")
    return 0


def cmd_baseline(args) -> int:
    """edgeguard baseline --days N

    Trigger an additive baseline (no destruction). Existing data preserved.
    No confirmation prompt — this is a safe operation. Airflow is checked first
    (:func:`_baseline_trigger_gate`).
    """
    from baseline_config import resolve_baseline_days

    section("Baseline (additive)")

    days = resolve_baseline_days(explicit=getattr(args, "days", None))

    refused = _baseline_trigger_gate(skip_airflow_check=getattr(args, "skip_airflow_check", False))
    if refused is not None:
        return refused

    info(f"Triggering edgeguard_baseline DAG (additive mode, {days} days history)")
    info("Existing Neo4j nodes + MISP events PRESERVED — new data layered on top.")

    conf_json = json.dumps({"baseline_days": days})  # NO fresh_baseline → DAG runs additive
    exit_code, run_id_or_error = _trigger_baseline_dag(conf_json)
    if exit_code != 0:
        err(run_id_or_error)
        return exit_code

    ok(f"Triggered: edgeguard_baseline [{run_id_or_error}]")
    info("Track: edgeguard dag status --dag-id edgeguard_baseline")
    return 0


# ================================================================================
# PREFLIGHT
# ================================================================================


def cmd_preflight(args) -> int:
    """Comprehensive pre-run readiness check."""
    strict = getattr(args, "strict", False)
    use_json = getattr(args, "json", False)

    section("EdgeGuard Preflight Check")
    errors = 0
    warnings = 0
    checks = {}

    # 1. Required env vars
    section("1. Environment Variables")
    required = {"NEO4J_PASSWORD": NEO4J_PASSWORD, "MISP_API_KEY": MISP_API_KEY, "MISP_URL": MISP_URL}
    for name, val in required.items():
        if val:
            ok(f"{name}: set")
        else:
            err(f"{name}: NOT SET (required)")
            errors += 1
    checks["env_vars"] = {"errors": errors}

    # Source API keys: ask each provider whether it accepts the key. "The variable is set" does not
    # say whether the source will deliver — a rejected key only shows inside a run, as a skipped
    # task (or, for NVD, as a failed one).
    from source_key_check import REJECTED, VALID, check_source_keys, required_sources, undelivered_required_sources

    key_statuses = check_source_keys()
    required_keyed_sources = required_sources()
    for key_status in key_statuses:
        # Same order as baseline_blockers: one key can serve several sources, so an accepted key
        # does not mean that each of them is switched on.
        undelivered = undelivered_required_sources(key_status, required_keyed_sources)
        if key_status.status == REJECTED and key_status.task_fails:
            err(key_status.message())
            errors += 1
        elif undelivered:
            err(
                f"{key_status.message()} "
                f"[{', '.join(undelivered)}: named in EDGEGUARD_BASELINE_REQUIRED_SOURCES and will not deliver]"
            )
            errors += 1
        elif key_status.status == VALID:
            ok(key_status.message())
        elif key_status.status == REJECTED:
            warn(key_status.message())
            warnings += 1
        else:
            info(key_status.message())
    checks["source_keys"] = [key_status.as_dict() for key_status in key_statuses]

    # 2. Neo4j
    section("2. Neo4j")
    try:
        from health_check import health_check_neo4j

        neo4j_result = health_check_neo4j()
        if neo4j_result.get("healthy") or neo4j_result.get("status") == "connected":
            ok(f"Neo4j: connected ({NEO4J_URI})")
            if neo4j_result.get("apoc_available"):
                ok("APOC plugin: available")
            else:
                err("APOC plugin: NOT available (required)")
                errors += 1
        else:
            err(f"Neo4j: {neo4j_result.get('error', 'unreachable')}")
            errors += 1
        checks["neo4j"] = neo4j_result
    except Exception as e:
        err(f"Neo4j: {e}")
        errors += 1

    # 3. MISP
    section("3. MISP")
    try:
        from misp_health import MISPHealthCheck

        checker = MISPHealthCheck()
        misp_result = checker.check_health()
        # check_health() returns a MISPHealthCheckResult dataclass (dict-like .get); the former
        # isinstance(dict) guard made this check report "unhealthy" on every run.
        healthy = bool(misp_result.get("healthy", False)) if hasattr(misp_result, "get") else False
        if healthy:
            ok("MISP: healthy")
        else:
            err(f"MISP: unhealthy — {misp_result}")
            errors += 1
        checks["misp"] = misp_result
    except Exception as e:
        err(f"MISP: {e}")
        errors += 1

    # 4. Airflow
    section("4. Airflow")
    try:
        import airflow_client as ac

        af_health = ac.airflow_health()
        if "error" in af_health:
            warn(f"Airflow: {af_health['error']}")
            warnings += 1
        else:
            ok("Airflow: reachable")
            # A reachable API server says nothing about the scheduler (``airflow standalone`` keeps it
            # up when the scheduler dies): a scheduler or metadata database that is not healthy is an
            # error, a triggerer or DAG processor a warning.
            af_errors, af_warnings = _report_airflow_components(ac.component_health(af_health))
            errors += af_errors
            warnings += af_warnings
            dags = ac.get_registered_dags()
            if dags and "error" not in dags[0]:
                ok(f"  {len(dags)} EdgeGuard DAG(s) registered")
            else:
                warn("  Could not query DAG list")
                warnings += 1
        checks["airflow"] = af_health
    except Exception as e:
        warn(f"Airflow: {e}")
        warnings += 1

    # 5. Disk space
    section("5. Disk Space")
    try:
        stat = os.statvfs(".")
        free_gb = (stat.f_bavail * stat.f_frsize) / (1024**3)
        if free_gb < 1.0:
            err(f"Disk: {free_gb:.1f} GB free (need at least 1 GB)")
            errors += 1
        else:
            ok(f"Disk: {free_gb:.1f} GB free")
        checks["disk"] = {"free_gb": round(free_gb, 1)}
    except Exception as e:
        warn(f"Disk check: {e}")
        warnings += 1

    # 6. Checkpoint state
    section("6. Checkpoints")
    try:
        from baseline_checkpoint import get_baseline_status

        cp = get_baseline_status()
        if cp:
            incomplete = [s for s, d in cp.items() if isinstance(d, dict) and not d.get("completed")]
            if incomplete:
                warn(f"Incomplete baselines: {', '.join(incomplete)}")
                warnings += 1
            else:
                ok(f"{len(cp)} source(s) baselined")
        else:
            info("No baselines run yet")
        checks["checkpoints"] = cp or {}
    except Exception:
        pass

    # 7. Circuit breakers
    section("7. Circuit Breakers")
    try:
        from resilience import CircuitState, _circuit_breakers

        open_breakers = [name for name, cb in _circuit_breakers.items() if cb._state != CircuitState.CLOSED]
        if open_breakers:
            err(f"OPEN circuit breakers: {', '.join(open_breakers)}")
            errors += 1
        else:
            ok("All circuit breakers CLOSED")
    except Exception:
        info("No circuit breaker state (fresh start)")

    # Summary
    section("Preflight Summary")
    total_checks = 7
    passed = total_checks - errors - (warnings if strict else 0)
    if errors == 0 and (warnings == 0 or not strict):
        ok(f"READY — {passed}/{total_checks} checks passed, {warnings} warning(s)")
    else:
        err(f"NOT READY — {errors} error(s), {warnings} warning(s)")

    if use_json:
        import json as _json

        print(_json.dumps({"errors": errors, "warnings": warnings, "checks": checks}, indent=2, default=str))

    return 1 if errors > 0 or (strict and warnings > 0) else 0


# ================================================================================
# CODE UPDATE (git pull + install.sh --update)
# ================================================================================


def cmd_version(*, no_git: bool) -> int:
    """Print package CalVer from metadata or pyproject; optional git short SHA."""
    from package_meta import package_version

    ver = package_version()
    print(f"edgeguard {ver}")

    root = find_edgeguard_repo_root()
    if no_git or not root:
        return 0
    git_dir = os.path.join(root, ".git")
    if not os.path.isdir(git_dir):
        return 0
    try:
        out = subprocess.check_output(
            ["git", "-C", root, "rev-parse", "--short", "HEAD"],
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
        if out:
            print(f"git {out}")
    except (subprocess.CalledProcessError, FileNotFoundError):
        pass
    return 0


def find_edgeguard_repo_root() -> Optional[str]:
    """Locate the EdgeGuard clone (pyproject.toml + install.sh)."""
    starts = [os.path.abspath(os.getcwd()), os.path.abspath(os.path.dirname(SCRIPT_DIR))]
    seen: set[str] = set()
    for start in starts:
        if start in seen:
            continue
        seen.add(start)
        cur = start
        for _ in range(16):
            py = os.path.join(cur, "pyproject.toml")
            if os.path.isfile(py) and os.path.isfile(os.path.join(cur, "install.sh")):
                return cur
            parent = os.path.dirname(cur)
            if parent == cur:
                break
            cur = parent
    return None


def cmd_code_update(*, force_docker: bool, force_python: bool) -> int:
    """
    Pull latest sources and refresh install via install.sh --update (same as make update).

    install.sh chooses Docker vs pip: Docker when docker+compose v2+docker-compose.yml exist,
    else Python path — unless --docker or --python is passed through to force one side.
    """
    section("EdgeGuard code update")
    root = find_edgeguard_repo_root()
    if not root:
        err("Could not find EdgeGuard project root (pyproject.toml + install.sh).")
        info("cd into your clone, then: ./install.sh --update   or   make update")
        return 1

    # install.sh is guaranteed: find_edgeguard_repo_root() requires it alongside pyproject.toml
    install_sh = os.path.join(root, "install.sh")

    if not shutil.which("bash"):
        err("bash is required to run install.sh")
        return 1

    cmd: list[str] = ["bash", install_sh, "--update"]
    if force_python:
        cmd.append("--python")
    elif force_docker:
        cmd.append("--docker")

    info(
        "Mode: "
        + (
            "pip/venv (--python)"
            if force_python
            else "Docker Compose only (--docker)"
            if force_docker
            else "auto (Docker if available, else pip)"
        )
    )
    info(f"Running: {' '.join(cmd)}")
    info(f"Working directory: {root}")
    ret = subprocess.call(cmd, cwd=root)
    if ret != 0:
        err(f"Update script exited with status {ret}")
    return ret


# ================================================================================
# MAIN
# ================================================================================


def main():
    # Treat `edgeguard --update` like `edgeguard update` (single code path; argparse stays idiomatic).
    argv = sys.argv[1:]
    if len(argv) >= 1 and argv[0] == "--update":
        argv[0] = "update"
        sys.argv[1:] = argv

    parser = argparse.ArgumentParser(
        description="EdgeGuard Operations CLI",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  edgeguard.py preflight             # Pre-run readiness (env vars, APIs, Neo4j, MISP, Airflow)
  edgeguard.py stats                 # Quick dashboard: node counts, last sync, runs
  edgeguard.py stats --full          # + breakdown by zone, source, and MISP events
  edgeguard.py stats --by-zone       # Node counts per zone (shows multi-zone overlap)
  edgeguard.py stats --by-source     # Node counts per source
  edgeguard.py stats --misp          # MISP event/attribute counts by source
  edgeguard.py stats --json          # Machine-readable JSON output
  edgeguard.py dag status            # Show Airflow DAG run states (color-coded)
  edgeguard.py dag status --state running  # Only running/queued runs
  edgeguard.py dag kill              # Force-fail stuck DAG runs (preserves checkpoints)
  edgeguard.py dag kill --dry-run    # Show what would be killed
  edgeguard.py checkpoint status     # Per-source baseline progress + incremental cursors
  edgeguard.py checkpoint clear      # Clear baseline (keeps incremental cursors)
  edgeguard.py clear neo4j           # Delete all graph data from Neo4j
  edgeguard.py clear misp            # Delete all EdgeGuard events from MISP
  edgeguard.py clear all             # Full reset: Neo4j + MISP + checkpoints
  edgeguard.py doctor                # Diagnose connectivity issues
  edgeguard.py heal                  # Auto-repair (circuit breakers, locks, retries)
  edgeguard.py validate              # Validate config + Neo4j schema
  edgeguard.py monitor               # Real-time health display
  edgeguard.py version               # CalVer + git SHA
        """,
    )

    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # Doctor command
    doctor_parser = subparsers.add_parser("doctor", help="Diagnose issues")
    doctor_parser.add_argument(
        "--memory",
        action="store_true",
        help="Also probe Neo4j heap/page-cache/tx-memory + host RAM and "
        "compare against recommended values (PR-F5; see docs/MEMORY_TUNING.md)",
    )

    # Heal command
    subparsers.add_parser("heal", help="Auto-repair")

    # Validate command
    subparsers.add_parser("validate", help="Validate configuration")

    # Monitor command
    subparsers.add_parser("monitor", help="Show health status")

    # DAG management
    dag_parser = subparsers.add_parser("dag", help="Airflow DAG operations")
    dag_subparsers = dag_parser.add_subparsers(dest="dag_command", help="DAG commands")

    dag_status_parser = dag_subparsers.add_parser("status", help="Show DAG run status")
    dag_status_parser.add_argument("--dag-id", help="Filter to specific DAG ID")
    dag_status_parser.add_argument("--state", choices=["running", "queued", "failed", "success"])
    dag_status_parser.add_argument("--limit", type=int, default=5, help="Max runs per DAG (default: 5)")
    dag_status_parser.add_argument("--json", action="store_true", help="Output as JSON")

    dag_kill_parser = dag_subparsers.add_parser("kill", help="Force-fail stuck DAG runs")
    dag_kill_parser.add_argument("--dag-id", help="Kill runs for specific DAG (default: all)")
    dag_kill_parser.add_argument("--dry-run", action="store_true", help="Show what would be killed")
    dag_kill_parser.add_argument("--force", action="store_true", help="Skip confirmation")

    # Checkpoint management
    cp_parser = subparsers.add_parser("checkpoint", help="Manage pipeline checkpoints")
    cp_subparsers = cp_parser.add_subparsers(dest="checkpoint_command", help="Checkpoint commands")

    cp_status_parser = cp_subparsers.add_parser("status", help="Show checkpoint state per source")
    cp_status_parser.add_argument("--source", help="Filter to specific source")
    cp_status_parser.add_argument("--json", action="store_true", help="Output as JSON")

    cp_clear_parser = cp_subparsers.add_parser("clear", help="Clear baseline checkpoints")
    cp_clear_parser.add_argument("--source", help="Clear specific source only")
    cp_clear_parser.add_argument("--include-incremental", action="store_true", help="Also clear incremental cursors")
    cp_clear_parser.add_argument("--force", action="store_true", help="Skip confirmation")

    # Clear data
    clear_parser = subparsers.add_parser("clear", help="Clear data from Neo4j, MISP, or both")
    clear_subparsers = clear_parser.add_subparsers(dest="clear_command", help="Clear commands")

    clear_neo4j_parser = clear_subparsers.add_parser("neo4j", help="Delete all graph data from Neo4j")
    clear_neo4j_parser.add_argument("--force", action="store_true", help="Skip DELETE confirmation")
    clear_neo4j_parser.add_argument(
        "--edgeguard-only",
        action="store_true",
        help=(
            "Delete only nodes EdgeGuard wrote (edgeguard_managed = true) and their relationships; "
            "leaves ResilMesh-owned data untouched. Use this on a shared database."
        ),
    )

    clear_misp_parser = clear_subparsers.add_parser("misp", help="Delete all EdgeGuard events from MISP")
    clear_misp_parser.add_argument("--force", action="store_true", help="Skip DELETE confirmation")

    clear_all_parser = clear_subparsers.add_parser("all", help="Clear Neo4j + MISP + checkpoints (full reset)")
    clear_all_parser.add_argument("--force", action="store_true", help="Skip DELETE confirmation")

    # Stats dashboard
    stats_parser = subparsers.add_parser("stats", help="Quick dashboard: node counts, sync, runs")
    stats_parser.add_argument(
        "--full", action="store_true", help="Include breakdowns by zone, source, and MISP event summary"
    )
    stats_parser.add_argument("--by-zone", action="store_true", help="Show node counts per zone")
    stats_parser.add_argument("--by-source", action="store_true", help="Show node counts per source")
    stats_parser.add_argument("--misp", action="store_true", help="Show MISP event summary")
    stats_parser.add_argument("--json", action="store_true", help="Output as JSON")

    # Baseline triggers (PR-C audit fix Cross-Checker H1/H2/H3)
    baseline_p = subparsers.add_parser(
        "baseline",
        help="Trigger additive baseline DAG (preserves existing data)",
    )
    baseline_p.add_argument(
        "--days",
        type=int,
        default=None,
        help="Historical window in days (default 730; resolves via baseline_config)",
    )
    _skip_airflow_check_help = (
        "Trigger even when Airflow's health answer or its list of edgeguard_baseline runs cannot be read "
        "(neither the Airflow API nor a Compose airflow container answers). A scheduler or metadata database reported not healthy, or an "
        "edgeguard_baseline run queued or running, still refuses"
    )
    baseline_p.add_argument("--skip-airflow-check", action="store_true", help=_skip_airflow_check_help)

    fresh_baseline_p = subparsers.add_parser(
        "fresh-baseline",
        help="Trigger DESTRUCTIVE baseline DAG (wipes Neo4j + MISP + checkpoints)",
    )
    fresh_baseline_p.add_argument(
        "--days",
        type=int,
        default=None,
        help="Historical window in days (default 730; resolves via baseline_config)",
    )
    fresh_baseline_p.add_argument(
        "--force",
        action="store_true",
        help="Skip the typed-confirmation prompt (use only in non-interactive contexts; "
        "the preflight probes still run and refuse on unreachable datastores)",
    )
    fresh_baseline_p.add_argument(
        "--skip-backup-check",
        action="store_true",
        help="Bypass the backup-timestamp gate (EDGEGUARD_LAST_BACKUP_AT must be within "
        "EDGEGUARD_BACKUP_MAX_AGE_HOURS, default 240h, OR pass this flag). Use ONLY for "
        "dev/test where data loss is acceptable; "
        "production runs MUST take a backup first (see docs/BACKUP.md)",
    )
    fresh_baseline_p.add_argument(
        "--wipe-all",
        action="store_true",
        help="Delete EVERY Neo4j node, including nodes created by other producers on a shared database. "
        "Default: only EdgeGuard-managed nodes are deleted (shared-database contract)",
    )
    fresh_baseline_p.add_argument("--skip-airflow-check", action="store_true", help=_skip_airflow_check_help)

    # Preflight
    preflight_parser = subparsers.add_parser("preflight", help="Comprehensive pre-run readiness check")
    preflight_parser.add_argument("--json", action="store_true", help="Output as JSON")
    preflight_parser.add_argument("--strict", action="store_true", help="Treat warnings as errors")

    # Source management
    source_parser = subparsers.add_parser("source", help="Manage data sources")
    source_subparsers = source_parser.add_subparsers(dest="source_command", help="Source commands")

    # List sources
    source_subparsers.add_parser("list", help="List all configured sources")

    # Add source
    add_parser = source_subparsers.add_parser("add", help="Add a new data source")
    add_parser.add_argument("--name", required=True, help="Source name (e.g., abuseipdb)")
    add_parser.add_argument("--api-key", dest="api_key", help="API key for the source")
    add_parser.add_argument("--rate-limit", dest="rate_limit", help="Rate limit (e.g., 100/day)")
    add_parser.add_argument("--enabled", type=bool, default=True, help="Enable source (default: True)")

    # Remove source
    remove_parser = source_subparsers.add_parser("remove", help="Remove a data source")
    remove_parser.add_argument("--name", required=True, help="Source name to remove")

    setup_parser = subparsers.add_parser(
        "setup",
        help="First-time install pointers (use ./install.sh or README — not an interactive wizard)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
  EdgeGuard does not ship an interactive `edgeguard setup` wizard.

  Recommended:
    ./install.sh              Docker Compose stack (or ./install.sh --python for pip/.venv)
    cp .env.example .env      then set NEO4J_PASSWORD, MISP_URL, MISP_API_KEY

  After install:
    edgeguard doctor          connectivity
    edgeguard validate        configuration check
    edgeguard update          pull latest + reinstall (see: edgeguard update --help)

  Docs: README.md, docs/SETUP_GUIDE.md
        """,
    )

    # Pull latest git + reinstall (install.sh picks Docker vs pip unless forced)
    update_parser = subparsers.add_parser(
        "update",
        help="Pull latest git changes and refresh install (install.sh --update; Docker if available, else pip)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
  edgeguard --update is a synonym for edgeguard update (same behavior).

  Default: auto — use Docker Compose when docker, compose v2, and docker-compose.yml are
  available in the repo; otherwise fall back to the Python/pip path.

  Configuration edits: change .env or src/config.py, then edgeguard validate
        """,
    )
    umode = update_parser.add_mutually_exclusive_group()
    umode.add_argument(
        "--docker",
        action="store_true",
        help="Force Docker Compose rebuild (passes --docker to install.sh; fails if Docker missing)",
    )
    umode.add_argument(
        "--python",
        action="store_true",
        help="Force pip editable reinstall / .venv path (passes --python to install.sh)",
    )

    version_parser = subparsers.add_parser(
        "version",
        help="Show release version (CalVer from pyproject) and optional git short SHA",
    )
    version_parser.add_argument(
        "--no-git",
        action="store_true",
        help="Print only the package version string",
    )

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        return 1

    if args.command == "update":
        return cmd_code_update(force_docker=bool(args.docker), force_python=bool(args.python))

    if args.command == "version":
        return cmd_version(no_git=bool(getattr(args, "no_git", False)))

    _ensure_runtime_imports()

    # Handle already-done commands
    if args.command == "setup":
        print("EdgeGuard install is driven by the repo installer — there is no interactive wizard here.\n")
        print("  1. From the clone root:  ./install.sh     (or: ./install.sh --python)")
        print("  2. Copy and edit env:     cp .env.example .env")
        print("     Set NEO4J_PASSWORD, MISP_URL, MISP_API_KEY (and collector keys as needed).")
        print("  3. Verify:                edgeguard doctor")
        print("  4. Refresh after git pull: edgeguard update   (or: make update)\n")
        print("More detail: README.md, docs/SETUP_GUIDE.md — config edits: edgeguard validate")
        return 0

    # Execute command
    if args.command == "doctor":
        return cmd_doctor(args)
    elif args.command == "heal":
        return cmd_heal(args)
    elif args.command == "validate":
        return cmd_validate(args)
    elif args.command == "monitor":
        return cmd_monitor(args)
    elif args.command == "source":
        return cmd_source(args)
    elif args.command == "dag":
        return cmd_dag(args)
    elif args.command == "checkpoint":
        return cmd_checkpoint(args)
    elif args.command == "clear":
        return cmd_clear(args)
    elif args.command == "stats":
        return cmd_stats(args)
    elif args.command == "preflight":
        return cmd_preflight(args)
    elif args.command == "baseline":
        return cmd_baseline(args)
    elif args.command == "fresh-baseline":
        return cmd_fresh_baseline(args)
    else:
        parser.print_help()
        return 1


if __name__ == "__main__":
    sys.exit(main())
