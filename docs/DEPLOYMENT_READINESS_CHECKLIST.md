# Deployment readiness checklist — logic and wiring

Use this runbook **in order** before a deployment or production test. Deep dives stay in linked docs; this page is the single ordered gate.

**Quick automation:** from repo root, `./scripts/deployment_wiring_check.sh` or `make deploy-check` (Layer 1 always; Layer 3 + optional HTTP health if `EDGEGUARD_DEPLOY_CHECK_LIVE=1`). Both run `scripts/preflight_ci.sh` first, which currently stops at its DagBag step on Airflow 3.3 (`TypeError`: Airflow 3.3's `DagBag` has no `include_examples` argument), so they stop there as well.

**Canonical assessment:** [PRODUCTION_READINESS.md](PRODUCTION_READINESS.md)

---

## Data flow (what we are verifying)

External feeds → **Collectors** → **MISP** → (Airflow **MISP→Neo4j sync**) → **Neo4j** → **REST** (8000) / **GraphQL** (4001).

**Logic:** collectors return `make_status` / optional `skipped`; Airflow `run_collector_with_metrics` expects a status dict when `push_to_misp=True`.

**Wiring:** `MISP_URL`, `NEO4J_URI`, keys, and `EDGEGUARD_SSL_VERIFY` must be correct for **each runtime** (Airflow worker container vs host). See [ENVIRONMENTS.md](ENVIRONMENTS.md) and [MISP_SOURCES.md](MISP_SOURCES.md) (Docker / `localhost` pitfalls).

---

## Layer 1 — Static / CI (no live MISP or Neo4j)

Sign off on the **same git commit** you will deploy.

| Done | Check | Command / source | Pass |
|------|--------|------------------|------|
| [ ] | Syntax + collectors compile + pytest | `./scripts/preflight_ci.sh` | Passes up to its DagBag step |
| [ ] | DAG parse | `airflow dags list-import-errors` (below) | Empty |
| [ ] | Lint + format + mypy (matches CI) | `make lint` and `make type-check` | Clean |
| [ ] | Full CI parity (optional) | `make ci` | Exit 0 |

References: [preflight_ci.sh](../scripts/preflight_ci.sh), [.github/workflows/ci.yml](../.github/workflows/ci.yml), [Makefile](../Makefile).

**Python:** Use **3.12+** for local `make ci` / `preflight_ci.sh` parity with CI ([`pyproject.toml`](../pyproject.toml) `requires-python`). The repository runs Apache Airflow **3.3.2** (base image `apache/airflow:3.3.2-python3.12`), which supports Python **3.10–3.14** upstream; this repository standardizes on **3.12**.

`preflight_ci.sh` sets a dummy `NEO4J_PASSWORD` for DagBag import — see [AIRFLOW_DAGS.md](AIRFLOW_DAGS.md) troubleshooting. Its DagBag step currently fails on Airflow 3.3, so check the DAG parse with `docker compose exec airflow airflow dags list-import-errors` on the stack, or with `airflow dags list-import-errors` after `airflow db migrate` in a local Airflow.

---

## Layer 2 — Configuration and secrets

| Done | Check | How | Pass |
|------|--------|-----|------|
| [ ] | Required variables | `.env` / secrets; [ENVIRONMENTS.md](ENVIRONMENTS.md), [credentials/config.example.yaml](../credentials/config.example.yaml) | `NEO4J_PASSWORD`, `MISP_URL`, MISP API key, `NEO4J_URI` valid for target runtime |
| [ ] | SSL verify consistency | **`EDGEGUARD_SSL_VERIFY`** (or **`SSL_VERIFY`** if `EDGEGUARD_SSL_VERIFY` unset) on scheduler, workers, API, sync tasks | Same policy everywhere; **`SSL_CERT_VERIFY`** is not read (see [CONFIGURATION.md](CONFIGURATION.md#tls-and-trust), SETUP_GUIDE) |
| [ ] | Optional API keys | [AIRFLOW_DAGS.md](AIRFLOW_DAGS.md) — optional keys / `skip_reason_class` | Missing keys → **skipped** tasks (success), not hard failure — unless you require that feed |
| [ ] | Collector allowlist | `EDGEGUARD_COLLECT_SOURCES` — [AIRFLOW_DAGS.md](AIRFLOW_DAGS.md), [.env.example](../.env.example) | If set: only listed sources run; others skip (`collector_disabled_by_config`); `none`/`-` disables all external collectors |
| [ ] | Baseline limits (before first baseline) | [BASELINE_SMOKE_TEST.md](BASELINE_SMOKE_TEST.md) | `BASELINE_DAYS` / `BASELINE_COLLECTION_LIMIT` or env overrides understood |
| [ ] | MISP→Neo4j sync memory (huge attribute counts) | `.env` / worker env: **`EDGEGUARD_NEO4J_SYNC_CHUNK_SIZE`** (default **500**; **`0`** / **`all`** = single pass, expert-only); [CONFIGURATION.md](CONFIGURATION.md#misp--neo4j-sync), [AIRFLOW_DAGS.md](AIRFLOW_DAGS.md) | Lower if worker OOMs during Neo4j merge after parse |

Optional: `python src/edgeguard.py validate` — [SETUP_GUIDE.md](SETUP_GUIDE.md).

---

## Layer 3 — Runtime wiring (live stack)

Execute from the **same network context** as Airflow tasks (e.g. `docker exec` into `edgeguard_airflow` or the worker host).

| Done | Check | Command | Pass |
|------|--------|---------|------|
| [ ] | Preflight (recommended) | `python src/edgeguard.py preflight` | All checks pass (env vars, APIs, Neo4j, MISP, Airflow, disk, breakers; the number of checks varies by configuration, so rely on the green/red signal). Section 1 asks each provider whether it accepts the configured source API key: no `key REJECTED` line |
| [ ] | MISP + Neo4j | `python src/health_check.py` or `make health` | `overall_healthy`; APOC noted for Neo4j ([ENVIRONMENTS.md](ENVIRONMENTS.md)) |
| [ ] | REST API health | `curl -sf http://<api-host>:8000/health` (or your URL) | **HTTP 200** with JSON `status: ok` and `neo4j_connected: true` when Neo4j ping + APOC pass; **503** with `status: degraded` otherwise (`curl -f` fails on 503) ([TECHNICAL_SPEC.md § API Endpoints](TECHNICAL_SPEC.md#api-endpoints)) |
| [ ] | GraphQL health | `curl -sf http://<api-host>:4001/health` | **HTTP 200** when Neo4j is healthy; **503** if no driver or Neo4j/APOC unhealthy (`curl -f` fails on 503 — intended for “must be up” checks) |
| [ ] | Airflow | Scheduler up; DAGs not paused; optional: [runtime_smoke_checklist.sh](../scripts/runtime_smoke_checklist.sh) | `python src/edgeguard.py dag status` exits 0 and `docker compose ps` shows `airflow` healthy: both read the scheduler status from the health answer, which answers HTTP 200 also while the scheduler is stopped |
| [ ] | MISP from worker | Resolve `MISP_URL` from worker container | No mistaken `localhost` for remote MISP ([MISP_SOURCES.md](MISP_SOURCES.md)) |

`deployment_wiring_check.sh` with `EDGEGUARD_DEPLOY_CHECK_LIVE=1` runs `health_check.py` and optional curls (see script header for env vars).

---

## Layer 4 — Airflow task graph (logic + wiring)

| Done | Check | Action | Pass |
|------|--------|--------|------|
| [ ] | DAG import | `airflow dags list-import-errors` (after DB init) | Empty |
| [ ] | DAG concurrency guards | Airflow UI → each DAG → Details | `max_active_runs=1` and `dagrun_timeout` per [AIRFLOW_DAGS.md](AIRFLOW_DAGS.md) |
| [ ] | Baseline DAG unpaused | Airflow UI → `edgeguard_baseline` | `is_paused_upon_creation=False`; verify DAG is active |
| [ ] | MISP preflight | Run a tier DAG once; open `misp_health_check` logs | **`healthy`** / **`healthy_for_collection`** (API + DB); workers only if **`EDGEGUARD_MISP_HEALTH_REQUIRE_WORKERS=true`** ([AIRFLOW_DAGS.md](AIRFLOW_DAGS.md)) |
| [ ] | Collector tasks | Logs for `collect_*` | Status dict; skips show `skipped` + reason class; real failures → task failed as designed |
| [ ] | Neo4j sync gate | Observe `check_sync_needed` in `edgeguard_neo4j_sync` (skipped when the last sync started at or after the latest 02:00 UTC, or while a baseline holds the lock; the DAG runs daily at 03:00 UTC) | Matches [AIRFLOW_DAGS.md](AIRFLOW_DAGS.md) |
| [ ] | Baseline smoke (recommended) | [BASELINE_SMOKE_TEST.md](BASELINE_SMOKE_TEST.md) | Short window + cap; logs show effective limits |
| [ ] | Graph built by the current code | [MIGRATIONS.md](MIGRATIONS.md) | The graph is built by the code being deployed: after larger changes MISP and Neo4j are wiped and a fresh baseline is run |

---

## Layer 5 — Observability (recommended for deployment test)

| Done | Check | Source |
|------|--------|--------|
| [ ] | Prometheus / metrics | [PROMETHEUS_SETUP.md](PROMETHEUS_SETUP.md), [docker-compose.monitoring.yml](../docker-compose.monitoring.yml) |
| [ ] | Collector skips | `edgeguard_collector_skips_total` — [AIRFLOW_DAGS.md](AIRFLOW_DAGS.md) |
| [ ] | Alerts | [prometheus/alerts.yml](../prometheus/alerts.yml) — verify `EdgeGuardDAGRunStuck`, `EdgeGuardDAGLastSuccessStale`, the Airflow rules `EdgeGuardAirflowSchedulerDown` / `EdgeGuardAirflowComponentUnhealthy` / `EdgeGuardAirflowHealthUnreachable` with `edgeguard_airflow_health_up` = 1 on the metrics endpoint (`curl -s http://127.0.0.1:8001/metrics \| grep -F edgeguard_airflow_health_up`), and the Alertmanager target (`alertmanager:9093`) |
| [ ] | Failure callbacks | Trigger a task failure; check logs for `[ALERT] Task FAILED:` message |

---

## Layer 6 — ResilMesh (only if in scope)

| Done | Check | Source |
|------|--------|--------|
| [ ] | Integration / NATS / TLP / RBAC | [RESILMESH_INTEGRATION_TESTING.md](RESILMESH_INTEGRATION_TESTING.md), [RESILMESH_INTEROPERABILITY.md](RESILMESH_INTEROPERABILITY.md) |

---

## Success criteria — “ready for deployment test”

- [ ] Layer 1 green on deploy commit.
- [ ] Layer 2 reviewed for target environment (**worker**-side `MISP_URL` / `NEO4J_URI`).
- [ ] Layer 3 green from that context.
- [ ] At least one manual run of `edgeguard_pipeline` (or a tier DAG) + optional baseline smoke per [BASELINE_SMOKE_TEST.md](BASELINE_SMOKE_TEST.md).

---

## Related scripts

| Script | Purpose |
|--------|---------|
| [scripts/deployment_wiring_check.sh](../scripts/deployment_wiring_check.sh) | Layer 1 + optional live checks |
| [scripts/preflight_ci.sh](../scripts/preflight_ci.sh) | CI-style static + DagBag |
| [scripts/runtime_smoke_checklist.sh](../scripts/runtime_smoke_checklist.sh) | Manual smoke reminders + optional Docker probe |

---

_Last updated: 2026-11-28_

## History

- 2026-11-28 — Neo4j sync gate: the guard of the daily sync (the last sync started at or after the latest 02:00 UTC), not 24 h.
- 2026-11-02 — Layer 5 Alerts row: the Airflow health rules (`EdgeGuardAirflowSchedulerDown`, `EdgeGuardAirflowComponentUnhealthy`, `EdgeGuardAirflowHealthUnreachable`) and the `edgeguard_airflow_health_up` gauge they need, read on the metrics endpoint (the row named the two DAG-run rules only).
- 2026-11-01 — Layer 3 Airflow row: the pass criterion is a healthy scheduler (`edgeguard dag status` exit 0, the `airflow` service healthy), not a reachable UI or health endpoint.
- 2026-10-23 — The settings and health references point to CONFIGURATION.md and TECHNICAL_SPEC.md, which hold what the README's settings and health sections held; `preflight_ci.sh`, `deployment_wiring_check.sh` and `make deploy-check` are stated to stop at the DagBag step on Airflow 3.3, and the DAG parse is checked with `airflow dags list-import-errors` (the gate asked for exit 0, which the script cannot reach).
- 2026-10-18 — Removed the procedures for data written by earlier versions (the project re-baselines after larger changes).
- 2026-10-17 — Restated as a guide to the current behaviour: change history moved here, the Airflow upgrade and pre-2026-04 graph steps moved to the appendix.
- 2026-10-17 — The repository runs Airflow 3.3.2 (it said 3.2); the Neo4j sync gate is `check_sync_needed` in `edgeguard_neo4j_sync`; no Cypher migration scripts exist (the named `specialize_uses_technique` migration does not).
- 2026-10-15 — REST API health row: `/health` answers 503 while degraded (it documented HTTP 200 in every state).
- 2026-10-13 — Preflight row: section 1 asks each provider whether it accepts the configured source API key.
- 2026-10-10 — Airflow base image `apache/airflow:3.3.2-python3.12`.
- 2026-04-28 — Commands of the checklist verified against the code; the "All 7 checks pass" count of `edgeguard preflight` stated as approximate.
- 2026-04-26 — Cross-linked BASELINE_LAUNCH_CHECKLIST.md as the launch-day pre-flight.
- 2026-04-15 — Airflow upgraded from 2.11 to 3.2.
- 2026-04-06 — Sync chunk size defaults updated.
