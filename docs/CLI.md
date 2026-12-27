# EdgeGuard command reference

This page lists the `edgeguard` CLI commands, the `make` targets, the installer options, the operator scripts and the pipeline modules that run on their own. The settings these commands read are in [CONFIGURATION.md](CONFIGURATION.md).

---

## Running the CLI

The CLI reads its settings from the environment only; it does not read `.env`.

- **Docker install.** `edgeguard` is not installed in the images. Run a command in the `airflow` container, which receives the settings `docker-compose.yml` forwards and reaches Neo4j and MISP by their container addresses:

  ```bash
  docker compose exec airflow python /opt/airflow/src/edgeguard.py <command>
  ```

- **Pip install.** `pip install -e .` (or `./install.sh --python`) installs the `edgeguard` command. `python src/edgeguard.py <command>` works the same from the repository root.
- **Host shell.** Export the settings first, and point the host at the published ports when `.env` names container addresses:

  ```bash
  set -a; . ./.env; set +a
  export NEO4J_URI=bolt://localhost:7687
  ```

  `MISP_URL` must also be reachable from the host. The Airflow commands (`dag`, the DAG list of `preflight` and `doctor`) need `AIRFLOW_API_PASSWORD` on the host; inside the container the CLI reads the password file the Simple auth manager generates. Without it, `preflight` warns "Could not query DAG list". The same warning appears while Airflow has registered no EdgeGuard DAG yet; `doctor` names that case ("No EdgeGuard DAGs found in Airflow"). The Airflow check of `baseline` and `fresh-baseline` needs no API credentials on the Compose host ([Baseline triggers](#baseline-triggers)).
- **Baseline triggers.** `baseline` and `fresh-baseline` trigger the DAG through `docker compose exec` when `docker compose`, run from the current directory, lists the `airflow` service as running (the Compose host, from the repository directory), and through the Airflow REST API otherwise (a bare-metal Airflow, or the CLI inside the `airflow` container), at `AIRFLOW_WEBSERVER_URL` with the API credentials.

Every command accepts `--help`. `edgeguard --update` is a synonym of `edgeguard update`.

---

## Readiness and diagnosis

| Command | Purpose |
|---|---|
| `preflight` | Readiness check before a run |
| `doctor` | Connectivity, schema and configuration diagnosis |
| `validate` | Configuration check |
| `monitor` | One-shot health snapshot |
| `heal` | Reset breakers, remove lock files no process holds, trigger the pipeline DAG |

- **`preflight`** runs seven check groups: the required settings and a live check of each source API key, Neo4j and APOC, MISP, Airflow (a scheduler or metadata database that Airflow does not report healthy is an error, a triggerer or DAG processor reported unhealthy a warning, an Airflow that does not answer a warning), disk space, checkpoints, and the circuit breakers of the CLI process itself (the pipeline's breakers live in each Airflow task and are not visible to it). It exits 0 when ready and 1 when a check fails; `--strict` also fails on warnings. `--json` prints JSON after the text report on standard output.
- **`doctor`** checks MISP and its PyMISP compatibility, Neo4j and its constraints, Airflow (reachability, then the status of the scheduler and metadata database, an issue when not healthy, and of the triggerer and DAG processor, a warning when reported unhealthy; it asks once more after 10 seconds while the scheduler is not healthy, as right after a restart) and the paused or active DAGs, the baseline window, NATS (only when `NATS_URL` is set), the memory settings, the API keys, disk space, the last sync (a warning when the last MISP → Neo4j sync started more than 3 days ago; the sync runs daily, and up to a limit of `run_neo4j_sync` of 10 hours, `EDGEGUARD_NEO4J_SYNC_TIMEOUT_HOURS`, a start that old means syncs have stopped; above it a run on its slowest retry path can pass 3 days), the configured sources and version compatibility. `doctor --memory` compares Neo4j's heap, page cache and transaction memory and the host RAM with the recommended values ([MEMORY_TUNING.md](MEMORY_TUNING.md)); it reads the `neo4j` container's settings through `docker compose exec`, so run it with the pip-installed CLI on the Compose host, from the repository directory. Inside the `airflow` container, which has no Docker CLI and receives none of the Neo4j memory variables, it reports the Neo4j rows as unknown.
- **`validate`** checks rate limits, passwords, the Neo4j schema and production issues, among them disabled TLS verification, an `EDGEGUARD_SSL_VERIFY` value it does not recognise (verification then stays on) and a default Neo4j password.
- **`monitor`** prints one snapshot (MISP, Neo4j and its counts, the last sync, the circuit-breaker file, Prometheus) and exits 1 when MISP reports an error or Neo4j is down.
- **`heal`** resets the circuit breakers of its own CLI process, checks EdgeGuard's lock files, removes the circuit-breaker state file, and triggers the `edgeguard_pipeline` DAG. It looks only at EdgeGuard's own lock files, by name, and prints each one it removed or kept. Its closing summary counts the lock files it removed and those it kept, an event-creation lock that a running collector holds aside, and says EdgeGuard is healthy only when there was nothing to repair or keep; a DAG trigger that failed is a warning:
  - The event-creation lock of the MISP writer (`EDGEGUARD_MISP_EVENT_LOCK_PATH`, default `/tmp/edgeguard_misp_get_or_create_event.lock`) is a file that a collector locks with `flock`. Heal removes it only while it holds that lock itself and keeps it while a running process holds it, so `heal` is safe while collectors run; a collector that was waiting on the removed file takes the lock again on the file the path names now.
  - `checkpoints/pipeline.lock` (the PID of a running `python src/run_pipeline.py`) and the baseline lock `checkpoints/baseline_in_progress.lock` are reported with their holder and never removed: `run_pipeline.py` replaces a pipeline lock whose process is gone, and the baseline lock is released by a successful baseline or reaped by its liveness check and age cap ([RUNBOOK.md § Baseline-day protocol](RUNBOOK.md#baseline-day-protocol), which also gives the manual removal).
  - No other file is touched: other `*.lock` files in the repository root or the temporary directory stay.

---

## Data, checkpoints and DAGs

| Command | Purpose |
|---|---|
| `stats` | Node counts and the last sync |
| `checkpoint status` | Baseline progress and incremental cursors |
| `checkpoint clear` | Clear baseline checkpoints |
| `dag status` | Airflow DAG run states and the scheduler's health |
| `dag kill` | Force-fail stuck DAG runs |

- **`stats`**: node counts per label (the report nodes `ThreatReport` and `VulnerabilityAdvisory` included); `--full` adds node counts by sector and by source (items only: the report nodes are left out) and the MISP event summary; `--by-zone` and `--by-source` show one breakdown each; `--misp` counts MISP events and attributes per source over every page of `/events/index` that matches `EdgeGuard`, up to 200 pages of 500 events (a warning names a stop at that cap), each event once (a MISP that ignores the query-string paging answers the whole listing on every page).
- **`checkpoint status`**: `--source` filters one source. Below the table it lists, per report source (OTX, CISA ICS), the records on `report_pending` (their push to MISP failed and is tried again) and on `report_not_in_misp` (MISP will not hold them: `given_up`, `foreign`, `deleted_in_misp`, `permanent`), with up to 10 record refs each. **`checkpoint clear`** keeps each source's incremental state (the cursors, the OTX retry list and the `report_pending` lists of OTX and CISA ICS) unless `--include-incremental` is given, which clears it as well, also for a source whose entry holds only incremental state (what a plain `checkpoint clear` leaves); `--source` clears one source (the sources it counts and lists before the confirmation are that source only) and `--force` skips the confirmation.
- **`dag status`**: `--dag-id`, `--state` (`running`, `queued`, `failed`, `success`) and `--limit` (runs per DAG, default 5). It reads Airflow's health answer first: when the scheduler or the metadata database is not healthy (`airflow standalone` keeps the API server up when the scheduler dies), it still lists the runs, states that the runs shown as running or queued are not progressing, and exits 1. The recovery it prints keeps the runs: restore the metadata database first when it is unhealthy, let a running task end when the run's time allows (a restart runs it again from its start), restart Airflow, and do not trigger the runs again. A triggerer or DAG processor that Airflow lists without status runs no job of its own and is information. **`dag kill`** keeps the checkpoints; `--dag-id`, `--dry-run` and `--force`.
- `stats`, `checkpoint status`, `dag status` and `preflight` accept `--json`; the JSON follows a text banner on standard output.

---

## Baseline triggers

| Command | Purpose |
|---|---|
| `baseline --days N` | Trigger an additive baseline |
| `fresh-baseline --days N` | Trigger a destructive baseline |

- **Airflow check.** Both commands first read Airflow's health answer and the `edgeguard_baseline` runs that are queued or running, through the REST API at `AIRFLOW_WEBSERVER_URL` (the health answer needs no credentials, the run list needs `AIRFLOW_API_PASSWORD`). On the Compose host (`docker compose`, run from the current directory, lists the `airflow` service as running) a reading the REST API does not give is taken in the `airflow` container, which reads the metadata database itself and needs no API credentials: `airflow dags list-runs edgeguard_baseline -o json` for the runs, and `airflow jobs check --job-type SchedulerJob` for the scheduler (exit 0: a scheduler is alive). The container is not asked once a reading refuses. The commands exit 2 without triggering:
  - when the scheduler or the metadata database is not reported healthy (the run would stay queued and start, a fresh baseline with its wipe, whenever the scheduler returns); the recovery is printed as by `dag status`, and a triggerer or DAG processor reported unhealthy is only a warning;
  - when an `edgeguard_baseline` run is queued or running: the DAG has `max_active_runs=1`, so Airflow queues a second run instead of refusing it, and a second fresh baseline starts when the first run ends and wipes the graph it built. The command names the run; `dag status --dag-id edgeguard_baseline` follows it, and `dag kill --dag-id edgeguard_baseline` ends it first when it is to be replaced;
  - when the `airflow` container answers `airflow jobs check` with "No alive jobs found." (the same refusal as an unhealthy scheduler);
  - when either answer can be read neither through the REST API (Airflow not reachable at `AIRFLOW_WEBSERVER_URL`, or no API credentials for the run list) nor in a running Compose `airflow` service (no such service in the current directory, or its command failed or gave no answer within 60 seconds), unless `--skip-airflow-check` is given. The flag replaces only a reading that is missing: a scheduler or metadata database reported not healthy, or a queued or running run, still refuses. One flag covers both readings because they come from the same Airflow. It is logged as a warning; check the Airflow UI first.
- **Trigger.** Through the Airflow REST API the command sends `POST /api/v2/dags/edgeguard_baseline/dagRuns` with `{"logical_date": null, "conf": {...}}` (Airflow 3 requires the `logical_date` key; with `AIRFLOW_API_VERSION=v1`, `{"conf": {...}}`), once. When Airflow does not answer in time the run may have been created: the command says so and does not send the request again; check `dag status --dag-id edgeguard_baseline` before a new trigger (the Airflow check refuses while that run is queued or running). The same holds when `docker compose exec` does not answer within 60 seconds.
- **`baseline`** triggers the `edgeguard_baseline` DAG with the run configuration `{"baseline_days": N}`; existing data stays and nothing is confirmed. Without `--days`, the window is `EDGEGUARD_BASELINE_DAYS` or 730 days. It exits 2 when the Airflow check refuses or the trigger fails or is not answered in time.
- **`fresh-baseline`** checks Airflow, probes Neo4j, MISP and the checkpoints, shows what it would delete, runs the backup gate, asks you to type `FRESH-BASELINE`, checks Airflow again (the prompt may have stayed open), and triggers the DAG with `fresh_baseline` set. It exits 2 when the Airflow check refuses, when a store or the checkpoint file cannot be probed, when the backup gate refuses or when the trigger fails or is not answered in time, and 1 when the confirmation does not match.
  - The Neo4j wipe deletes only EdgeGuard-managed nodes; `--wipe-all` deletes every node and adds `"wipe_scope": "all"` to the run configuration.
  - `--skip-backup-check` bypasses the backup gate with a logged warning (the DAG receives `skip_backup_check`); otherwise the run configuration attests that the CLI ran the gate (`backup_check_passed_cli`) and names the scope it applied (`backup_check_wipe_scope`).
  - The backup gate skips a clean install (no EdgeGuard node in Neo4j, no EdgeGuard event in MISP). With `--wipe-all` the whole Neo4j database must be empty as well: nodes of other producers, or a total node count that cannot be read, require `EDGEGUARD_LAST_BACKUP_AT` ([BACKUP.md](BACKUP.md#auto-skip-on-clean-installs)). The display of what it would delete shows the nodes in total and how many EdgeGuard did not create, or `unreadable` when the total cannot be read.
  - `--force` skips the typed confirmation; the Airflow check and the probes still run.

The run configuration keys are listed in [AIRFLOW_DAGS.md](AIRFLOW_DAGS.md); the procedure is in the README's [Running the 730-day baseline](../README.md#running-the-730-day-baseline) and in [BASELINE_LAUNCH_CHECKLIST.md](BASELINE_LAUNCH_CHECKLIST.md).

---

## Clearing data

| Command | Purpose |
|---|---|
| `clear neo4j` | Delete the graph data (constraints stay) |
| `clear misp` | Delete every EdgeGuard event from MISP, with its Event Reports |
| `clear all` | Neo4j, MISP and checkpoints (incremental state included) |

- `clear neo4j --edgeguard-only` deletes only the nodes EdgeGuard created (`edgeguard_managed = true`) and their relationships; nodes a partner created first stay. Those EdgeGuard had records of have their creator's level and lists again and are not served until a sync reads an open record of them; when that step fails the command exits 1, and running it again finishes it. Use it on a database shared with ResilMesh.
- **`clear neo4j`** also removes the sync state file (`edgeguard_last_neo4j_sync.json` in `EDGEGUARD_STATE_DIR`, default `state/`), so the next scheduled `edgeguard_neo4j_sync` run is a first run: a full sync that refills the graph from MISP. The command prints the file it removed. When it finds no file at that path it says so, names the path and makes no claim about the next sync: the sync runs in full only if the DAG's state directory (`EDGEGUARD_STATE_DIR` as the Airflow tasks see it) holds none either. When the file cannot be removed it exits 1; remove the file, or set the Airflow Variable `NEO4J_FULL_SYNC=true`. Run the command where the Airflow tasks read that directory (on the Compose host, `state/` is the containers' bind mount).
- **`clear misp`** reads `/events/index` (`searchall=EdgeGuard`, 500 events a page) and deletes each event whose `info` names EdgeGuard. It keeps reading until the index lists no EdgeGuard event it has not handled, past every page of events it keeps (other systems' events, whose `info` does not name EdgeGuard, are skipped and counted). The safety cap is 1,000 rounds (500,000 events): a clear that reaches it reads the index again and exits 1 while it lists an EdgeGuard event, naming how many; run the clear again. A delete that does not answer HTTP 200, a redirect included (an API key without delete rights is redirected to the login page), is a failed delete: the command prints `Partial clear` and exits 1. `clear all` clears the checkpoints only after the MISP clear finished (they describe what MISP still holds), and reports a full reset and exits 0 only when the Neo4j, the MISP and the checkpoint clears all succeeded; otherwise it prints `Partial reset`, names the steps not cleared and exits 1.
- Every `clear` command asks for confirmation; `--force` skips it. Each MISP event delete may wait up to `EDGEGUARD_MISP_DELETE_TIMEOUT_SEC` (900 s by default).

---

## Install, update and version

| Command | Purpose |
|---|---|
| `update` | Runs `./install.sh --update` |
| `version` | Release version and commit |
| `setup` | Prints the install steps |
| `source list`, `add`, `remove` | Edit the local source registry file |

- **`update`** runs `./install.sh --update`, which pulls the branch (fast-forward only) and then takes the Docker path when Docker Compose is available and the pip path otherwise; `--docker` or `--python` forces one.
- **`version`** prints the CalVer version from `pyproject.toml` and the short commit; `--no-git` prints the version only. `version` and `update` need no settings.
- **`setup`** prints the install steps; it is not an interactive wizard, and like the data commands it stops with an error while `NEO4J_PASSWORD` is not set in the environment.
- **`source`** edits `credentials/sources.yaml`, which no collector or DAG reads; collectors are selected with `EDGEGUARD_COLLECT_SOURCES` and the `EDGEGUARD_ENABLE_*` flags.

---

## Installer options

```bash
./install.sh                      # Docker Compose install (the default when Docker and Compose v2 exist)
./install.sh --python             # pip install into .venv, no Docker
./install.sh --python --dev       # also the development tools (ruff, mypy, pytest)
./install.sh --update             # git pull --ff-only, then the Docker or pip path
./install.sh --update --docker    # update on the Docker path; fail if Docker is missing
./install.sh --update --python    # update on the pip path
./install.sh --help
```

- Both paths create `.env` from `.env.example` when it is missing and generate a blank `EDGEGUARD_API_KEY`, `AIRFLOW_API_AUTH_JWT_SECRET` or `AIRFLOW_FERNET_KEY`; a value set in `.env` or exported in the shell is never replaced.
- `GRAFANA_ADMIN_PASSWORD` is generated only when the installer creates `.env`; `NEO4J_PASSWORD` only on the Docker path, before Neo4j's first start.
- The Docker path records the commit with `scripts/record_deployed_commit.sh`, builds the images, starts the stack and waits up to `EDGEGUARD_INSTALL_WAIT_SEC` seconds (default 300, read from the shell) for the services to become healthy.
- The pip path checks Python 3.12 or later, creates `.venv` and installs the `api`, `graphql` and `monitoring` extras; Airflow is a separate extra (`pip install -e '.[airflow]'`, [SETUP_GUIDE.md § 4](SETUP_GUIDE.md#4-path-b--python--venv-no-docker)).

---

## make targets

| Target | Runs |
|---|---|
| `make install` | Creates `.env`, then `./install.sh` |
| `make update` | `./install.sh --update` |
| `make install-py` | `pip install -e` with the API extras into `.venv` |
| `make install-dev` | The same with the `dev` extra |
| `make install-uv` | The same with `uv` |
| `make start`, `stop`, `restart` | `docker compose up -d` and `down` |
| `make build`, `logs` | `docker compose build`, `logs -f` |
| `make monitoring` | Prometheus and Grafana with the stack |
| `make lint`, `fmt`, `type-check`, `test`, `ci` | Ruff, Mypy and pytest |
| `make health`, `doctor` | `src/health_check.py`, `edgeguard doctor` |
| `make deploy-check` | `scripts/deployment_wiring_check.sh` (see below) |
| `make clean` | Removes `.venv` and the caches |

- `make install` creates `.env` before `./install.sh` runs, so the installer does not generate `GRAFANA_ADMIN_PASSWORD`, which keeps the template value `changeme`; set it in `.env`. `./install.sh` run directly generates it.
- `make install-py`, `install-dev` and `install-uv` generate none of the `.env` secrets and skip the installer's Python version check.
- `make lint`, `type-check`, `test`, `ci`, `health` and `doctor` call `python3` from the path: activate `.venv` first (`source .venv/bin/activate`). `make health` and `make doctor` also need the settings exported.
- `make logs-api` and `make logs-graphql` follow one service; `make test-graphql` runs the GraphQL tests; `make help` lists every target.

---

## Operator scripts

Run them from the repository root with the settings exported.

| Script | Purpose |
|---|---|
| `scripts/preflight_baseline.sh` | Readiness checks `[1]` to `[13]` before a baseline |
| `scripts/verify_fresh_baseline.py` | Acceptance checks of a loaded graph |
| `scripts/verify_report_links.py` | Compare every report's links with its record in MISP |
| `scripts/import_curated_package.py` | Validate and push a curated package to MISP |
| `scripts/record_deployed_commit.sh` | Write the deployed commit into `.env` |
| `scripts/clear_neo4j.py` | Delete the nodes EdgeGuard created |
| `scripts/clear_misp.py` | Delete EdgeGuard MISP events |
| `scripts/deployment_wiring_check.sh` | `preflight_ci.sh`, then optional live probes |
| `scripts/preflight_ci.sh` | Compile, unit tests, DAG parse (see below) |
| `scripts/resilmesh_stix_smoke.sh` | Export one STIX bundle of every type |
| `scripts/build_canonical_threat_actors.py` | Rebuild the canonical threat-actor reference |
| `scripts/build_attack_revoked_ids.py` | Rebuild the revoked ATT&CK id map |
| `scripts/build_cwe_names.py` | Rebuild the pinned MITRE CWE name list |
| `scripts/run_cypher_catalog_http.py` | Run the Cypher catalog over the HTTP API |
| `scripts/runtime_smoke_checklist.sh` | Print and probe the runtime smoke steps |
| `scripts/debug_zone_check.py` | Standalone check of the sector logic |
| `scripts/neo4j_wss_bridge.py` | Local Bolt bridge to a WebSocket-only Neo4j |

- **`preflight_baseline.sh`** checks the launch path of the `edgeguard_baseline` DAG (`--launch-path=dag`, the only one) and the pause state of the five scheduled DAGs; without `--launch-path` (or `EDGEGUARD_PREFLIGHT_LAUNCH_PATH`) the script assumes `dag` and warns that it did. `--launch-path=cli`, the retired in-process baseline of `run_pipeline.py`, is refused (exit 1). The check fails while one of the five has a running run. Check `[13]` reads Airflow's health endpoint (`AIRFLOW_WEBSERVER_URL`; `/api/v2/monitor/health`, or `/health` with `AIRFLOW_API_VERSION=v1`): a scheduler or metadata database that Airflow does not report healthy fails the check; a SQLite metadata database is a warning. `--strict` (or `EDGEGUARD_PREFLIGHT_STRICT=1`) turns every warning into a failure. Exit 0 means ready.
  - Checks `[10]` to `[12]` use the repository's `.venv` (`./install.sh --python` creates it). Without it, check `[10]` is skipped, and checks `[11]` and `[12]` run with the system `python3`.
  - Where Alertmanager runs (container `edgeguard_alertmanager`, or `alerts` in `COMPOSE_PROFILES`), check `[7b]` fails with the shipped `prometheus/alertmanager.yml` until the PagerDuty `service_key` is rendered or that receiver is removed. Where it does not run, the check only warns that alerts show in Prometheus alone ([PROMETHEUS_SETUP.md](PROMETHEUS_SETUP.md#alertmanager-notifications)).
- **`verify_fresh_baseline.py`**, **`run_cypher_catalog_http.py`** and **`build_canonical_threat_actors.py --export-graph-actors`** read Neo4j through its HTTP API at `NEO4J_HTTP_URL`, then `NEO4J_HTTP`, with `NEO4J_USER`, `NEO4J_PASSWORD` and `NEO4J_DATABASE`. With neither set they read the Compose Neo4j at `http://127.0.0.1:7474` and send the credentials nowhere else; for another instance set `NEO4J_HTTP_URL` ([CONFIGURATION.md](CONFIGURATION.md#neo4j-connection-and-memory)). A set value that is not an `http://` or `https://` URL with a host, a numeric port (when it names one) and no space stops them with exit code 2 before any request.
- **`verify_fresh_baseline.py`**: `--json` prints the report as JSON; `--require-cisa-ics`, `--require-ics`, `--require-otx-industries` and `--require-malwarebazaar` fail when that source left no data. `--require-cve-source-facts`, after a fresh baseline or a Neo4j rebuild from a MISP written with the CVE source facts, turns `cve_kev_source_facts` (a KEV CVE without KEV's facts) and `cvss_scorer_attribution` (a scorer on a CVSS sub-node NVD no longer asserts) from warnings into failures; a kept graph holds both until the next writes. `--require-otx-reports` fails `report_nodes_complete` when the graph holds no `ThreatReport` (`--require-cisa-ics` also when it holds no `VulnerabilityAdvisory`); with `--require-cisa-ics` an advisory CVE without a `CVE` node also fails `advisory_cve_links_complete` (17q; without it `advisory_cves_resolved` warns). `--report-state <checkpoint JSON>` (`checkpoints/baseline_checkpoint.json`) leaves the records on the collectors' `report_pending` and `report_not_in_misp` lists out of `report_refs_resolve` and lists them, the advisories among them out of `cve_side_advisory_refs_linked` (17r), and the pulses on the OTX item retry list out of the indicator share of 17m (`report_indicator_members_resolve`); `--sync-state <sync state file>` adds its `last_sync`, the time up to which MISP's records are in the graph, to `report_nodes_inventory`, and 17o and 17p take it as the cutoff for MISP's records. `--misp` also reads MISP's report records, read-only (`MISP_URL`, `MISP_API_KEY`, `MISP_HTTP_USER_AGENT`, `EDGEGUARD_MISP_HTTP_HOST`, `EDGEGUARD_SSL_VERIFY`), and compares them with the report nodes and a sample of their links (checks 17o, 17p; without it they are informational) ([BASELINE_LAUNCH_CHECKLIST.md § Fresh-baseline acceptance](BASELINE_LAUNCH_CHECKLIST.md#fresh-baseline-acceptance)). `--query-timeout <seconds>` waits longer than 180 seconds for the answer of one read, for a graph much larger than Neo4j's page cache. Exit 0: every mandatory check passed; 1: a check failed; 2: Neo4j not reachable or without an answer in that time, the address is not a valid http(s) URL, a `--report-state` / `--sync-state` file cannot be read (before any check), or a MISP request did not answer HTTP 200 with JSON.

  ```bash
  set -a; . ./.env; set +a
  python3 scripts/verify_fresh_baseline.py                                      # the Compose Neo4j
  NEO4J_HTTP_URL=https://neo4j.example.org python3 scripts/verify_fresh_baseline.py  # another instance
  ```

- **`verify_report_links.py`** reads every report record MISP holds (as `verify_fresh_baseline.py --misp` does) and each report node's links from Neo4j's HTTP API (an OTX record's `ThreatReport`, a CISA ICS record's `VulnerabilityAdvisory`), plans the record's links again with the sync's rules and prints, per record and link type, the members missing and extra, the malware family and actor links citing other names than the plan (`cited_names`) and the unresolved members (counts and record refs only, never a member's value or a name). For `REPORTS_MALWARE` and `REPORTS_ACTOR` it also counts the links whose names it compared (`cited_names_compared`): a link counts when the plan or the link cites a name; a link where neither does is not counted, so 0 means the run compared no name and its `cited_names` of 0 says nothing. A restricted report's plan cites no name, so its links count only when one holds names, which is also a difference. The count is in each record's types, in `by type`, and in the JSON's top-level `cited_names_compared` and the text line `cited_names compared on links`; the verdict does not use it. Unresolved members are counted as the sync counts the report node's `unresolved_<kind>`: per stated member, so a family named with its ATT&CK software id (its name and its base name are looked up) is resolved when one of the two is linked, a placeholder family or an actor name no node has is unresolved, and a member whose node has no link is unresolved and also missing; on links as the last sync wrote them the count equals the node's counter. A planned member whose node a partner's edge of the type joins to the report (an edge without `edgeguard_managed`, which the link writer leaves to the partner) is counted apart (`partner_edge`), not as missing, and is no difference. The script also counts the url, filename, registry key and bitcoin members no node stands for that an Indicator of their MISP event equals in another case (MISP's duplicate drop; reported, never linked). `--sample N` compares N records (the first by the sha256 of their ref), `--record <ref>` one record (repeatable), `--report-state <checkpoint JSON>` leaves out the records on `report_pending` and `report_not_in_misp`, `--query-timeout <seconds>` as above, `--json` prints the whole result. Read-only. Exit 0: no report whose links are written differs from its record; 1: one does, or a record could not be planned; 2: MISP, Neo4j or the state file could not be read. A report whose links are pending is listed (`[PENDING]`) and leaves the exit code unchanged.
- **`import_curated_package.py <package.json>`** validates the package; `--check-graph` reports which claims would attach to existing nodes, and `--push` creates the MISP event ([RUNBOOK.md § Importing a curated package](RUNBOOK.md#importing-a-curated-package)).
- **`build_cwe_names.py <cwec_latest.xml.zip> [--captured-at YYYY-MM-DD]`** rebuilds `src/reference/cwe_names.json`, the CWE names the NVD and KEV collectors write into each CVE record, from MITRE's CWE list zip. `--captured-at` is the download day (default today) and `--output` writes another file. Run it only before a fresh baseline, never between baselines ([RUNBOOK.md § Rebuilding the CWE name list](RUNBOOK.md#rebuilding-the-cwe-name-list)).
- **`clear_neo4j.py`** deletes, with `--force`, the nodes EdgeGuard created (`edgeguard_managed = true`) and their relationships, through the wipe of the fresh baseline; nodes another system created, such as a partner's `Vulnerability` and `CVE` nodes, stay, also where EdgeGuard enriched them. `--label` deletes only the EdgeGuard-created nodes of one label (no `--force` needed; the label must be one the graph client allows). `--full-wipe` deletes every node in the database, partner data included: it prints how many nodes EdgeGuard did not create and asks to type `FULL-WIPE`, also with `--force`; it cannot be combined with `--label`. `--dry-run` prints the scope and the nodes kept, and deletes nothing. After a delete the script recreates the `Source` nodes (`--no-recreate` leaves them out; never with `--label`), clears the collector checkpoints and removes the sync state file, as `edgeguard clear neo4j` does (exit 1 when it cannot be removed), so the next scheduled sync runs in full. Every delete writes a line to the destructive-operations audit trail ([BACKUP.md](BACKUP.md#audit-trail-and-what-this-procedure-does-not-cover)), also a delete that fails part-way: that line has `details.outcome = "failed"` and counts the nodes and relationships deleted before the failure. Exit 0: done or dry run; 1: no action given, refused, aborted or failed; 2: `--label` with `--full-wipe`.
- **`clear_misp.py`** deletes the EdgeGuard MISP events with the clear of `edgeguard clear misp` (it reads the index until no EdgeGuard event is left, a redirected delete is a failed delete); `clear_misp.py --old DAYS` deletes the events older than that, reading every index page, and keeps an event without a readable date, with a warning. Only a full clear that shows no EdgeGuard event is left also clears the collector checkpoints (incremental state included); `--old`, `--dry-run` and a failed listing, partial clear or clear stopped at the safety cap keep them, so `report_pending` and the OTX retry list survive. Exit 1 when the listing fails, a delete fails, the clear cannot show it finished, or the checkpoint clear fails. Both scripts take `--dry-run` and `--force`.
- **`preflight_ci.sh`** compiles `dags/` and `src/collectors/`, runs the unit tests and loads the DAGs, which fails on an import error and needs no metadata database. On the running stack, `docker compose exec airflow airflow dags list-import-errors` checks the same.
- **`deployment_wiring_check.sh`** runs `preflight_ci.sh` first and stops when it fails. With `EDGEGUARD_DEPLOY_CHECK_LIVE=1` it then runs `src/health_check.py` and the REST and GraphQL health probes (`EDGEGUARD_REST_HEALTH_URL`, `EDGEGUARD_GRAPHQL_HEALTH_URL`; `EDGEGUARD_SKIP_HTTP_HEALTH=1` skips them).
- **`run_cypher_catalog_http.py`** plans every catalog query with `EXPLAIN`, runs the valid ones and prints their row counts; `--out <dir>` (or `CATALOG_OUTPUT_DIR`) also writes the results as JSON and Markdown. It first sends `RETURN 1`: when Neo4j does not answer (not reachable, credentials refused) it exits with code 2 before it runs a catalog query or writes a file. A catalog query that fails is reported and leaves the exit code 0.
- **`neo4j_wss_bridge.py`** run on its own requires `NEO4J_WSS_HOST`, the host of the Bolt-over-WebSocket endpoint that receives `NEO4J_USER` and `NEO4J_PASSWORD`; unset, it exits with code 2 before it connects.
- **`resilmesh_stix_smoke.sh`** reads `EDGEGUARD_API_BASE` (default `http://127.0.0.1:8000`) and `EDGEGUARD_API_KEY` ([RESILMESH_QUICKSTART_STIX.md](RESILMESH_QUICKSTART_STIX.md)).

---

## Pipeline modules run on their own

Each of these modules runs on its own, from the repository root, with the settings exported. The Airflow DAGs run the collectors, the sync, the link step and the enrichment jobs; they do not use `run_pipeline.py`:

```bash
python src/health_check.py           # MISP and Neo4j connectivity
python src/run_pipeline.py           # the enabled collectors, once, into MISP
python src/run_misp_to_neo4j.py      # incremental MISP → Neo4j sync
python src/run_misp_to_neo4j.py --full
python src/build_relationships.py    # rebuild the graph links
python src/enrichment_jobs.py        # the five enrichment jobs
```

A baseline, smoke or 730-day, runs through the `edgeguard_baseline` DAG on every install, with Docker or without it ([AIRFLOW_DAGS.md § One baseline path](AIRFLOW_DAGS.md#one-baseline-path)); `run_pipeline.py` is not a way to run one.

- **`run_misp_to_neo4j.py`** reads, without `--full`, the events of the last `EDGEGUARD_SYNC_INTERVAL_DAYS` days plus one (four by default). The Airflow task reads from the last sync's start minus `EDGEGUARD_SYNC_WINDOW_OVERLAP_HOURS` instead. An event whose own tags changed since the last scheduled sync is read in full, as in the Airflow task; without that sync's state file (`EDGEGUARD_STATE_DIR`) only the changed attributes are written, so use `--full` after a tag change. `--sector` sets the start date from the sector time range; it does not filter events by sector.
- **`run_pipeline.py`** runs every enabled collector once and pushes to MISP, as the scheduled DAGs call them: the incremental limit of each source, the `EDGEGUARD_COLLECT_SOURCES` allowlist, no baseline window. It writes nothing to Neo4j. It holds `checkpoints/pipeline.lock` while it runs and refuses to start while a live process holds it. It does not read the baseline lock, so during a baseline its pushes reach MISP beside the baseline's, also while a fresh baseline wipes MISP: run it only while no `edgeguard_baseline` run is queued or running (`edgeguard dag status --dag-id edgeguard_baseline`). Exit 0 when no collector failed (a skipped optional source is no failure), 1 when one reported failure or raised, or the lock is held. `--baseline`, `--fresh-baseline`, `--baseline-days` and `--stix-flow`, the options of the retired in-process baseline and its STIX import into Neo4j, exit 2 before the lock is taken or a collector runs, also on a shell without the Neo4j and MISP settings (as `--help` answers there), with directions to the `edgeguard_baseline` DAG (`edgeguard baseline` and `edgeguard fresh-baseline` on every install, with Docker Compose or without it, as in [Baseline triggers](#baseline-triggers); as the raw alternative, the additive and the fresh `airflow dags trigger edgeguard_baseline --conf ...` and where the fresh run's backup gate reads `EDGEGUARD_LAST_BACKUP_AT`) and to the modules above.
- **`health_check.py`** prints MISP's status and response time, Neo4j's status and version, and counts of `Vulnerability`, `Indicator`, `CVE`, `Malware`, `ThreatActor`, `Technique`, `ThreatReport`, `VulnerabilityAdvisory` and `Source` nodes and `SOURCED_FROM` relationships. Its "Last Pipeline Run" line reads `data/metrics.json`, which no pipeline step writes, so it shows "Never"; `edgeguard stats` shows the last sync.

---

_Last updated: 2026-12-27_

## History

- 2026-12-27 — `clear neo4j --edgeguard-only` gives the nodes of other systems that EdgeGuard had records of back to their creators.
- 2026-12-27 — `verify_fresh_baseline.py` and `verify_report_links.py` take `--query-timeout`.
- 2026-12-25 — `preflight_baseline.sh`: `[7b]` fails only where Alertmanager runs, and `[11]` needs no `.venv`.
- 2026-12-25 — `heal` warns when it could not trigger the DAG; `clear_misp.py --old` keeps events without a readable date.
- 2026-12-24 — `preflight_ci.sh` and `deployment_wiring_check.sh` run to their end again (the DAG parse step failed on Airflow 3.3).
- 2026-12-24 — `run_misp_to_neo4j.py` without `--full` reads an event in full when the event's own tags changed.
- 2026-12-23 — Five enrichment jobs.
- 2026-12-03 — `fresh-baseline --wipe-all`: the backup gate skips only on a completely empty Neo4j database (partner nodes alone were taken for a clean install), the run configuration names the scope the gate applied (`backup_check_wipe_scope`), and the display of what it would delete shows the nodes not created by EdgeGuard (the total was always read as 0), or names a total that cannot be read.
- 2026-12-03 — `clear misp` reads the index until no EdgeGuard event is left and fails when it stops at its safety cap with one listed (it stopped after 10,000 events and reported success), and a redirected delete is a failed delete; `clear neo4j` and `clear_neo4j.py` remove the sync state file, so the next scheduled sync runs in full; `checkpoint clear --include-incremental` clears entries that hold only incremental state (it answered "No checkpoints to clear."), and with `--source` its source count agrees with the sources listed. `clear_misp.py` shares the CLI's clear and clears the checkpoints only after a verified full clear (it read one page of 1,000, took a failed listing for "no events", and cleared the checkpoints also after `--old`); `clear all` keeps the checkpoints when the MISP clear did not finish and exits 1 with a partial reset when the checkpoint clear fails; a Neo4j clear that finds no sync state file names the path and no longer promises a full sync.
- 2026-11-29 — `verify_report_links.py`: counts per type the malware family and actor links whose `cited_names` it compared (`cited_names_compared`; it printed only the differences, so a run that compared no name looked like one that compared many).
- 2026-11-28 — `doctor` warns when the last sync started more than 3 days ago (was 7 days), since the sync runs daily.
- 2026-11-28 — `verify_report_links.py` and 17p, partner's edges: a planned member a partner's edge joins to the report is counted as `partner_edge`, not as missing (it failed the record although the link writer leaves that pair to the partner).
- 2026-11-28 — `verify_report_links.py` and 17p, unresolved: the count is per stated member, as the sync counts the report node's `unresolved_<kind>` (it counted the planned names without a node: a family named with its ATT&CK software id added one, a placeholder family none).
- 2026-11-28 — `verify_report_links.py` and 17p: a malware family or actor link whose `cited_names` differ from the plan is a difference.
- 2026-11-28 — `verify_fresh_baseline.py`: `--require-cve-source-facts` turns the acceptance checks `cve_kev_source_facts` and `cvss_scorer_attribution` into failures after a fresh baseline or a rebuild (the flag reference did not list it).
- 2026-11-28 — `verify_fresh_baseline.py`: the report-node checks take `--require-otx-reports`, `--report-state` and `--sync-state`; a state file that cannot be read exits 2.
- 2026-11-28 — `edgeguard stats` and `health_check.py` count the report nodes (`ThreatReport`, `VulnerabilityAdvisory`); the per-sector and per-source counts leave them out.
- 2026-11-28 — `checkpoint status` lists the report records on `report_pending` and `report_not_in_misp` per report source.
- 2026-11-28 — `verify_fresh_baseline.py`: `--misp` (MISP's report records against the report nodes and their links, checks 17o and 17p), and `--report-state` also leaves the pulses on the OTX item retry list out of the indicator share of 17m; `scripts/verify_report_links.py`, which compares every report's links member by member with its record in MISP.
- 2026-11-28 — `verify_fresh_baseline.py`: with `--require-cisa-ics` an advisory CVE without a `CVE` node fails `advisory_cve_links_complete` (17q), and `--report-state` also leaves the advisories on `report_pending` and `report_not_in_misp` out of `cve_side_advisory_refs_linked` (17r).
- 2026-11-28 — `verify_report_links.py` compares a `VulnerabilityAdvisory`'s links with its CISA ICS record too.
- 2026-11-08 — `checkpoint clear` keeps or clears the whole incremental state of a source: the cursors, the OTX retry list and the `report_pending` lists of OTX and CISA ICS (the page named the cursors only); `clear misp` deletes the events' Event Reports with them. Operator scripts: `build_cwe_names.py` rebuilds the pinned MITRE CWE name list `src/reference/cwe_names.json`, only before a fresh baseline.
- 2026-11-02 — `run_pipeline.py` does not read the baseline lock, so it is run only while no `edgeguard_baseline` run is queued or running (the page did not say so), and the pipeline lock holds the PID of a running `python src/run_pipeline.py` (it said an in-process run). `baseline` and `fresh-baseline` also exit 2 when the trigger fails or is not answered in time. `preflight_baseline.sh`: `dag` is the only launch path, and check `[13]` also fails on a metadata database Airflow does not report healthy (the text named the scheduler only).
- 2026-11-02 — `stats --misp` counts each event once on a MISP that answers the whole listing on every page.
- 2026-11-02 — `run_pipeline.py` runs the collectors into MISP only, exits 1 when a collector failed and 2 on `--baseline`, `--fresh-baseline`, `--baseline-days` and `--stix-flow`, with directions to the `edgeguard_baseline` DAG through the `edgeguard` baseline commands on every install, `airflow dags trigger` as the raw alternative (it loaded Neo4j through a STIX import, and its `--baseline` built a reduced graph); the module list runs it instead of its baseline. The refusal and `--help` need no Neo4j or MISP settings (`config` and the collectors are imported after them). `preflight_baseline.sh` refuses `--launch-path=cli`.
- 2026-11-02 — `baseline` and `fresh-baseline` read Airflow before they trigger and exit 2 while the scheduler or metadata database is not healthy, while an `edgeguard_baseline` run is queued or running, or when Airflow cannot be read (`--skip-airflow-check` for the last case only); `fresh-baseline` checks again after the confirmation. Without a running Compose `airflow` service they trigger through the Airflow REST API (they worked on the Compose host only), and a trigger that timed out is not repeated. On the Compose host the check reads in the `airflow` container what the REST API does not give (`airflow dags list-runs`, `airflow jobs check`), so it needs no API credentials there.
- 2026-11-01 — `dag status`, `doctor` and `preflight` read the status of Airflow's scheduler, triggerer, DAG processor and metadata database from the health answer (they reported only that the API server answered); `dag status` exits 1 when the scheduler is not healthy; `preflight_baseline.sh` check `[13]`.
- 2026-11-01 — `run_pipeline.py --baseline` is development only and builds a reduced graph (the module list offered a 730-day run of it, and the section said the DAGs run these steps); `preflight_baseline.sh` assumes `--launch-path=dag` when none is given (it assumed `cli`) and warns on `cli` that the graph is reduced.
- 2026-10-25 — `preflight_baseline.sh`: both launch paths fail while a scheduled DAG has a running run.
- 2026-10-25 — `run_pipeline.py`: the STIX flow names an event's source from its `source:*` tag, else its name, and skips a curated package's event.
- 2026-10-23 — `verify_fresh_baseline.py`, `run_cypher_catalog_http.py` and the graph export of `build_canonical_threat_actors.py` read the Compose Neo4j at `http://127.0.0.1:7474` when neither `NEO4J_HTTP_URL` nor `NEO4J_HTTP` is set (they used a built-in remote address) and stop with exit code 2 on an address that is not a valid http(s) URL; `run_cypher_catalog_http.py` also reads `NEO4J_HTTP` and exits 2 without writing its results when Neo4j does not answer a first `RETURN 1`; `neo4j_wss_bridge.py` requires `NEO4J_WSS_HOST`.
- 2026-10-23 — `scripts/clear_neo4j.py` deletes the nodes EdgeGuard created through the wipe of the fresh baseline, `--label` narrows that scope, `--full-wipe` asks for a typed confirmation, also with `--force`, and every delete writes a destructive-operations audit line, also one that fails part-way; it deleted every node of the EdgeGuard labels, partner `Vulnerability` and `CVE` nodes included, and recorded nothing.
- 2026-10-23 — `heal` removes the MISP writer's event-creation lock only when no process holds it, reports the pipeline and baseline locks without removing them and counts the kept lock files in its summary, and no longer removes other `*.lock` files in the repository root or the temporary directory.
- 2026-10-23 — `validate` reports an `EDGEGUARD_SSL_VERIFY` value it does not recognise; verification then stays on.
- 2026-10-23 — Created from the README's command reference, `make` targets and standalone commands, with the Docker form of every command, the host-shell settings, the `--json` output, the `preflight` breaker check, `heal`, `monitor`, `setup`, the `make install` and `make ci` behaviour, the operator scripts and the always-on STIX flow of `run_pipeline.py` stated as the code behaves.
