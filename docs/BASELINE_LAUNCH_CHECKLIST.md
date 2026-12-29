# 730-day baseline — launch-day checklist

**Purpose:** the single document the operator walks through immediately
before triggering a 730-day MISP→Neo4j baseline. Every item maps to a
concrete failure mode of a baseline run.

**This is not a substitute for** [`docs/RUNBOOK.md`](RUNBOOK.md) — that
remains the comprehensive operator reference. This file is a **pre-flight
checklist**: 30 minutes of structured verification before pulling the
trigger on a 32-hour process that cannot be undone mid-run.

**Pass/fail interpretation:** every item either ✅ passes or 🛑 blocks
the launch. There is no soft-warn tier here — soft warns belong in
`scripts/preflight_baseline.sh` (they fire there, and the operator decides
whether to override). When this file says "block", it means stop and escalate.

The checklist assumes a fresh baseline built by the deployed code: § [6]
clears the EdgeGuard data in MISP and Neo4j before the baseline runs.

---

## How to use this doc

Run the items **in order**. Each section has:

* **What** — the one-line action
* **Command** — exactly what to run
* **Pass criteria** — what success looks like
* **If it fails** — the specific remediation pointer (RUNBOOK section,
  follow-up PR, or "stop and ask")

The whole pass takes about 30 minutes for an operator who has launched a
baseline before and 60 minutes the first time. Budget 2 hours in total so
that a discovery is not short-cut.

---

## Pre-launch checklist

### [1] Live preflight run — `scripts/preflight_baseline.sh`

**What:** run the 13-check preflight in strict mode against the actual
production environment. This is the single most important check: besides
the environment and connectivity checks, it verifies the baseline hardening
invariants (fallback sentinel class, retries=0, lock max-age, alert wiring).

**Command:**

```bash
EDGEGUARD_PREFLIGHT_STRICT=1 ./scripts/preflight_baseline.sh --launch-path=dag
```

**Pass criteria:** exit code 0, all 13 checks green. Without
`--launch-path` the script assumes `dag` and warns that it did (which fails
under STRICT=1). `--launch-path=cli`, the retired in-process baseline of
`run_pipeline.py`, is refused. Without Docker,
checks [5] and [6] cannot read Airflow or the container's memory limit
(they use `docker compose exec` and `docker inspect`) and only warn, so
STRICT=1 cannot pass there: check them by hand in the Airflow environment
(for each of the 5 scheduled DAGs, `airflow dags details <dag>` shows
`is_paused` True and `airflow dags list-runs <dag> --state running -o json`
prints `[]`; the host that runs Airflow has the memory of
[MEMORY_TUNING.md § 730-day baseline profile](MEMORY_TUNING.md#730-day-baseline-profile)),
run the preflight without STRICT=1, and pass it when those two warnings
are the only ones. Specifically:

* `[1] required env vars present` — NEO4J_PASSWORD, MISP_API_KEY, MISP_URL
* `[2] Neo4j reachable + APOC + indexes` — through `docker compose exec neo4j cypher-shell` when the Compose neo4j service runs, else `cypher-shell -a $NEO4J_URL` (default bolt://localhost:7687; the script reads NEO4J_URL, not NEO4J_URI, and logs in as user `neo4j`)
* `[3] MISP API reachable + auth valid`
* `[4] launch-path decision confirmed` (the `edgeguard baseline`/`fresh-baseline` CLI wrappers trigger the same DAG — see RUNBOOK § "Baseline launch path"; the DAG is the only launch path: [AIRFLOW_DAGS.md § One baseline path](AIRFLOW_DAGS.md#one-baseline-path))
* `[5] 5 scheduled DAGs PAUSED, none with a running run` (an unpaused DAG is a warning, a failure under STRICT=1: the baseline lock makes scheduled tasks skip when they start, and pausing stops new tasks and retries. A running run of one of the 5 DAGs is a failure: pausing does not stop a task that is already running, and a `run_neo4j_sync` attempt can last up to `EDGEGUARD_NEO4J_SYNC_TIMEOUT_HOURS`. Running runs that cannot be queried are a warning)
* `[6] Airflow worker RAM ≥ 4 GB`
* `[7] Prometheus alerts.yml parses + ≥ 11 rules loaded`
* `[7b] alertmanager.yml has no placeholder / un-rendered ${...} pager key` (a failure where Alertmanager runs, which the Compose profile `alerts` starts; without Alertmanager a warning, so STRICT=1 passes only with a rendered file)
* `[8] no stale baseline_lock sentinel`
* `[9] kill-switch env vars` — `EDGEGUARD_DISABLE_MERGE_COUNTER_INSPECTION`
  unset (a warning when it is set)
* `[10] test suite syntax check` — `pytest --collect-only` collects the
  suite cleanly (a warning when `.venv/bin/pytest` is missing)
* `[11] baseline hardening invariants` — sentinel class, retries=0, 48h lock
  max-age, fallback metric wiring
* `[12] source API keys` — each configured key (OTX, NVD, VirusTotal,
  AbuseIPDB, and `THREATFOX_API_KEY`, the abuse.ch key of ThreatFox,
  URLhaus and MalwareBazaar) is accepted by its provider. A rejected key
  is a warning (every source that uses it would be skipped for the whole
  baseline; for the abuse.ch key that includes URLhaus, which, unlike
  MalwareBazaar, runs without an enable flag), a rejected NVD key is a failure (the NVD task
  would fail after the wipe), and so is a source named in
  `EDGEGUARD_BASELINE_REQUIRED_SOURCES` that cannot deliver (no key,
  rejected key, or switched off). A source without a key is listed as
  information: decide before the launch whether the baseline should run
  without it
* `[13] Airflow components and metadata database` — reads
  `${AIRFLOW_WEBSERVER_URL:-http://localhost:8082}/api/v2/monitor/health`
  (`/health` with `AIRFLOW_API_VERSION=v1`, Airflow 2): a scheduler or
  metadata database that Airflow does not report healthy is a failure (no
  baseline task would start; `airflow standalone` keeps its API server up
  when the scheduler dies); a triggerer or DAG processor reported unhealthy, and an endpoint
  that does not answer, are warnings; one listed without status runs no job
  of its own and is information. The metadata database
  backend is looked up in Airflow's order: the environment
  (`AIRFLOW__DATABASE__SQL_ALCHEMY_CONN`, then the deprecated
  `AIRFLOW__CORE__SQL_ALCHEMY_CONN`), then, where `docker` is installed, `docker compose
  exec -T airflow airflow config get-value database sql_alchemy_conn`, then
  `airflow.cfg` (`AIRFLOW_CONFIG`, else `$AIRFLOW_HOME/airflow.cfg`, else
  `~/airflow/airflow.cfg`; `[database]`, then `[core]`, `sql_alchemy_conn`).
  Set nowhere, it is Airflow's default, SQLite, which the first `airflow`
  command of a bare-metal install writes into `airflow.cfg`; the check never
  runs the `airflow` CLI, which would write that file. A value set through a
  command or a secrets backend (the `_CMD` / `_SECRET` variables,
  `sql_alchemy_conn_cmd` / `_secret` in `airflow.cfg`) is not checked, which
  the check lists as information. Only the scheme is judged and the value
  (which holds the database password) is never printed; run the check with
  the `AIRFLOW_HOME` of the running Airflow. SQLite is a warning: it is for
  development only, and a lock can stop the scheduler and the triggerer (use
  PostgreSQL; a SQLite setup should at least append `?timeout=60` to the
  connection string)

**If it fails:** the failing check names the exact remediation. Do
**NOT** override `STRICT=1` to skip a fail — every fail in this script
marks either a failure mode seen in production or an attempt to bypass a
safeguard.

---

### [2] 7-day smoke baseline

**What:** confirm that the `_MispFallbackHardError` sentinel, the fallback
counter and the alert wiring work end-to-end against a live MISP. The unit
tests pin the contract, but only a live run proves that the fallback metric
is emitted and that Alertmanager routes the alert.

**Command:** see [`docs/BASELINE_SMOKE_TEST.md`](BASELINE_SMOKE_TEST.md)
for the full procedure. Short form:

```bash
# .env additions
EDGEGUARD_BASELINE_DAYS=7
EDGEGUARD_BASELINE_COLLECTION_LIMIT=1000

docker compose up -d airflow   # not restart: picks up the .env values

# trigger via Airflow
airflow dags trigger edgeguard_baseline
```

**Pass criteria:**

* Smoke baseline completes without raising `_MispFallbackHardError`
* `edgeguard_misp_fetch_fallback_active_total` has no series unless the
  fallback engaged (a labelled counter without pre-initialised label
  sets), so on a healthy smoke run
  `sum(edgeguard_misp_fetch_fallback_active_total{outcome="hard_error"})`
  returns no data or 0. To prove the alert wiring, check that
  `EdgeGuardMispFetchFallbackHardError` is loaded (Prometheus /rules) and
  routed (item [3]).
* Post-run, the 7-day graph has the expected node + relationship counts
  for the smoke window

**If the most recent smoke run is older than 7 days:** re-run it. The
fallback metric and the alert wiring are proven only by a live smoke run.

**If it fails:** the smoke run failure mode itself is the diagnostic.
Map to RUNBOOK § "Top 8 failure modes":

| Smoke failure | RUNBOOK section |
|---|---|
| MISP 5xx exhaustion | § 1 |
| Neo4j ineffective batch | § 4 |
| `_MispFallbackHardError` raised | § 8 |
| Placeholder MERGE spike | § 6 |

---

### [3] Alertmanager receiver wired for `severity=critical, component=sync`

**What:** confirm that
`EdgeGuardMispFetchFallbackHardError` (critical severity, component=sync)
reaches a human pager / Slack / email channel. The alert rule is wired in
`prometheus/alerts.yml` — but if Alertmanager routing has no receiver
matching those labels, the alert fires into the void.

**Command:**

```bash
# Replace <amtool-config> with your Alertmanager config path or URL
amtool config routes test --tree --config.file=<amtool-config> \
    severity=critical component=sync
```

**Pass criteria:** the output names a receiver (Slack channel, PagerDuty
service, email address — whatever the routing tree resolves to). NOT
just `default-receiver` if the default is "/dev/null" — verify that the
specific matcher landed.

**If it fails:** Alertmanager routing config needs a receiver block for
`{severity=critical, component=sync}`. This is operator-side config;
no code change. Mirror the pattern used for the existing
`EdgeGuardCircuitBreakerOpen` alert (same severity / component=circuit-breaker).

---

### [4] MISP event count vs the index page cap and `_FALLBACK_MAX_PAGES = 200`

**What:** check whether the populated MISP has more events than the
primary index listing (below) or the fallback safety cap can paginate.
The fallback cap is 200 pages × 500 events = 100,000 events. If MISP
legitimately holds more, the fallback raises `_MispFallbackHardError`
mid-baseline; the cap has to be raised in advance, not at hour 18 of a
32-hour run.

**Command:**

```bash
curl -s -H "Authorization: $MISP_API_KEY" \
     -H "Accept: application/json" \
     "$MISP_URL/events/index" \
  | jq 'if type=="array" then length else (.response | length) end'
```

(rough scale; the actual fallback walks `/events/restSearch` for event
headers with ``eventinfo=%EdgeGuard%``, so on MISP 2.4.177 or later the
number above is an upper bound; an older MISP ignores that filter and the
fallback walks every event, i.e. the number above)

The primary `/events/index` listing stops at `EDGEGUARD_MISP_MAX_PAGES` ×
`EDGEGUARD_MISP_PAGE_SIZE` (100 × 500 = 50,000 listed events, counted before
the EdgeGuard filter), and a listing cut at that cap fails the sync. On a
MISP that honours paging, set `EDGEGUARD_MISP_MAX_PAGES` ≥
`ceil(count / 500) × 1.2` in `.env` (forwarded by docker-compose.yml) when the
count is ≥ 50,000. A MISP that ignores the query-string paging (2.5.45)
returns the whole listing on page 1.

**Pass criteria:** event count < 50,000 (index cap) and < 100,000 (fallback
cap), or both caps raised.

**If event count ≥ 100,000:**

1. Edit `src/run_misp_to_neo4j.py` — bump `_FALLBACK_MAX_PAGES`
   to a value ≥ `ceil(actual_count / 500) * 1.2` (20% headroom).
2. **Important:** this only matters if the primary `/events/index`
   path is broken. The index path is the default, and the fallback
   engages only when the index errors, so this is defense-in-depth —
   consider also fixing why the index errors.
3. Re-run preflight (`[1]` above) to confirm nothing else regressed.

---

### [5] Disk + RAM headroom for projected scale

**What:** confirm the host has enough Neo4j data-disk space + heap RAM
for the expected end state. Expected end state of a 730-day baseline
(measured on the hosted baseline loaded 2026-10-16): ~553,000 nodes /
~2.7M relationships. OOM at hour 26 of a 32-hour dagrun is the worst
failure mode — recovery requires the procedure in
[`docs/BACKUP.md`](BACKUP.md) § "Restore procedure" and 6+ hours of
operator time.

**Command (Docker Compose):**

```bash
# Disk: where the Neo4j volume lives
docker volume inspect edgeguard-knowledge-graph_neo4j_data \
  | jq -r '.[0].Mountpoint' | xargs df -h

# RAM: Neo4j heap config
docker compose exec neo4j neo4j-admin server memory-recommendation
```

**Pass criteria:**

* Free disk ≥ 50 GB on the Neo4j data volume (current footprint ×4 for
  WAL + index rebuilds during heavy MERGE)
* Heap (`NEO4J_HEAP_MAX`, passed as `server.memory.heap.max_size`)
  ≥ 12 GB and page cache (`NEO4J_PAGECACHE`, `server.memory.pagecache.size`)
  ≥ 8 GB for a ~2.7M-relationship baseline ([MEMORY_TUNING.md § 730-day
  baseline profile](MEMORY_TUNING.md#730-day-baseline-profile)); on a host with less than 32 GB for the Neo4j container,
  docs/DOCKER_SETUP_GUIDE.md allows an 8 GB heap or a 4 GB page cache
* `NEO4J_TX_MEMORY_MAX` ≥ 8 GB (the compose default is 4 GB, at which
  `build_relationships` runs out of transaction memory on a 730-day
  baseline)

**If it fails:** stop. There is no graceful recovery from mid-baseline
OOM. Either:

* Add disk / increase heap, then re-run this check
* Reduce baseline scope (`EDGEGUARD_BASELINE_DAYS=365` for a 1-year
  baseline as a fallback), and run that one first while procurement
  catches up

---

### [6] Fresh baseline: deploy, MISP import rule, flags, re-feed

**On an installation that is already running**, follow [UPDATE_WITH_FRESH_BASELINE.md](UPDATE_WITH_FRESH_BASELINE.md): it has every step in its order, and the order matters. The scheduled DAGs are paused and the backups taken *before* the pull. The items below explain the parts.

**What:** the graph is built by whatever code is deployed, and part of its
contract (evidence labels, report-scoped linking, CVE properties, TLP,
ownership marker, sector targeting, `SUBTECHNIQUE_OF`, `USES_MALWARE` /
`USES_TOOL`, pulse-scoped INDICATES / ATTRIBUTED_TO on regular updates, 20
`build_relationships` steps) is complete only on a fresh re-feed. Before
clearing:

0. **Deploy `main` first.** The wipe rebuilds the graph with whatever is checked out,
   so a re-feed on an outdated checkout reproduces the graph being replaced. On the
   hosted pipeline: `git status` clean and `git diff origin/main` empty (commit or drop
   any local change first), then `git pull`. `scripts/verify_fresh_baseline.py` is
   written for a `main` at or after eef87be that also holds the CVE NVD-precedence
   change: that code holds the relationship, CVE, indicator-type, description and
   curated-package behaviour the re-feed must run with (step 5).
   After the pull, record the deployed commit, rebuild every image and recreate every
   container:
   ```bash
   scripts/record_deployed_commit.sh      # writes EDGEGUARD_GIT_SHA=<commit> into .env
   docker compose build && docker compose up -d --force-recreate
   ```
   This release needs a Neo4j wipe and a fresh baseline: a graph kept from an earlier
   release is not supported. Its `ATTRIBUTED_TO` Malware → ThreatActor and `INDICATES`
   links were written by the old writers, so the link compiler's removal guard refuses
   the first settle or build that would rewrite them (RUNBOOK § "Link compiler"), and no
   later run repairs it. Finish the deploy checks of this step below, then continue with
   steps 1–5 here (snapshot, wipe and re-feed in one command).
   With the monitoring stack running, restart Prometheus after an update that changes `prometheus/alerts.yml`: `docker compose -f docker-compose.yml -f docker-compose.monitoring.yml restart prometheus`. The file is mounted on its own, so neither the recreate above nor `/-/reload` loads the new rules ([docs/PROMETHEUS_SETUP.md](PROMETHEUS_SETUP.md)).
   The `api` and `graphql` images contain `src/` (the `Dockerfile` copies it at build
   time), so rebuilding only the Airflow image (built on `apache/airflow:3.4.1-python3.12`)
   would leave REST, GraphQL and STIX serving the old code. `EDGEGUARD_GIT_SHA` stays in
   `.env`, so every later `docker compose` command, from any shell, sees the same value
   and recreates no container because of it. Compose forwards it to `api` and `graphql`
   only; `airflow` does not read it, so a changed value never recreates `airflow`. Do not
   export it in the shell: Compose prefers a shell value to `.env`, and a
   `docker compose up -d` from a shell with a different value restarts `api` and
   `graphql`. After the recreate,
   `curl -s http://127.0.0.1:8000/health | jq -r .git_sha` and
   `curl -s http://127.0.0.1:4001/health | jq -r .git_sha` must both print the pulled commit.
   Every collector task runs in the Airflow pool
   `edgeguard_collectors`, and while the pool does not exist the collectors of new runs
   are never scheduled, without an alert. The `airflow` service sets the pool on every
   start: after the recreate, `docker exec edgeguard_airflow airflow pools list` must
   list it with the slots of `EDGEGUARD_COLLECTOR_POOL_SLOTS` (default 4); see
   [AIRFLOW_DAGS.md § Collector pool: setup and resizing](AIRFLOW_DAGS.md#collector-pool-setup-and-resizing).
   The CalVer printed by `edgeguard version` does not identify these commits, so check
   the commit, not the version:
   `git merge-base --is-ancestor eef87be HEAD && echo ok` must print `ok`, and so must
   `test -f tests/test_cve_nvd_precedence.py && echo ok` (the CVE NVD-precedence change). `edgeguard version` also prints the git
   short SHA of the checkout.
   `edgeguard doctor` must report Airflow `3.4.x` with no drift warning; the DAG list must
   load with zero parse errors.

   Check the MISP writer key for report records (one MISP Event Report per OTX pulse and per CISA ICS advisory). The check only reads from MISP and writes nothing. It runs in the recreated `airflow` container with the deployment's MISP URL and key:
   ```bash
   docker exec edgeguard_airflow python -c "from collectors.misp_writer import MISPWriter; r = MISPWriter().report_preflight(); print('ok' if r.ok else '\n'.join(r.problems))"
   ```
   The last line on stdout must be `ok`. Log lines on stderr (the SSL setting, `[REPORT-PREFLIGHT]`) do not count. The check needs three things:
   - the key's role has `perm_tagger`;
   - the role does not have `perm_sync_authoritative`;
   - every tag the writer sets on a report (`EdgeGuard`, the OTX and CISA ICS source tags, and `tlp:white`, `tlp:clear`, `tlp:green`, `tlp:amber`, `tlp:amber+strict` and `tlp:red`) exists in MISP, or the role has `perm_tag_editor`.

   If one of these fails, MISP keeps the reports but drops their tags. Each printed line names the problem. Fix it in MISP: change the role of the key's user (*Administration → List Roles*) or create the missing tags. Then run the check again ([MISP_SOURCES.md § Report records](MISP_SOURCES.md#report-records-event-reports)).
1. **MISP Import Regexp: keep MISP's default rules.** MISP applies the rules under
   *Input Filters → Import Regexp* to every attribute value it stores, and a fresh MISP
   database holds the default rules. They normalise Windows paths in
   file-name indicators (`C:\Windows\` → `%WINDIR%\`), which is their purpose in MISP;
   the rules for Windows, Program Files, ProgramData, Documents and Settings and Users
   begin with any character, a colon and any character. EdgeGuard's ATT&CK values carry
   no colon (`T1059.003 - Windows Command Shell`, `S0005 - Windows Credential Editor`;
   [MISP_SOURCES.md](MISP_SOURCES.md#attribute-types-and-values)), so the default rules
   leave them unchanged: nothing is removed or edited. A rule added beyond the defaults
   applies to EdgeGuard's values too: when one leaves an ATT&CK value without a valid
   ATT&CK id, the sync skips the value with an `[ATTACK-VALUE]` warning, and the
   acceptance check `mangled_attack_entries_present` reports the ATT&CK entries named
   "Windows …" that are missing from the graph.
2. **Flags.** Decide `EDGEGUARD_ENABLE_MITRE_ICS` and `EDGEGUARD_ENABLE_MALWAREBAZAAR`
   (default `false`) and `EDGEGUARD_ENABLE_CISA_ICS` (default `true`: the baseline collects
   the CISA ICS advisories unless it is set to `false`). Recommended: run the baseline with
   the two opt-in sources **off**, run `scripts/verify_fresh_baseline.py --require-cisa-ics`,
   then enable them one at a time (step 6).
   On the Compose deployment the flags live in `.env` and reach the `airflow`
   container only through the `x-common-env` block of `docker-compose.yml`; after
   changing `.env` run `docker compose up -d airflow`. `EDGEGUARD_DEFAULT_TLP` (`white`),
   `EDGEGUARD_ENABLE_ACTOR_ALIAS_MERGE` (`true`) and `EDGEGUARD_ENABLE_MALWARE_TWIN_MERGE`
   (`true`) keep their defaults.
3. **Snapshot first**, before the pull of step 0. Take a `neo4j-admin database dump` and a MISP export of the
   existing instance before `edgeguard clear` — it is the "before" record for the
   quality numbers and the graph of the v0.10 model benchmark.
   Record the backup time in `EDGEGUARD_LAST_BACKUP_AT` — `fresh-baseline` and the
   `baseline_clean` task refuse to run without a backup inside
   `EDGEGUARD_BACKUP_MAX_AGE_HOURS` (default 240 h). The gate skips only a clean install
   (no EdgeGuard node and no EdgeGuard MISP event); under `--wipe-all` the whole Neo4j
   database must be empty, so a database holding only partner nodes needs the backup too
   ([BACKUP.md](BACKUP.md#auto-skip-on-clean-installs)).
4. **One command for the re-feed.** `edgeguard fresh-baseline --days 730` deletes the
   EdgeGuard-managed Neo4j nodes (the default; `--wipe-all` deletes every node)
   and the EdgeGuard MISP events (typed confirmation, blast-radius display, backup-timestamp gate).
   On a database without partner-written nodes pass `--wipe-all` (the hosted database holds
   none, verified 2026-10-12): it deletes every node, including any node without the ownership
   marker.
   On a database ResilMesh has started writing to, use the edgeguard-only sequence instead:
   `edgeguard clear neo4j --edgeguard-only`, `edgeguard clear misp`,
   `edgeguard checkpoint clear --include-incremental`, then the additive
   `edgeguard baseline --days 730`. Each step must exit 0 before the next: `clear misp` exits 1
   while it cannot show that no EdgeGuard event is left (run it again), and `checkpoint clear
   --include-incremental` also clears entries that hold only incremental state. `clear neo4j`
   removes the sync state file, so the first sync after it runs in full. `--edgeguard-only` deletes only the nodes EdgeGuard
   created; nodes a partner created first stay, and those EdgeGuard had records of are not
   served until a sync reads an open record of them again. The command then runs the backup gate
   and triggers the `edgeguard_baseline` DAG with `fresh_baseline=true`; the DAG
   chain then runs `build_relationships` and the enrichment jobs itself. When it
   finishes, run `python scripts/verify_fresh_baseline.py --require-cisa-ics --require-cve-source-facts` with `NEO4J_USER`,
   `NEO4J_PASSWORD` and `EDGEGUARD_CAMPAIGN_SHARED_MALWARE_ACTORS` of the instance under test
   in the environment (on the Compose host, `set -a; . ./.env; set +a`). It reads the Compose
   Neo4j at `http://127.0.0.1:7474`; when the instance under test is another one, set
   `NEO4J_HTTP_URL` (or `NEO4J_HTTP`) to its HTTP address. Every mandatory check must
   pass before the instance is handed to the partners or the demo. Leave out
   `--require-cisa-ics` only when `EDGEGUARD_ENABLE_CISA_ICS=false`.
   `uses_malware_complete` / `uses_tool_complete` are mandatory as soon
   as a MITRE actor exists: zero claims then means the `m` / `s` lists were lost in transit,
   not "collector not run yet". With OTX collected, add `--require-otx-industries`: it fails
   when the OTX records give sectors and none states one (the pulses' industries lost on the
   way to the sync). After a fresh baseline, or a Neo4j rebuild from a MISP written with the CVE
   source facts, add `--require-cve-source-facts`: it fails (instead of warning) when a KEV CVE
   lacks KEV's facts or a CVSS sub-node NVD no longer asserts carries a scorer, which a freshly
   built graph never holds.
   The baseline DAG holds the baseline lock for the whole run, and the scheduled tasks skip when
   they start. Before a destructive run, pause the scheduled DAGs and mark any run they still have
   failed: pausing does not stop a task that is already running, and a paused DAG's run stays
   `running` while tasks of it are left
   ([RUNBOOK § Baseline day protocol](RUNBOOK.md#baseline-day-protocol)).
   The `baseline_clean` step may take up to 60 minutes on a 730-day store: it deletes Neo4j
   relationships in batches before the nodes, and each MISP event delete may wait up to
   `EDGEGUARD_MISP_DELETE_TIMEOUT_SEC` (default 900 s; forwarded by `docker-compose.yml`, and
   used by `edgeguard clear misp` too). If the clean fails, the collectors and `full_neo4j_sync` refuse to run
   instead of writing into a half-wiped store ([RUNBOOK § 7](RUNBOOK.md#7-baseline-chain-stopped-after-a-failed-step-postcheck)).
5. **Hand back.** Return the acceptance JSON
   (`python scripts/verify_fresh_baseline.py --require-cisa-ics --require-cve-source-facts --json > baseline_acceptance.json`,
   the flags of step 4, so the JSON applies the same gate),
   the two snapshot paths and the `edgeguard_baseline` DAG run id.
   `uses_malware_complete` / `uses_tool_complete` are mandatory as soon as a MITRE actor
   exists. What consumers query in the graph:
   - The relationship types `SUBTECHNIQUE_OF`, `USES_MALWARE` and `USES_TOOL` (definitions in
     [RESILMESH_INTEROPERABILITY.md § 3.2](RESILMESH_INTEROPERABILITY.md)), and `TARGETS`
     from actors and malware to sectors; the Cypher model's training set needs examples for
     them.
   - Campaign membership is `PART_OF_CAMPAIGN`; `PART_OF` is ResilMesh's asset hierarchy alone.
   - Every relationship built from the sources carries `sources[]`, `source_refs[]` and
     `misp_event_ids[]`; relationships carry no `source_id`, `source_ids` or `report_ids`.
   - `CVE.cvss_score` is null and `severity` is `UNKNOWN` for a CVE without any CVSS, with
     `cvss_version`, `status` and `known_ransomware_use` alongside, and `CVE.attack_vector` is
     NVD's word for the attack vector of the scoring CVSS (`NETWORK`, `ADJACENT_NETWORK`,
     `LOCAL`, `PHYSICAL`), null without CVSS.
   - `CVE` nodes carry FIRST EPSS (`epss_score`, `epss_percentile`, `epss_score_date`,
     `epss_model_version`) and CISA's SSVC decision points from NVD's record (`ssvc_exploitation`,
     `ssvc_automatable`, `ssvc_technical_impact`), also on the STIX `vulnerability`.
   - Descriptions: NVD's record sets a CVE's `description`, `published` and `last_modified`
     whenever NVD has a record of it, and any other record only fills them; MITRE's record
     sets a `Malware`, `ThreatActor` or `Tool` description, any other record only fills it,
     and the OTX collector gives malware families and adversaries no description. A
     description is the text of the highest-ranked source that gave one (NVD > CISA KEV >
     CISA ICS > any other source for a CVE, MITRE ATT&CK > a curated source > any other
     source for an entity) and names that source in `description_source`; a CVE without an
     NVD record shows the KEV's text over CISA ICS's, whatever the order of the events.
   - IPv6 indicators are `ipv6` and SSL Blacklist fingerprints `x509-fingerprint-sha1`.
   - The STIX bundles export every relationship with its provenance (extension definition
     1.8.0, with the explainability properties, the source of each description,
     `x_edgeguard_description_source`, the aging of each indicator, the node facts of the NVD,
     KEV and ATT&CK records, and the report records as STIX `report` objects whose
     `object_refs` name their links; `scripts/resilmesh_stix_smoke.sh` exports the newest
     linked report).
   - Every indicator ages by one rule from its latest report (the source's own date capped
     at the MISP time) and is retired after 730 days without one; the per-source measurement
     of [RUNBOOK.md](RUNBOOK.md#indicator-aging) follows the baseline.
   - A campaign rests on its actor's `ATTRIBUTED_TO` or `USES_MALWARE` links, so actors MITRE
     says use a malware have campaigns too (an indicator of a malware many actors share counts
     only through a link that a record reporting it cites); its links name the relationship types
     they rest on (`evidence_types`), and a campaign without evidence is deleted.
   - A curated package, once imported
     ([RUNBOOK § Importing a curated package](RUNBOOK.md#importing-a-curated-package)),
     adds `EXPLOITS` from actors and malware to CVEs and marks every link it touches with its
     TLP level.
6. **Enable the optional sources one at a time** (each followed by the acceptance script
   with `--require-cisa-ics` / `--require-ics` / `--require-malwarebazaar`):
   - CISA ICS, only on a graph built with `EDGEGUARD_ENABLE_CISA_ICS=false`: remove the
     setting (or set it to `true`), `docker compose up -d airflow`, then one **additive**
     `edgeguard baseline --days 730` (same DAG, no wipe). The daily task alone would load
     only the last `EDGEGUARD_CISA_ICS_INCREMENTAL_DAYS` (30) days of advisories.
   - `EDGEGUARD_ENABLE_MITRE_ICS=true`, `docker compose up -d airflow`, then either the same
     additive baseline or `MITRE_FORCE_REFETCH=true` for one daily run — the daily MITRE
     task skips both bundles while the Enterprise bundle's ETag is unchanged.
   - With `THREATFOX_API_KEY` set (the export URL carries the abuse.ch key; without it the
     task is skipped, `missing_abusech_key`, and `--require-malwarebazaar` fails),
     `EDGEGUARD_ENABLE_MALWAREBAZAAR=true`, `docker compose up -d airflow`, then one
     `edgeguard_daily` run (or the additive baseline — both load the same recent export: the
     last 48 hours, at most `EDGEGUARD_MALWAREBAZAAR_MAX_PER_RUN` = 500 samples, labelled
     first), followed by `edgeguard_neo4j_sync` and
     `python scripts/verify_fresh_baseline.py --require-malwarebazaar`. The history builds up
     over the daily runs; there is no bulk load.

---

## Launch decision

If the items above pass, the baseline is cleared to run `edgeguard_baseline`.
Every launch flow goes through the DAG, on every install — `edgeguard baseline` /
`edgeguard fresh-baseline` are wrappers that trigger it, **not** a mutex (the
DAG's baseline lock is). `edgeguard fresh-baseline` adds the blast-radius
counts, the backup gate and the typed confirmation; the additive
`edgeguard baseline` asks for no confirmation. Both refuse while the scheduler
or the metadata database is not healthy or an `edgeguard_baseline` run is
queued or running, and trigger through `docker compose exec` on the Compose
host or through the Airflow REST API without it (or trigger with
`airflow dags trigger edgeguard_baseline` in the Airflow environment).
See RUNBOOK § "Baseline launch path" for the full procedure:

1. Pause the 5 scheduled DAGs (`edgeguard_daily`, `edgeguard_medium_freq`,
   `edgeguard_pipeline`, `edgeguard_low_freq`, `edgeguard_neo4j_sync`)
   so that none of their tasks or retries starts during the baseline. Pausing does not stop a
   task that is already running, and a `run_neo4j_sync` attempt can last up to
   `EDGEGUARD_NEO4J_SYNC_TIMEOUT_HOURS`. A paused DAG's run also stays `running` while tasks of
   it are left, because the scheduler starts none of them. Run
   `docker compose exec -T airflow airflow dags list-runs <dag> --state running -o json` for each
   of the 5, mark each run it lists failed in the Airflow UI (`edgeguard dag kill --dag-id <dag>`
   does the same), wait until the task log shows that its task has stopped, and repeat until each
   prints `[]` (check `[5]` fails while one has a running run). `edgeguard_neo4j_sync` starts a run
   every day at 03:00 UTC: do not start a baseline before that run has ended.
2. `edgeguard fresh-baseline --days 730 --wipe-all` (destructive, see
   § [6] step 4) or `edgeguard baseline --days 730` (additive)
3. Watch `baseline_complete` and `baseline_release_lock`; unpause the 5
   scheduled DAGs after the lock is released, `edgeguard_neo4j_sync` last,
   after the checks on the baseline's graph (acceptance, benchmarks): it runs
   daily at 03:00 UTC, and its first run after the baseline comes at the next
   03:00 UTC, which can be minutes after the baseline ends. After a failed run the lock
   stays until the run is resumed and succeeds or 48 h have passed, and
   until then the scheduled DAGs skip. `baseline_postcheck`, before them,
   fails the run when the graph lacks the ATT&CK links of the claims on the
   nodes (on a run with `collection_limit` 0 also the claims) or the technique
   link of a pair an OTX report states through its report links, the CVE scores
   after an NVD delivery, or what a collector delivered in this run, or when a
   source named in `EDGEGUARD_BASELINE_REQUIRED_SOURCES` holds no data; its log
   lists the collectors that delivered nothing in this run (skipped, failed, not
   run or without a returned status)
   ([RUNBOOK § 7](RUNBOOK.md#7-baseline-chain-stopped-after-a-failed-step-postcheck), 7d).

**Baseline lock:** the `edgeguard_baseline`
DAG takes the lock itself. `baseline_acquire_lock` writes
`checkpoints/baseline_in_progress.lock` with the DAG run as holder before
`baseline_clean`, and `baseline_release_lock` removes it only after a
successful run. While it is held, the collectors of the scheduled DAGs
skip (`skip_reason_class=baseline_in_progress`), and `check_sync_needed`,
`run_neo4j_sync`, `build_relationships` and `run_enrichment_jobs` of
`edgeguard_neo4j_sync` skip when they start. A failed run keeps the lock
so that clearing the failed task resumes under the mutex; the liveness
check prunes it once the run state is success, or when it is older than
`EDGEGUARD_BASELINE_LOCK_MAX_AGE_SEC` (48 h). A refusal of
`baseline_clean` before the wipe (a typo'd `fresh_baseline`, an invalid
`wipe_scope`, the backup gate) releases the lock. The lock is read when a
task starts, so a task that is already running when the lock is taken keeps
running to its end; pausing the 5 scheduled DAGs stops new tasks and
retries, and step 1 marks the runs still listed as running failed.

---

## During the run

* Watch the `EdgeGuardMispFetchFallbackActive` (warning) and
  `EdgeGuardMispFetchFallbackHardError` (critical) alerts. Both stay
  silent for the entire run when everything is healthy.
* `EdgeGuardAirflowSchedulerDown` (critical) fires when the Airflow
  scheduler has stopped while the API server keeps answering: no new task
  starts and the run stays `running` without reaching its 32-hour
  `dagrun_timeout`. Do not pause or trigger the DAG. Restore the metadata
  database first when it is reported unhealthy; when a task of the run is
  still running and the time allows, let it end (a restart runs it again
  from its start); then restart Airflow (`docker compose restart airflow`).
  Finished tasks are not run again, and the stalled time counts against
  the timeout ([RUNBOOK.md](RUNBOOK.md), "Airflow scheduler or triggerer
  stopped"). `edgeguard dag status` reports the same and exits 1.
* Watch the three critical-chain tasks' durations (`full_neo4j_sync`,
  `build_relationships`, `run_enrichment_jobs`) in the Airflow UI (Gantt /
  task duration) against their limits (6 h by default / 5 h / 5 h; the first is
  `EDGEGUARD_BASELINE_SYNC_TIMEOUT_HOURS`, at most 12, set before the run).
  Prometheus records
  only the sync's duration (`edgeguard_neo4j_sync_duration_seconds`,
  `edgeguard_pipeline_duration_seconds{pipeline_type="misp_to_neo4j"}`,
  buckets up to 600 s), per-job enrichment durations
  (`edgeguard_enrichment_duration_seconds{enricher_type}`) and the last
  completion of build_relationships
  (`edgeguard_build_relationships_last_completion_timestamp`).
* The `EdgeGuardSyncCoverageGap` alert catches MISP events the sync
  neither processed nor counted as failed (`events_index_total` ≠
  `events_processed` + `events_failed`). It counts events, not
  attributes: an event fetched in pages that brings fewer attribute rows
  than the MISP index lists counts as processed and raises no coverage-gap
  alert; the warning `EdgeGuardSyncPagedFetchIncomplete`
  (`edgeguard_sync_events_paged_incomplete`) reports it; grep the
  `full_neo4j_sync` log for `[PAGED-FETCH-INCOMPLETE]`
  ([RUNBOOK.md](RUNBOOK.md)).

## After the run

Follow [`docs/RUNBOOK.md`](RUNBOOK.md) § "After the run" — postcheck
queries, sector-stats reconciliation, alert mute window cleanup.

### Fresh-baseline acceptance

After `build_relationships` and the enrichment jobs have run, execute the
read-only acceptance script against the new graph and keep its JSON with
the baseline record. It reads the Compose Neo4j at `http://127.0.0.1:7474`
with `NEO4J_USER` and `NEO4J_PASSWORD`; for another instance set
`NEO4J_HTTP_URL` (or `NEO4J_HTTP`) to its HTTP address. Give it the
deployment's `EDGEGUARD_CAMPAIGN_SHARED_MALWARE_ACTORS` too: on the Compose host
source `.env`, as below; for another instance set the variable to that
instance's value (the campaign checks judge a campaign without a recorded list
of shared malware with the list of this value):

```bash
set -a; . ./.env; set +a
python scripts/verify_fresh_baseline.py --require-cisa-ics --require-cve-source-facts --json > baseline_acceptance.json
```

After a fresh baseline, or a Neo4j rebuild from a MISP written with the CVE source facts, pass both flags as above, so
the JSON kept with the baseline record applies step 4's gate. Leave out `--require-cisa-ics` only when
`EDGEGUARD_ENABLE_CISA_ICS=false`.

After a baseline with OTX and CISA ICS (the default), also name both report sources and the collectors' record lists,
so the report checks also fail when no report node exists and leave out the records the collectors could not
write to MISP (`--sync-state` adds the time up to which the graph holds MISP's records to the inventory):

```bash
python scripts/verify_fresh_baseline.py --require-cisa-ics --require-cve-source-facts --require-otx-reports \
    --report-state checkpoints/baseline_checkpoint.json --sync-state state/edgeguard_last_neo4j_sync.json \
    --json > baseline_acceptance.json
```

A `--report-state` or `--sync-state` file that cannot be read stops the script with exit code 2 before any check.

With `--misp` the script also reads every report record MISP holds (read-only: `/users/view/me`, the paged
`/events/index`, then the named report index of each report event; `MISP_URL`, `MISP_API_KEY`, and
`MISP_HTTP_USER_AGENT` when a proxy refuses the default browser agent) and compares them with the report nodes (17o)
and a sample of the records with their links (17p). It judges only the records MISP holds up to the `--sync-state`
cutoff and lists the newer ones; without `--sync-state`, pause the scheduled DAGs first so that no record is written
after the last sync. Any MISP answer other than HTTP 200 with JSON stops the script with exit code 2. 17p also loads
the services' settings module for the OTX industry table, so `NEO4J_PASSWORD` and `MISP_API_KEY` must be set (they are
when `.env` is sourced):

```bash
python scripts/verify_fresh_baseline.py --require-cisa-ics --require-cve-source-facts --require-otx-reports \
    --report-state checkpoints/baseline_checkpoint.json --sync-state state/edgeguard_last_neo4j_sync.json \
    --misp --json > baseline_acceptance.json
```

To compare every report's links member by member with its record (missing, extra and unresolved members per link
type, counts only; exit code 1 when a report whose links are written differs, 2 when MISP or Neo4j cannot be read):

```bash
python scripts/verify_report_links.py --report-state checkpoints/baseline_checkpoint.json   # every record
python scripts/verify_report_links.py --sample 200 --json                                   # 200 of them
```

Both scripts wait 180 seconds for the answer of one Neo4j read, `links_match_their_records` 600 seconds. A read of every
link of a 730-day graph takes longer when Neo4j's page cache is much smaller than the store (on a disk with a cold cache,
or on a host below the memory profile above). The script then stops with exit code 2 and `no answer within 180 s`: that is
no result, not a failed check. Give it more time with `--query-timeout <seconds>`, for example 3600. Neo4j may go on with
the read of the stopped script; `SHOW TRANSACTIONS` lists it.

Run it when no sync, no `build_relationships` run and no enrichment run is in progress. A sync writes nodes and the
claims on them whose links the `build_relationships` run after it builds (in the baseline DAG and in
`edgeguard_neo4j_sync`), so between the two the checks of those links fail by design: `uses_technique_complete`,
`sector_links_complete`, `pulse_indicates_complete` and `family_indicates_complete` after new indicators or zones,
and `in_tactic_complete`, `subtechnique_of_complete`, `employs_technique_complete`, `implements_technique_complete`,
`uses_malware_complete` and `uses_tool_complete` after a sync that wrote ATT&CK records. The campaign checks
`campaign_malware_has_evidence`, `campaigns_have_evidence`, `campaign_indicators_have_evidence` and
`campaigns_state_what_they_rest_on` can fail by design until the enrichment run that follows: a campaign states the
names, tags and links its actor had at the last enrichment, the link compiler (the sync's settle, build step 2d)
removes same-pulse attributions a campaign rests on, and a sync or `build_relationships` can link an indicator member to a malware many actors share,
which it then counts for only through a record of the actor's link. A link that makes a malware shared does not
fail them: each campaign is judged with the list of shared malware its build recorded. On a graph built while every
link counted toward sharing (before 2026-11-28), they pass with the recorded list, and their detail names under
`shared_since_build.removed` a malware that only restricted claims made shared (and under `added` a spelling of a
shared family that no actor link reaches), until the next enrichment run rebuilds the campaigns
([RUNBOOK.md](RUNBOOK.md#post-run-summary-grep)).

It exits non-zero when a mandatory check of the table below fails. A warning (`[WARN]`; in the JSON `ok: false` with
`mandatory: false`) is reported and leaves the exit code unchanged.

A check that judges a set of edges or nodes reports the size of that set in its detail (`judged_edges` /
`judged_nodes`); `ownership_marker_on_nodes`, which scans every node and judges EdgeGuard's labels only,
reports the nodes it scanned (`examined_nodes`). A check that looks for defects in a set a correct graph may
leave empty (a short window, a source left out) is informational (`INFO`, `ok: null`) when the set is empty
and nothing is wrong, so a `PASS` always means something was judged; a defect fails whatever the size. A check
for something that must never exist (co-occurrence edges, a link to `global`) passes on an empty set. Whether
the links exist at all is judged by the completeness checks, which compare each family of links with the
claims stored on the nodes (`src/graph_shape_checks.py`): a technique a node claims that the graph does not
hold (a limited collection, an ATT&CK id the revoked-id map does not translate) is counted in `target_missing`
and never fails; the others (`claims_with_target`) are the claims judged.

| Check | Expected |
|---|---|
| Edges labelled `misp_cooccurrence` (in `match_type`, `source_id` or `source_ids`) (`no_cooccurrence_edges`) | 0 |
| `match_type = 'mitre_explicit'` edges whose source node has no MITRE source (`mitre_explicit_only_from_mitre_nodes`) | 0. Informational without a `mitre_explicit` link |
| `ATTRIBUTED_TO` edges without a `match_type` (`attributed_to_has_match_type`; median actors per malware `attributed_to_fanout_plausible`) | 0; median actors per malware ≤ 10. Informational without an `ATTRIBUTED_TO` link / an attributed malware |
| NVD-sourced `CVE` nodes carrying `cwe` / `ref_tags` / `cpe_type` / `result_impacts` (`cve_resilmesh_properties_present`) | judged only on CVEs with an open NVD record published > 45 days ago (NVD assigns reference tags and CPE configurations during analysis, weeks after publication — day-old CVEs have neither); thresholds 50 / 20 / 20 / 50 %. Informational when fewer than 100 analysed CVEs are present (short smoke baselines) |
| ATT&CK entries named "Windows …" (`mangled_attack_entries_present`): `T1059.003`, `T1047`, `T1021.006`, `T1543.003`, `T1222.001`, `T1546.003`, `T1555.004`, `T1686.003`, Tool `S0005` | present. A missing entry points to a value MISP stored rewritten: grep the sync log for `[ATTACK-VALUE]` and see § [6], step 1 |
| `ThreatActor` names that are a list of names (`no_composite_actor_names`) | 0. Judged by the rule the sync names actors with (`actor_name_hygiene.split_composite_actor_name`): a company name with its legal form (`Integrity Technology Group, Inc.`) or one name with ` and ` in it is one actor and is counted in `one_name_with_a_separator` |
| `tlp` property (`tlp_on_every_node`) | on every EdgeGuard node parsed from a MISP attribute. The sync gives an attribute without a `tlp:` tag the level `EDGEGUARD_DEFAULT_TLP` and logs `[TLP] MISP attribute <uuid> has no tlp: tag`, so lost tags show in the sync log, not in this check |
| `edgeguard_managed` (`ownership_marker_on_nodes`, `ownership_marker_on_edges`) | on every node EdgeGuard created and every EdgeGuard edge; a node a partner created first that EdgeGuard wrote to carries `edgeguard_enriched` instead (`true` or `false`); a link of an EdgeGuard type with neither the marker nor the uuids or `source_refs` EdgeGuard writes is a partner's: listed in `partner_edges`, not judged; so is a `Campaign` without either marker and without the `malware_count` the builder writes (`partner_campaigns`) |
| `uuid` (`node_uuids_are_unique`) | 8c: every node EdgeGuard created has a `uuid`, and no two nodes of a label share one, since STIX ids and consumers name a node by it. Informational without a node |
| `Vulnerability` label (`vulnerability_schema`, always judged) | the label is ResilMesh's scanner finding, of which several share one `cve_id`, and checks 7 and 8 do not judge it. EdgeGuard's old key `vulnerability_key` (UNIQUE on `cve_id`, or on `(cve_id, tag)`) is gone; an ONLINE RANGE index on `Vulnerability(cve_id)` alone exists, under any name (`vulnerability_cve`, or ResilMesh's own index or constraint on `cve_id`; a composite one that starts with `cve_id` does not count, since Neo4j plans a lookup by `cve_id` alone on it as a label scan); no `Vulnerability` node carries `edgeguard_managed = true` (a build of 2026-03-28 to 2026-04-01 wrote CVEs under the label: `scripts/clear_neo4j.py --label Vulnerability` deletes only those, or run a fresh baseline). The detail lists the other constraints on the label and the nodes judged. After a deploy, run it after the first sync of the new build: that sync's schema setup drops the old key and creates the index |
| ATT&CK domains (`in_tactic_same_domain`, always) | no `IN_TACTIC` between a technique and a tactic of different `attack_domain`; informational without an `IN_TACTIC` link. With `--require-ics` (`ics_techniques_present`), at least one `attack_domain = 'ics'` technique. A closed one shows no domain, so a graph without the domain passes when techniques `T08xx` are closed (`closed`) and none is open (`open_without_domain`) |
| Technique → tactic (`in_tactic_complete`) | every kill-chain phase of a `Technique` (`tactic_phases`) whose `Tactic` exists in the technique's ATT&CK domain (by `shortname`) has its `IN_TACTIC` (the link compiler, step 2d), and a technique with phases reaches a tactic. A closed tactic shows no `shortname`, so the phase of its name in its domain (`missing_phases` against `closed_tactics`) reaches none and is no defect; every other phase without a tactic is a lost one. Fails when the techniques carry no phases at all. Informational without a `Technique`, and when every technique ATT&CK delivered, or every tactic they name, is closed. |
| ATT&CK links of groups, software and indicators (`employs_technique_complete`, `implements_technique_complete`, `uses_technique_complete`) | every technique a node claims, translated through the revoked-id map as the writer translates it, has its link once the `Technique` exists: `EMPLOYS_TECHNIQUE` from a `ThreatActor` and `IMPLEMENTS_TECHNIQUE` from a `Malware` or `Tool` labelled `mitre_explicit` (`uses_techniques`; the link compiler, step 2d; a partner's link on the pair counts as linked and is counted in `with_partner_link`), `USES_TECHNIQUE` from an `Indicator` (`attack_ids`; the link compiler builds these links from the OTX reports, so a claim without a link is a defect only when a report the indicator's own OTX record cites links the technique, and is counted in `not_stated_by_a_report` otherwise). Indicator claims of which no report states one fail (the reports lost their links to the techniques). Open MITRE actors, malware or tools without a single claim fail (the claims were lost on the way to the node). Informational without MITRE nodes and claims of the label, `uses_technique_complete` without an indicator claim, and when no claim reaches an existing `Technique` (`claims_with_target` 0; a graph without any `Technique` fails `mangled_attack_entries_present`). Malware and Tool are read by two statements. Claims that name a technique the graph does not hold are reported, not judged (`target_missing`) |
| CISA ICS (`cisa_ics_source_present`, with `--require-cisa-ics`) | `Source {source_id: 'cisa_ics'}` present with `SOURCED_FROM` edges of its `CVE` / `Vulnerability` items (the advisory nodes' own edges do not count), and the sectors its advisories state linked as `advisory_sector` once its records carry their zones (`cisa_stated_sectors_linked_as_advisory_sector`, see "Sector evidence" below). Pass the flag after every baseline that ran with CISA ICS on (the default; `EDGEGUARD_ENABLE_CISA_ICS=false` turns it off); without it the check is informational and a missing source is the warning of `default_sources_delivered` |
| MalwareBazaar (`malwarebazaar_source_present`, with `--require-malwarebazaar`) | `Source {source_id: 'malwarebazaar'}` present with at least one sha256 hash indicator sourced from it. Pass the flag after a baseline with `EDGEGUARD_ENABLE_MALWAREBAZAAR=true`; without it the check is informational |
| Revoked ATT&CK objects (`no_revoked_attack_techniques`, `no_revoked_attack_groups`, `no_revoked_attack_software`; `revoked_group_names_folded` is a **warning**) | no `Technique` carries an id `src/reference/attack_revoked_ids.json` lists, no `ThreatActor` from MITRE is a revoked group and no `Malware` / `Tool` from MITRE is revoked software (by name); a warning when an actor from another source bears a revoked group's name (the alias merge folds it into the successor). Informational without Technique nodes / MITRE actors / MITRE software; all three fail when the map cannot be read |
| Explainability (`translated_links_record_cited_ids`; `actor_merges_recorded` is informational) | every `USES_TECHNIQUE` link from an indicator that cites an open OTX report which named the technique by a revoked id (`cited_ids` of its `REPORTS_TECHNIQUE`) names that id in `r.cited_ids`; the count of actors with `merged_from` and of the names folded into them. Informational without such links |
| Sub-technique hierarchy (`subtechnique_of_complete`) | every dotted-id `Technique` that ATT&CK delivered (a `mitre_attck` item edge) and whose parent exists has a `SUBTECHNIQUE_OF` edge to it; `without_attack_record` counts the others, and at least one must be judged. An ICS pair with one closed end has no link by rule, as a closed technique shows no domain: `closed_end` counts them. Every other pair with a closed end keeps its link |
| Group → software (`uses_malware_complete`, `uses_tool_complete`) | every MITRE `uses_malware` / `uses_tools` claim whose target node exists has its edge. Informational only while the graph has no open MITRE actor; once one exists, zero claims fails the check (the `m` / `s` lists were lost in transit) |
| Pulse-scoped INDICATES (`pulse_indicates_complete`) | every family an indicator's OTX pulse named (`pulse_malware_families`) whose Malware node exists (by name, without the ATT&CK id suffix, through folded names) has its `INDICATES` edge. A family without one is a defect (`edge_missing`) when a report the indicator's OTX records cite links the malware, or when a record that lists the family cites no report or one without a report node; any other is counted in `not_stated_by_a_report` (the family of an older record, or a malware that came after the report and waits for the report's next relink). Fails when none is linked (the reports lost their links to the malware); informational while no indicator carries a pulse family that has a node |
| Feed-family INDICATES (`family_indicates_complete`) | every indicator whose family label (`malware_family`: ThreatFox, MalwareBazaar, Feodo Tracker) names `Malware` nodes has its `INDICATES` labelled `malware_family` to each of them (`build_relationships` step 9). The labels are resolved as step 9 resolves them, by the same function (`src/family_resolution.py`: the name or an alias, stripped and case-insensitive; only when none matches, the one node whose name is the label without whitespace, hyphens, underscores and dots, or of several such nodes the one ATT&CK node when every other is OTX-only). The detail reports what is not judged: the labels that name no node with their indicators (`unresolved`, `target_missing`), the labels several nodes carry without separators and no ATT&CK node decides (`ambiguous`) and the placeholder labels (`placeholder_indicators`); `separator_free_matches` lists the labels found without separators, and `attack_preferred` those of them linked to the ATT&CK node, with the OTX-only nodes passed over (`RedLineStealer` → `redline stealer`, not `red line stealer`). Informational while no label names a node |
| Malware named after an ATT&CK tool (`attack_tool_named_malware`, informational) | the `Malware` nodes from another source than MITRE whose name without separators is the name of an ATT&CK `Tool` (`asyncrat`, `quasar rat`), with the indicators that `INDICATES` each (`indicates`; `exact_name_nodes` / `exact_name_indicates` for the names equal but for case). OTX pulses name tools as malware families; those indicators reach the `Malware` node only, as no writer links an indicator to a `Tool` |
| Same-report Indicator → CVE links (`indicator_cve_links_are_same_report`; `indicator_cve_report_links` is informational) | every `(Indicator)-[:INDICATES]->(CVE)` has `match_type = 'otx_pulse'` and at least one `alienvault_otx:<pulse id>` it cites, in `r.source_refs` or, for a report that is not open, as the key of a `r.restricted_refs` entry (the link says "named in the same OTX report", nothing else). The informational check reports the counts of links, CVEs and indicators, and of `INDICATES` links from an indicator to anything other than a `Malware` or a `CVE`. Not judged while there is no such link |
| Malware twins (`malware_attack_twins_folded`) | no `Malware` node from another source is named after an ATT&CK software id (`cobalt strike - s0154`, the MISP galaxy naming OTX uses), or carries such an alias of its own name, while the enrichment job `merge_malware_attack_twins` would fold it: into the MITRE `Malware` node of that id (its `mitre_id`, else the `mitre_id` of the record MITRE delivered, else the link an older record's description opens with) or of that base name, or, for software without one, into the `Malware` node of its base name (`mimikatz - s0002` into `mimikatz`). A twin with neither (an ATT&CK tool no pulse has yet named by its base name) is reported, not failed. One whose id and base name lead to more than one MITRE node fails; the job skips it on every run, so it needs a decision by hand. Informational when no node is named with an id. After one run of the enrichment jobs without failed batches (`errors=0` on the job's `complete` line), only the ambiguous twins and the twins without a target remain, so the check passes when no ambiguous twin remains. |
| Sector links complete (`sector_links_complete`) | every sector of a node's `zone` that one of its feeds gave (the writers' rule; `node_sectors_without_a_feed` lists the others) has its link to the `Sector`: `TARGETS` from an `Indicator`, `ThreatActor` or `Malware`, `AFFECTS` from a `CVE` or `Vulnerability` (the link compiler). Informational without such a node sector. |
| Sector labels (`sector_labels_follow_zones`) | every EdgeGuard node of the kinds the sync labels carries the label of each sector in its `zone` (`:Finance` for `finance`) and no sector label its zones do not give; campaigns are labelled by `build_campaign_nodes` (`src/sector_labels.py`). Informational without a zoned or sector-labelled EdgeGuard node |
| `no_global_sector_edges` | no `TARGETS` / `AFFECTS` edge ends at `Sector {name: 'global'}` (`global` is the no-sector marker), and no report link stating a sector (`STATES_TARGETED_SECTOR`, `STATES_DEPLOYMENT_SECTOR`, counted apart: `stated_links_to_global`) |
| Sector coverage (`sector_coverage`, informational) | `ThreatActor` / `Malware` → `Sector` `TARGETS` present for finance, energy, healthcare; energy CVEs well above 234, the count a keyword-only vocabulary yields |
| ResilMesh conformance (`relationship_types`, informational; `cvss_bidirectional`) | relationship types not written by EdgeGuard, and the EdgeGuard types the graph does not hold (`edgeguard_types_absent`), are listed (informational); every CVSSv2 / CVSSv30 / CVSSv31 / CVSSv40 node has one edge from and one edge to a CVE (`cvss_bidirectional`; informational while the graph holds no CVSS sub-node) |
| Relationship sources (`relationships_name_their_source`, `provenance_lists_are_lists`) | every EdgeGuard relationship built from the sources has a non-empty `r.sources` or, when only restricted records assert it, `r.restricted_refs`; `sources`, `source_refs`, `misp_event_ids`, `restricted_refs`, `restricted_event_ids`, `claim_tlps` (and node `zone`, `source`, and the `SOURCED_FROM` lists `zones`, `stated_zones`, `stated_refs`) are lists, never strings |
| Provenance per relationship type (`relationship_provenance_complete`) | every EdgeGuard edge carries what its writers guarantee: `sources`, `source_refs`, `misp_event_ids` and `match_type` on the links built by `build_relationships` and the sync; the three lists, `match_type` (`campaign_grouping`) and `evidence_types` on `RUNS` and `PART_OF_CAMPAIGN`; the three lists on `REFERS_TO` (the link compiler, no evidence label, `sources = ["edgeguard"]`); `sources` and `misp_event_ids` on `HAS_CVSS_*`; `source` (a string), `source_refs` and `misp_event_ids` on `SOURCED_FROM`; the three lists, `match_type`, `confidence_score`, `tlp` and `link_version` on a report's links (`REPORTS_INDICATOR`, `REPORTS_MALWARE`, `REPORTS_ACTOR`, `REPORTS_CVE`, `REPORTS_TECHNIQUE`, `STATES_TARGETED_SECTOR`; an advisory's `ADVISES_ON_CVE` and `STATES_DEPLOYMENT_SECTOR`). Presence is judged: an empty `misp_event_ids` list is legitimate (a link whose records name no MISP event) and only counted per type |
| Dropped relationship keys (`no_legacy_relationship_properties`) | no relationship of an EdgeGuard type carries `source_id`, `source_ids` or `report_ids` (other types are listed, never failed on); every `Source` node keeps `source_id`, its key |
| One `Source` node per source (`source_nodes_canonical`) | no `Source` node is keyed by a variant (alias) of a registered source (`otx`, `cisa`, `vt`, …): the graph has one per canonical id. The canonical ids and variants are read from `src/source_registry.py` when the check runs and listed in its report (`variants`), so a newly registered source needs no change to the check. A `Source` node whose id the registry does not know is listed, never failed on |
| Campaign membership (`campaign_membership_is_part_of_campaign`) | of the links EdgeGuard wrote, no `PART_OF` ends at a `Campaign` and every `PART_OF_CAMPAIGN` runs from a `Malware` or `Indicator` to a `Campaign`; another system's are not judged. `PART_OF` stays ResilMesh's (IP → Subnet, the OrganizationUnit hierarchy) |
| Attribution from a source report (`attribution_from_single_actor_reports`) | no EdgeGuard `ATTRIBUTED_TO` (whatever its `match_type`) rests only on OTX pulses whose actors are several actors (the aliases of one actor count as one, canonical reference), unless another feed asserts it, and none names such a pulse in its provenance, in `r.source_refs` or `r.restricted_refs`; a count the query does not return fails the check. The pulses are step 2d's (`REPORT_ACTORS_QUERY`): those whose OTX report links two or more actor nodes that are several actors (EdgeGuard `REPORTS_ACTOR`, at any level), those on the OTX `SOURCED_FROM` edges of two or more such actors (the pulses MISP stored them from, which still count when the report layer does not link the actor; an actor node whose last record MISP no longer holds counts only as the other actors its names in the report lead to), and those the OTX collector marked in the indicators' OTX records (the `sa` entries of `SOURCED_FROM.record_tlps`, as the link compiler reads them; judged with the canonical reference, from the IOCs the collector pushed; the MISP writer marks no stored copy; a mark a later record withdraws no longer counts; the detail counts them as `pulses_marked_on_indicators`). A pulse that only a corrupt entry puts in doubt is none of them: the compiler keeps its ref, red, on an attribution another pulse states. Informational without the reference. Informational too when the graph holds no same-pulse attribution, and when no actor records a pulse and no indicator a mark (`pulses_recorded_on_actors` counts the pulses of both sets). On the iMac graph of 2026-11-29 the report links give the same 36 pulses naming several actors as the actors' lists |
| Campaign malware membership (`campaign_malware_has_evidence`) | every `Malware -[:PART_OF_CAMPAIGN]-> Campaign` that EdgeGuard wrote has the malware attributed to the campaign's actor (`ATTRIBUTED_TO`) or used by it (`USES_MALWARE`) by a link the campaign rests on (the least restricted ones), a shared malware only while a record one of those links cites reported one of its indicators (`build_campaign_nodes` step 0c prunes the rest; the definition is `src/campaign_evidence.py`, which the builder reads too). The shared malware are those the campaign's build recorded on it (`shared_malware`); a campaign without one (built before the rule) is judged with those at least `EDGEGUARD_CAMPAIGN_SHARED_MALWARE_ACTORS` (default 7; 0 = off) actors are linked to now by an open link (no `tlp`, white, clear or green) between open nodes (every spelling of a shared name), the value read from the script's environment. This check, `campaigns_have_evidence` and `campaign_indicators_have_evidence` report that value and the number of names shared now (`shared_malware_actors`, `shared_malware`), the recorded lists with their campaigns (`recorded`), the campaigns without one (`campaigns_without_recorded_list`) and, when the graph now shares other names than the main recorded list at its value, the difference (`shared_since_build`, reported, not judged). Informational without malware members |
| No campaign without evidence (`campaigns_have_evidence`) | every `Campaign` EdgeGuard built has an actor of its `actor_name` with an `ATTRIBUTED_TO` or `USES_MALWARE` link to a malware that is campaign evidence (to a shared malware only with an indicator of the link's own records) (`build_campaign_nodes` step 0 deletes the others with their links) and that actor's `RUNS`; no `RUNS` comes from an actor that is not the campaign's or has no campaign evidence (step 0b removes it). The detail counts `without_evidence`, `without_runs` and `runs_without_evidence`. A campaign with evidence whose indicators all expired is legitimate (`active = false`). Informational while there is no campaign EdgeGuard built and no `RUNS` without evidence; a `RUNS` without evidence into any campaign, a partner's included, fails |
| Campaign indicator membership (`campaign_indicators_have_evidence`) | every `Indicator -[:PART_OF_CAMPAIGN]-> Campaign` that EdgeGuard wrote has a path to the campaign's actor through a malware it `INDICATES` and one of the links the campaign rests on (the least restricted ones): any of them when the indicator `INDICATES` no shared malware, else only one that cites, within the campaign's level, a record on one of the indicator's `SOURCED_FROM` edges (`build_campaign_nodes` step 3a links only such indicators and step 0c removes the rest). No member is above the campaign's level, by its own `tlp` or for want of an `INDICATES` link within the level. The detail counts `indicator_links`, `without_evidence` and `above_level`. Informational without indicator members |
| Campaign aggregates (`campaigns_state_what_they_rest_on`) | 18d recomputes each `Campaign` EdgeGuard built from its actor's evidence, with the shared malware its build recorded: `tlp` is the level of the least restricted evidence links (a link is as restricted as the strictest of itself and its two nodes), `indicator_count` and `zone` those of the active indicators that count, `active` true while there is one, `malware_count` that of the malware, `tags` and `aliases` the actor's (none of an actor with `edgeguard_enriched = false`), and `first_seen` / `last_seen` dates that one of its indicators gives, active or expired since the campaign was built, from records within its level, and not narrower than those of the active ones. Every malware that is evidence is linked, and at least one indicator when one counts; the `RUNS` and malware links have the `tlp` of the links they rest on and name no `sources`, `source_refs` or `misp_event_ids` that those do not (`links`). The detail counts `campaigns`, `differing` with up to five examples (the properties that differ) and `changed_since`, the campaigns with an indicator written after the build, which are not judged. Run it after the enrichment: a link, a name or tag of the actor, or an indicator that a later sync changed or removed reads as a difference until the next enrichment. Informational while none is judged |
| Campaign seen dates (`campaign_seen_dates_cover_members`) | no `Campaign` EdgeGuard built is first seen later than one of the indicator members EdgeGuard linked (`PART_OF_CAMPAIGN`) or last seen earlier than one. A member's first date is, per `SOURCED_FROM` edge, the source's first-seen claim, else its latest report (`r.last_reported_at`), and never later than the member's `first_imported_at`; its last date, per edge, the source's own date first: the last-seen claim, else the latest report when it is earlier than the edge's MISP record time (`r.last_recorded_at`), else the first-seen claim, else the latest report ([TIMESTAMPS.md](TIMESTAMPS.md#seen-dates-of-an-indicator-campaigns-alert-enrichment)). Only the edges no write touched since the build that linked the member count, so a sync after the build cannot make the check fail (an edge it writes is left out), and only the edges whose records are all within the campaign's level (`edges_above_level` counts the others; 18d judges their dates record by record). The detail counts `first_seen_after_members` and `last_seen_before_members`, with up to five examples; `edge_dated_members`, the members dated by an edge; and `campaigns_without_edge_dated_member`, with up to five names: the campaigns none of whose members an edge dates, which the comparison with the import time does not reach. A build that dates an indicator without a first-seen claim (every OTX indicator) by EdgeGuard's import time fails here, and so does a campaign with members and no comparable stored `first_seen` (a missing date, or a String, which compares with a date as null), or no comparable stored `last_seen` while an edge gives one of its members a last date. A `last_seen` later than its members is not judged: the members are a sample of up to 100 of the campaign's indicators, and the stored value keeps the dates of indicators that expired. Informational without a defect while no member is dated by an edge (a member then dates only by its first import, which a build that stored the import time also covers): no campaign has an indicator member, every member edge was written after the build, or no member edge carries a report date and an update time, which after a baseline points to a writer defect |
| CVE scores (`cve_score_from_cvss`) | an EdgeGuard `CVE` with a CVSS sub-node whose `base_score` is in [0, 10] has the `cvss_score` / `cvss_version` of the sub-node selected in the order 3.1, 3.0, 2.0, 4.0 and a CVSS rating as `severity`; a `CVE` without one has a null score and version and `severity = 'UNKNOWN'`. Informational while there is no CVE |
| CVE score coverage (`cve_cvss_coverage`) | at least half of the EdgeGuard `CVE` nodes with an open NVD record that are not REJECTED (`status`) have a CVSS sub-node (`HAS_CVSS_*`); `cve_score_from_cvss` alone passes a graph where no CVE has one. Informational under 100 such CVEs. |
| FIRST EPSS and CISA's SSVC (`cve_epss_and_ssvc`, **warning**) | warns when `CVE` nodes exist and none carries `epss_score`: EPSS is off (`EDGEGUARD_ENABLE_EPSS=false`) or the feed was unavailable (the enrichment task log has an `[EPSS]` line). Reports the CVEs with EPSS, the number of EPSS score dates (one expected; more mean a run stopped before clearing, or matched too few nodes to clear) and the latest, and the CVEs with CISA's SSVC decision points and with `ssvc_exploitation = 'active'`. Informational while there is no CVE |
| Sector evidence (`sector_links_name_only_feeds_that_gave_the_sector`, `advisory_sector_only_where_cisa_stated`, `cisa_stated_sectors_linked_as_advisory_sector`, `sector_links_cite_only_records_that_gave_the_sector`, `otx_industries_only_where_otx_stated`, `otx_stated_sectors_linked_as_otx_industries`, `sector_confidence_follows_label`) | every link to a `Sector` names only the feeds whose `SOURCED_FROM.zones` hold that sector (not judged when no edge has `zones` or no EdgeGuard link reaches a `Sector`); `advisory_sector` only on `AFFECTS` from a CVE to a sector the `cisa_ics` edge lists in `stated_zones`, and every such stated sector linked with it (with `--require-cisa-ics`, at least one once the `cisa_ics` edges carry `zones`); a sector link cites, of the CISA ICS advisories, only those whose sector note names its sector (the edge's `stated_refs`; not judged when no `cisa_ics` edge has them or no EdgeGuard link reaches a `Sector`); `otx_industries` only on `TARGETS` from an Indicator, ThreatActor or Malware to a sector the `alienvault_otx` edge lists in `stated_zones`, citing one of the pulses its `stated_refs` record for that sector, and every such stated sector linked with it (`otx_industries_only_where_otx_stated` informational while no link carries the label, `otx_stated_sectors_linked_as_otx_industries` while no OTX record states a sector; with `--require-otx-industries`, at least one stated sector once the `alienvault_otx` edges give a sector); the confidence of a sector link is its label's value in `src/sector_evidence.py` (`zone_classification` 0.5, `otx_industries` 0.6, `advisory_sector` 0.9). Reported: `sector_links_by_evidence_label`, `sector_evidence_breakdown`, `cisa_ics_contribution` (per sector: stated, by CISA alone, also inferred; CISA records with no tracked sector) and `node_sectors_without_a_feed` (and nodes with `global` next to a sector) |
| Ranked descriptions and indicator aging (`descriptions_name_their_source`, `indicators_have_aging_basis`) | every EdgeGuard node with a ranked description (the labels EdgeGuard writes that `src/description_ranking.py` ranks: CVE, Malware, ThreatActor, Technique, Tactic, Tool) names its source in `description_source`; every EdgeGuard `Indicator` has `aging_basis` and `source_confidence`. Informational while the graph holds no such node |
| Description flags (`description_flags_consistent`) | every EdgeGuard node with a ranked description carries `description_truncated` and `description_length`, and they agree with the text: a cut text is shorter than `description_length`, an uncut one exactly that long (Neo4j's `size` counts what Python's `len` counts); fails too when 100 or more CVEs hold NVD's text, or 100 or more nodes ATT&CK's, and none of them is cut (the flags never written); informational without a ranked description |
| CWE names (`cve_cwe_names_follow_cwe`) | every `CVE`'s `cwe_names` are the names of its `cwe` ids by the pinned MITRE CWE list, recomputed by the script (a `cwe` of ids without a name, `NVD-CWE-noinfo`, has none); judged over the distinct (`cwe`, `cwe_names`) pairs; informational when no CVE has a named id; fails when the pinned list cannot be read |
| NVD source facts (`cve_nvd_source_facts`, **warning**) | among the CVEs with an open NVD record published more than 45 days ago: the shares with `nvd_vuln_status` (at least 0.95), with `cna_vendors` or `cna_products` (0.8) and with `exploit_urls` (0.05); the test MISP of 2026-11-28 gave 100 %, 91 % and 13 %; informational below 100 such CVEs |
| KEV source facts (`cve_kev_source_facts`, **warning**, a failure with `--require-cve-source-facts`; `cve_kev_source_facts_only_on_kev`) | every CVE with an open KEV record has `cisa_forensic_triage` and `cisa_vendor_project` (a kept MISP may hold KEV copies from before the source facts, edited within the per-run cap); no CVE without a KEV record (open or closed) carries a KEV-only property (mandatory: the CISA ICS gate); each clause informational without a CVE of its set |
| CVSS scorer (`cvss_scorer_attribution`, **warning**, a failure with `--require-cve-source-facts`; `cvss_scorer_coverage`, **warning**) | no CVSS sub-node whose `HAS_CVSS_*` edge from the CVE lacks `nvd` in `sources` carries `scored_by` (a kept graph holds NVD's scorer on a sub-node NVD left until CISA ICS's next record); at least 0.95 of the sub-nodes NVD asserts carry `scored_by`; the first clause informational when NVD asserts every sub-node |
| ATT&CK node properties (`attack_node_properties`, `attack_url_on_mitre_nodes`; `attack_platforms_and_domains_present` and `attack_tool_aliases_present`, **warnings**) | no node without an ATT&CK record (open or closed) carries `platforms`, `attack_domains` or `attack_url` (judged over every node of the graph: informational on an empty graph); every `Technique`, `Tactic`, `ThreatActor`, `Malware` or `Tool` with a `mitre_id` and an open ATT&CK record has an `attack_url` of ATT&CK's form (`https://attack.mitre.org/<path>/<id>`, a sub-technique's dot as a slash, no trailing slash); at least 0.95 of the techniques with an open ATT&CK record have `platforms`, and of such groups and software `attack_domains`; at least one such Tool has `aliases` (informational without one) |
| Revoked ids (`attack_revoked_ids_match_map`) | the `revoked_ids` of every MITRE node EdgeGuard manages equal the pinned map's predecessors of its id, both ways, and no other node carries `revoked_ids`; fails when the map cannot be read |
| Source fact bounds (`cve_attack_values_within_caps`) | every lifted value within its bound: `cisa_short_description` 500, `cisa_notes` 1,200, every URL 500, the tagged lists 5, `reference_urls` 10, `cna_*` 20 × 256, `cwe_names` 50 × 300, `cisa_cwes` 50 × 16, `platforms` 32 × 64, `attack_domains` 3, `attack_url` 120, `revoked_ids` 16 × 16, Tool `aliases` 50 × 200 (`merge_tool`'s bound per write; an actor's or a malware's alias list is not bounded here), `scored_by` 128, `score_type` 32; a true `<list>_truncated` with its list at the cap; a count the answer lacks fails; informational without a `CVE`, ATT&CK or CVSS node. On graphs built before the source facts (no rebuild yet), each statement of the group took at most 17 s on the 730-day test graph and 6 s on the hosted one |
| Report nodes (`report_schema_present`, `report_nodes_complete`, `report_uuids_follow_record_ref`, `report_text_within_cap`, `restricted_reports_carry_no_text`, `restricted_pulse_copies_withheld`, `report_refs_resolve`, `report_closed_schema`; `report_nodes_inventory` is informational) | the constraints `threatreport_key` / `vulnerabilityadvisory_key`, the indexes `*_uuid`, `*_published`, `report_text` and `entity_text` exist and are ONLINE; every `ThreatReport` (OTX pulse) and `VulnerabilityAdvisory` (CISA ICS advisory) holds what its writer always sets (fewer keys when amber or red), its dates as DATE_TIME, `record_ref` = `<source>:<record_id>`, the label of its source and one `SOURCED_FROM` to it with `source_refs = [record_ref]` and no `raw_data`, and no aging property; a source whose items are in the graph without one report node fails (with `--require-otx-reports` / `--require-cisa-ics` also a graph without them); each uuid is the one its `record_ref` gives; no string on a report node or an edge incident to one over 600 characters, no list item over 500 (product names 300), no raw text; a restricted report (amber, red, a missing or unknown `tlp`) holds only ids, dates, counts and link state (no stated name list), no sector label and no edge with stated text; an OTX indicator's `SOURCED_FROM` copy of a pulse that is not public carries none of the pulse's text, and an OTX CVE's copy whose TLP is not public no description; every `alienvault_otx:` / `cisa_ics:` record an item's `SOURCED_FROM` cites has its report node (with `--report-state` the records on `report_pending` and `report_not_in_misp` are excluded and listed); an EdgeGuard report node holds no key outside its label's schema. Informational where the set is empty: no restricted report and no copy of a pulse that is not public on live data ("not exercised"), no description cut at 500 characters |
| Report links (`report_links_follow_counters`, `report_links_state_their_evidence`, `report_stated_sectors_follow_zones`; `report_stated_sectors_of_revised_reports` is a **warning**) | 17i: no EdgeGuard report node's links are pending, every `ThreatReport` counter is a whole number, its `source_report` `REPORTS_INDICATOR`, `REPORTS_CVE`, `REPORTS_TECHNIQUE` and `STATES_TARGETED_SECTOR` links are as many as `indicators_linked`, `cves_linked`, `techniques_linked`, `sectors_linked`, its `otx_pulse_attribute` links as `indicators_beyond_list`, its `REPORTS_MALWARE` / `REPORTS_ACTOR` links from 1 up to `malware_linked` / `actors_linked` (the enrichment merges may collapse two into one; none for a counter of 0), the cited ids that name another technique than their link's as many as `revoked_ids_translated`, and `indicator_keys` / `unresolved_total` add up. 17j: every EdgeGuard report link joins its report label to its target label, has `source_refs = [record_ref]`, the report's `tlp`, a `link_version`, `match_type` and `confidence_score` of its type (`source_report` 1.0; `otx_pulse_attribute` 0.9 only on `REPORTS_INDICATOR` from a capped report), no `source_id` / `source_ids` / `report_ids`; a partner's edge is counted, not judged. Every `VulnerabilityAdvisory` counter is a whole number, its `ADVISES_ON_CVE` and `STATES_DEPLOYMENT_SECTOR` links are as many as `cves_linked` and `sectors_linked`, `cves_linked + unresolved_cves` is its `cve_count` and `unresolved_total` adds up. 17k: a public report's `zone` (without `global`) and its `STATES_TARGETED_SECTOR` links match both ways (a zone whose `Sector` node does not exist is counted, not judged), and every sector an OTX item's `SOURCED_FROM` records a pulse as stating (`stated_refs`) is in the report's `stated_zones`; a public advisory's `deployment_zones` (never `global`) and its `STATES_DEPLOYMENT_SECTOR` links match both ways, and the zones its CVE items' `cisa_ics` `SOURCED_FROM` record it as stating (`stated_refs`) are its `deployment_zones` (judged for an advisory with CVEs that an item cites; one no item cites is counted, the CVE-side lag); a revised report or advisory (`revision` above 1) that disagrees is the warning. Informational without a report or link. A pending report points to the sync log (`grep -F '[REPORT-LINK'`) |
| Advisories (`advisories_carry_no_sector_label`, `advisory_cve_links_complete`, `cve_side_advisory_refs_linked`, `ics_deployment_sectors_canonical`, `cve_affected_products_are_cpe`; `advisory_cves_resolved`, `cve_side_advisory_refs_of_revised_advisories` and `ics_deployment_sectors_other_values` are **warnings**) | 17l: no EdgeGuard `VulnerabilityAdvisory` has `zone` or a sector label (a partner's is counted). 17q: every advisory whose links are written links or counts unresolved each CVE of its record (`cves_linked + unresolved_cves = cve_count`; an advisory whose links are pending is listed, and fails 17i); an unresolved CVE fails with `--require-cisa-ics` (none expected: 0 on the iMac's records of 2026-11-27) and is the warning without it. 17r: every advisory a CVE's `cisa_ics` `SOURCED_FROM` cites (`source_refs`) has its node (with `--report-state` the advisories on `report_pending` and `report_not_in_misp` are excluded and listed) and links that CVE; the link missing on a revised advisory is the warning, read as a CVE the revised record no longer lists: the graph cannot tell that from a missing link of a CVE the record still lists (`revision` is CSAF's own count, above 1 on 458 of the 1,030 records of 2026-11-27), so follow it up with 17p (`--misp`) or `scripts/verify_report_links.py --record <ref>`, which compare the advisory's links with its record. One direction only: the `ADVISES_ON_CVE` links no CVE item cites are the CVE-side lag, counted (13 on those records). 17s: the deployment sectors are CISA's 16 names or `Multiple`; a value outside them that holds `energy`, `health` or `financ` fails, another is the warning, values are never shown. 17t: no `CVE` EdgeGuard created or enriched (`edgeguard_managed`, `edgeguard_enriched`) holds an `affected_products` entry without the `cpe:` prefix (a CVE EdgeGuard never wrote is counted, `untouched_cves`); a graph kept from an earlier release is not supported: wipe Neo4j and run a fresh baseline (step 0). Informational where the set is empty |
| Report members (`report_members_resolve`; `report_indicator_members_resolve` and `report_names_unresolved` are **warnings**) | 17m: at least 90% of the reports' CVE members resolve to a `CVE` node (mandatory) and of their indicator members to an `Indicator` (warning; with `--report-state` the pulses on the OTX item retry list `otx_retry_pulses` are left out). 17n: the malware, actors and techniques the reports name that no node stands for, per source with up to 10 record refs each (warning; an ATT&CK Mobile id stays unresolved by design). Informational without such a member |
| Report records in MISP (`report_records_match_misp`, `report_links_match_misp_sample`; with `--misp`, else informational "not run") | 17o: every record MISP holds and the sync would accept (bound as the sync binds it), up to the `--sync-state` cutoff, has its node with the same `record_digest` and `misp_report_timestamp`; no EdgeGuard node's record is missing from MISP or held by a row that does not bind (soft-deleted, rejected); no node's `tlp` is looser than its record's level and its event's `tlp:` tags. No Event Report of an EdgeGuard report event is newer than the event's own index timestamp (`report_event_timestamps`: an incremental sync lists the events changed since its last run and would miss such an edit; rows of an event without a timestamp are counted, not judged; a row newer than the first listing is judged against a second listing read after the rows, since a collector that writes a report during the read moves its event too, so the check may run while the DAGs run). Newer records are listed (`newer_than_cutoff`); an item of MISP's report answers that is no report row is no row, listed apart per source (`items_unreadable`, the sync's `[REPORT-SYNC-ITEM]`), and a node whose record one hides counts as `extra`. 17p: per report label (`ThreatReport`, `VulnerabilityAdvisory`), every capped, every restricted and up to 50 other records (the first by the sha256 of their ref) planned again by the sync's rules have no missing or extra `source_report` link per type and no `REPORTS_ACTOR` / `REPORTS_MALWARE` link citing other names than the plan (`cited_names`, the list exactly; counted per type, never a name; `cited_names_compared`, at the start of the detail and per type in `by_type`, counts the links whose names were compared, the plan or the link citing a name, so 0 shows that no name was compared; not judged) (unresolved members and stale link versions are counted, not judged; unresolved members are counted per stated member, as the sync counts the node's `unresolved_<kind>`: a family named with its ATT&CK software id is resolved when its base name is linked, a placeholder family is unresolved, and on links as the last sync wrote them the count equals the nodes' counters; a planned target a partner's edge of the type joins to the report, an edge without `edgeguard_managed` that the link writer leaves to the partner, is counted as `partner_edge`, not as missing); and, the oracle, every uncapped report's `REPORTS_INDICATOR` / `REPORTS_CVE` links match the Indicator and CVE nodes whose `alienvault_otx` `SOURCED_FROM` cites it, each difference explained (`cross_event_dedup`, `beyond_cap`, `url_fold`, `revision`, `partner_edge`) or counted as a defect (`linked_not_listed`, `listed_not_linked`, `cited_not_listed`). Expected on the iMac's records of 2026-11-27: 2,957 of the 2,958 unedited baseline records match exactly (`records_matching_exactly`). Run it after a DAG run's enrichment task: an actor or family name whose node a source re-created resolves to that node in the plan, while its link points at the node the alias or twin merge folded it into, until the merge folds it again. A `cited_names` difference is a link a merge moved without its names (a graph merged before the merges set them). An advisory's difference has none of these causes, since no merge folds a CVE or Sector node: a CVE or sector node that appeared after the advisory's last link write (linked at the next retry of its unresolved members or a full sync), a rule change its next rebuild applies (`stale_versions`), a record MISP changed after the last sync, or a defect of the link write; the check's hint names the causes of the labels whose links differ |
| Per-source presence (`default_sources_delivered`, **warning**) | the `SOURCED_FROM` count of every `Source` node is listed, the edges of its items apart from those of its report nodes; a source collected by default (`cisa_kev`, `cisa_ics`, `mitre_attck`, `nvd`, `feodo_tracker`, `ssl_blacklist`) with none is a warning — look at that collector's task in the baseline run (an upstream outage skips it without failing the run). Keyed sources without data (`alienvault_otx`, `virustotal`, `threatfox`, `urlhaus`, `abuseipdb`: skipped by design without a key; URLhaus uses `THREATFOX_API_KEY`) and the flag-guarded one (`malwarebazaar`) are only listed |
| List-source facts (`list_source_edge_facts`) | for each list source with Indicator `SOURCED_FROM` edges, at least 99% of them carry each fact every item of the source gives (`src/feed_facts.py`): ThreatFox `threat_type`; SSL Blacklist `listing_reason` and `reference`; Feodo Tracker `ports` and `values_as_of`; URLhaus `url_status` and `values_as_of`; AbuseIPDB `abuse_confidence_score` and `values_as_of`; MalwareBazaar `reference` and the node's `file_sha1`; VirusTotal `values_as_of` and the node's `file_sha1`. A closed record gives its node no value, so a node's fact is asked of the other edges only (`closed_edges`). Reports every fact's count, the largest list, the `values_as_of` range and the ThreatFox edges citing several records. A graph synced from MISP attributes written before 2026-11-07 fails by design (MISP never re-comments a stored attribute); informational without list-source edges. One statement per source |
| List-source fact shapes (`feed_fact_shapes`) | no registry property holds `[]` or `''`; each has its declared Cypher type (`valueType`: lists of `STRING` / of `INTEGER`, `values_as_of` a `ZONED DATETIME`, the scores and counts `INTEGER`), range (ports 1-65535, `confidence_level` and `abuse_confidence_score` 0-100, sizes and counts ≥ 0), length cap and pattern (`ip_country_code` two upper-case letters, `file_md5` / `file_sha1` lower-case hex of 32 / 40); `detection_malicious ≤ detection_total` |
| List-source fact places (`feed_fact_precision`) | no registry edge property on a `SOURCED_FROM` edge of a source outside the property's sources, nor on one whose start node is not an Indicator; no node property `ip_country_code`, and no AbuseIPDB-only Indicator with `targeted_countries`; `file_md5`, `file_sha1`, `file_size` only on Indicators of `indicator_type = 'hash'`; on URLhaus Indicators `n.url_status` equals the edge's (a null on one side counts); no Indicator with `yara_rules`, `sigma_rules` or `abuse_categories` equal to `[]`. A full sync removes no stored `[]`; a graph kept from an earlier release is not supported: wipe Neo4j and run a fresh baseline (step 0). The edge statement runs per source |
| Link levels (`feed_links_rest_on_an_open_record`, `source_refs_name_open_records_only`, `restricted_lists_well_formed`, `curated_claim_levels`) | A record is open when its report node's `tlp` is white, clear or green; a ref on the items' `SOURCED_FROM` edges without a report node counts as amber for a feed that has report nodes, and, on such a feed, every ref of an edge holding a record or fact entry not of the entry form (`link_records.has_entry_form`, whether or not it parses) counts as red (a report feed without report nodes forces none); a curated claim is at its `claim_tlps` level. 17z1: no open feed or campaign link (`tlp` null, white, clear or green) that carries `restricted_refs` or cites a record that is not open is left without an open assertion (no `sources`, or, on a feed link, every cited record not open while it has no `attribute_tlp` and no open claim; a campaign link carries neither, so its `sources`, those of the open evidence it rests on, decide). 17z2: no `source_refs` entry of any EdgeGuard link names a record or claim that is not open, or a key that is also in `restricted_refs`. 18a: every `restricted_refs` entry parses as `level\|key` at amber, amber+strict or red, a report record's entry is not more open than its node's level (an equal or stricter entry passes: the link compiler raises a report join to the level of the record that carries it; 18e judges the compiled kinds' exact levels), one entry per key, no empty list is stored, `restricted_event_ids` only with `restricted_refs` and at most 200, `claim_tlps` entries parse at a known level, one per claim. 18b: every curated claim has its `claim_tlps` entry, an open claim is in `source_refs` (one without a ref: its source in `sources`), a restricted one in `restricted_refs`, and a curated source is in `sources` exactly when it has an open claim. A node's `SOURCED_FROM` and a report's own links are not judged. Informational ("not exercised") when nothing of the kind exists. Examples are link ids (`src_uuid -> trg_uuid`), at most 5. 18b judges feed links only: a campaign link carries its evidence's curated sources, not claims of its own. Expected on a fresh 730-day baseline: 17z1 judges the curated links an open and a restricted claim both assert, 17z2 the curated links with a restricted claim, 18a and 18b every curated link (they all carry `claim_tlps`); all pass |
| OTX technique links (`otx_technique_links_complete`, `otx_technique_links_supported`, `feed_link_levels_follow_records`) | The `EMPLOYS_TECHNIQUE` links from a ThreatActor and the `IMPLEMENTS_TECHNIQUE` links from a Malware against the report links, beside 18e. 19a: every pair (node, technique) an OTX report states through its EdgeGuard report links has its link, and the link names each stating record, an open one in `source_refs`, a restricted one as `level\|ref` in `restricted_refs` at its level or a stricter one (a record of the node or the technique may carry the ref above its report); an open report whose ref such a record restricts is accepted there too (`pairs_without_link`, `links_missing_a_stating_record`); a pair a partner's link of the kind joins (no `edgeguard_managed`) is left to the partner and shown as `pairs_with_partner_link`, no defect. 19b: every link with an OTX part or the `otx_pulse` label has a stating OTX report or a fact of the node that states it (`unsupported`), cites no OTX record that does not state it or is not open, and no restricted entry of a record that does not state it or at a level more open than the record's (`cites_a_non_stating_record`), and names `alienvault_otx` in `sources` exactly when it cites an open OTX record (`sources_disagree`; not judged when a tag of an OTX attribute without a pulse id states the pair). 18c for these two kinds: a link that cites a report record above white, or carries `restricted_refs`, `claim_tlps` or an `attribute_tlp` above white, carries the `tlp` its lists give; when a cited report level is above white (an open ref at its level in the levels map, a restricted one at its entry's level: the condition of the link derive), the report part is the stating reports' least level (a restricted one at its entry's level when that is stricter: a record stricter than the report it cites raises it), and with no stating report among its cited refs the most restrictive cited level, counted as `unjoined`; any other link carries no `tlp` (`tlp_without_cause`). A link at green whose open reports are white is shown (`raised_to_green`), no defect here: a green record that cites the report raises it, and 18e compares the link with the records. Examples are `node uuid -> technique id`, at most 5. Informational ("not exercised") when nothing of the kind exists. Expected on a fresh 730-day baseline: all pass |
| OTX node lists (`otx_node_report_lists`; `otx_node_lists_kept` is **informational**) | A `Malware`'s or `ThreatActor`'s `pulse_ids` and `reported_techniques` are build step 1c's recompute from the report links. 19c judges every node step 1c judges and writes (EdgeGuard's or enriched nodes with an OTX `SOURCED_FROM` edge, an EdgeGuard `REPORTS_MALWARE` / `REPORTS_ACTOR` from an OTX report, or a stored list): each one's `pulse_ids` name exactly the ids of the open OTX reports (white, clear or green by the levels map) with an EdgeGuard `REPORTS_MALWARE` or `REPORTS_ACTOR` to the node, and its `reported_techniques` exactly the technique ids those reports state (per `REPORTS_TECHNIQUE` its `cited_ids`, else the technique's id; plus the report's `technique_ids` no technique node stands for), no tactic or invalid id (`pulse_ids_differ`, `reported_techniques_differ`; at most 512 each). It reads the statement step 1c counts with, so the check and the writer judge the same lists. The ids count, not their order: a list with the same ids in another order or with repeats (the actor alias merge's union, until the next build sorts it) is shown as `order_only`, no defect. While the OTX feed has no report node, step 1c keeps every node's lists (a missing report node then means no deleted record); 19c judges none of them, and `otx_node_lists_kept` warns with their count (`lists_kept`) and up to 5 uuids. It also warns when a count is missing. Examples are node uuids, at most 5. Informational ("not exercised") when no node is judged. Expected on a fresh 730-day baseline: passes, no list kept. |
| Links match their records (`links_match_their_records`) | 18e compares, read only, the links of the compiled kinds (`ATTRIBUTED_TO` Malware → ThreatActor, `INDICATES` Indicator → Malware, `INDICATES` Indicator → CVE, `IN_TACTIC`, `SUBTECHNIQUE_OF`, `IMPLEMENTS_TECHNIQUE` Tool → Technique and Malware → Technique, `EMPLOYS_TECHNIQUE` ThreatActor → Technique, `USES_TECHNIQUE` Indicator → Technique, `USES_MALWARE`, `USES_TOOL`, `EXPLOITS` ThreatActor → CVE, Malware → CVE, Indicator → Vulnerability and Indicator → CVE, `TARGETS` Indicator, ThreatActor and Malware → Sector, `AFFECTS` CVE and Vulnerability → Sector, `REFERS_TO` Vulnerability → CVE and CVE → Vulnerability) with what the link compiler derives from their records (`link_compiler.check_kind`, the compiler's debug entry: the same generators, per-run reads and derive). Per kind it counts four defect classes, each a failure: `differs` (an own link whose derived fields are not the derive, in value or value type: `1` where the derive gives `1.0`, a list stored as a string; `differs_fields` counts the fields), `missing` (a stated pair with neither an own nor a partner's link), `stale` (an own link no record states, a closed one included) and `beside_partner` (an own link on a pair a partner's link joins). Examples are `src_uuid -> trg_uuid`, at most 5 per class; no value, name or entry text is printed. It fails closed on a missing count, a failed read (named by its error type: one statement running past 600 s, a canonical threat-actor reference that cannot be read, which `ATTRIBUTED_TO` needs, or a revoked-id map that cannot be read, which `IMPLEMENTS_TECHNIQUE` and `EMPLOYS_TECHNIQUE` need), batches that saw another number of own links than counted, and a compiler that cannot be loaded. It reads no setting of the services: the base run needs no `MISP_API_KEY`. Informational ("not exercised") for a kind with no input and no own link, and overall when no kind has one. The compiler is these kinds' only writer (the sync's settle and build step 2d), so after a fresh baseline 18e reports 0 defects for each kind; a defect means a link the compiler did not write as its records state (a failed or refused pass leaves its links in the closed form, `stale` or `differs` until the next pass; a finding the scanner wrote or changed after the last build waits for the next one, and the row's `note` says so: run `build_relationships`, then check again, [RUNBOOK.md § Link compiler](RUNBOOK.md#link-compiler-link-compile)). Runtime: one read per batch of start nodes (500 per batch; each statement may take up to 600 s); the detail gives the seconds per kind and a `runtime_note` above 600 s in all |
| Record inputs (`link_inputs_well_formed`) | 18f judges the record inputs of the links on every `SOURCED_FROM` edge that carries them: `record_tlps` (one entry per MISP attribute the feed gave the node) and `link_facts` (one entry per tag fact or curated claim). Every entry is one JSON object (no `NaN` or `Infinity`) of the entry form the link compiler reads (`not_entry_form`: the keys and value types of its list's format, below, the required keys present and none repeated, each text (a value or a list item) at most 10,000,000 characters or escapes, numbers of at most 18 integer digits, 32 fraction digits and an exponent of at most 290; the compiler skips any other entry as corrupt) in the one encoding (sorted keys, compact, ASCII only: it re-encodes to the same text), its first key is the record key `a` (a canonical lower-case uuid, or `<event id>/<attribute id>` for an attribute without one; the whole text, no trailing newline), and it holds the required keys (`a`, `e`, `l`, `r` for a record; `a`, `t`, `to`, `k`, `q`, `f`, `r`, `l`, `e` for a fact); `x`, when present, is `true`. It holds no key its format does not name, and each value has its key's type (text, a number for a fact's confidence `c`, or a list of strings; `wrong_type`, and `bad_record_key` for an `a` that is not a record key); every list value inside an entry is sorted and without repeats, and an optional one (`z`, `sz`, `sr`, `pf`, `pp`, `sa` of a record; `ci` of a fact) is left out rather than stored as `[]`. Each list is a list of strings, sorted, without repeats, never stored as `[]`, at most 4,096 entries and 1 MiB of text, each entry at most 16 KiB (`oversized`: a longer entry stays of the entry form, so its length alone is never `not_entry_form`). One edge holds one entry per record and one entry per fact; one record sits on one item edge of its node (an entry left on another feed's edge after a `source:` tag edit is a defect); a report node's edge carries no entry, and a curated claim edge carries facts only. Counted, not defects: an unknown level (case and a `tlp:` prefix ignored, as the link derive reads a level; an unknown one reads as amber), a closed entry (an `x` present and not `false`, which the compiler reads as closed), a list above 512 entries (`link_inputs_large`). It reads the edges a page of nodes at a time and fails when the pages do not hold the counted edges, or a count is missing. Examples are node uuids, at most 5; no entry text is printed. Informational ("not exercised") when no edge carries either list |
| Events of the record inputs (`link_input_events_in_misp`), a warning | 18f, with `--misp`: every event a `record_tlps` or `link_facts` entry names is in MISP's event listing. A hit counts the entries of deleted events; they stay until a full sync removes them ([RUNBOOK.md](RUNBOOK.md), "What MISP no longer holds") |
| Node fields (`nodes_show_open_records_only`) | 18g compares, per node label, the public fields of every node that has records with those its open records give (`source`, `tags`, `tag`, `misp_event_ids`, `misp_attribute_ids`, `zone`, `tlp`; on an Indicator the pulse lists and `attack_ids`). It fails on any difference, on an open node that names a feed or a record none of its open records is (`last_reported_source`, `last_reported_ref`, `last_imported_from`, `description_source`, a partner's `resilmesh` text aside), on a name in both `merged_from` and `merged_from_restricted`, on an open node whose values are not those of its open records by its list of the records left out (`values_left_out`), on a node whose values the sync has still to rebuild (`values_stale`), on a restricted-only node whose `tlp` is open, on a node of another system whose `edgeguard_enriched` does not say whether one of its records is open and on a read that fails. It also reports how many nodes are restricted-only and how many open links end at one (no reader serves those) |
| Complete reads (`sync_read_events_completely`), a warning | 20, with `--sync-state`: at most 1% of the events of the last sync brought fewer attributes than the MISP index counts. What such an event no longer lists is restricted, not removed |

Reported only, never judged: `inventory` (node and relationship counts), `evidence_labels_breakdown`
(`match_type` per relationship type) and `relationship_sources_breakdown` (`r.sources` per relationship type, and the `restricted_refs` entries per relationship type, feed and level).

### GraphRAG readiness verification

Several analyst-facing query shapes depend on properties the sync writes
(aliases, KEV markers) and on `build_relationships.py` having run after the
sync. Verify in this order (all read-only; Neo4j Browser or the HTTP runner):

1. **Aliases populated** — alias-based attribution and lookups
   ("Cozy Bear" → APT29) depend on them:
   ```cypher
   MATCH (a:ThreatActor) WHERE size(coalesce(a.aliases, [])) > 0
   RETURN count(a)  // expect hundreds, not 0
   ```
2. **KEV markers populated** — CVEs that only CISA reports carry the
   `cisa_exploit_add` property too:
   ```cypher
   MATCH (c:CVE) WHERE c.cisa_exploit_add IS NOT NULL RETURN count(c)
   ```
3. **`build_relationships.py` ran** — the ids ATT&CK revoked, on the node
   that replaces them, come ONLY from this job (the links it writes are also
   written at the end of the sync, so they do not tell):
   ```cypher
   MATCH (n) WHERE n.revoked_ids IS NOT NULL
   RETURN labels(n) AS node, count(n)  // must not be empty
   ```
4. **Expected-empty is not a bug** — `Campaign` nodes are materialized
   by `enrichment_jobs.py`, not the sync; campaign queries return 0 rows
   until that job runs.

The full analyst-question catalog (19 test-pinned shapes) lives in
`tests/test_cypher_query_catalog.py::_TI_GRAPHRAG`, runnable against the
live graph via [`scripts/run_cypher_catalog_http.py`](../scripts/run_cypher_catalog_http.py).

---

## Cross-references

* [`docs/RUNBOOK.md`](RUNBOOK.md) — comprehensive operator reference
* [`docs/BACKUP.md`](BACKUP.md) — backup + restore procedure
* [`docs/BASELINE_SMOKE_TEST.md`](BASELINE_SMOKE_TEST.md) — 7-day smoke
* [`scripts/preflight_baseline.sh`](../scripts/preflight_baseline.sh) — automated readiness check
* [`prometheus/alerts.yml`](../prometheus/alerts.yml) — alert rule definitions

---

_Last updated: 2026-12-29_

## History

- 2026-12-29 — Item [6] points to UPDATE_WITH_FRESH_BASELINE.md for an installation that is already running, and says that the snapshot comes before the pull.
- 2026-12-29 — `feed_fact_shapes` reads the types with Cypher's `valueType`; with `apoc.meta.cypher.type` a query running beside the check could make it report correct lists as defects.
- 2026-12-27 — 18g also fails on a node of another system whose `edgeguard_enriched` does not say whether one of its records is open, and 18d on a campaign that names what such a node without one holds.
- 2026-12-27 — The two acceptance scripts take `--query-timeout` for a graph whose reads take longer than 180 seconds.
- 2026-12-26 — New check 8c `node_uuids_are_unique`: every node EdgeGuard created has a `uuid` of its own.
- 2026-12-26 — A closed record is no defect: the checks that expect a source's values or claims on a node judge the nodes with an open record of that source, `in_tactic_complete` tells a closed tactic from a lost one, and 18c takes the level of a record stricter than its report.
- 2026-12-26 — 18g `nodes_show_open_records_only` also fails on an open node that names a feed or a record none of its open records is, or whose `values_left_out` does not match its records.
- 2026-12-25 — Preflight `[7b]` fails only where Alertmanager runs; elsewhere it warns.
- 2026-12-25 — `no_composite_actor_names` judges by the rule the sync names actors with, so a company name with its legal form no longer fails.
- 2026-12-25 — `attribution_from_single_actor_reports` does not count an actor left without a source among the actors a pulse names, unless one of its names leads to another actor of the graph.
- 2026-12-24 — Item [6]: Airflow 3.4.1.
- 2026-12-24 — Campaigns: a campaign with an open link is open and built from its open links only. Check 18d also judges `active`, `malware_count`, `tags`, `aliases` and what the campaign's `RUNS` and malware links name, `campaign_malware_has_evidence` and `campaign_indicators_have_evidence` fail on a link EdgeGuard wrote to another system's campaign, and no check judges a campaign or campaign link another system created.
- 2026-12-24 — `ownership_marker_on_edges` lists a partner's links apart and does not fail on them.
- 2026-12-24 — `campaign_seen_dates_cover_members` takes a value of another system that is no date with a time zone as no date, as the build does.
- 2026-12-24 — New check 18d `campaigns_state_what_they_rest_on`; `campaign_indicators_have_evidence` also counts members above the campaign's level (`above_level`), and `campaign_seen_dates_cover_members` leaves out edges that hold a record above it.
- 2026-12-24 — New check 18g `nodes_show_open_records_only`: a node's public fields equal what its open records give.
- 2026-12-24 — 18e names both `REFERS_TO` kinds, and says when a finding waits for the next build.
- 2026-12-24 — Two new warnings: 18f's `link_input_events_in_misp` (entries of events MISP no longer lists; needs `--misp`) and 20 `sync_read_events_completely` (events the last sync read incompletely; needs `--sync-state`).
- 2026-12-23 — `REFERS_TO` names `edgeguard` as its source, written by the link compiler.
- 2026-12-23 — 18e covers the links to the sectors; the sign that `build_relationships.py` ran is `revoked_ids`, which only it writes.
- 2026-12-23 — 18e covers `EXPLOITS` from an Indicator.
- 2026-12-23 — 18e covers `USES_MALWARE`, `USES_TOOL` and `EXPLOITS` from an actor or a malware; the sign that the relationship build ran is the sector links of actors and malware (the sync writes the software links too).
- 2026-12-23 — `pulse_indicates_complete` judges a pulse family by the OTX reports the indicator's record cites.
- 2026-12-23 — `uses_technique_complete` judges an indicator's claim by the OTX reports its record cites, and fails when no report states any claim; `translated_links_record_cited_ids` reads the replaced ids from the reports (no map); 18e covers `USES_TECHNIQUE` from an Indicator.
- 2026-12-23 — OTX technique links: 19b judges every link with an OTX part (`otx_technique_links_on_held_nodes` is gone), against the reports and the node's facts; 19a and 19b accept a restricted entry stricter than its report. OTX node lists: the warning is `otx_node_lists_kept` (was `otx_node_lists_on_held_nodes`) and counts the kept lists only. 18e covers the technique links of actors and malware.
- 2026-12-23 — Links match their records (18e) judges `IN_TACTIC`, `SUBTECHNIQUE_OF` and `IMPLEMENTS_TECHNIQUE` from a Tool too; `subtechnique_of_complete` judges the sub-techniques ATT&CK delivered, and a partner's link on a Tool's pair counts as linked.
- 2026-12-21 — The limit of `full_neo4j_sync` is `EDGEGUARD_BASELINE_SYNC_TIMEOUT_HOURS` (6 h by default, at most 12), set before the run.
- 2026-12-21 — Record inputs (18f): an entry with a value of another type than its key's, a key its format does not name or a required key absent is `not_entry_form` too, since the compiler skips it (it read such an entry). Attribution from a source report (13b): the pulses of an indicator's OTX edge that holds a corrupt entry no longer count as naming several actors, since the compiler keeps their refs, red, on an attribution another pulse states.
- 2026-12-20 — Link compiler (S2c follow-up): the kept-graph clean-ups of 17t and 17y(f) are gone and point at the wipe and fresh baseline, and so is the kept-graph exception of `--require-cve-source-facts` (a kept graph is not supported); 18f flags an entry not of the entry form the compiler reads (`not_entry_form`, a repeated key and a number past the form's bounds included), and 13b reads the several-actor marks over that form only. An entry with a key of more than 25,000 characters or escapes, or a text of more than 10,000,000, is not of the entry form either (APOC's parser counts the UTF-16 units of a key and of a text, so a key of 25,001 emoji failed every read that met it; it is accepted that an ASCII text of more than 10 million and at most 20 million characters makes its entry corrupt (red) although the parser reads it, as the key bound does for an ASCII key above 25,000 characters that the parser still reads); an entry's length alone is never `not_entry_form` (above 16 KiB it is `oversized` only). 18f counts an entry as closed when its `x` is present and not `false`, as the compiler reads it (only `true` counted; an `x` that is not `true` is still `bad_x`). The link-level row says that a corrupt entry reads its edge's refs red only on a report feed that has report nodes. The 18f row says that a value of another type than its key's (`wrong_type`, `bad_record_key`) does not take an entry out of the entry form, so the compiler reads it and a sync write or compiler read that meets it can fail (it said an entry above 16 KiB reads at its record's level).
- 2026-12-19 — Link compiler (S2c): this release needs a wipe and a fresh baseline (step 0: a kept graph is not supported; the kept-graph full-sync note is gone; step 0's deploy checks come before steps 1–5); 18a fails an R entry only when it is more open than its report's level (an equal or stricter one passes). 13b reads the several-actor marks from the indicators' OTX records, as the compiler does (it read the node list, which only grows). 18e expects 0 defects for `ATTRIBUTED_TO` Malware → ThreatActor and both `INDICATES` kinds after a fresh baseline (the compiler is their only writer). 13b judges every EdgeGuard `ATTRIBUTED_TO` link, reads both ref lists and fails on a missing count; 10a6 reads the report a link cites from both lists.
- 2026-12-19 — Record inputs (18f): the sync now writes `record_tlps` and `link_facts`, so the check is exercised; it also flags an unknown key, a value of the wrong type, an inner list not sorted or with a repeat, and an optional list stored as `[]`.
- 2026-12-19 — Links match their records (S2b): new row for 18e `links_match_their_records` (the links of the three compiled kinds against the compiler's derive, read only; defects until the compiler writes these kinds).
- 2026-12-11 — Record inputs: new row for 18f `link_inputs_well_formed` (the entries of `SOURCED_FROM.record_tlps` and `SOURCED_FROM.link_facts`; not exercised until the sync writes them); 18c reads the stating reports when a cited report level is above white (it read them only for a link citing a ref of the levels map).
- 2026-12-03 — Launch step 3: under `--wipe-all` the backup gate skips only on a completely empty Neo4j database; partner nodes alone no longer count as a clean install.
- 2026-12-03 — Edgeguard-only sequence: each step must exit 0; `clear misp` fails while EdgeGuard events are left (it stopped after 10,000 and reported success), `checkpoint clear --include-incremental` clears entries holding only incremental state (it cleared nothing), and `clear neo4j` removes the sync state file.
- 2026-11-30 — OTX node lists: new row for 19c `otx_node_report_lists` (every node's `pulse_ids` and `reported_techniques`, held nodes included, name the ids of build step 1c's recompute from the open OTX reports, no tactic id; another order only is shown apart) and its count of held nodes `otx_node_lists_on_held_nodes` (informational; a warning while the OTX feed has no report node and step 1c keeps every list); 13b reads the pulses naming several actors from the report links at any level and from the actors' OTX `SOURCED_FROM` edges.
- 2026-11-30 — OTX technique links: new row for 19a `otx_technique_links_complete` (a partner's link on a stated pair shown apart), 19b `otx_technique_links_supported` with its warning `otx_technique_links_on_held_nodes`, and 18c `feed_link_levels_follow_records` for the two technique kinds; 17o also fails on an Event Report newer than its event in a second listing (`report_event_timestamps`); launch step 3: the postcheck also fails on a technique pair an OTX report states without its link (INV-4).
- 2026-11-29 — Link levels: one row replaces "Records a link cites" (17z1 `feed_links_rest_on_an_open_record` and 17z2 `source_refs_name_open_records_only` judge the open and restricted lists, 18a `restricted_lists_well_formed`, 18b `curated_claim_levels`). 17z1 judges the feed and campaign link types, curated links included (it judged every type but left curated links out); on a feed link the other open assertion is `attribute_tlp` or an open claim (it was any source that is neither curated nor a report feed, ATT&CK among them). A ref without a report node is restricted (amber) only when it is on an item's `SOURCED_FROM` edge and its feed has report nodes (any ref without a node was not open). 17z2 also counts a claim that is not open and a missing ref; when restricted records exist but no link carries one or a restricted claim, it is informational (it passed). "Relationship sources" accepts a link whose only assertions are restricted and judges the new lists as lists; the sources breakdown adds the restricted entries.
- 2026-11-29 — New row for 17z1 and 17z2 (`feed_links_rest_on_an_open_record`, `source_refs_name_open_records_only`): a feed link that only restricted records assert must not stay open, and no `source_refs` entry may name a restricted record.
- 2026-11-29 — 17p: its detail counts per type the `REPORTS_ACTOR` / `REPORTS_MALWARE` links whose names were compared (`cited_names_compared`; the detail showed only the differences, so a sample that compared no name looked the same as one that compared many).
- 2026-11-28 — Acceptance: `vulnerability_schema` counts only an index on `Vulnerability(cve_id)` alone; the description check names the labels it judges.
- 2026-11-28 — Acceptance: `vulnerability_schema` (check 8b) judges the `Vulnerability` label, ResilMesh's finding; `tlp_on_every_node` and `ownership_marker_on_nodes` no longer judge it.
- 2026-11-28 — Launch steps: the daily sync runs at 03:00 UTC; no baseline before that day's run has ended, and `edgeguard_neo4j_sync` is unpaused after the checks on the baseline's graph.
- 2026-11-28 — 17p, partner's edges: a planned target a partner's edge joins to the report is counted as `partner_edge`, not as missing (the plan half failed on it, the citation half explained it).
- 2026-11-28 — 17p, unresolved: counted per stated member, as the sync counts the node's `unresolved_<kind>` (it counted the planned names without a node).
- 2026-11-28 — Campaign evidence checks: the shared malware computed now count the actors over open links only (no `tlp`, white, clear, green, or asserted by ATT&CK or a feed beside a curated claim), with every spelling of a shared name; what the checks report on a graph built while every link counted.
- 2026-11-28 — STIX: extension definition 1.8.0 and the report records as STIX `report` objects in the hand-back list.
- 2026-11-28 — 17p causes: a `cited_names` difference can be a partner's link the merge collapsed with EdgeGuard's.
- 2026-11-28 — Report link checks, merges: 17p also fails on a `REPORTS_ACTOR` / `REPORTS_MALWARE` link whose `cited_names` differ from the plan.
- 2026-11-28 — Acceptance: the CVE and ATT&CK source-fact rows (description flags, CWE names, NVD and KEV facts, CVSS scorer, ATT&CK properties, revoked ids, bounds) and `--require-cve-source-facts` after a fresh baseline or a Neo4j rebuild, also in the JSON handed back and kept with the baseline record; wording: CISA's SSVC decision points.
- 2026-11-28 — Fresh-baseline acceptance: the mandatory list-source fact checks `list_source_edge_facts`, `feed_fact_shapes` and `feed_fact_precision`. On the test instance's graph of 2026-11-26 (765,594 nodes, before the facts existed) each of their statements took at most 9 s. On a graph kept across this release, (f) of `feed_fact_precision` clears only on a rebuild or the one-off cleanup, not on a full sync.
- 2026-11-28 — Report nodes on a kept graph: the first sync after the update runs in full by itself (the sync state file's `report_nodes` marker), with the acceptance check to run after it; the report checks also judge the stated name lists of restricted reports and the description on an OTX CVE's copy.
- 2026-11-28 — Report records in the graph: the acceptance script judges the report nodes (`ThreatReport`, `VulnerabilityAdvisory`; the "Report nodes" row) and takes `--require-otx-reports`, `--report-state` and `--sync-state`; `cisa_ics_source_present` and `default_sources_delivered` count the edges of the items, never the report nodes' own edges.
- 2026-11-28 — Report records in MISP (17o): the items of MISP's report answers that are no report rows are listed apart (`items_unreadable`), never as rows, as the sync counts them.
- 2026-11-28 — Report link checks, review: 17p runs after the enrichment task (a re-created actor or family name differs until the merges fold it again).
- 2026-11-28 — Report link checks: rows for 17i-17k (`report_links_follow_counters`, `report_links_state_their_evidence`, `report_stated_sectors_follow_zones` and its revised-report warning), 17m/17n (`report_members_resolve`, `report_indicator_members_resolve`, `report_names_unresolved`) and 17o/17p (`report_records_match_misp`, `report_links_match_misp_sample`) with `--misp`; `no_global_sector_edges` also counts the report links that state a sector; `scripts/verify_report_links.py`.
- 2026-11-28 — Report links on a kept graph: the sync state file's `report_nodes` marker is 2, so the first sync after the update that brings the links runs in full and links every record in that run.
- 2026-11-28 — Report links: the six link types of a `ThreatReport` are EdgeGuard relationship types, and the provenance row also requires `match_type`, `confidence_score`, `tlp` and `link_version` on them.
- 2026-11-28 — Advisory checks, 17p hint: an advisory's differing links have their own causes (no merge folds a CVE or Sector node); the merge causes only when a `ThreatReport` link differs.
- 2026-11-28 — Advisory checks, review: 17p samples each label, advisories included; 17r's revised-advisory warning is followed up with 17p or `verify_report_links.py`; 17t judges the CVEs EdgeGuard created or enriched; the kept-graph upgrade runs the `affected_products` clean-up and keeps a per-transaction memory cap at 1 GiB or more.
- 2026-11-28 — Advisory checks: 17i judges the advisory counters, 17k the advisory's deployment zones (both ways and against its CVE items' `stated_refs`); new row for 17l, 17q, 17r, 17s and 17t (`advisories_carry_no_sector_label`, `advisory_cve_links_complete` with the warning `advisory_cves_resolved`, `cve_side_advisory_refs_linked` with its revised-advisory warning, `ics_deployment_sectors_canonical` with `ics_deployment_sectors_other_values`, `cve_affected_products_are_cpe`).
- 2026-11-28 — Advisory links: the provenance row also names `ADVISES_ON_CVE` and `STATES_DEPLOYMENT_SECTOR` (the three lists, `match_type`, `confidence_score`, `tlp` and `link_version`).
- 2026-11-28 — Advisory links on a kept graph: the sync state file's `report_nodes` marker is 3, so the first sync after the update that brings the `VulnerabilityAdvisory` links runs in full and links every advisory in that run.
- 2026-11-08 — Feed-family INDICATES: of several nodes a label names without separators, the one ATT&CK node when every other is OTX-only; the detail lists those labels under `attack_preferred`.
- 2026-11-08 — CISA ICS is on by default: step 2 runs the baseline with it and the acceptance script with `--require-cisa-ics`; step 6 turns it back on only for a graph built with `EDGEGUARD_ENABLE_CISA_ICS=false`; `default_sources_delivered` counts `cisa_ics` among the default sources. Step 0: the read-only check of the MISP writer key for report records (`MISPWriter.report_preflight`: `perm_tagger`, no `perm_sync_authoritative`, the report tags present or `perm_tag_editor`), with the fix when it fails. Step 4 runs the acceptance script with `--require-cisa-ics`.
- 2026-11-07 — Malware twins: the MITRE node's ATT&CK id is read from its `mitre_id`, else the delivered record's, before the description's link.
- 2026-11-07 — Item [7]: the version check no longer quotes a CalVer number (main moved to 2026.11.7); the commit check is unchanged.
- 2026-11-06 — Acceptance check `campaign_indicators_have_evidence`; `campaign_malware_has_evidence` and `campaigns_have_evidence` judge a link to a shared malware (`EDGEGUARD_CAMPAIGN_SHARED_MALWARE_ACTORS`, default 7) as evidence only for the indicators of its own records; the three judge each campaign with the list of shared malware its build recorded, and the script runs with the deployment's value (sourced `.env`); the campaign checks can fail by design until the enrichment run after a sync.
- 2026-11-02 — Launch decision: only `edgeguard fresh-baseline` adds the blast-radius counts, the backup gate and the typed confirmation (the text gave both wrappers confirmation and backup-gate UX). Launch step 3: the postcheck's log lists every collector that delivered nothing, also one not run or without a returned status. Fresh-baseline acceptance: the checks that fail by design between a sync and `build_relationships` include the ATT&CK link checks after a sync that wrote ATT&CK records; the exit code follows the mandatory checks of the table; every check the script prints is named in the table, the CISA ICS and MalwareBazaar presence checks are judged only with their flags (the rows tied them to the enable variables), and the reported-only entries are listed; the measured figures are removed from the table (NVD CVE properties `cwe` / `ref_tags` / `cpe_type` / `result_impacts` on the 730-day event of 2026-10-10: 93 / 57 / 58 / 91 %; on the September graph 493 sub-techniques with their `SUBTECHNIQUE_OF`, 0 missing, and sector coverage of about 200 / 100 / 100 actors and 750 / 400 / 320 malware for finance / energy / healthcare; on the graph of 2026-10-14, 136 malware twins holding 16,005 `INDICATES` links; on the graph of 2026-10-15, a dry run of step 2d's statements: 475 attribution links to remove and 24 to trim, from 35 pulses, and 515 links from 29 pulses counted from the pulses' own adversary fields; on the hosted graph of 2026-10-15, 137,753 of 141,932 CVEs with EPSS and 2 score dates).
- 2026-11-02 — Launch step 3: `baseline_postcheck` fails the run on the ATT&CK links of the claims, the CVE scores after an NVD delivery, each collector's delivery and the sources named in `EDGEGUARD_BASELINE_REQUIRED_SOURCES`, and lists the collectors that delivered nothing.
- 2026-11-02 — Acceptance checks `family_indicates_complete` (step 9 resolves the feed family labels once per run, with a fallback without separators) and `attack_tool_named_malware` (informational); the note on the checks that fail by design between a sync and the next `build_relationships` run names `family_indicates_complete` and `pulse_indicates_complete` (it named `uses_technique_complete` and `sector_links_complete` only). On the 730-day graph of 2026-11-01, before step 9 resolved the labels: 13,900 links judged, 695 missing (the labels found without separators), 2,687 indicators with a label that names no node (IClickFix 2,296), 1,202 with a placeholder label; 26 `Malware` nodes named after an ATT&CK tool with 12,807 `INDICATES` (23 with the tool's name but for case, 11,646). The statement takes about 3 s on that graph.
- 2026-11-02 — Preflight `--launch-path=cli` is refused: the in-process baseline of `run_pipeline.py` is retired (it checked running runs only and warned of a reduced graph); checks `[5]` and `[13]` describe the DAG launch path only, and check `[13]` asks the Compose `airflow` service for the metadata database wherever `docker` is installed (it did so on the DAG path).
- 2026-11-02 — Check `[13]` reads the metadata database backend from `airflow.cfg` as well, in Airflow's order, and reports Airflow's default, SQLite, when it is set nowhere; it read only the environment variable (and, on the DAG path, the Compose airflow service), so on a bare-metal install with the default configuration it printed "not checked" instead of the SQLite warning.
- 2026-11-02 — Acceptance checks of the graph's shape: `in_tactic_complete`, `employs_technique_complete`, `implements_technique_complete`, `uses_technique_complete`, `sector_links_complete` and `cve_cvss_coverage` (a run that lost `IN_TACTIC`, the `mitre_explicit` technique links or every CVSS sub-node passed every check before, with the verdicts of a complete graph). `in_tactic_same_domain`, `mitre_explicit_only_from_mitre_nodes`, `attributed_to_has_match_type`, `attributed_to_fanout_plausible`, `cvss_bidirectional` and the two sector-provenance checks are informational on an empty set (they passed it); the checks report the size of the set they judge; `cvss_bidirectional` covers CVSSv2. The technique-link checks are informational when no claim reaches an existing `Technique`; the script is run when no sync and no `build_relationships` run is in progress. On the 730-day graph of 2026-11-01: in_tactic_complete 824 techniques, 1,024 phases with a tactic, 0 missing; ATT&CK claims 4,854 / 10,895 + 869 / 1,587,886, 0 missing (21,207 indicator claims name a technique the graph does not hold); sector_links_complete 61,538 zoned nodes, 78,262 node sectors, 0 missing; cve_cvss_coverage 142,236 of 146,858 (0.969), newest day 49 of 81 (0.60).
- 2026-11-02 — `campaign_seen_dates_cover_members`: a member's last date per edge is the source's own date first, the build's definition; with the record time as the last date, the check would fail every build in which MISP recorded a member of a feed without a last-seen date after the campaign's latest source date.
- 2026-11-02 — Launch decision: the `edgeguard` wrappers refuse while the scheduler is not healthy or a baseline run is queued or running, and trigger through the Airflow REST API without Docker (they ran `docker compose exec` only).
- 2026-11-02 — Acceptance check `sector_labels_follow_zones` (the 730-day graph of 2026-11-01 fails it: 433 campaigns without the labels of their zones).
- 2026-11-01 — Check `[13]`: Airflow's scheduler, triggerer and DAG processor and the metadata database backend (13-check preflight); During the run: `EdgeGuardAirflowSchedulerDown` and the recovery of a stopped scheduler.
- 2026-11-01 — Preflight without `--launch-path` assumes `dag` (it assumed the in-process CLI path); `--launch-path=cli` warns that the in-process baseline builds a reduced graph; the launch decision names the trigger without Docker; without Docker, checks [5] and [6] only warn and are done by hand.
- 2026-10-26 — `campaign_seen_dates_cover_members`: a campaign with members and no comparable stored `first_seen` fails, and so does one without a comparable `last_seen` while an edge gives a member a last date; the check passes only when an edge dates a member (`edge_dated_members`) and is informational without a defect otherwise; `campaigns_without_edge_dated_member` names the campaigns the import-time comparison does not reach; a sync after the build cannot make it fail (the row said it leaves the result as it is).
- 2026-10-25 — Acceptance check `campaign_seen_dates_cover_members`: no campaign is first seen after an indicator member's first date or last seen before a member's latest dated report (a campaign build without the report dates fails it).
- 2026-10-25 — During the run: `EdgeGuardSyncPagedFetchIncomplete` reports an event fetched in pages with fewer rows than the MISP index lists; step 0: restart Prometheus after an update that changes `prometheus/alerts.yml` (the file is mounted on its own).
- 2026-10-25 — Check `[5]` and the launch decision: pausing the scheduled DAGs stops new tasks and retries only, and a task that is already running keeps running (a `run_neo4j_sync` attempt up to `EDGEGUARD_NEO4J_SYNC_TIMEOUT_HOURS`); check `[5]` fails while one of the 5 DAGs has a running run, and step 1 waits until `airflow dags list-runs <dag> --state running -o json` prints `[]` for each.
- 2026-10-25 — Acceptance check `source_nodes_canonical`: one `Source` node per registered source, none keyed by an alias.
- 2026-10-25 — Check `[12]`: `THREATFOX_API_KEY` is the key of ThreatFox, URLhaus and MalwareBazaar, and a source named in `EDGEGUARD_BASELINE_REQUIRED_SOURCES` that cannot deliver fails the check; step 6 states that MalwareBazaar needs the key; `EdgeGuardSyncCoverageGap` compares event counts (the page said attribute counts), and an event fetched in pages with fewer attribute rows than the MISP index lists is found with `[PAGED-FETCH-INCOMPLETE]`.
- 2026-10-25 — `verify_fresh_baseline.py` lists URLhaus among the keyed sources, not among those collected by default: its export needs `THREATFOX_API_KEY`, the abuse.ch Auth-Key.
- 2026-10-23 — The acceptance script reads the Compose Neo4j at `http://127.0.0.1:7474` unless `NEO4J_HTTP_URL` (or `NEO4J_HTTP`) names the instance under test; it no longer falls back to a built-in remote address.
- 2026-10-23 — The memory pass criteria point to MEMORY_TUNING.md, which now holds the 730-day profile the README listed.
- 2026-10-20 — § [6] step 1: MISP's default Import Regexp rules stay; EdgeGuard's ATT&CK values (`<id> - <name>`) carry no colon, so the rules leave them unchanged (the step had asked to remove the `%WINDIR%` rule by hand, which every fresh MISP database restores). The acceptance row lists the nine entries the rules rewrote on the run of 2026-10-20 (`T1059.003`, `T1555.004` and `T1686.003` added).
- 2026-10-18 — Acceptance row for the same-report Indicator → CVE links (`indicator_cve_links_are_same_report`, `indicator_cve_report_links`).
- 2026-10-18 — Sector evidence row: the OTX industries checks, `--require-otx-industries` and the report by evidence label.
- 2026-10-18 — The deploy step of § [6] rebuilds every image and recreates every container (it rebuilt only the Airflow image, which left REST, GraphQL and STIX on the old code) and records the deployed commit in `.env` (`scripts/record_deployed_commit.sh` writes `EDGEGUARD_GIT_SHA`, which both `/health` responses report as `git_sha`).
- 2026-10-18 — The unicode-bypass audit item was removed, so the fresh-baseline item is [6]. The acceptance script has no `--legacy-graph` option: the description-source and aging checks are judged whenever the graph holds such nodes, and `--require-cisa-ics` requires a stated sector once the `cisa_ics` edges carry `zones`. Preflight check [9] covers `EDGEGUARD_DISABLE_MERGE_COUNTER_INSPECTION` only (`EDGEGUARD_RESPECT_CALIBRATOR` was removed).
- 2026-10-18 — Removed the procedures for data written by earlier versions (the project re-baselines after larger changes).
- 2026-10-17 — Restated as a guide to the current behaviour: change history moved here, the steps for kept deployments and graphs moved to the appendix.
- 2026-10-17 — Preflight with `--launch-path=dag` and checks [2], [7b], [9], [10] described; the DAG holds the baseline lock; smoke run applied with `docker compose up -d airflow`; the 50,000-event index cap; expected end state and memory thresholds of a 730-day baseline; minimum code checked by commit; acceptance rows for `no_global_sector_edges`, `pulse_indicates_complete`, `in_tactic_same_domain` and ResilMesh conformance.
- 2026-10-16 — Acceptance checks for sector evidence, ranked descriptions and indicator aging (`--legacy-graph` for older graphs) and for campaign evidence (`campaign_malware_attributed` became `campaign_malware_has_evidence`; `campaigns_have_evidence` added); collector pool step; fallback event count via `eventinfo`; description source ranking and STIX extension definitions 1.5.0 to 1.7.0.
- 2026-10-15 — CVE and entity description rules with the repair of kept graphs; acceptance checks for malware twins, revoked ATT&CK objects, explainability, EPSS and SSVC, relationship provenance, campaign membership, CVE scores and per-source presence; batched clean step and MISP delete timeout.
- 2026-10-12 — MalwareBazaar added as the third flag-guarded source; the scoped Neo4j wipe became the default of `fresh-baseline`.
- 2026-10-11 — Shared-database contract: `edgeguard_managed` on the nodes EdgeGuard creates, `edgeguard_enriched` on partner nodes it writes to, and every sync drops the six UNIQUE constraints earlier versions held on partner labels (`device_key`, `networkservice_key`, `softwareversion_key`, `application_key`, `role_key`, `user_key`).
- 2026-10-10 — Item [7] added for the October 2026 fresh re-feed: deploy `main` first (Airflow 3.3.2 image), MISP Import Regexp fix, optional source flags forwarded through compose `x-common-env`, snapshot and backup gate, one-command re-feed, hand-back.
- 2026-06-12 — GraphRAG readiness verification added, because the pre-June snapshot had 0/917 actors with aliases, ~480 CISA-only CVEs without `cisa_exploit_add` and none of the `build_relationships` edge types.
- 2026-06-11 — Pause list extended to all five scheduled DAGs; the CLI wrappers documented as triggers of the same DAG.
- 2026-04-28 — Launch decision rewritten as a DAG-only procedure; the smoke run is repeated when older than 7 days or run before the fallback metric wiring and the unicode audit script.
- 2026-04-25 — Checklist added together with the unicode-bypass audit script.
