# Updating a running installation with a fresh baseline

For a Docker Compose installation that already holds data, when the new version needs a wipe and a new 730-day baseline. The steps are in the order in which they have to run. Every command runs on the server, in the folder of the checkout.

An update that keeps the data is `./install.sh --update` alone ([SETUP_GUIDE.md § 7](SETUP_GUIDE.md)). A graph written by a version before the link compiler cannot be kept: the compiler refuses to rewrite its old links, and no later run repairs it.

**Time:** about an hour of work, then 6 to 8 hours for the baseline and 40 minutes for the acceptance. During the baseline the APIs answer from an empty and then a partial graph: tell the consumers, or stop `api` and `graphql` until the acceptance has passed.

## 1. Know what is there

```bash
git status --short; git branch --show-current; git rev-parse --short HEAD
docker compose ps
df -h "$(docker info -f '{{.DockerRootDir}}')"; free -g
```

- The branch is `main`, and no tracked file that the update changes is edited. An edited `docker-compose.yml` stops the pull: move the change into `.env` or `docker-compose.override.yml`.
- At least 50 GB are free.
- **No other program writes to this Neo4j or MISP.** A second Airflow, on a laptop for example, does not see the lock of the baseline and would write into it with old code. Stop it, and keep it off until it runs the same version.
- The user of the MISP key may delete events.

## 2. Pause, before any `git pull`

`./dags` and `./src` are mounted into the running container, so a pull changes the code of a running Airflow. With the DAGs not paused, a sync can start within a minute of it, on the old graph.

```bash
for d in edgeguard_daily edgeguard_medium_freq edgeguard_pipeline edgeguard_low_freq edgeguard_neo4j_sync; do docker compose exec -T airflow airflow dags pause "$d"; done
```

Leave `edgeguard_baseline` as it is: a run of a paused DAG stays queued. Then nothing may be running or waiting. This must print nothing:

```bash
echo "select dag_id, run_id, state from dag_run where state in ('running','queued')" | docker compose exec -T airflow_postgres sh -c 'psql -At -U "$POSTGRES_USER" "$POSTGRES_DB"'
```

For a run it prints: wait for its end, or end it with `docker compose exec airflow python /opt/airflow/src/edgeguard.py dag kill --dag-id <dag>`, and look again.

With Alertmanager running, silence the alerts that only say that nothing runs. The command prints the id of the silence:

```bash
docker exec edgeguard_alertmanager amtool silence add 'alertname=~"EdgeGuardCollectionStale|EdgeGuardNeo4jSyncStale|EdgeGuardDAGLastSuccessStale|EdgeGuardDailyDAGStale|EdgeGuardMetricsEndpointDown|EdgeGuardNeo4jLabelDropBig"' --duration=24h --comment="update and baseline" --author="operator" --alertmanager.url=http://localhost:9093
```

## 3. Settings in `.env`

Edit the file and do not export the values in the shell: Compose prefers a value of the shell to the one in `.env`.

| Setting | What to look at |
|---|---|
| `NEO4J_HEAP_INITIAL`, `NEO4J_HEAP_MAX`, `NEO4J_PAGECACHE`, `NEO4J_TX_MEMORY_MAX`, `NEO4J_CONTAINER_MEMORY_LIMIT` | The defaults are too small for 730 days. Recommended: `12g`, `12g`, `8g`, `8g`, `32g`. The smallest set with which a 730-day baseline was measured: `6g`, `6g`, `2g`, `5g`, `11g`. Set them together: a heap above the container's limit gets Neo4j killed |
| `AIRFLOW_MEMORY_LIMIT` | not set, or `12g` |
| `EDGEGUARD_BASELINE_DAYS`, `EDGEGUARD_BASELINE_COLLECTION_LIMIT` | remove values of an earlier test |
| `EDGEGUARD_THREATFOX_MAX_PER_RUN` | remove a value below the default (30000): it cuts ThreatFox's 7-day window |
| `EDGEGUARD_DEFAULT_TLP` | not set, `white`, `clear` or `green`. With a stricter value the APIs serve none of the records whose source states no level |
| `EDGEGUARD_TRUSTED_MISP_ORG_UUIDS` | recommended where other organisations write to the same MISP: the uuid of the organisation the MISP key belongs to, and of the one that imports curated packages. The sync reads only events these organisations created. With a wrong uuid the sync of the baseline finds no event and fails |
| `EDGEGUARD_MISP_PUBLIC_URL` | optional: the address under which readers open MISP; each report then links to its MISP page |

## 4. Back up, with everything stopped

```bash
mkdir -p backups/neo4j && sudo chown 7474:7474 backups/neo4j
docker compose stop airflow metrics api graphql neo4j
docker compose run --rm --no-deps -v "$PWD/backups/neo4j:/backups" neo4j neo4j-admin database dump neo4j --to-path=/backups --overwrite-destination=true
docker compose exec -T airflow_postgres sh -c 'pg_dump -U "$POSTGRES_USER" "$POSTGRES_DB"' > backups/airflow-$(date +%F).sql
sudo cp -a checkpoints state .env backups/ && git rev-parse HEAD > backups/commit.txt
```

MISP is backed up where it runs ([BACKUP.md § MISP backup](BACKUP.md#misp-backup)). Look at the sizes (`sudo ls -lhR backups | head -40`), copy the folder to another machine, and record the time. The wipe refuses to run without it:

```bash
echo "EDGEGUARD_LAST_BACKUP_AT=$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> .env
```

The containers stay stopped; the update starts them.

## 5. Update

```bash
./install.sh --update
```

It pulls `main`, records the commit, builds all images and starts the stack. The first start of a new Airflow release also migrates its database. Read the last lines: the exit status alone does not say that every service became healthy. If the build fails, the DAGs stay paused; repeat the command.

```bash
git rev-parse --short HEAD; docker compose ps
for p in 8000 4001; do curl -s http://127.0.0.1:$p/health; echo; done
docker compose exec -T airflow airflow db check-migrations
docker compose exec -T airflow airflow dags list-import-errors
docker compose exec -T airflow airflow pools list
echo "select dag_id from dag where not is_paused" | docker compose exec -T airflow_postgres sh -c 'psql -At -U "$POSTGRES_USER" "$POSTGRES_DB"'
```

Expected: both `/health` answers name the new commit; no import error; the pool `edgeguard_collectors` exists; `edgeguard_baseline` is the only DAG that is not paused. Repeat the check of step 2 for running and waiting runs.

With the monitoring stack, load the new alert rules. The two numbers must be equal:

```bash
docker restart edgeguard_prometheus && sleep 20
curl -s http://127.0.0.1:9090/api/v1/rules | python3 -c 'import json, sys; print(sum(r["type"] == "alerting" for g in json.load(sys.stdin)["data"]["groups"] for r in g["rules"]))'; grep -c 'alert:' prometheus/alerts.yml
```

## 6. Check before the wipe

```bash
docker compose exec -T airflow python -c "from collectors.misp_writer import MISPWriter; r = MISPWriter().report_preflight(); print('ok' if r.ok else '\n'.join(r.problems))"
docker compose exec -T airflow python /opt/airflow/src/edgeguard.py preflight
docker inspect edgeguard_neo4j edgeguard_airflow --format '{{.Name}} {{.HostConfig.Memory}}'
docker compose exec -T airflow printenv EDGEGUARD_LAST_BACKUP_AT
```

- The first command ends with `ok`. Otherwise MISP would keep the reports and drop their tags; each line names what to change in MISP ([MISP_SOURCES.md § Report records](MISP_SOURCES.md#report-records-event-reports)).
- The preflight ends with `READY`. "Incomplete baselines" is no reason to stop, since the wipe deletes the checkpoints it speaks of. A source whose key the provider refuses is not collected.
- The preflight does not look at the memory limits; the third command prints them in bytes.
- `scripts/preflight_baseline.sh --launch-path=dag` checks more from the host ([BASELINE_LAUNCH_CHECKLIST.md](BASELINE_LAUNCH_CHECKLIST.md)). It needs the values of `.env` in its environment; give them to this one command only: `( set -a; . ./.env; set +a; ./scripts/preflight_baseline.sh --launch-path=dag )`. Its check `[7b]` fails while Alertmanager runs with the placeholder of the shipped `prometheus/alertmanager.yml`: no alert would reach anybody.

**Up to here the way back is short** (see the end of this page). After the next command it needs all backups.

## 7. Wipe and baseline, once

This deletes, without asking: every MISP event with "EdgeGuard" in its title, whoever created it, curated packages included; the Neo4j nodes EdgeGuard created, with all their relationships; the checkpoints. Nodes of other systems stay.

```bash
docker compose exec -T airflow airflow dags trigger edgeguard_baseline --conf '{"fresh_baseline": true, "baseline_days": 730, "collection_limit": 0}'
```

**Never trigger a second time**, also not after a failure: a second run waits for the first and then deletes what it built. Look at the runs instead:

```bash
docker compose exec -T airflow airflow dags list-runs edgeguard_baseline -o json
```

When a task fails after its retry, fix the cause and clear that task in the same run, as [RUNBOOK.md § 7](RUNBOOK.md#7-baseline-chain-stopped-after-a-failed-step-postcheck) describes. A failed run keeps its lock, and all scheduled DAGs skip meanwhile.

## 8. After the baseline

1. Unpause the four collection DAGs. `edgeguard_pipeline` has to run within 3 days of the OTX collection of the baseline, because its first run reads back only 3 days.

   ```bash
   for d in edgeguard_daily edgeguard_medium_freq edgeguard_pipeline edgeguard_low_freq; do docker compose exec -T airflow airflow dags unpause "$d"; done
   ```

2. Run the acceptance while `edgeguard_neo4j_sync` is still paused. It needs Python 3.12 or later on the server and no package. Add `--require-ics` and `--require-malwarebazaar` where these sources are switched on.

   ```bash
   ( set -a; . ./.env; set +a; python3 scripts/verify_fresh_baseline.py --require-cisa-ics --require-cve-source-facts --require-otx-reports --require-otx-industries --report-state checkpoints/baseline_checkpoint.json --sync-state state/edgeguard_last_neo4j_sync.json --query-timeout 3600 --json > baseline_acceptance.json; echo "exit $?" )
   ```

   Exit 0: passed. 1: a check failed. 2: no result, for example because Neo4j did not answer in time.

3. Unpause the sync, within 33 hours of the start of the baseline's sync:

   ```bash
   docker compose exec -T airflow airflow dags unpause edgeguard_neo4j_sync
   ```

4. Import curated packages again; the wipe deleted their events ([RUNBOOK.md](RUNBOOK.md), `scripts/import_curated_package.py`). The next daily sync adds their links.
5. End the silence: `docker exec edgeguard_alertmanager amtool silence expire <id> --alertmanager.url=http://localhost:9093`.
6. Keep the backups until a daily sync has succeeded.

## The way back

**Before step 7** the data is untouched. Bring back the old commit and the database of Airflow:

```bash
docker compose stop airflow metrics api graphql
git checkout "$(cat backups/commit.txt)"
docker compose exec -T airflow_postgres sh -c 'dropdb -U "$POSTGRES_USER" --force "$POSTGRES_DB" && createdb -U "$POSTGRES_USER" "$POSTGRES_DB"'
docker compose exec -T airflow_postgres sh -c 'psql -q -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" "$POSTGRES_DB"' < backups/airflow-<date>.sql
scripts/record_deployed_commit.sh && docker compose build && docker compose up -d --force-recreate
```

The build is needed for all images: `api` and `graphql` contain the code.

**After step 7** also restore Neo4j, MISP, `checkpoints/` and `state/` from the same backup ([BACKUP.md § Restore procedure](BACKUP.md#restore-procedure)), all of them or none: the sync reads in `state/` what the graph already holds.

---

_Last updated: 2026-12-29_

## History

- 2026-12-29 — First version: one page with the whole order, from the pause to the acceptance. It replaces the deploy steps that were spread over the launch checklist, the runbook and the backup guide.
