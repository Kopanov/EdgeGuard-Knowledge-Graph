# EdgeGuard settings reference

Every EdgeGuard setting is an environment variable; a few baseline and sync controls are Airflow Variables. This page lists them by area, with their defaults and what they do. `.env.example` is the annotated template, and [COLLECTION_AND_SYNC_LIMITS.md](COLLECTION_AND_SYNC_LIMITS.md) explains which limit applies at which stage. Deployment shapes (the `EDGEGUARD_ENV` label, conda, edge devices, service addresses) are in [ENVIRONMENTS.md](ENVIRONMENTS.md).

---

## How settings reach the code

- **No `.env` loading in the code.** Every module reads `os.environ`. A value in `.env` reaches a process only when Docker Compose forwards it or the shell exports it (`set -a; . ./.env; set +a`).
- **Docker Compose** substitutes `.env` into `docker-compose.yml`. The `x-common-env` block goes to `airflow`, `api` and `graphql`; each service's own `environment` adds what only that service reads. A variable Compose does not forward has no effect in the containers, whatever `.env` says.
- **Fixed values.** Some values are literals in `docker-compose.yml`, so `.env` cannot change them there: `NEO4J_URI` (`bolt://neo4j:7687`), `EDGEGUARD_API_PORT` (`8000`), `EDGEGUARD_GRAPHQL_PORT` (`4001`), `EDGEGUARD_METRICS_PORT` (`8001`), `EDGEGUARD_API_WORKERS` and `EDGEGUARD_GRAPHQL_WORKERS` (`2`), and the host ports, which are published on 127.0.0.1.
- **Applying a change.** Run `docker compose up -d` (or `docker compose up -d <service>`), which recreates the containers whose settings changed; `docker compose restart` keeps the old environment.
- **Defaults.** "Default" below is the code's default. Where Compose sets another value, the table says so.

---

## MISP connection

| Variable | Default | Purpose |
|---|---|---|
| `MISP_URL` | `https://localhost:8443` | Base URL of your MISP |
| `MISP_API_KEY` | required | MISP automation key |
| `EDGEGUARD_MISP_HTTP_HOST` | unset | `Host` header when MISP's virtual host differs from the URL |
| `MISP_HTTP_USER_AGENT` | a browser's | User-Agent of the host scripts that read MISP (`verify_fresh_baseline.py --misp`, `verify_report_links.py`) |
| `EDGEGUARD_MISP_EVENT_SEARCH` | `EdgeGuard` | Text that identifies EdgeGuard events in `Event.info` |
| `EDGEGUARD_MISP_HEALTH_REQUIRE_WORKERS` | `false` | The DAGs' MISP check also requires MISP's background workers |
| `EDGEGUARD_SKIP_MISP_PREFLIGHT` | `false` | The DAGs skip their MISP check (emergency use; logged) |

- On the Compose stack an unset `MISP_URL` becomes `https://misp.local`, which usually does not resolve inside the containers: set the address the containers reach ([MISP_SOURCES.md](MISP_SOURCES.md)).
- `scripts/verify_fresh_baseline.py --misp` and `scripts/verify_report_links.py` read MISP's report records with `src/misp_report_reader.py` (standard library, read-only): `MISP_URL`, `MISP_API_KEY`, `EDGEGUARD_MISP_HTTP_HOST` and the TLS rule of `EDGEGUARD_SSL_VERIFY` / `SSL_VERIFY`, as the services; `MISP_HTTP_USER_AGENT` unset or empty sends a browser's User-Agent, since a Cloudflare proxy in front of MISP rejects urllib's default agent. They list the events by `/events/index` and read only the report events, each by its own report index; any answer other than HTTP 200 with JSON stops them with exit code 2.
- `EDGEGUARD_MISP_EVENT_SEARCH` filters the event index and the `restSearch` fallback; the fallback sends it as `eventinfo` (MISP 2.4.177 or later). It must match the event titles (`EdgeGuard-<source>-<date>`).

---

## Neo4j connection and memory

| Variable | Default | Purpose |
|---|---|---|
| `NEO4J_URI` | `bolt://localhost:7687` | Bolt address; the scheme selects TLS |
| `NEO4J_USER` | `neo4j` | Neo4j user |
| `NEO4J_PASSWORD` | required | Neo4j password |
| `NEO4J_DATABASE` | unset | Database of every session (multi-database servers) |
| `NEO4J_HTTP` | unset | Neo4j HTTP API of the host scripts when `NEO4J_HTTP_URL` is unset |
| `NEO4J_HTTP_URL` | `http://127.0.0.1:7474` | Neo4j HTTP API of the host scripts |
| `NEO4J_HTTP_USER_AGENT` | a browser's | User-Agent of the host scripts' HTTP requests |
| `NEO4J_WSS_HOST` | unset | Host of the Bolt-over-WebSocket bridge: `scripts/neo4j_wss_bridge.py` run on its own exits 2 without it; `tests/test_cypher_query_catalog.py` uses the bridge when it is set |
| `NEO4J_URL` | `bolt://localhost:7687` | Bolt address check `[2]` of `scripts/preflight_baseline.sh` uses when `docker compose ps` lists no `neo4j` service (the script does not read `NEO4J_URI`) |
| `NEO4J_DOCKER_CONTAINER` | `edgeguard_neo4j` | Container `src/check_neo4j.sh` checks |
| `NEO4J_HEAP_INITIAL` | `512m` | JVM initial heap of the `neo4j` service |
| `NEO4J_HEAP_MAX` | `2g` | JVM maximum heap |
| `NEO4J_PAGECACHE` | `1g` | Page cache |
| `NEO4J_TX_MEMORY_MAX` | `4g` | Cap of all running transactions together |
| `NEO4J_CONTAINER_MEMORY_LIMIT` | `8g` | Container memory limit of `neo4j` |

- `NEO4J_URI` is fixed to `bolt://neo4j:7687` inside the Compose services; a value in `.env` applies to host-side commands only, which use `bolt://localhost:7687`. TLS schemes: `bolt+s://` / `neo4j+s://` (system CAs) and `bolt+ssc://` / `neo4j+ssc://` (self-signed); `EDGEGUARD_SSL_VERIFY` does not apply to Bolt.
- Neo4j applies `NEO4J_PASSWORD` when it creates its data volume and keeps that password afterwards.
- `NEO4J_DATABASE` unset or empty uses the server's default database.
- The five memory variables are set in the `neo4j` service of `docker-compose.yml`; the values above are the Compose defaults. `NEO4J_TX_MEMORY_MAX` limits transaction memory inside the heap and off-heap budget and is not added to it; the 8g container default covers the default heap, page cache and off-heap overhead.
- A 730-day baseline needs the baseline-capable profile: heap 12g (initial = maximum), page cache 8g, transaction memory 8g, container 32g ([MEMORY_TUNING.md](MEMORY_TUNING.md), [DOCKER_SETUP_GUIDE.md](DOCKER_SETUP_GUIDE.md#recommended-neo4j-memory-profiles)). `edgeguard doctor --memory`, run on the Compose host, compares the values in effect with the recommended ones ([CLI.md](CLI.md#readiness-and-diagnosis)).
- `scripts/verify_fresh_baseline.py`, `scripts/run_cypher_catalog_http.py` and `scripts/build_canonical_threat_actors.py` build their requests with `src/neo4j_http_endpoint.py`: they read `NEO4J_HTTP_URL`, then `NEO4J_HTTP`, and with neither set (or both empty) use `http://127.0.0.1:7474`, the HTTP port the `neo4j` service of `docker-compose.yml` publishes on host loopback. They send `NEO4J_USER` and `NEO4J_PASSWORD` to that address only; there is no remote default. A set value must be an `http://` or `https://` URL with a host, a numeric port from 0 to 65535 when it names one, and no space or control character: another value stops the script with exit code 2 before any request. `NEO4J_DATABASE` unset or empty is `neo4j` in their request path. `.env.example` lists `NEO4J_HTTP` commented out.
- `NEO4J_HTTP_USER_AGENT` unset or empty, the scripts send a browser's User-Agent (`scripts/verify_report_links.py` builds its requests with the same helper): a Cloudflare proxy in front of a hosted instance rejects urllib's default agent (HTTP 403, error 1010).
- `scripts/neo4j_wss_bridge.py` run on its own sends `NEO4J_USER` and `NEO4J_PASSWORD` to `wss://<NEO4J_WSS_HOST>`; unset or empty, it exits with code 2 before it connects.

---

## Source API keys and selection

| Variable | Default | Purpose |
|---|---|---|
| `OTX_API_KEY` | unset | AlienVault OTX; without it OTX is skipped |
| `NVD_API_KEY` | unset | NVD; without it NVD runs at the lower anonymous rate |
| `THREATFOX_API_KEY` | unset | abuse.ch key; ThreatFox, URLhaus and MalwareBazaar are skipped without it |
| `ABUSEIPDB_API_KEY` | unset | AbuseIPDB; skipped without it |
| `VIRUSTOTAL_API_KEY` | unset | VirusTotal lookups; skipped without it |
| `EDGEGUARD_COLLECT_SOURCES` | unset (all) | Comma-separated allowlist of collectors |
| `EDGEGUARD_SOURCE_KEY_CHECK` | `true` | Ask each provider whether it accepts the key |
| `EDGEGUARD_BASELINE_REQUIRED_SOURCES` | empty | Keyed sources a baseline must not start or end without |

- `THREATFOX_API_KEY` is also the key of the URLhaus and MalwareBazaar exports, part of the export URL path (redacted in every log line); without it both are skipped.
- The key check runs in `edgeguard preflight`, `scripts/preflight_baseline.sh` and the baseline task `source_key_check`, one authenticated request per key; `false` reports configured keys as unverified. One ThreatFox query checks the abuse.ch key, and its line names each of ThreatFox, URLhaus and MalwareBazaar that is switched on.
- `EDGEGUARD_BASELINE_REQUIRED_SOURCES` takes `otx`, `nvd`, `virustotal`, `threatfox`, `urlhaus`, `malwarebazaar` and `abuseipdb`; `urlhaus` and `malwarebazaar` are judged by `THREATFOX_API_KEY`. A listed source without a key, with a rejected key or switched off (for MalwareBazaar also `EDGEGUARD_ENABLE_MALWAREBAZAAR=false`) fails `source_key_check`, before the lock and the wipe, and is an error in `edgeguard preflight`. After the run, `baseline_postcheck` fails when a listed source that has a collector in the baseline DAG (all but `virustotal`) holds no `SOURCED_FROM` edge of its items (a report node's own edge does not count), for example after its collector was skipped or failed during the run (INV-6, [RUNBOOK.md § 7](RUNBOOK.md#7-baseline-chain-stopped-after-a-failed-step-postcheck)). A source not listed fails neither check when it delivers nothing.
- How to obtain each key: [API_KEYS_SETUP.md](API_KEYS_SETUP.md).

---

## Source flags

| Variable | Default | Purpose |
|---|---|---|
| `EDGEGUARD_ENABLE_CISA_ICS` | `true` | CISA ICS advisories (CSAF 2.0) with CISA's sectors; `false` turns the source off |
| `EDGEGUARD_ENABLE_MITRE_ICS` | `false` | MITRE ATT&CK for ICS in the MITRE collector |
| `EDGEGUARD_ENABLE_MALWAREBAZAAR` | `false` | MalwareBazaar sample hashes with the family label |
| `EDGEGUARD_ENABLE_EPSS` | `true` | FIRST EPSS scores on existing CVE nodes |

- CISA ICS maps CISA's sectors to `energy`, `healthcare` and `finance`; its `AFFECTS` links carry `advisory_sector` at 0.9. It runs as an isolated daily task and in the baseline.
- ATT&CK for ICS items carry `attack_domain = ics`; a failed ICS fetch never affects the Enterprise ingest.
- MalwareBazaar reads the export of the last 48 hours (abuse.ch Auth-Key required); its samples link to `Malware` nodes by `INDICATES`.
- EPSS runs after every Neo4j sync and the baseline; a feed outage is logged and skipped.
- A flag is on for `true`, `1`, `yes` or `on` (case-insensitive) and off for any other value; set but empty, it is off. On the Compose deployment an unset or empty `EDGEGUARD_ENABLE_CISA_ICS` reaches the `airflow` container as `true` (`docker-compose.yml`).
- On an existing graph built without them, an additive baseline loads the history of CISA ICS and ATT&CK for ICS; for ATT&CK for ICS, `MITRE_FORCE_REFETCH=true` for one daily run also works.

---

## Per-source limits and windows

**Vulnerabilities**

| Variable | Default | Purpose |
|---|---|---|
| `EDGEGUARD_NVD_INCREMENTAL_DAYS` | `14` | NVD look-back without a stored cursor |
| `EDGEGUARD_NVD_CURSOR_OVERLAP_SEC` | `3600` | NVD runs start this far before the cursor (at least 60) |
| `EDGEGUARD_NVD_MAX_PER_RUN` | `5000` | MISP writes per NVD incremental run |
| `EDGEGUARD_NVD_UPDATE_EXISTING` | `true` | Edit the MISP copy of a CVE NVD changed |
| `EDGEGUARD_NVD_BASELINE_KEV_SWEEP` | `true` | Baseline fetches the NVD record of every KEV CVE |
| `EDGEGUARD_NVD_EXTRA_CVE_IDS` | empty | CVE ids a baseline fetches by id (at most 2,000) |
| `EDGEGUARD_KEV_BASELINE_WHOLE_CATALOGUE` | `true` | Every KEV run compares the whole catalogue with MISP |
| `EDGEGUARD_KEV_MAX_EDITS_PER_RUN` | `500` | Revised KEV copies edited per run |
| `EDGEGUARD_KEV_UPDATE_EXISTING` | `true` | Edit the MISP copy of a KEV entry CISA revised |
| `EDGEGUARD_CISA_ICS_INCREMENTAL_DAYS` | `30` | CISA ICS look-back without a stored cursor |
| `EDGEGUARD_CISA_ICS_MAX_ADVISORIES_PER_RUN` | `1200` | Advisory files a run fetches for their items; a run that pushes also reads, not counted against this cap, the advisories of up to 100 records on `report_pending` for their records only |
| `EDGEGUARD_CISA_ICS_MIN_EXPECTED_ADVISORIES` | `50` | Baseline sanity floor of parsed advisories |
| `EDGEGUARD_CISA_ICS_BASE_URL` | the `cisagov/CSAF` folder | Raw base URL of the CSAF advisories |
| `EPSS_URL` | the FIRST daily file | Address of the EPSS gzip CSV |
| `EPSS_MAX_BYTES` | `67108864` | Download abort size (compressed bytes) |
| `EPSS_DOWNLOAD_DEADLINE_SEC` | `300` | Download abort time |

- NVD incremental runs read every CVE modified since the cursor and add the new ones published within `EDGEGUARD_BASELINE_DAYS` (730 when unset; the Airflow Variable `BASELINE_DAYS` does not apply), on KEV or named in `EDGEGUARD_NVD_EXTRA_CVE_IDS`. A run that reaches `EDGEGUARD_NVD_MAX_PER_RUN` stops there and the next run continues.
- With `EDGEGUARD_KEV_BASELINE_WHOLE_CATALOGUE=false` KEV uses the baseline window, and an entry outside it follows no revision. KEV edits beyond the cap are deferred to the next run; additions are not capped ([COLLECTORS.md § 3](COLLECTORS.md#revisions-every-run-compares-the-catalogue-with-misp)).
- When at least `EDGEGUARD_CISA_ICS_MIN_EXPECTED_ADVISORIES` advisories were attempted but fewer parsed, or the index lists none in the window, a CISA ICS baseline pushes nothing and its task is skipped with an alert.
- Default addresses: `EDGEGUARD_CISA_ICS_BASE_URL` is the `csaf_files/OT/white/` folder of the `cisagov/CSAF` repository on `raw.githubusercontent.com`. `docker-compose.yml` does not forward `EDGEGUARD_CISA_ICS_BASE_URL`; on that deployment set it in the `airflow` service environment, with the full address (an empty value is not replaced by the default). The folder holds CLEAR/WHITE advisories only; another CSAF provider may publish restricted ones, and each advisory's CVE items take its own `distribution.tlp.label` (amber when it has none), so an amber or red advisory stays at its level ([COLLECTORS.md](COLLECTORS.md)). `EPSS_URL` is the current scores file of FIRST EPSS:

  ```
  https://epss.empiricalsecurity.com/epss_scores-current.csv.gz
  ```

**ATT&CK and OTX**

| Variable | Default | Purpose |
|---|---|---|
| `EDGEGUARD_MITRE_CONDITIONAL_GET` | `true` | Scheduled runs skip an unchanged ATT&CK bundle (ETag) |
| `MITRE_FORCE_REFETCH` | unset | Skip the ETag check: full download and push |
| `MITRE_ICS_ATTACK_URL` | the MITRE CTI file | Address of the ATT&CK for ICS bundle |
| `EDGEGUARD_MITRE_MAX_RELATIONSHIPS` | `0` (no cap) | Relationship edges per ATT&CK sync |
| `EDGEGUARD_OTX_BASELINE_MAX_PAGES` | `200` | OTX pages per baseline (50 pulses each, or the baseline limit when one is set) |
| `EDGEGUARD_OTX_INCREMENTAL_MAX_PAGES` | `25` | OTX pages per incremental run |
| `EDGEGUARD_OTX_INCREMENTAL_LOOKBACK_DAYS` | `3` | First incremental run: `modified_since` look-back |
| `EDGEGUARD_OTX_INCREMENTAL_OVERLAP_SEC` | `300` | Overlap subtracted from the stored OTX cursor |
| `EDGEGUARD_OTX_RETRY_PER_RUN` | `50` | Pulses of the OTX retry list a scheduled run fetches by id and pushes again (`0` = none); also, counted apart, the pulses whose report record waits on `report_pending` that every OTX run fetches by id for their records |
| `EDGEGUARD_OTX_RETRY_MAX_DAYS` | `7` | Days after its first failure a pulse is given up from the OTX retry list, once a run has pushed its items past that deadline (a failed fetch by id is no try; at least 1) |
| `EDGEGUARD_OTX_RETRY_MAX_PULSES` | `1000` | Most pulses on the OTX retry list; beyond it those that first failed longest ago are given up when the run writes its window's new pulses, before the list's pulses are pushed (at least 1). An entry takes at most 2,000 bytes of the state file, so the list at most 2 MB at the default |
| `EDGEGUARD_OTX_RETRY_MAX_SECONDS` | `600` | Seconds a scheduled OTX run spends at most on pushing the pulses of its retry list, counted from the start of that push, after the window's push; no batch starts after it (at least 1) |

- A baseline always downloads the ATT&CK bundle. `MITRE_FORCE_REFETCH=true` makes scheduled runs do the same, for example for one run after enabling ATT&CK for ICS.
- `MITRE_ICS_ATTACK_URL` unset or empty uses `ics-attack/ics-attack.json` of the `mitre/cti` repository.
- `EDGEGUARD_MITRE_MAX_RELATIONSHIPS` also reads the older name `MITRE_MAX_RELATIONSHIPS`.
- A baseline that stops at `EDGEGUARD_OTX_BASELINE_MAX_PAGES` with a full last page logs a warning, because older pulses of the window were not read; raise it for very active subscriptions.
- A scheduled run that stops at `EDGEGUARD_OTX_INCREMENTAL_MAX_PAGES` (pages of 100) with pulses left to read (a full last page, or OTX reporting more pulses than were read) logs a warning: OTX returns the newest-modified pulses first, so the pulses not read are the oldest of the window, and the cursor passes them. Raise it, or run a baseline, to read them.
- The OTX retry list holds the pulses whose items MISP did not store in batches it answered; the scheduled run's cursor moves past them ([COLLECTORS.md § Scheduled runs: the retry list](COLLECTORS.md#scheduled-runs-the-retry-list)). Each fetch by id is one OTX request with a 2 s pause, so `EDGEGUARD_OTX_RETRY_PER_RUN=50` adds at least 100 s of fetch pauses to a run; the pulses not in the run's window are fetched, those tried longest ago first. After the window's push, the pulses of the list are pushed in one push of their own, each in batches of its own with the `EDGEGUARD_MISP_BATCH_THROTTLE_SEC` pause between batches, within `EDGEGUARD_OTX_RETRY_MAX_SECONDS`: no batch starts once its throttle pause, and a back-off cooldown when one is due, would end at or after it, and no refresh edit starts after it. A batch already sent finishes with its attempts (after HTTP 5xx, four of them with 70 s of pauses), so that push ends at most one batch after the budget: about 11 minutes at the default (10 minutes, a sixth of `collect_otx`'s limit of one hour) when MISP answers each attempt promptly. The pulses not pushed keep their entries and go first at the next run. A pulse given up (`EDGEGUARD_OTX_RETRY_MAX_DAYS`, `EDGEGUARD_OTX_RETRY_MAX_PULSES`) is logged as `[OTX-RETRY-GAVE-UP]` and counted in `edgeguard_otx_retry_given_up_total`; a baseline whose window reaches its `modified` collects it. Only a push of a pulse's items is a try for `EDGEGUARD_OTX_RETRY_MAX_DAYS`: a fetch by id that failed, a run whose push failed at the MISP event, a pulse the time budget left unpushed and a push that raised or whose task was killed count none (the pulse that push began with goes behind the others at the next run). Every OTX run that pushes, a baseline included, also fetches up to `EDGEGUARD_OTX_RETRY_PER_RUN` pulses whose report record waits on `report_pending`, counted apart from the retry list's, and pushes their records only ([COLLECTORS.md § Report records](COLLECTORS.md#report-records)): up to another 100 s of fetch pauses at the default; none after the retry list's fetches stopped, and none with `0`. Values below the minimum use the minimum; a value that is not a whole number uses the default. `docker-compose.yml` forwards the four.

**Indicator feeds**

| Variable | Default | Purpose |
|---|---|---|
| `EDGEGUARD_THREATFOX_MAX_PER_RUN` | `30000` | ThreatFox IOC records per run (newest by `first_seen` kept); the records of one value are then merged into one indicator ([COLLECTORS.md § ThreatFox: one item per value](COLLECTORS.md#threatfox-one-item-per-value)) |
| `EDGEGUARD_URLHAUS_MAX_PER_RUN` | `100000` | URLhaus URLs per run (newest kept); above the whole `recent.csv` export |
| `EDGEGUARD_FEODO_MAX_PER_RUN` | `15000` | Feodo Tracker servers per run |
| `EDGEGUARD_SSLBL_MAX_PER_RUN` | `20000` | SSL Blacklist certificates per run |
| `EDGEGUARD_ABUSEIPDB_MAX_PER_RUN` | `10000` | Limit of the one AbuseIPDB blacklist request per run |
| `EDGEGUARD_ABUSEIPDB_BLACKLIST_CACHE_HOURS` | `20` | Reuse of the day's blacklist answer (`0` = off) |
| `EDGEGUARD_MALWAREBAZAAR_MAX_PER_RUN` | `500` | MalwareBazaar samples pushed per run |
| `EDGEGUARD_VIRUSTOTAL_DAILY_BUDGET` | `400` | VirusTotal lookups per UTC day |
| `EDGEGUARD_VIRUSTOTAL_MAX_LOOKUPS_PER_RUN` | `60` | VirusTotal lookups per run (at most 200) |
| `EDGEGUARD_VIRUSTOTAL_CANDIDATE_DAYS` | `30` | Age window of the MISP hashes looked up |
| `EDGEGUARD_VIRUSTOTAL_BUDGET_PATH` | in the state directory | VirusTotal daily ledger file |

- The ThreatFox, URLhaus, Feodo Tracker, SSL Blacklist, AbuseIPDB and MalwareBazaar caps replace `EDGEGUARD_INCREMENTAL_LIMIT` for their sources, in baseline and scheduled runs alike; `0` means no cap, except for AbuseIPDB, where `0` means 10,000.
- ThreatFox's API returns at most the last 7 days and URLhaus its `recent.csv` export (the URLs added in the past 30 days: 280,166 on 2026-12-27, above the default cap of 100,000); a run that reaches its cap keeps the newest items and logs a warning.
- AbuseIPDB makes at most one blacklist request per run, none when it reuses the answer fetched earlier on the same UTC day; the free plan returns at most 10,000 addresses per request and allows 5 blacklist requests per day, and a 429 fails `collect_abuseipdb` ([RUNBOOK.md § AbuseIPDB daily blacklist quota](RUNBOOK.md#abuseipdb-daily-blacklist-quota-429)).
- MalwareBazaar keeps labelled samples first. VirusTotal's free tier allows 500 lookups per day; an exhausted budget skips the task (log prefix `[VT-QUOTA]`). The ledger file defaults to `virustotal_daily_budget.json` in the state directory.

---

## Collection limits and the MISP push

| Variable | Default | Purpose |
|---|---|---|
| `EDGEGUARD_INCREMENTAL_LIMIT` | `200` | Per scheduled run: OTX pulses modified after the cursor, oldest first |
| `EDGEGUARD_MAX_ENTRIES` | `0` (off) | Global override of every per-run cap |
| `EDGEGUARD_MISP_PUSH_BATCH_SIZE` | `500` | Attributes per MISP push batch |
| `EDGEGUARD_MISP_BATCH_THROTTLE_SEC` | `5.0` | Pause between push batches and edit groups |
| `EDGEGUARD_MISP_LARGE_EVENT_THRESHOLD` | `50000` | From this event size: 100 per batch, 15 s pause |
| `EDGEGUARD_MISP_HUGE_EVENT_THRESHOLD` | `100000` | From this event size: 50 per batch, 30 s pause |
| `EDGEGUARD_MISP_EVENT_SPLIT_ABOVE` | `20000` | Most attributes per MISP event of a source and day: the writer continues in `EdgeGuard-<source>-<date>-part2`, `-part3`, ... |
| `EDGEGUARD_MISP_BACKOFF_THRESHOLD` | `3` | Consecutive failed batches before a cooldown |
| `EDGEGUARD_MISP_BACKOFF_COOLDOWN_SEC` | `300` | Length of that cooldown (MISP answering a light request ends it) |
| `EDGEGUARD_MISP_PUSH_MAX_FAILING_SEC` | `900` | Cap on the time a push goes on while MISP keeps failing; slow lookups and listings can run past it (`0` = no cap) |
| `EDGEGUARD_MISP_PUSH_MAX_FAILING_SEC_BASELINE` | `3600` | The same for the baseline's writer, at most until 10 minutes before its task's end |
| `EDGEGUARD_MISP_PREFETCH_EXISTING_ATTRS` | `true` | Skip values the target event already holds |
| `EDGEGUARD_MISP_CROSS_EVENT_DEDUP` | `true` | Skip values the source holds in any EdgeGuard event |
| `EDGEGUARD_MISP_MIN_SUCCESS_RATE` | `0.95` | Share of attempted pushes that must succeed |
| `EDGEGUARD_MISP_STRICT_PUSH_ACCOUNTING` | `false` | Count unconfirmed attributes as failed pushes |
| `EDGEGUARD_MISP_REFRESH_LAST_SEEN_DAYS` | `30` | Refresh a re-reported indicator's MISP copy after this age |
| `EDGEGUARD_MISP_REFRESH_MAX_PER_RUN` | `2000` | Refresh edits per run (`0` = no cap) |
| `EDGEGUARD_MISP_REFRESH_MAX_SECONDS` | `600` | Time spent on refresh edits per run (`0` = no limit) |
| `EDGEGUARD_DEFAULT_TLP` | `white` | TLP level of an attribute whose source states none (report records, CISA ICS CVE items and OTX pulse text without a known level count as amber) |
| `EDGEGUARD_REPORT_MAX_INDICATORS` | `2000` | Indicators an OTX report record lists, the first in (MISP type, value) order; the record keeps the pulse's exact total (0 to 20,000) |
| `EDGEGUARD_MISP_REPORT_THROTTLE_SEC` | `0.1` | Pause between two report records of one push (0 to 60) |
| `EDGEGUARD_REPORT_PENDING_MAX_DAYS` | `7` | Days after its first failed push a report record is given up from its source's `report_pending` list, once a push has tried it past that deadline, or once its source record has failed to be fetched for longer than that (at least 1) |
| `EDGEGUARD_REPORT_SYNC_MAX_DELETIONS` | `100` | Report nodes (`ThreatReport`, `VulnerabilityAdvisory`) one MISP → Neo4j sync may delete for records deleted in MISP or gone from their event; a run that would delete more deletes none, logs `[REPORT-SYNC-RECONCILE-REFUSED]` and fails (`0` disables deletion; a value that is not a whole number, or is negative, uses `100`) |
| `EDGEGUARD_RECORD_RETRACTION_MAX` | `1000` | Entries (one MISP attribute on a node's `SOURCED_FROM` edge) one MISP → Neo4j sync may take off the graph because MISP no longer holds them; a run that would remove more removes none, closes them (restricted), logs `[RECORD-RETRACT-REFUSED]` and fails (`0` removes nothing MISP deleted or moved and only closes it; the second copy of an entry that a merge of two names leaves still goes; a value that is not a whole number, or is negative, uses `1000`) |
| `EDGEGUARD_REPORT_LINK_BATCH_ROWS` | `20000` | Link rows one transaction of the MISP → Neo4j sync's report link writer holds at most (the links of a report node to the indicators, CVEs, malware, actors, techniques and sectors its record states); a record is never split, so one with more rows has a transaction of its own; a capped record counts its members beyond the list too (the capped join writes them in its transaction), so a large capped pulse is written alone (a value that is not a whole number of at least 1 uses `20000`) |
| `EDGEGUARD_REPORT_RELINK_MAX` | `500` | Report records one MISP → Neo4j sync reads again from MISP to link them when no event of the run holds them: links pending, link rules changed, or unresolved members due for another try (2, 4, 8, 16, then every 30 days), never a record whose row did not bind when last read (`relink_held_at`: it waits for its event to be listed again or a full sync); the rest wait for the next run (`report_relink_deferred`, WARNING `[REPORT-RELINK]`; `0` reads none; a value that is not a whole number of at least 0 uses `500`) |
| `EDGEGUARD_REPORT_RELINK_VIEW_MAX` | `200` | Up to this many of those records are read one by one (`/eventReports/view/<uuid>`); more are read per event, one reports index request for each event they name (`0` always reads per event; a value that is not a whole number of at least 0 uses `200`) |
| `EDGEGUARD_ZONE_DETECT_THRESHOLD` | `1.5` | Minimum keyword score for a sector in one text |
| `EDGEGUARD_ZONE_ITEM_THRESHOLD` | `1.5` | Minimum combined keyword score of an item |
| `EDGEGUARD_EARLIEST_IOC_DATE` | `1995-01-01` | Earliest source date accepted as first-seen |

- `EDGEGUARD_INCREMENTAL_LIMIT` applies to the sources without their own per-run rule: OTX, and VirusTotal, which is bounded by its lookup cap of 60 first. For OTX it counts the distinct pulses modified after the stored cursor, oldest first, and the rest wait for the next run; the pulses the run re-reads inside the overlap (`EDGEGUARD_OTX_INCREMENTAL_OVERLAP_SEC`, modified at or before the cursor) and pulses without a readable `modified` are processed without counting ([COLLECTORS.md § Scheduled runs](COLLECTORS.md#scheduled-runs-limit-and-cursor)). NVD, CISA KEV, CISA ICS, MITRE ATT&CK (the whole changed bundle) and the indicator feeds above apply their own rules (`OWN_RUN_CAP_SOURCES` in `src/config.py`). `docker-compose.yml` forwards neither `EDGEGUARD_INCREMENTAL_LIMIT` nor `EDGEGUARD_MAX_ENTRIES`; on that deployment set them in the `airflow` service environment.
- `EDGEGUARD_MAX_ENTRIES` above `0` caps every source, the own-rule sources included when it is lower. For OTX it takes the place of `EDGEGUARD_INCREMENTAL_LIMIT` and counts the pulses the same way. For CISA ICS it counts the (advisory, CVE) items of the advisories changed after the cursor and is reached at the end of an advisory, which keeps all of its items, so the counted items can pass it by one advisory's items. The advisories changed at or before the cursor come on top: after a run it stopped inside a group of advisories that share one change time, the next run reads the rest of that group too, uncounted. An explicit baseline limit counts every item of a CISA ICS baseline, which has no cursor ([COLLECTORS.md § 12](COLLECTORS.md#12-cisa-ics-advisories-collector)).
- The large-event tiers depend on the size of the target event, which the duplicate check reads; a cooldown follows sustained 5xx answers. With the default thresholds no event part reaches the tiers, so they apply to OTX events and to every event with the split off. MISP server settings for such events: [MISP_TUNING.md](MISP_TUNING.md).
- `EDGEGUARD_MISP_EVENT_SPLIT_ABOVE`: a source's attributes of one UTC push date go to `EdgeGuard-<source>-<date>` and, once that event holds the limit, to `-part2`, `-part3`, ..., each part taking at most the limit; the push goes to the first part with room, and a new part is created when its first batch is about to be written. A part's size is the event's `attribute_count`, or the larger of that and the duplicate check's count for a part the push lists; a part whose size is unknown counts as full, except with the prefetch off ([COLLECTION_AND_SYNC_LIMITS.md § MISP event parts](COLLECTION_AND_SYNC_LIMITS.md#misp-event-parts)). A (source, date) group with an attribute that names a source report (an OTX pulse) is not split, because the sync links report items only within one event, so OTX events grow without the limit. The limit also places report records: when the day event holds more attributes than the limit (its `attribute_count` from the event lookup), new records go to `EdgeGuard-<source>-<date>-reports`; with `0` or less, or when the day event's size is unknown, they go to the day event ([MISP_SOURCES.md § Report records](MISP_SOURCES.md#report-records-event-reports)). `0` or less turns the split off (every attribute of a source/date goes to `EdgeGuard-<source>-<date>`; with the default complete cross-event listing nothing already in a part is added again); a value that is not a whole number, or one from 1 to 999, logs a warning and uses 20000. Details: [COLLECTION_AND_SYNC_LIMITS.md § MISP event parts](COLLECTION_AND_SYNC_LIMITS.md#misp-event-parts).
- `EDGEGUARD_MISP_BATCH_THROTTLE_SEC` also paces every 50 edits of an NVD incremental run, of a CISA KEV run and of the refresh. `0` removes the pause except the large-event floors.
- `EDGEGUARD_MISP_PUSH_MAX_FAILING_SEC` bounds the failure time of one `push_items` call: the wall time from the start of the first request that failed (a batch answered HTTP 429 or 5xx, a timeout, a failed event lookup), with the waits, pauses and attempts that follow, until a batch MISP answers or the group's event lookup returns. A batch's retries stop when the next wait would reach it, a `Retry-After` wait is cut to the time left, the lookups after a 5xx get timeouts of at most the time left, and before a batch the push stops when the batch would start at or after the cap (the failing time has reached it, or the throttle pause and the cooldown due would pass it): the items not sent count as failed, the run goes on, and no collector moves its state past them ([COLLECTORS.md § MISP push](COLLECTORS.md#misp-push-attribute-types-and-characters), [RUNBOOK.md](RUNBOOK.md), "MISP push stopped (MISP kept failing)"). The cap never cuts a request short, and some requests are not limited by it: the event and part lookups and a new part's creation stop retrying at the cap but keep their full timeouts, and the listings and the refresh of re-reported indicators are not limited by it, so a MISP that answers slowly can keep a push going past the cap, most of all through the parts of a large NVD day ([COLLECTORS.md § MISP push](COLLECTORS.md#misp-push-attribute-types-and-characters)). The baseline's writer, built once in `run_baseline_collector`, takes `EDGEGUARD_MISP_PUSH_MAX_FAILING_SEC_BASELINE`, and a failing streak there gets at most the time from its start to 10 minutes before the task's end (its start plus its `execution_timeout`), at least 60 s; the writers of the scheduled OTX and CISA ICS runs (`run_otx_collection`, `run_cisa_ics_collection`) are given their task's end too and keep `EDGEGUARD_MISP_PUSH_MAX_FAILING_SEC`; the 10 minutes leave room for a batch request in flight whose answer comes within its timeouts, but a streak that starts in the task's last minutes (the 60 s floor), an answer that keeps arriving slowly, and the requests the cap does not cut short or does not limit can still take the task to its `execution_timeout`. An empty value is unset (`docker-compose.yml` forwards both as `${NAME:-}`); a value that is not a number in [0, 86400] uses the default with a warning. `0` turns the cap off: a push against a failing MISP then goes on until the task's `execution_timeout` kills it. A `push_reports` call (report records) takes the same cap: before each record it stops once MISP has kept failing that long, counted from the start of the first record that failed on HTTP 5xx or no answer until a record ends otherwise ([MISP_SOURCES.md § Report records](MISP_SOURCES.md#report-records-event-reports)).
- `EDGEGUARD_MISP_MIN_SUCCESS_RATE` fails the collector task below that share; skipped duplicates are not attempts, `0` disables the check, and a value outside [0, 1] falls back to the default with a warning.
- The refresh edits the stored copy of an indicator a run reports again, once MISP last wrote it more than the interval ago, so the incremental sync reads it again; value, type, tags and comment do not change ([COLLECTORS.md § Re-reported indicators](COLLECTORS.md#re-reported-indicators)). `EDGEGUARD_MISP_REFRESH_MAX_SECONDS` also bounds the CISA KEV edits of a run, and both stop after 5 failed edits in a row.
- Report records: `MISPWriter.push_reports` writes one MISP Event Report per OTX pulse and per CISA ICS advisory into the source's day event of the push's UTC date, `EdgeGuard-<source>-<date>`. When that event's lookup shows more attributes than `EDGEGUARD_MISP_EVENT_SPLIT_ABOVE` (`0` = never), new records go instead to its companion `EdgeGuard-<source>-<date>-reports`, which holds report records only (`[REPORTS]` logs the switch); a revised record is edited where MISP already holds it. OTX day events are not split, so the records of a large OTX day, a baseline day for example, are in the companion ([MISP_SOURCES.md § Report records](MISP_SOURCES.md#report-records-event-reports)). The OTX collector writes the records of a run's pulses 100 at a time after their items ([COLLECTORS.md § Report records](COLLECTORS.md#report-records)); a run of 200 pulses takes about 200 adds. The largest OTX pulse of the 730-day test graph lists 29,932 indicators; a record lists at most `EDGEGUARD_REPORT_MAX_INDICATORS` of them, so the report stays small in every answer that carries its event's reports, and keeps the total in `indicator_count`. A change of the setting changes the digest of a capped record, so the next push of such a record edits its report. Each record costs one request (the add), and more when MISP holds the report already (a view, an edit, tag changes); `EDGEGUARD_MISP_REPORT_THROTTLE_SEC` is the pause between records (an add took 0.23 to 0.54 s on MISP 2.5.50). A record whose push failed, or that a push did not try, waits on its source's `report_pending` list until a push settles it (each CISA ICS run that pushes reads the advisories of up to 100 records of its list for their records, [COLLECTORS.md § 12](COLLECTORS.md#advisory-report-records)); one still failing `EDGEGUARD_REPORT_PENDING_MAX_DAYS` after its first failure is given up by the next push that tries it (`[REPORT-GAVE-UP]`, `edgeguard_report_pending_given_up_total`). A value outside its range: `EDGEGUARD_REPORT_MAX_INDICATORS` is clamped to it, `EDGEGUARD_MISP_REPORT_THROTTLE_SEC` uses the default with a warning, `EDGEGUARD_REPORT_PENDING_MAX_DAYS` uses 1; a value that is not a number uses the default. `docker-compose.yml` forwards the three.
- `EDGEGUARD_DEFAULT_TLP` is stamped as `tlp:<level>` on an attribute whose source states no known level; a source that states its own level overrides it (OTX `pulse_tlp`; a CISA ICS CVE item's `tlp`, its advisory's `distribution.tlp.label`), and the sync applies it to an attribute without a `tlp:` tag and logs it (`[TLP]`). Three rules do not use it. A report record whose source states no known level is written and gated as amber: tag `tlp:amber`, MISP distribution 0 ("Your organisation only"). A CISA ICS CVE item whose advisory states no known level is amber, the level of that advisory's report record ([COLLECTORS.md § 12](COLLECTORS.md#12-cisa-ics-advisories-collector)). An OTX pulse without a known level copies none of its text (`pulse_name`, `pulse_tags`, `pulse_references`, `targeted_countries`) onto its items; that text stays in the pulse's report record. All three hold with any `EDGEGUARD_DEFAULT_TLP`, `white` included ([MISP_SOURCES.md § Report records](MISP_SOURCES.md#report-records-event-reports)).

---

## Baseline

| Variable | Default | Purpose |
|---|---|---|
| `EDGEGUARD_BASELINE_DAYS` | unset (730) | Baseline window; also the scope of scheduled NVD runs |
| `EDGEGUARD_BASELINE_COLLECTION_LIMIT` | unset (`0`) | Items per source in a baseline (`0` = no cap) |
| `EDGEGUARD_BASELINE_LOCK_PATH` | `checkpoints/baseline_in_progress.lock` | Baseline lock file |
| `EDGEGUARD_BASELINE_LOCK_MAX_AGE_SEC` | `172800` (48 h) | Age after which a leftover lock is released |
| `EDGEGUARD_LAST_BACKUP_AT` | unset | Time of the last backup, for the backup gate |
| `EDGEGUARD_BACKUP_MAX_AGE_HOURS` | `240` | How old that backup may be |
| `EDGEGUARD_PARENT_DAG_LIVENESS_CHECK` | `true` | A baseline collector stops when its DAG run ended |
| `EDGEGUARD_LIVENESS_CHECK_INTERVAL_SEC` | `60` | Least time between two of those checks |

**Airflow Variables**

| Variable | Default | Purpose |
|---|---|---|
| `BASELINE_DAYS` | `730` | Baseline window |
| `BASELINE_COLLECTION_LIMIT` | `0` | Items per source in a baseline (`0` = no cap) |
| `NEO4J_FULL_SYNC` | `false` | The next sync is a full sync; cleared after success |
| `SKIP_NEXT_NEO4J_SYNC` | `false` | Skip the next incremental sync once |

- Window precedence: the run configuration's `baseline_days` (or `edgeguard baseline --days N`), then `EDGEGUARD_BASELINE_DAYS`, then the Airflow Variable `BASELINE_DAYS`, then 730. The collection limit follows the same order. ThreatFox reaches back at most 7 days, and CISA KEV ignores the window unless `EDGEGUARD_KEV_BASELINE_WHOLE_CATALOGUE=false`.
- Remove a short test value of `EDGEGUARD_BASELINE_DAYS` after a smoke test: it also narrows the scheduled NVD runs ([BASELINE_SMOKE_TEST.md](BASELINE_SMOKE_TEST.md)).
- The lock file is derived from the module location (`<repository>/checkpoints/`, mounted at `/opt/airflow/checkpoints` in the container). The 48-hour age is above the baseline's 32-hour `dagrun_timeout`; the holder's run state, read through the Airflow REST API, is checked first (a queued or running run keeps the lock, a successful one removes it), and the age applies to a failed run or a state that cannot be read.
- The backup gate of `edgeguard fresh-baseline` and the `baseline_clean` task refuses a wipe of non-empty stores unless `EDGEGUARD_LAST_BACKUP_AT` (ISO 8601 or Unix seconds) lies within `EDGEGUARD_BACKUP_MAX_AGE_HOURS`. The bypasses are explicit and logged (`--skip-backup-check`, or `skip_backup_check: true` in the run configuration) ([BACKUP.md](BACKUP.md)). Compose forwards both variables to `airflow` only.
- The liveness check calls the Airflow REST API between MISP write batches.

---

## MISP → Neo4j sync

| Variable | Default | Purpose |
|---|---|---|
| `EDGEGUARD_SYNC_INTERVAL_DAYS` | `3` | Window of `run_misp_to_neo4j.py` on its own (plus 1 day) |
| `EDGEGUARD_SYNC_WINDOW_OVERLAP_HOURS` | `1` | The Airflow sync reads back this far before the last sync |
| `EDGEGUARD_SYNC_ATTRIBUTE_FILTER` | `true` | Incremental syncs write only changed attributes |
| `EDGEGUARD_SYNC_MIN_EVENTS` | `1` | Fewest events a sync window must return (`0` = off) |
| `EDGEGUARD_MISP_PAGE_SIZE` | `500` | Rows per page of the MISP event index |
| `EDGEGUARD_MISP_MAX_PAGES` | `100` | Index pages per sync run |
| `EDGEGUARD_MISP_EVENT_FETCH_THROTTLE_SEC` | `2.0` | Pause between event fetches |
| `EDGEGUARD_MAX_EVENT_ATTRIBUTES` | `50000` | Larger events are deferred until the smaller ones are done; after them come the one retry of the events that failed, then the curated package events (`0` = off) |
| `EDGEGUARD_MISP_PAGED_FETCH_ABOVE` | `20000` | Larger events are fetched as `/events/restSearch` metadata plus `/attributes/restSearch` pages of 5000 instead of one `/events/view` (`0` = off; a whole-event fetch that keeps answering 5xx falls back to pages either way) |
| `EDGEGUARD_MISP_MAX_ATTR_VALUE_BYTES` | `4096` | Largest indicator value the collectors send to MISP and the sync accepts |
| `EDGEGUARD_MISP_RETRY_COOLDOWN_SEC` | `15.0` | Pause before retrying events that failed |
| `EDGEGUARD_NEO4J_SYNC_CHUNK_SIZE` | `500` | Parsed items merged per chunk |
| `EDGEGUARD_NEO4J_SYNC_TIMEOUT_HOURS` | `8` | Hours before Airflow stops the `run_neo4j_sync` task (per attempt), whole hours from 1 to 22: a larger value uses 22, an invalid one 8, both with a warning. A full sync has to fit the limit of the baseline's `full_neo4j_sync` (`EDGEGUARD_BASELINE_SYNC_TIMEOUT_HOURS`, 6 h); below the duration of a full sync a requested `NEO4J_FULL_SYNC` fails every attempt of every run. The 68 h `dagrun_timeout` of `edgeguard_neo4j_sync` is derived from the default: above 12 h a run in which every task fails on all attempts exceeds the 68 h, which then cuts the late tasks; from 12 h on, a run whose successful attempt started after the next 02:00 UTC makes the next daily run skip. The threshold of `EdgeGuardNeo4jSyncStale` follows the limit (57 h at 8 h, 3 h more for each hour above 8): each attempt records its limit in `edgeguard_neo4j_sync_task_limit_seconds` when it starts |
| `EDGEGUARD_BASELINE_SYNC_TIMEOUT_HOURS` | `6` | Hours before Airflow stops the baseline's `full_neo4j_sync` task (one attempt, no retry), whole hours from 1 to 12: a larger value uses 12, an invalid one 6, both with a warning. Read when the DAG file is parsed: set it before the baseline starts. Use the smallest value that fits: at 12 h, 10 h of collection and `build_relationships` and `run_enrichment_jobs` at their 5 h limits use the whole 32 h `dagrun_timeout`, with nothing left for the wipe and the short tasks. A graph whose full sync needs 8 h or more also needs a higher `EDGEGUARD_NEO4J_SYNC_TIMEOUT_HOURS`, or a requested `NEO4J_FULL_SYNC` cannot finish |
| `EDGEGUARD_NEO4J_READ_TIMEOUT` | `3600` | Transaction timeout of pipeline statements (s) |
| `EDGEGUARD_MISP_DELETE_TIMEOUT_SEC` | `900` | Read timeout of one MISP event delete |
| `EDGEGUARD_QUERY_PAUSE_SECONDS` | `0` | Pause between Neo4j chunks (at most 60); `docker-compose.yml` does not forward it |
| `EDGEGUARD_DEBUG_GC` | unset | `gc.collect()` after each node chunk (diagnostics) |
| `EDGEGUARD_SUBPROCESS_TAIL_LINES` | `2000` | Output lines kept from a subprocess step |

- The overlap is short so that the first sync after a baseline does not rewrite the whole baseline; it holds because the collectors and the sync use the same MISP and the Airflow and MISP hosts keep their clocks synchronised. Values from 0 to 60 s become 60 s; a value that is not a number, is negative or is above 720 falls back to the default. A MISP filled by MISP-to-MISP synchronisation keeps the origin's timestamps and needs an overlap above the copy delay.
- An event whose own tags changed is read in full. A Neo4j restored from a dump older than MISP, and the removal of an event deleted in MISP, need a full sync (`NEO4J_FULL_SYNC=true`); `EDGEGUARD_SYNC_ATTRIBUTE_FILTER=false` processes whole events.
- A window with fewer than `EDGEGUARD_SYNC_MIN_EVENTS` events is a failed run, not an empty success.
- A listing that reaches `EDGEGUARD_MISP_MAX_PAGES` with a full last page is incomplete: the run is reported as failed and keeps its cursor. Raise the cap when the index holds more rows than pages × page size.
- A value longer than `EDGEGUARD_MISP_MAX_ATTR_VALUE_BYTES` (UTF-8 bytes) is skipped with a warning, never cut; values below 64 count as 64.
- Lower `EDGEGUARD_NEO4J_SYNC_CHUNK_SIZE` (for example to 250) when the worker is killed for memory after the parse; `0` or `all` merges everything in one pass, with a high risk of running out of memory.
- `EDGEGUARD_NEO4J_READ_TIMEOUT` lets the server abort a statement that hangs (`[NEO4J-TIMEOUT]` in the task log); for a transaction of several statements (a CVE batch of the sync, an alias or twin merge batch) it limits them together. The REST and STIX queries use 300 s.
- `EDGEGUARD_MISP_DELETE_TIMEOUT_SEC` applies to the fresh-baseline wipe, `edgeguard clear misp` and `scripts/clear_misp.py`.

---

## Relationship build

| Variable | Default | Purpose |
|---|---|---|
| `EDGEGUARD_OTX_TECHNIQUE_REMOVAL_MAX_SHARE` | empty | Former name of `EDGEGUARD_LINK_REMOVAL_MAX_SHARE`, read in its place while that is unset or empty (one release) |
| `EDGEGUARD_LINK_REMOVAL_MAX_SHARE` | `0.05` | Largest share of a link kind's own links that one compile pass of the link compiler may delete because no generator states them any more (`0` = close, never delete; `1` = no cap). It does not guard a kind with a `Vulnerability` end (`EXPLOITS` from an Indicator, `AFFECTS` to a Sector, `REFERS_TO` both ways): the scanner decides how many of its findings change their CVE at once |
| `EDGEGUARD_LINK_REMOVAL_MIN_LINKS` | `50` | Floor of that guard: a pass refuses only when more links are lost than the larger of the share of the kind's own links and this number |

- The link compiler writes the links of a kind from the records on the `SOURCED_FROM` edges ([KNOWLEDGE_GRAPH.md](KNOWLEDGE_GRAPH.md#relationship-provenance-who-asserts-a-link)): `ATTRIBUTED_TO` Malware → ThreatActor, `INDICATES` Indicator → Malware, `INDICATES` Indicator → CVE, `IN_TACTIC` Technique → Tactic, `SUBTECHNIQUE_OF` Technique → Technique, `IMPLEMENTS_TECHNIQUE` Tool → Technique, `EMPLOYS_TECHNIQUE` ThreatActor → Technique and `IMPLEMENTS_TECHNIQUE` Malware → Technique, in the sync's settle and in build step 2d. A compile pass deletes an own link of the kind that no generator states any more only while such lost links are at most `max(EDGEGUARD_LINK_REMOVAL_MAX_SHARE × the kind's own links, EDGEGUARD_LINK_REMOVAL_MIN_LINKS)`; above that it closes them (empty open lists, at least amber), logs `[LINK-COMPILE-REFUSED]` at ERROR, counts `edgeguard_link_removal_refused_total{kind}` (alert `EdgeGuardLinkRemovalRefused`) and fails the step. An own link that yields to a partner's link on its pair is not counted and is always deleted (a WARNING `[LINK-COMPILE-YIELD]` when they are more than the share). `0` closes every stale link and deletes none, with a WARNING and no failure: a hold mode, not a steady state, since the acceptance check then reports the closed links. `1` sets no cap. While `EDGEGUARD_LINK_REMOVAL_MAX_SHARE` is unset or empty, `EDGEGUARD_OTX_TECHNIQUE_REMOVAL_MAX_SHARE` is read in its place (its name before the compiler; one release). A share that is not a number, or is outside 0 to 1, uses `0.05` with a warning; a floor that is not a whole number, or is negative, uses `50` with a warning. Raise the share for one run only after checking the input: the setting is read at run time from the container's environment (set it in `.env`, recreate the airflow container, run once, revert), and in that run it lifts the guard for every compiled kind. In the sync's settle `ATTRIBUTED_TO` compiles its whole kind when the run touched an OTX input of it (every OTX ref without a report node counts, so on a graph that holds one this is every sync run), so the guard judges its lost links over the whole kind there too, and a refusal fails the sync run (RUNBOOK § "Link compiler"). The sync DAG run triggered at share 1 also runs `build_relationships` and the enrichment jobs at share 1; revert after it has ended. `docker-compose.yml` forwards both (the share empty by default, so the old name still applies).

---

## Enrichment

| Variable | Default | Purpose |
|---|---|---|
| `EDGEGUARD_AGING_TIER_DAYS` | `90,180,365` | Ages from which the aging factors apply |
| `EDGEGUARD_AGING_FACTORS` | `0.85,0.70,0.55` | Confidence factor per tier |
| `EDGEGUARD_AGING_RETIRE_DAYS` | `730` | Age without a report at which an indicator retires |
| `EDGEGUARD_ENABLE_ACTOR_ALIAS_MERGE` | `true` | Merge duplicate actors (`false` = report only) |
| `EDGEGUARD_CANONICAL_THREAT_ACTORS` | the shipped file | Path of the canonical threat-actor reference. With a missing or unreadable file no MISP→Neo4j sync and no baseline starts |
| `EDGEGUARD_ENABLE_MALWARE_TWIN_MERGE` | `true` | Fold ATT&CK malware twins (`false` = report only) |
| `EDGEGUARD_CAMPAIGN_SHARED_MALWARE_ACTORS` | `7` | Actors, linked by an open link, from which a malware is shared; an indicator of it counts for a campaign only through a link a record reporting it cites (`0` = off) |

- An indicator's confidence is `max(0.10, round(source_confidence × factor, 2))` from its latest report; tier days are strictly ascending, factors lie in (0, 1], and the retirement age lies above the last tier day. A wrong value stops the indicator writes and the aging job with an error ([KNOWLEDGE_GRAPH.md § Indicator aging](KNOWLEDGE_GRAPH.md#indicator-aging)).
- The actor merge folds a non-MITRE actor into the MITRE actor whose alias it is, or into the actor the canonical reference resolves it to. The shipped reference is `src/reference/canonical_threat_actors.json`; a missing or invalid file makes the merge use the ATT&CK aliases alone, with one warning ([RUNBOOK.md § Canonical threat-actor reference](RUNBOOK.md#canonical-threat-actor-reference)).
- The twin merge folds a non-MITRE `Malware` node named after an ATT&CK software id (`cobalt strike - s0154`) into the ATT&CK node of that id, or into the node of its base name.
- A malware that at least `EDGEGUARD_CAMPAIGN_SHARED_MALWARE_ACTORS` distinct actors are linked to by an open link (`ATTRIBUTED_TO` or `USES_MALWARE`, any source, with no `tlp` or white, clear or green, or asserted by ATT&CK or a feed beside a curated claim; names that differ only by spaces, hyphens, underscores or dots count as one, and every malware of such a name is shared) is shared. A link that only curated claims at amber, amber+strict or red assert does not count, so such a claim does not change the list, which decides the members of the campaigns that carry no TLP. An indicator of it is campaign evidence for an actor only through a link that a record reporting the indicator cites, whichever malware of the actor it reaches, so an ATT&CK `uses` or a curated claim of a shared malware adds nothing to the actor's campaign. On a 730-day baseline, 41 malware (48 names) are shared at 7, Cobalt Strike first with 60 actors. Every one of them is a family many groups use but InvisibleFerret, whose actors are mostly six names of one North Korean cluster that the canonical actor reference keeps apart: the number of actors cannot tell such a lineage from a commodity family, so the value is a trade-off. At 6, BeaverTail, of the same cluster, is shared too, and so are Mirai, Meterpreter and AnyDesk, which at 7 still fill whole samples (Mirai all 100 of APT28's). `0` turns the rule off, `1` counts as `2`, and a blank or non-integer value gives 7. The enrichment run logs one `[CAMPAIGN] shared malware:` line and records the setting and the list on the campaigns; the baseline postcheck reads the same variable, and the acceptance script judges each campaign with the list recorded on it ([KNOWLEDGE_GRAPH.md](KNOWLEDGE_GRAPH.md), `Campaign`).

---

## REST and GraphQL APIs

| Variable | Default | Purpose |
|---|---|---|
| `EDGEGUARD_API_KEY` | unset | Key both APIs require in the `X-API-Key` header |
| `EDGEGUARD_ENV` | unset (production) | Environment label; decides the production checks |
| `EDGEGUARD_ALLOW_UNAUTH` | unset | Start without a key on a non-loopback bind (non-production only) |
| `EDGEGUARD_CORS_ORIGINS` | two localhost origins | CORS allowlist of both APIs |
| `EDGEGUARD_API_HOST` | `127.0.0.1` | REST bind address (`0.0.0.0` on Compose) |
| `EDGEGUARD_API_PORT` | `8000` | REST port (fixed on Compose) |
| `EDGEGUARD_API_WORKERS` | `1` | REST worker processes (`2` on Compose) |
| `EDGEGUARD_API_RELOAD` | `false` | Reload on code change (development; one worker) |
| `EDGEGUARD_GRAPHQL_HOST` | `127.0.0.1` | GraphQL bind address (`0.0.0.0` on Compose) |
| `EDGEGUARD_GRAPHQL_PORT` | `4001` | GraphQL port (fixed on Compose) |
| `EDGEGUARD_GRAPHQL_WORKERS` | `1` | GraphQL worker processes (`2` on Compose) |
| `EDGEGUARD_GRAPHQL_PLAYGROUND` | `false` | Serve GraphiQL at `/graphql` |
| `EDGEGUARD_MAX_BODY_BYTES` | `1048576` | Largest request body, counted as it arrives (a chunked request too); larger answers 413 before the key check. The APIs offer no websocket |
| `EDGEGUARD_GRAPHQL_MAX_DEPTH` | `8` | GraphQL query depth limit |
| `EDGEGUARD_GRAPHQL_MAX_ALIASES` | `15` | Root fields one operation executes |
| `EDGEGUARD_GRAPHQL_MAX_SELECTIONS` | `2000` | Expanded selection budget of an operation |
| `EDGEGUARD_RATE_LIMIT_READ` | `60/minute` | Per-address limit of the REST data routes |
| `EDGEGUARD_RATE_LIMIT_ADMIN` | `10/minute` | Per-address limit of `POST /admin/query` |
| `EDGEGUARD_RATE_LIMIT_GRAPHQL` | `120/minute` | Per-address limit of every GraphQL route |
| `EDGEGUARD_ENABLE_ADMIN_QUERY` | `false` | Enable `POST /admin/query` (read-only Cypher) |
| `EDGEGUARD_ADMIN_TOKEN` | unset | Token `POST /admin/query` expects |
| `EDGEGUARD_GIT_SHA` | unset | Deployed commit, reported by `/health` |
| `EDGEGUARD_MISP_PUBLIC_URL` | unset | The address MISP's users open it at; when set, each report node links its MISP page (`<url>/eventReports/view/<uuid>`): REST `misp_report_url`, GraphQL `mispReportUrl` and, in the STIX `report`, an external reference with `source_name` `misp`; the GraphQL MISP links of an indicator (`mispEventUrls`, `mispAttributeUrls`) use it instead of `MISP_URL` |

- **Production** is `EDGEGUARD_ENV` unset, empty or any value other than `dev`, `development`, `local`, `staging` and `test` (`stage` and `edge` included). In production both APIs refuse to start without `EDGEGUARD_API_KEY`, whatever `EDGEGUARD_ALLOW_UNAUTH` says, GraphQL introspection is blocked, `/docs` and `/redoc` are off and `/openapi.json` needs the key. In non-production an API without a key starts only on a loopback bind or with `EDGEGUARD_ALLOW_UNAUTH=1` ([ENVIRONMENTS.md](ENVIRONMENTS.md)).
- `./install.sh` generates `EDGEGUARD_API_KEY` when it is blank. `GET /health` needs no key.
- The CORS default is `http://localhost,http://localhost:3000`; append an origin exactly as the browser shows it, never `*`, and recreate both APIs (`docker compose up -d api graphql`). The Graph Explorer depends on it ([GRAPH_EXPLORER.md](GRAPH_EXPLORER.md)). A browser client on an allowed origin may read the REST headers `X-EdgeGuard-Report-Unlinked` and `X-EdgeGuard-Git-Sha` (exposed through CORS).
- The rate limits count per client address; behind a reverse proxy every client shares the proxy's address, so raise `EDGEGUARD_RATE_LIMIT_GRAPHQL` (for example to `600/minute`) for integrations. An empty or invalid limit falls back to the default.
- `POST /admin/query` refuses write and server commands, `LOAD CSV`, any name of `apoc`, `dbms`, `genai` or `ai`, the call of a procedure that does not only read (allowed are `db.labels`, `db.propertyKeys`, `db.relationshipTypes`, `db.info`, `db.ping`, `db.schema.*` and the queries of full-text and vector indexes), comments and unicode escapes (pass a text value that holds one of them as a parameter), and needs the `X-Admin-Token` header and, when it is set, the API key; enabled without a token it answers 503.
- `EDGEGUARD_GIT_SHA` is written into `.env` by `scripts/record_deployed_commit.sh`, which `./install.sh` runs; set it there, not as a shell export. Compose forwards it to `api` and `graphql` only. The REST and GraphQL `/health` responses report it as `git_sha` (null when unset) and STIX exports as the `X-EdgeGuard-Git-Sha` header ([DOCKER_SETUP_GUIDE.md](DOCKER_SETUP_GUIDE.md)).
- `EDGEGUARD_MISP_PUBLIC_URL` is optional (a trailing slash is dropped); unset, no API gives a report link and the GraphQL indicator links keep `MISP_URL` as their base. The value must be an `http://` or `https://` address with a host and, optionally, a port and path, without a user name, password, query string or fragment; any other value counts as unset, and the API logs one WARNING that names the variable, not the value. Set it before consumers first ingest the STIX reports: setting or changing it changes every `report`'s `misp` reference without moving the report's `modified` ([RESILMESH_QUICKSTART_STIX.md](RESILMESH_QUICKSTART_STIX.md) § 4). `MISP_URL` is not used for the report link, because it is often an address only the pipeline reaches. Opening the link needs a MISP account, and an amber or red report opens only inside EdgeGuard's own MISP organisation. Compose forwards it to `api` and `graphql` only, as `EDGEGUARD_GIT_SHA`. A report node leaves every REST route but the admin-only `/admin/query`, the GraphQL report types and the STIX `report` only through its projection: its API fields, `node_label` and `text_withheld`, and no title, summary or other stated text unless its TLP is white, clear or green ([KNOWLEDGE_GRAPH.md § Report nodes](KNOWLEDGE_GRAPH.md#report-nodes)).

---

## Airflow

Set on the `airflow` service of `docker-compose.yml`; a pip-installed Airflow sets them in its own installation. The host CLI also reads `AIRFLOW_API_USER`, `AIRFLOW_API_PASSWORD`, `AIRFLOW_API_VERSION` and `AIRFLOW_WEBSERVER_URL`.

| Variable | Default | Purpose |
|---|---|---|
| `AIRFLOW_API_AUTH_JWT_SECRET` | required | Signing secret of the Airflow API server |
| `AIRFLOW_FERNET_KEY` | required in production | Encryption key of Airflow's stored secrets |
| `AIRFLOW_API_USER` | `admin` | User of the Airflow REST calls (CLI and tasks) |
| `AIRFLOW_API_PASSWORD` | unset | Its password (required on the host, except by `baseline` and `fresh-baseline` run from the directory of `docker-compose.yml` with the `airflow` service running, which read and trigger through that container) |
| `AIRFLOW_API_VERSION` | `v2` | `v2` (Airflow 3) or `v1` (Airflow 2) |
| `AIRFLOW_WEBSERVER_URL` | `http://localhost:8082` | Airflow API base URL for the CLI, the tasks, check `[13]` of `scripts/preflight_baseline.sh` and a bare-metal metrics server (`src/metrics_exporter.py` or `src/metrics_server.py`; the Compose `metrics` service has its own) |
| `AIRFLOW_MEMORY_LIMIT` | `12g` | Container memory limit of `airflow` |
| `AIRFLOW_POSTGRES_USER` | `airflow` | Metadata database user (Compose) |
| `AIRFLOW_POSTGRES_PASSWORD` | `airflow` | Its password; set a strong one |
| `AIRFLOW_POSTGRES_DB` | `airflow` | Metadata database name |
| `EDGEGUARD_DOCKER_SUBNET` | `172.21.0.0/16` | Address range of the application's Docker network. Set another one when a Docker network on the host already has it (`Pool overlaps with other one on this address space`) |
| `EDGEGUARD_MONITORING_SUBNET` | `172.20.0.0/16` | The same for the monitoring network (`docker-compose.monitoring.yml`) |
| `AIRFLOW_POSTGRES_MEMORY_LIMIT` | `2g` | Container memory limit of `airflow_postgres` |
| `EDGEGUARD_COLLECTOR_POOL_SLOTS` | `4` | Slots of the collector pool across all DAGs |

- Compose passes `AIRFLOW_API_AUTH_JWT_SECRET` to Airflow as `AIRFLOW__API_AUTH__JWT_SECRET` and `AIRFLOW_FERNET_KEY` as `AIRFLOW__CORE__FERNET_KEY`; set the short names in `.env`. With an empty JWT secret the API server does not start; keep both values stable, because a new Fernet key makes the stored connections and variables unreadable. `./install.sh` generates both when they are blank.
- The CLI, the scheduled DAGs' check of the baseline lock's holder and the baseline collectors' liveness check exchange `AIRFLOW_API_USER` and `AIRFLOW_API_PASSWORD` for a token at `POST /auth/token` (`AIRFLOW_API_VERSION=v2`); Compose forwards both to the `airflow` service. With the password unset, a process inside the Airflow container reads the password file the Simple auth manager generates; on the host the password is required, except by `baseline` and `fresh-baseline` on the Compose host ([CLI.md § Baseline triggers](CLI.md#baseline-triggers)). A wrong password in `.env` also reaches the tasks: the lock check then falls back to the lock file's age, and the liveness check cannot tell whether the DAG run has ended.
- The password of `AIRFLOW_POSTGRES_PASSWORD` must stay URL-safe (no `@`, `#`, `/`, `?`), because it goes into the SQLAlchemy URI.
- Every collector task of every DAG runs in the pool `edgeguard_collectors`; the Compose `airflow` service creates or resizes it at every start, so apply a change with `docker compose up -d airflow`. Without Compose, create it once after `airflow db migrate`:

  ```bash
  airflow pools set edgeguard_collectors 4 "Collector tasks of all DAGs"
  ```

**Values fixed in `docker-compose.yml`**

- `AIRFLOW__CORE__EXECUTOR=LocalExecutor`, `AIRFLOW__CORE__LOAD_EXAMPLES=false`, `AIRFLOW__LOGGING__LOGGING_LEVEL=INFO`.
- `AIRFLOW__CORE__DAGS_FOLDER=/opt/airflow/dags` and `AIRFLOW__CORE__PLUGINS_FOLDER=/opt/airflow/plugins` (the repository's `plugins/`, with the listener plugin that marks each DAG run in progress).
- `AIRFLOW__API__PORT=8082` and `AIRFLOW__API__BASE_URL=http://localhost:8082`; port 8082 avoids ResilMesh's Temporal on 8080. `AIRFLOW__WEBSERVER__WEB_SERVER_PORT=8082` is the Airflow 2 name, which Airflow 3 does not read.
- `AIRFLOW__DATABASE__SQL_ALCHEMY_CONN`, built from the three `AIRFLOW_POSTGRES_*` values; a pip-installed Airflow sets its own, to a PostgreSQL database (example in `.env.example`; SQLite is for development only, [AIRFLOW_DAGS.md § Troubleshooting](AIRFLOW_DAGS.md#dag-run-stuck-in-queued-scheduler-running-but-nothing-executes)).

**Task heartbeat timeouts** (both can be set in `.env`):

- `AIRFLOW__SCHEDULER__TASK_INSTANCE_HEARTBEAT_TIMEOUT`, default `3600` on Compose (Airflow's own default is 300): seconds after a task's last heartbeat at which the scheduler fails it.
- `AIRFLOW__SCHEDULER__TASK_INSTANCE_HEARTBEAT_TIMEOUT_DETECTION_INTERVAL`, default `60` on Compose (Airflow's default is 10): how often the scheduler looks for such tasks.
- Airflow 3 does not read the Airflow 2 names `SCHEDULER_ZOMBIE_TASK_THRESHOLD`, `ZOMBIE_DETECTION_INTERVAL` and `LOCAL_TASK_JOB_HEARTBEAT_SEC`. The value in effect: `docker compose exec airflow airflow config get-value scheduler task_instance_heartbeat_timeout` ([HEARTBEAT.md](HEARTBEAT.md)).

---

## Monitoring and alerting

| Variable | Default | Purpose |
|---|---|---|
| `PROMETHEUS_MULTIPROC_DIR` | unset | Shared metrics directory of the task processes |
| `EDGEGUARD_ENABLE_METRICS` | `false` | In-process metrics server (bare-metal installs) |
| `EDGEGUARD_METRICS_HOST` | `127.0.0.1` | Metrics bind address |
| `EDGEGUARD_METRICS_PORT` | `8001` | Metrics port (fixed on Compose) |
| `EDGEGUARD_METRICS_AIRFLOW_HEALTH` | `true` | The metrics servers (`src/metrics_exporter.py`, `src/metrics_server.py`) read Airflow's health endpoint at every scrape and serve the Airflow component health ([PROMETHEUS_SETUP.md](PROMETHEUS_SETUP.md#airflow-component-health)) |
| `EDGEGUARD_VERSION` | `1.0.0` | `version` label of the in-process info metric |
| `GRAFANA_ADMIN_USER` | `admin` | Grafana admin user |
| `GRAFANA_ADMIN_PASSWORD` | required | Grafana admin password |
| `GRAFANA_ROOT_URL` | `http://localhost:3000` | Grafana root URL for links and alerts |
| `EDGEGUARD_ENABLE_SLACK_ALERTS` | unset | Slack message on a collector failure |
| `SLACK_WEBHOOK_URL` | unset | Webhook of those messages |
| `NATS_URL` | unset | Address the `edgeguard doctor` NATS check probes |
| `EDGEGUARD_PYMISP_DEBUG` | unset | `1`/`true`/`yes`: the `pymisp` logger follows the root level (its DEBUG lines hold whole MISP answers and the request headers with the API key; keep such logs private) |

- On Compose, `PROMETHEUS_MULTIPROC_DIR` is `/opt/airflow/metrics_multiproc`: every task process writes its metrics there, and the `metrics` service aggregates and serves them on `127.0.0.1:8001`, binding `0.0.0.0` inside its container. A `.env` value of `EDGEGUARD_METRICS_HOST` does not reach that service.
- The `metrics` service asks the airflow service's API server at `http://airflow:8082`, fixed in `docker-compose.yml`; the `AIRFLOW_WEBSERVER_URL` of `.env` names the port published on the host and does not reach that service. `EDGEGUARD_METRICS_AIRFLOW_HEALTH` is forwarded; `false`, `0`, `no` or `off` turns the Airflow health gauges off.
- `EDGEGUARD_VERSION` applies only to a bare-metal single-process metrics server; in the multi-process mode of Compose the info metric is not exported. The APIs and logs take the version from `pyproject.toml`.
- `GRAFANA_ADMIN_USER`, `GRAFANA_ADMIN_PASSWORD` and `GRAFANA_ROOT_URL` are passed to Grafana as `GF_SECURITY_ADMIN_USER`, `GF_SECURITY_ADMIN_PASSWORD` and `GF_SERVER_ROOT_URL`; a `GF_*` value in `.env` is not read. Grafana keeps the admin password of its first start. `docker-compose.monitoring.yml` fixes `GF_USERS_ALLOW_SIGN_UP=false`, the plugin list and the home dashboard.
- `AIRFLOW__SLACK__WEBHOOK_URL` is read like `SLACK_WEBHOOK_URL`.
- Alertmanager reads its Slack webhook from `prometheus/secrets/slack_api_url`. Slack receives the critical alerts and the collector alerts, PagerDuty the circuit-breaker alerts, and the default e-mail receiver every other alert; the e-mail and PagerDuty receivers are placeholders in `prometheus/alertmanager.yml` ([PROMETHEUS_SETUP.md](PROMETHEUS_SETUP.md#alertmanager-notifications)).
- `NATS_URL` is read only by `edgeguard doctor`; the NATS client library takes its servers as an argument.
- Unset, the `pymisp` logger is pinned to WARNING, so a DEBUG root level does not write PyMISP's DEBUG lines. `docker-compose.yml` does not forward `EDGEGUARD_PYMISP_DEBUG`; set it in the environment of the process being debugged.

---

## TLS and trust

| Variable | Default | Purpose |
|---|---|---|
| `EDGEGUARD_SSL_VERIFY` | `true` | Verify HTTPS certificates (MISP and the feeds): `true`, `1`, `yes`, `on` verify; `false`, `0`, `no`, `off` do not |
| `SSL_VERIFY` | unset | The same values; read only when `EDGEGUARD_SSL_VERIFY` is unset or blank |
| `REQUESTS_CA_BUNDLE` | unset | CA bundle of `requests` (pip installs) |
| `EDGEGUARD_TRUSTED_MISP_ORG_UUIDS` | unset | MISP organisations whose events the sync reads; unset: every organisation's. Set it to the organisation of the collectors' key on a MISP other organisations write to. A full sync also takes off the graph what an earlier one wrote from any other organisation's events |
| `EDGEGUARD_TRUSTED_MISP_ORG_NAMES` | unset | The same by organisation name |
| `EDGEGUARD_LOG_FULL_ERRORS` | `false` | `true` prints the error texts of Neo4j and MISP in full. They can quote what a restricted record states, so set it only while you look for a fault and where every reader of the logs may see such records ([TLP_LEVELS.md](TLP_LEVELS.md#what-the-logs-name)) |

- The value is read case-insensitively, ignoring spaces, tabs and line breaks (ASCII whitespace) around it. Unset or blank means `true`. Any other value, a typo or a value with another character around it (a non-breaking space pasted from a web page) included, keeps verification on: each process that reads it logs one warning naming the variable and the value, and `edgeguard validate` and `scripts/preflight_baseline.sh` report it. Turning verification off (`false`) is for a development MISP with a self-signed certificate; `edgeguard validate` and the preflight report that as well.
- One rule (`src/tls_verify.py`) reads it for every caller: `config.SSL_VERIFY`, which the collectors, the MISP clients, the sync and the health checks take, the fresh-baseline probe and wipe, `scripts/clear_misp.py`, `scripts/import_curated_package.py --push`, and `scripts/preflight_baseline.sh`, which applies the same rule in the shell, byte-wise in the C locale, so it judges a value as the services do in any locale.
- On Compose, `EDGEGUARD_SSL_VERIFY` is always set (default `true`) and reaches every service; `SSL_VERIFY` is not forwarded. Without Compose, set it in the environment of every Airflow process that runs tasks. `SSL_CERT_VERIFY` is not read.
- `requests` and PyMISP verify against the `certifi` bundle (`certifi>=2026.10.19` in every dependency list), not the system store. A private CA goes into a bundle named by `REQUESTS_CA_BUNDLE` on a pip install; `docker-compose.yml` does not forward it. The Neo4j driver's `+s` schemes use the system CAs ([AIRFLOW_DAGS.md](AIRFLOW_DAGS.md)).
- The trust allowlists name the creator organisations whose events the sync reads; an event of any other creator is counted (`edgeguard_sync_events_untrusted_creator`) and its id logged. The collectors follow them too: they write into no such event, and with a list only the copies of the writer's own organisation count as stored. Names are compared case-insensitively after Unicode normalisation. The UUID is checked first and the name next, so a creator whose UUID is not in the UUID list is still trusted when its name is listed: leave the name list empty when only UUIDs should match. While both are empty, every event is read, a startup warning is logged and the gauge `edgeguard_misp_tag_impersonation_defense_disabled` reports it ([SECURITY_ROADMAP.md](SECURITY_ROADMAP.md)).

---

## Paths and operator tools

| Variable | Default | Purpose |
|---|---|---|
| `EDGEGUARD_CHECKPOINT_DIR` | `checkpoints/` | Collector checkpoints (host CLI) |
| `EDGEGUARD_STATE_DIR` | `state/` | Sync state file of the DAGs, VirusTotal ledger, AbuseIPDB blacklist cache |
| `EDGEGUARD_BASE_DIR` | the parent of `dags/` | Project root the DAGs resolve paths from |
| `EDGEGUARD_DESTRUCTIVE_OPS_AUDIT_PATH` | `logs/destructive_ops.jsonl` | Audit log of destructive operations |
| `EDGEGUARD_MISP_EVENT_LOCK_PATH` | a file in `/tmp` | Lock of MISP event creation |
| `EDGEGUARD_INSTALL_WAIT_SEC` | `300` | Seconds `./install.sh` waits for healthy services |
| `EDGEGUARD_PREFLIGHT_STRICT` | `0` | `1`: preflight warnings fail the preflight script |
| `EDGEGUARD_PREFLIGHT_LAUNCH_PATH` | unset | Default `--launch-path` of the preflight script; unset, the script assumes `dag` with a warning |
| `EDGEGUARD_DEPLOY_CHECK_LIVE` | unset | `1`: the deployment check also probes live services |
| `EDGEGUARD_API_BASE` | `http://127.0.0.1:8000` | API address of the STIX smoke script |

- `EDGEGUARD_CHECKPOINT_DIR` must resolve (symlinks followed) to the project root or a directory inside it; any other value is ignored with a warning and the checkpoints stay in `<project root>/checkpoints`. The directory is created by the first checkpoint write. `EDGEGUARD_STATE_DIR` is used as given (default `<project root>/state`). The Airflow container uses `/opt/airflow/checkpoints` and `/opt/airflow/state`, bind-mounted from `./checkpoints` and `./state`, so the host CLI reads what the DAGs wrote. `edgeguard doctor`, `monitor` and `stats` read the last sync time from `<project root>/state` and do not read `EDGEGUARD_STATE_DIR`: with the variable pointing elsewhere they do not see the DAGs' sync time.
- `EDGEGUARD_MISP_EVENT_LOCK_PATH` defaults to `/tmp/edgeguard_misp_get_or_create_event.lock`; collectors that create the day's MISP event take it, so two runs do not create the same event twice.
- `EDGEGUARD_INSTALL_WAIT_SEC` is read from the shell, not from `.env`; `0` checks once.
- `scripts/deployment_wiring_check.sh` also reads `EDGEGUARD_REST_HEALTH_URL`, `EDGEGUARD_GRAPHQL_HEALTH_URL` and `EDGEGUARD_SKIP_HTTP_HEALTH`.

---

## Operations-only switches

Leave this unset in normal operation: it stops a safeguard, and the process logs `[KILL-SWITCH-ACTIVE]` when it starts with it set.

| Variable | Default | Purpose |
|---|---|---|
| `EDGEGUARD_DISABLE_MERGE_COUNTER_INSPECTION` | unset | Stop the zero-write check of Neo4j batches |

When to set it, and when to lower `EDGEGUARD_EARLIEST_IOC_DATE` for historical corpora: [RUNBOOK.md § Quick reference — kill-switches](RUNBOOK.md#quick-reference--kill-switches). `EDGEGUARD_SKIP_MISP_PREFLIGHT` ([MISP connection](#misp-connection)) is the other emergency setting.

---

## Variables without effect

`.env.example` lists these, but no service reads them:

- `EDGEGUARD_DEV_MODE`, `OTEL_EXPORTER_OTLP_ENDPOINT` and `OTEL_EXPORTER_OTLP_INSECURE`: read only by `init_tracing()` in `src/opentelemetry_config.py`, which nothing calls.
- `PROMETHEUS_ADMIN_PASSWORD`: no Prometheus web configuration is shipped ([SECRETS_MANAGEMENT.md](SECRETS_MANAGEMENT.md)).
- `AIRFLOW_CONN_NEO4J_DEFAULT`: Airflow registers it as the connection `neo4j_default`, which EdgeGuard does not use; the tasks connect with `NEO4J_URI`, `NEO4J_USER` and `NEO4J_PASSWORD`.

---

_Last updated: 2026-12-27_

## History

- 2026-12-27 — `EDGEGUARD_THREATFOX_MAX_PER_RUN` default 30,000 (was 10,000).
- 2026-12-27 — New setting `EDGEGUARD_LOG_FULL_ERRORS`.
- 2026-12-27 — The URLhaus export listed 280,166 URLs of the past 30 days, more than the cap of 100,000.
- 2026-12-25 — `EDGEGUARD_DOCKER_SUBNET` and `EDGEGUARD_MONITORING_SUBNET`: the address ranges of the two Docker networks can be set.
- 2026-12-25 — `EDGEGUARD_MISP_MAX_ATTR_VALUE_BYTES` also bounds what the collectors send to MISP.
- 2026-12-24 — `EDGEGUARD_REL_BATCH_SIZE` is gone: the sync writes no links itself any more. A value still set has no effect.
- 2026-12-24 — `EDGEGUARD_TRUSTED_MISP_ORG_*` decides which events the sync reads; `EDGEGUARD_MAX_BODY_BYTES` counts the bytes of a chunked request too, and `/admin/query` refuses more than write clauses.
- 2026-12-24 — `EDGEGUARD_LINK_REMOVAL_MAX_SHARE` does not guard the link kinds with a `Vulnerability` end (0 still holds their links).
- 2026-12-24 — `EDGEGUARD_RECORD_RETRACTION_MAX` (1000; `0` removes nothing): the most entries one MISP → Neo4j sync may take off the graph because MISP no longer holds them; `docker-compose.yml` forwards it. An edit of event-level tags no longer needs a full sync.
- 2026-12-23 — `EDGEGUARD_OTX_TECHNIQUE_REMOVAL_MAX_SHARE` is only the former name of `EDGEGUARD_LINK_REMOVAL_MAX_SHARE` (one release): the technique links of actors and malware are the link compiler's, under its removal guard.
- 2026-12-23 — Link compiler: the removal guard's settings also apply to `IN_TACTIC`, `SUBTECHNIQUE_OF` and `IMPLEMENTS_TECHNIQUE` from a Tool.
- 2026-12-21 — `EDGEGUARD_BASELINE_SYNC_TIMEOUT_HOURS` (6, at most 12): the limit of the baseline's `full_neo4j_sync`, a fixed 6 h before. `EDGEGUARD_CANONICAL_THREAT_ACTORS`: a sync and a baseline refuse to start without the reference (a sync went on and failed at its settle).
- 2026-12-19 — Link compiler (S2c): `EDGEGUARD_LINK_REMOVAL_MAX_SHARE` and `EDGEGUARD_LINK_REMOVAL_MIN_LINKS` now guard the compiled kinds `ATTRIBUTED_TO` and both `INDICATES` kinds, in the sync's settle and in build step 2d; the settle judges `ATTRIBUTED_TO` over its whole kind when the run touched an OTX input (a missing OTX ref counts on every run), and a refusal fails the sync; how to raise the share for one run (the build and enrichment of that DAG run use it too).
- 2026-12-19 — `EDGEGUARD_LINK_REMOVAL_MAX_SHARE` (0.05; 0 = close, never delete; 1 = no cap; `EDGEGUARD_OTX_TECHNIQUE_REMOVAL_MAX_SHARE` read while it is unset) and `EDGEGUARD_LINK_REMOVAL_MIN_LINKS` (50), in "Relationship build": the removal guard of the link compiler (S2a), compared in exact decimal arithmetic; an invalid floor logs a warning; `docker-compose.yml` forwards both. `EDGEGUARD_PYMISP_DEBUG` (unset), in "Monitoring and alerting": lifts the WARNING pin of the `pymisp` logger (it had no row). `EDGEGUARD_QUERY_PAUSE_SECONDS`: `docker-compose.yml` does not forward it.
- 2026-12-03 — `EDGEGUARD_CISA_ICS_BASE_URL` and `EDGEGUARD_DEFAULT_TLP`: the CVE items of each CISA ICS advisory take its TLP label (amber when it has none, whatever `EDGEGUARD_DEFAULT_TLP` says), so a provider other than CISA's `white` folder keeps its restricted advisories restricted.
- 2026-11-30 — `EDGEGUARD_OTX_TECHNIQUE_REMOVAL_MAX_SHARE` (0.05; 0 = no removal, 1 = no cap), in the new section "Relationship build": the share guard of the removal of OTX technique links no report states any more; `docker-compose.yml` forwards it.
- 2026-11-28 — `EDGEGUARD_MAX_ENTRIES` and an explicit baseline limit on CISA ICS: reached at the end of an advisory, every item of the advisories read kept, and the advisories changed at or before the cursor not counted (the limit cut the last advisory's items after the cursor had passed them, and the advisory at the cursor used up the limit of every later run).
- 2026-11-28 — `EDGEGUARD_NEO4J_SYNC_TIMEOUT_HOURS`: with the daily sync, `EdgeGuardNeo4jSyncStale` is 57 h at the default limit (was 122 h), and from 12 h a successful attempt that started after the next 02:00 UTC makes the next daily run skip (the 24 h skip guard is gone).
- 2026-11-28 — `EDGEGUARD_CAMPAIGN_SHARED_MALWARE_ACTORS` counts the actors linked by an open link only (no `tlp`, white, clear, green, or asserted by ATT&CK or a feed beside a curated claim); a restricted claim no longer counts, and every spelling of a shared malware is shared.
- 2026-11-28 — `EDGEGUARD_MISP_PUBLIC_URL`: a value that is no http(s) address with a host, or that holds credentials, a query string or a fragment, counts as unset (one WARNING without the value); set it before consumers first ingest the STIX reports. CORS exposes `X-EdgeGuard-Report-Unlinked` and `X-EdgeGuard-Git-Sha` to browser clients.
- 2026-11-28 — `EDGEGUARD_MISP_PUBLIC_URL`: the GraphQL report types (`mispReportUrl`) and the STIX `report` (an external reference with `source_name` `misp`) link a report's MISP page too; the REST, GraphQL and STIX report views go through the one projection.
- 2026-11-28 — `EDGEGUARD_MISP_PUBLIC_URL`: the GraphQL MISP links of an indicator (`mispEventUrls`, `mispAttributeUrls`) take it as their base when it is set, and `MISP_URL` otherwise.
- 2026-11-28 — `EDGEGUARD_MAX_EVENT_ATTRIBUTES`: curated package events are synced after the deferred large events and the retry of the events that failed.
- 2026-11-28 — `EDGEGUARD_MISP_PUBLIC_URL` (optional, `api` and `graphql` only): MISP's public address, from which the REST API links each report node to its MISP page (`misp_report_url`).
- 2026-11-28 — The baseline postcheck's delivery check (INV-6) counts the `SOURCED_FROM` edges of a source's items; the edges of its report nodes (one per OTX pulse or CISA ICS advisory record) are left out.
- 2026-11-28 — `EDGEGUARD_REPORT_SYNC_MAX_DELETIONS` (100; 0 disables deletion): the most report nodes one MISP → Neo4j sync may delete; `docker-compose.yml` forwards it.
- 2026-11-28 — `EDGEGUARD_REPORT_RELINK_MAX`: a record whose row did not bind when last read is not read again (`relink_held_at`) until its event is listed again or a full sync.
- 2026-11-28 — `EDGEGUARD_REPORT_LINK_BATCH_ROWS`: a capped record's members beyond its list count toward the bound.
- 2026-11-28 — `MISP_HTTP_USER_AGENT` (a browser's): the User-Agent of the host scripts that read MISP's report records (`verify_fresh_baseline.py --misp`, `verify_report_links.py`), which also read `MISP_URL`, `MISP_API_KEY`, `EDGEGUARD_MISP_HTTP_HOST` and `EDGEGUARD_SSL_VERIFY`.
- 2026-11-28 — `EDGEGUARD_REPORT_RELINK_MAX` (500) and `EDGEGUARD_REPORT_RELINK_VIEW_MAX` (200): the report records one MISP → Neo4j sync reads again to link them when no event of the run holds them, and up to how many of those it reads one by one; `docker-compose.yml` forwards both. The three report link settings are read in `src/config.py`.
- 2026-11-28 — `EDGEGUARD_REPORT_LINK_BATCH_ROWS` (20000): the link rows one transaction of the report link writer holds at most; `docker-compose.yml` forwards it.
- 2026-11-08 — CISA ICS is on by default: `EDGEGUARD_ENABLE_CISA_ICS` defaults to `true`, and `false` turns the source off; the section is named "Source flags" and says which values turn a flag on. Report records: `MISPWriter.push_reports` writes new records to the `EdgeGuard-<source>-<date>-reports` companion event once the day event holds more attributes than `EDGEGUARD_MISP_EVENT_SPLIT_ABOVE`, which the split paragraph also states. `EDGEGUARD_DEFAULT_TLP` applies to attributes only: a report record without a known level is written as amber (distribution 0, `tlp:amber`), and an OTX pulse without a known level copies none of its text onto its items. The `EDGEGUARD_CISA_ICS_MAX_ADVISORIES_PER_RUN` row names the reads for `report_pending` records that a run that pushes makes beyond the cap (up to 100 advisories); `EDGEGUARD_THREATFOX_MAX_PER_RUN` counts ThreatFox IOC records, before the records of one value are merged into one indicator. `docker-compose.yml` does not forward `EDGEGUARD_CISA_ICS_BASE_URL`. The main text gives no measurement dates: the URLhaus export size (about 63,000 URLs, measured 2026-10-24) and the shared-malware counts of `EDGEGUARD_CAMPAIGN_SHARED_MALWARE_ACTORS` (from the 730-day baseline of 2026-11-03) are stated without them.
- 2026-11-07 — Report records: a CISA ICS run reads the advisories of up to 100 records of its `report_pending` list for their records. The scheduled CISA ICS run's writer is given its task's end, so a failing streak of its item push also stops 10 minutes before that end.
- 2026-11-07 — The OTX collector writes a report record per pulse: `EDGEGUARD_REPORT_MAX_INDICATORS`, `EDGEGUARD_MISP_REPORT_THROTTLE_SEC` and `EDGEGUARD_REPORT_PENDING_MAX_DAYS` take effect for it, and `EDGEGUARD_OTX_RETRY_PER_RUN` also bounds the fetches by id of the pulses whose record waits on `report_pending`. `EDGEGUARD_REPORT_PENDING_MAX_DAYS` also gives up a record whose source record keeps failing to be fetched. The scheduled OTX writer is given its task's end.
- 2026-11-07 — `EDGEGUARD_REPORT_MAX_INDICATORS` (2000), `EDGEGUARD_MISP_REPORT_THROTTLE_SEC` (0.1) and `EDGEGUARD_REPORT_PENDING_MAX_DAYS` (7): report records, one MISP Event Report per OTX pulse and CISA ICS advisory, written by `MISPWriter.push_reports`, and the `report_pending` list of the records whose push failed. `EDGEGUARD_MISP_PUSH_MAX_FAILING_SEC` and `EDGEGUARD_MISP_PUSH_MAX_FAILING_SEC_BASELINE` also cap a `push_reports` call. No collector writes records yet.
- 2026-11-06 — `EDGEGUARD_CAMPAIGN_SHARED_MALWARE_ACTORS` (7): an indicator of a malware that many actors share counts for a campaign only through a link a record reporting it cites (an ATT&CK `uses` of Cobalt Strike had given 30 groups its 2,238 active indicators).
- 2026-11-03 — `EDGEGUARD_MISP_PUSH_MAX_FAILING_SEC` (900) and `EDGEGUARD_MISP_PUSH_MAX_FAILING_SEC_BASELINE` (3600): the cap on the time a MISP push goes on while MISP keeps failing (slow lookups and listings can run past it); the items not sent count as failed and the run goes on. `EDGEGUARD_MISP_BACKOFF_COOLDOWN_SEC` is the length of a cooldown: MISP answering a light request ends it. Nothing stopped such a push before, so it ran until the task's `execution_timeout` killed it. A batch has three retries (it had four), so the OTX retry list's push ends at most about 11 minutes after its start at the default budget when MISP answers each attempt promptly (it was 12.5).
- 2026-11-02 — `EDGEGUARD_INCREMENTAL_LIMIT` counts, for OTX, the pulses modified after the cursor, oldest first; the overlap's re-reads and pulses without a readable `modified` do not count (OTX returns the pulses newest-modified first, and the limit took the newest, so the cursor passed the older pulses of a window larger than the limit). `EDGEGUARD_MAX_ENTRIES`, when set, is OTX's limit and counts the same way. `EDGEGUARD_OTX_INCREMENTAL_MAX_PAGES`: a scheduled run that stops at it with pulses left to read logs a warning. `EDGEGUARD_OTX_BASELINE_MAX_PAGES`: a baseline page holds the baseline limit when one is set (the row gave 50 pulses). `EDGEGUARD_OTX_RETRY_PER_RUN`, `EDGEGUARD_OTX_RETRY_MAX_DAYS`, `EDGEGUARD_OTX_RETRY_MAX_PULSES` and `EDGEGUARD_OTX_RETRY_MAX_SECONDS`: the OTX retry list, which holds the pulses whose items MISP did not store while the cursor moves on (a pulse whose item kept failing held the cursor), and the time a run spends at most on pushing its pulses (pushed without a limit, each pulse whose batch kept answering HTTP 5xx cost about 150 s, and about 14 of them took `collect_otx` past its limit of one hour before it saved anything). A pulse is given up only after a push of its items past its deadline (a failed fetch by id counted as a try). `EDGEGUARD_OTX_RETRY_MAX_PULSES` is applied when the run writes its window's new pulses, before the list's pulses are pushed (it was applied only after that push, so a push that raised left a longer list), and an entry takes at most 2,000 bytes of the state file (the bound was stated for compact JSON).
- 2026-11-02 — Checked against the code: `NEO4J_URL` (check `[2]` of the baseline preflight) and `NEO4J_DOCKER_CONTAINER` (`src/check_neo4j.sh`) are listed; the baseline lock's run state is read through the Airflow REST API first, on any host (the text named a same-host liveness check); `AIRFLOW_API_PASSWORD` is not needed by `baseline` and `fresh-baseline` on the Compose host; only `EDGEGUARD_CHECKPOINT_DIR` must stay inside the project root, a value outside it being ignored with a warning, and `EDGEGUARD_STATE_DIR` is used as given (the text required both to stay inside it); `EDGEGUARD_STATE_DIR` holds the DAGs' sync state, the VirusTotal ledger and the AbuseIPDB cache, while `edgeguard doctor`, `monitor` and `stats` read `<project root>/state`; the pending full-sync measurement is no longer in the `EDGEGUARD_NEO4J_SYNC_TIMEOUT_HOURS` row; the per-run cap note names the URLhaus export's window, the URLs added in the past 30 days.
- 2026-11-02 — `EDGEGUARD_BASELINE_REQUIRED_SOURCES` is also checked after the run: the baseline postcheck fails when a listed source with a baseline collector holds no `SOURCED_FROM` edge (INV-6).
- 2026-11-02 — `EDGEGUARD_METRICS_AIRFLOW_HEALTH` and `AIRFLOW_WEBSERVER_URL`: `src/metrics_server.py` reads Airflow's health endpoint as well, as the exporter does.
- 2026-11-01 — `EDGEGUARD_NEO4J_SYNC_TIMEOUT_HOURS`: a full sync has to fit the 6 h of `full_neo4j_sync`, and its duration with batched CVE writes is to be measured on the next 730-day run; the row had named about 6 h as the full-sync estimate, the estimate for one `merge_cve` call per CVE: about 8 NVD CVEs per second in the 7-day baseline of 2026-11-01 on the test instance put a 730-day MISP at about 5.7 h, about 5.2 h of it CVEs. `EDGEGUARD_NEO4J_READ_TIMEOUT` limits the statements of a multi-statement transaction together, the sync's CVE batches included.
- 2026-11-01 — `EDGEGUARD_METRICS_AIRFLOW_HEALTH` (Airflow component health on `/metrics`) and the fixed Airflow address of the `metrics` service; the `AIRFLOW_WEBSERVER_URL` row names all its readers.
- 2026-11-01 — `EDGEGUARD_PREFLIGHT_LAUNCH_PATH` unset: the preflight script assumes `dag` (it assumed `cli`); a pip-installed Airflow sets a PostgreSQL metadata database.
- 2026-10-25 — Row for `EDGEGUARD_MISP_EVENT_SPLIT_ABOVE` (default 20000) in the MISP push table, with its range and the tiers it keeps parts out of: `MISPWriter` continues a source/date event in `-part2`, `-part3` ... of at most this many attributes, since the hosted MISP could neither view nor edit a 145k-attribute NVD event; a group with OTX report ids is not split (the sync links report items only within one event).
- 2026-10-25 — Row for `EDGEGUARD_NEO4J_SYNC_TIMEOUT_HOURS` (default 8): an incremental sync to a remote prod Neo4j took 8 h 37 min, over the fixed 8 h limit of `run_neo4j_sync`; whole hours from 1 to 22 (a larger value uses 22, an invalid one 8, both with a warning), and the row states the full-sync floor; the threshold of `EdgeGuardNeo4jSyncStale` follows the limit through `edgeguard_neo4j_sync_task_limit_seconds`, so a larger limit needs no change of `prometheus/alerts.yml`.
- 2026-10-25 — `NEO4J_HTTP` is read only by the host scripts and no service reads it: the sync DAG's `check_neo4j_quality` task counts nodes through `Neo4jClient` (`NEO4J_URI`), and Compose no longer passes `NEO4J_HTTP` (default `http://neo4j:7474`) to the containers.
- 2026-10-25 — `THREATFOX_API_KEY` is the key of the URLhaus and MalwareBazaar v2 exports too (the keyless downloads answer HTTP 410 since 2026-10); `EDGEGUARD_BASELINE_REQUIRED_SOURCES` takes `urlhaus` and `malwarebazaar` (a listed one that is switched off is also an error in `edgeguard preflight`); `EDGEGUARD_URLHAUS_MAX_PER_RUN` default 100,000 (was 50,000), above the about 63,000 URLs of the export on 2026-10-24.
- 2026-10-25 — Row for `EDGEGUARD_MISP_PAGED_FETCH_ABOVE` (default 20000): larger MISP events are fetched as `/events/restSearch` metadata plus `/attributes/restSearch` pages of 5000 instead of one `/events/view`, which the hosted MISP answered with HTTP 500 for a 145k-attribute event on 2026-10-24.
- 2026-10-23 — The host scripts that query Neo4j over HTTP have no remote default: with neither `NEO4J_HTTP_URL` nor `NEO4J_HTTP` set they use the Compose Neo4j at `http://127.0.0.1:7474` (they sent the credentials to a built-in remote address), `scripts/run_cypher_catalog_http.py` also reads `NEO4J_HTTP`, a value that is not a valid http(s) URL (scheme, host, port) stops them, and `scripts/neo4j_wss_bridge.py` requires `NEO4J_WSS_HOST`; rows for `NEO4J_HTTP_USER_AGENT` and `NEO4J_WSS_HOST`.
- 2026-10-23 — `EDGEGUARD_SSL_VERIFY` and `SSL_VERIFY` fail closed: `true`/`1`/`yes`/`on` and `false`/`0`/`no`/`off` are recognised, any other value keeps verification on with a warning, and every reader uses the one rule in `src/tls_verify.py`; only ASCII whitespace around the value is ignored, and `scripts/preflight_baseline.sh` applies the rule in the C locale.
- 2026-10-23 — Created from the README's settings tables, split by area, with the rows that were missing (`EDGEGUARD_API_KEY`, `EDGEGUARD_CORS_ORIGINS`, the MISP push thresholds and back-off, `EDGEGUARD_SYNC_INTERVAL_DAYS`, `EDGEGUARD_EARLIEST_IOC_DATE`, the paths and operator tools) and the behaviour stated as the code has it: `NEO4J_URI`, the API ports and the metrics bind fixed on Compose, the Fernet, JWT and Grafana names Compose maps, the memory variables on the `neo4j` service, `EDGEGUARD_MISP_MAX_ATTR_VALUE_BYTES` skipping longer values, `EDGEGUARD_SSL_VERIFY` turning verification off for any value other than `true`, `MITRE_FORCE_REFETCH` for scheduled runs, `EDGEGUARD_INCREMENTAL_LIMIT` applying to OTX and VirusTotal, and `EDGEGUARD_VERSION` on bare-metal metrics only.
