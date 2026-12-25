# MISP Backend Tuning for EdgeGuard at Scale

**Audience:** operators deploying or upgrading EdgeGuard against a
MISP backend that will absorb >50,000 attributes per event during
baseline runs: the OTX event of a 365–730 day baseline, which the writer
does not split. Every other source/date event is continued in `-part2`,
`-part3`, ... at `EDGEGUARD_MISP_EVENT_SPLIT_ABOVE` (default 20000, see
[Event size](#event-size)), so NVD and URLhaus pass 50,000 attributes per
event only with the split off or set above 50,000.

**Why this exists:** a default Docker MISP container answers HTTP 500
to most batch pushes once an event holds more than about 50,000
attributes: Apache PHP workers run out of memory, MySQL transactions
time out, and the attributes of the failed batches are lost. EdgeGuard
scales batch size and throttle per event, but the **MISP backend itself
needs the settings below** for the adaptive scaling to help. Adaptive
batching alone, against a small PHP `memory_limit`, only fails more
slowly.

The thresholds and settings here are field-tested against the
EdgeGuard 730-day baseline workload: single events of up to ~150K
attributes (the OTX event of a 730-day baseline).

---

## Where MISP runs (read this first)

**MISP is NOT in EdgeGuard's main `docker-compose.yml`.** EdgeGuard
treats MISP as the system of record; it's a separate, operator-managed
container that EdgeGuard talks to over HTTPS via `MISP_URL` /
`MISP_API_KEY`. The settings below apply to **your MISP container**,
wherever you run it — not to anything in EdgeGuard's compose file.

There are two MISP container images we've validated against. Where
the tuning files live depends on which one you use:

| Image | Base | PHP version | PHP config path inside container |
|---|---|---|---|
| `harvarditsecurity/misp:latest` | Ubuntu + Apache mod_php | PHP 8.x | `/etc/php/8.x/apache2/php.ini` (Apache SAPI) |
| `coolacid/misp-docker:latest` | Debian bullseye-slim + php-fpm | PHP 7.4 (older builds) / 8.x (newer) | `/etc/php/<ver>/fpm/conf.d/*.ini` (drop-in scan dir) |

Use the row of the image your MISP server runs, and verify the effective values with `php -i` (below).
The reference compose layout for the `coolacid` image (with mounted
`php-overrides.ini`) lives at
[`docs/sources/MISP/docker-compose.yml`](sources/MISP/docker-compose.yml)
+ [`docs/sources/MISP/php-overrides.ini`](sources/MISP/php-overrides.ini).
That reference compose is also a good template if you migrate from
`harvarditsecurity` to `coolacid` later.

### Which path to apply the TL;DR settings to

| If you use… | Apply PHP settings to… | Apply MySQL settings to… |
|---|---|---|
| `harvarditsecurity/misp:latest` | edit `/etc/php/8.x/apache2/php.ini` inside the running container, OR mount a custom `*.ini` into `/etc/php/8.x/apache2/conf.d/zz-edgeguard.ini` (drop-in dir, scanned after php.ini). | Same as below — the image's own MariaDB / MySQL container; configure via `my.cnf` mount or the container's environment. |
| `coolacid/misp-docker:latest` | mount `php-overrides.ini` into `/etc/php/<ver>/fpm/conf.d/99-edgeguard.ini` per [`docs/sources/MISP/docker-compose.yml`](sources/MISP/docker-compose.yml). | the bundled `mysql:8.0` sidecar; configure via `my.cnf` mount. |

**Apache vs php-fpm — important.** The `harvarditsecurity` image runs
PHP via Apache mod_php, so the settings live under
`/etc/php/<ver>/apache2/`. The `coolacid` image runs PHP via php-fpm,
so the settings live under `/etc/php/<ver>/fpm/`. Editing the wrong
path silently does nothing. Always verify with:
```bash
docker compose exec misp php -i | grep memory_limit
```

### `mem_limit` on the docker compose service

Both images need the **container** memory ceiling raised in addition
to the PHP ceiling. The reference compose sets `mem_limit: 8g` on
both `misp` and `misp_db`. If your compose doesn't, the PHP process
will be killed by the kernel OOM-killer at the container limit even
though `memory_limit = 4096M` in php.ini would otherwise allow it.

```yaml
# docker-compose.yml — both services
services:
  misp:
    mem_limit: 8g
  misp_db:
    mem_limit: 8g
```

---

## Prerequisites — host capacity before applying

The TL;DR settings below assume a MISP host with **at least 8 GB
RAM** (PHP 4 GB + InnoDB 4 GB + OS/other ≈ 8 GB minimum). Applying
them on a 4 GB container will swap or OOM the host itself, which
is strictly worse than the un-tuned defaults.

| Host RAM | Suggested settings |
|---|---|
| < 4 GB | **Do not apply.** Use EdgeGuard env knobs to slow the writer (`EDGEGUARD_MISP_LARGE_EVENT_THRESHOLD=10000`, batch=100, throttle=15s); plan a host upgrade. |
| 4 – 6 GB | `memory_limit = 2048M`, `innodb_buffer_pool_size = 2G`, leave the rest at TL;DR values. |
| 8 GB | TL;DR values exactly. |
| 16 GB+ | TL;DR values; raise `innodb_buffer_pool_size` to ~50% of RAM if the MISP DB is otherwise idle. |

Verify before applying:
```bash
docker compose exec misp free -h           # check container limit, not host
docker stats misp misp-db --no-stream      # current usage
```

---

## TL;DR — Apply these on the MISP container

> See **"Where MISP runs"** above for which path applies to your
> image (`harvarditsecurity` uses Apache `/etc/php/8.x/apache2/`;
> `coolacid` uses fpm `/etc/php/<ver>/fpm/conf.d/`). The reference
> `php-overrides.ini` for `coolacid` sets larger values (`memory_limit`
> 8G, `post_max_size` and `upload_max_filesize` 512M,
> `max_execution_time` and `max_input_time` 3600). Use them only on a
> MISP host with 16 GB or more. On an 8 GB host, edit the file to the
> TL;DR values below before `docker compose up -d`.

### PHP — `php.ini` (Apache mod_php) or `conf.d/zz-edgeguard.ini` (php-fpm)

```ini
; EdgeGuard MISP tuning — large-event batch ingest
memory_limit = 4096M             ; default 512M runs out of memory on >50K attr events
max_execution_time = 600         ; default 30s times out on bulk inserts
post_max_size = 256M             ; default 8M rejects the JSON payloads
upload_max_filesize = 256M       ; same
max_input_vars = 50000           ; large attribute arrays exceed default 1000
```

### `/etc/mysql/mariadb.conf.d/50-server.cnf` (or equivalent `my.cnf`)

```ini
[mysqld]
# EdgeGuard MISP tuning — large-event batch ingest
innodb_buffer_pool_size = 4G     ; default 128M; aim for ~50% of host RAM
innodb_log_file_size = 512M      ; default 48M; reduces frequent flushes
max_allowed_packet = 256M        ; default 64M; the big payloads hit this
wait_timeout = 600               ; default 28800 is fine; setting explicit
                                 ; for documentation
innodb_flush_log_at_trx_commit = 2  ; faster commits, ACID-on-shutdown only
```

### Apply + verify

**For `harvarditsecurity/misp:latest`** — drop-in conf.d file (survives
container restart but not container rebuild; for permanence, mount via
docker-compose):
```bash
# In your MISP docker compose dir (NOT EdgeGuard's compose dir)
# Option A: edit php.ini directly inside the container
docker compose exec misp bash -c "cat >> /etc/php/8.2/apache2/php.ini <<'EOF'
memory_limit = 4096M
max_execution_time = 600
post_max_size = 256M
upload_max_filesize = 256M
max_input_vars = 50000
EOF"

# Option B (preferred): mount via docker-compose so it survives rebuild
# Add to your MISP docker-compose.yml under services.misp.volumes:
#   - ./misp-php-overrides.ini:/etc/php/8.2/apache2/conf.d/zz-edgeguard.ini:ro

docker compose restart misp misp_db
```

**For `coolacid/misp-docker:latest`** — use the reference compose +
`php-overrides.ini` already in this repo. The reference
`php-overrides.ini` sets `memory_limit = 8G`, `post_max_size` and
`upload_max_filesize` 512M and `max_execution_time` /
`max_input_time` 3600, not the TL;DR values; on a host with less than
16 GB, edit the copied file to the TL;DR values first:
```bash
# Use the reference layout
cp docs/sources/MISP/docker-compose.yml /path/to/your/misp-deploy/
cp docs/sources/MISP/php-overrides.ini /path/to/your/misp-deploy/
cd /path/to/your/misp-deploy/
# On an 8 GB host: edit php-overrides.ini to the TL;DR values here
docker compose up -d
```

**Verify (both images):**
```bash
# PHP changes
docker compose exec misp php -i | grep -E 'memory_limit|max_execution_time|post_max_size'
# Should show: memory_limit => 4G => 4G  (or 8G if you bumped it)

# MySQL changes (service name varies: misp-db, misp_db_1, misp_db)
docker compose exec misp_db mysql -u root -p \
  -e "SHOW GLOBAL VARIABLES WHERE Variable_name IN ('innodb_buffer_pool_size','max_allowed_packet','wait_timeout');"
```

If you can't restart MISP cleanly, the EdgeGuard side will also work
with the env knobs in the next section — they just slow EdgeGuard
down to whatever rate the un-tuned MISP can handle.

---

## EdgeGuard-side env knobs (adaptive scaling)

EdgeGuard's `MISPWriter.push_items` adapts per-event automatically.
The thresholds below are env-tunable — defaults are sane for the MISP
settings above. The variables are read from the Airflow worker's
environment, and `docker-compose.yml` forwards every one of them from
`.env` to the Airflow service; an empty value of
`EDGEGUARD_MISP_LARGE_EVENT_THRESHOLD`,
`EDGEGUARD_MISP_HUGE_EVENT_THRESHOLD`,
`EDGEGUARD_MISP_BACKOFF_THRESHOLD`,
`EDGEGUARD_MISP_BACKOFF_COOLDOWN_SEC`,
`EDGEGUARD_MISP_PUSH_MAX_FAILING_SEC` or
`EDGEGUARD_MISP_PUSH_MAX_FAILING_SEC_BASELINE` means the code default.

| Env var | Default | When to change |
|---|---|---|
| `EDGEGUARD_MISP_PUSH_BATCH_SIZE` | `500` | Hard ceiling; the adaptive logic downscales below this when the target event is large. Lower it (e.g. `200`) only if you're stuck on un-tuned MISP and want to slow down even small events. |
| `EDGEGUARD_MISP_BATCH_THROTTLE_SEC` | `5.0` | Sleep between batches. The adaptive logic widens this to `15s` / `30s` for large/huge events. Attribute edits also sleep it after every 50 edits, without widening: the NVD incremental run, the CISA KEV in-place edits (every run compares the whole catalogue) and the `last_seen` refresh of indicators a source reports again. |
| `EDGEGUARD_MISP_REPORT_THROTTLE_SEC` | `0.1` | Pause between two report records of one `MISPWriter.push_reports` call (0–60; a value that is not a number or is outside the range uses the default with a WARNING). Each record costs one request (the add), and more when MISP holds the report already (a view, an edit, tag changes); an add took 0.23–0.54 s on MISP 2.5.50. A record is retried once after HTTP 5xx, a timeout or a connection error; after 5 records in a row failed that way the rest of the call is skipped, and `EDGEGUARD_MISP_PUSH_MAX_FAILING_SEC` caps the call as it caps an item push. Raise the pause when MISP answers report adds with HTTP 5xx ([MISP_SOURCES.md § Report records](MISP_SOURCES.md#report-records-event-reports)). |
| `EDGEGUARD_MISP_LARGE_EVENT_THRESHOLD` | `50000` | Above this attribute count on the target event, EdgeGuard switches to `batch_size=100, throttle=15s`. Lower if your MISP is undersized. |
| `EDGEGUARD_MISP_HUGE_EVENT_THRESHOLD` | `100000` | Above this, switches to `batch_size=50, throttle=30s`. |
| `EDGEGUARD_MISP_EVENT_SPLIT_ABOVE` | `20000` | Most attributes per event of a source/date; the writer continues in `-part2`, `-part3`, ... ([Event size](#event-size)). While it is not above `EDGEGUARD_MISP_LARGE_EVENT_THRESHOLD`, no part reaches the tiers below. Lower it (1000 at least) to keep parts smaller on an undersized MISP; it does not change the OTX event. `0` turns the split off. |
| `EDGEGUARD_MISP_BACKOFF_THRESHOLD` | `3` | Number of consecutive 5xx batch failures before EdgeGuard inserts an extended cooldown. **Valid range: 2–100.** Setting `1` would trigger the 5-min cooldown after a single failure (which `@retry_with_backoff` already handles internally), turning every transient 5xx into a multi-hour stall — values below 2 are silently clamped to the default 3 with a WARN. |
| `EDGEGUARD_MISP_BACKOFF_COOLDOWN_SEC` | `300.0` | Cooldown duration. 5 min is enough for MISP's PHP to recycle and MySQL to free transaction locks. The writer sleeps it in 30 s steps and, after a step while at least 40 s of the cooldown is left (the request's 10 s connect and 30 s read timeouts), asks MISP a light request (one page of the day's event lookup, event headers only): an HTTP 200 ends the cooldown, so while MISP answers light requests and fails the batches to one event (the event's size), a cooldown lasts 30 s. The time a light request takes counts toward the cooldown, so the light requests never make it longer than this value; the baseline writer's parent-DAG liveness check, every 30 s or up to 70 s apart while light requests wait out their timeouts, is not counted. |
| `EDGEGUARD_MISP_PUSH_MAX_FAILING_SEC` | `900` | The longest one push goes on while MISP keeps failing, in seconds (`0` = no cap; valid range 0–86400). The time is the wall time from the start of the first request that failed (a batch answered HTTP 429 or 5xx, a timeout, a failed event lookup), with the lookups after a 5xx, the back-off (10, 20 and 40 s between a batch's four attempts), the `Retry-After` waits, the throttle pauses and the cooldowns that follow; a batch MISP answers ends it, and so does the group's event lookup when it returns. A `Retry-After` wait is cut to the time left, the lookups after a 5xx get timeouts of at most the time left, and no batch starts once its throttle pause and the cooldown due would end at or after the cap. The cap never cuts a request short: a batch request has 30 s to connect and a 300 s read timeout (each wait for data, not the whole answer). The event and part lookups and a new part's creation stop retrying at the cap but keep their full timeouts, a new part is created after the last check before its first batch, and the listings (no retries) and the refresh of re-reported indicators are not limited by the cap, so a MISP that answers slowly can keep a push going past it, most of all through the parts of a large NVD day (event split). When it is spent the push stops: the items not sent count as failed, `[MISP-PUSH-STOPPED]` names the stop, `EdgeGuardMispPushStopped` fires, and the run goes on; the next runs send the items, since no collector moves its state past them ([COLLECTORS.md § MISP push](COLLECTORS.md#misp-push-attribute-types-and-characters)). 15 minutes is a quarter of `collect_otx`'s limit (1 hour). The writers of the scheduled `collect_otx` and `collect_cisa_ics` (limit 2 hours) are given their task's end, so a failing streak there also ends 10 minutes before its task's limit (at least 60 s). Raise it while a MISP that recovers slowly should be waited for; `0` lets a failing push run until the task's `execution_timeout` kills it, which saves nothing. |
| `EDGEGUARD_MISP_PUSH_MAX_FAILING_SEC_BASELINE` | `3600` | The same for the baseline's writer, whose OTX and NVD pushes run hours into a 5-hour task: a failing streak also gets at most the time until 10 minutes before the task's `execution_timeout` ends (at least 60 s). The 10 minutes leave room for a batch request in flight whose answer comes within its timeouts, so a push stopped in time lets the collector return its status; a streak that starts in the task's last minutes (the 60 s floor), an answer that keeps arriving slowly, and the requests the cap does not cut short or does not limit can still take the task to its end. |
| `EDGEGUARD_MISP_REFRESH_LAST_SEEN_DAYS` | `30` | A re-reported indicator's MISP copy is edited once it is older than this many days (`0` = never). A larger value means fewer edits. |
| `EDGEGUARD_MISP_REFRESH_MAX_PER_RUN` | `2000` | Most such edits per run (`0` = no cap); the rest wait for the next runs. |
| `EDGEGUARD_MISP_REFRESH_MAX_SECONDS` | `600` | Longest time a run spends on them (`0` = no limit). |
| `EDGEGUARD_MISP_PREFETCH_EXISTING_ATTRS` | `true` | Master switch of the duplicate check before a push: existing `(type, value)` on the target event (its count also drives the adaptive tier) and, with `EDGEGUARD_MISP_CROSS_EVENT_DEDUP` (default `true`), among the attributes that carry the source's tag in any MISP event. **Leave on** — the adaptive scaling tier resolution depends on `existing_attrs_count` which is computed from the prefetch result, and the event split takes a part's size from it (with prefetch off, from the event's `attribute_count` alone; without a count the part counts as empty and can take up to one more limit). With prefetch off, the writer has no per-event size signal for an event it does not split (OTX, or every event with the split off) and falls back to the configured default batch/throttle for it, which is the non-adaptive behaviour the scaling exists to avoid. Turning it off only makes sense if you have an external dedup layer (rare). |

### Adaptive scaling tiers (the rule EdgeGuard applies per event)

| Existing event size | batch_size | throttle |
|---|---|---|
| `< 50 000` attrs | configured (default 500) | configured (default 5s) |
| `50 000 – 100 000` | `min(100, configured)` | `max(15s, configured)` |
| `>= 100 000` | `min(50, configured)` | `max(30s, configured)` |

Per-event, not per-collector — so an OTX run pushing into a
small CISA event uses default batching.

---

## Prometheus metrics

| Metric | Labels | Meaning |
|---|---|---|
| `edgeguard_misp_push_permanent_failure_total` | `source` | Each increment = one batch (default 500 attrs) that still failed with HTTP 5xx or 429 after `@retry_with_backoff(max_retries=3)` exhausted (four attempts, fewer when the push's cap on failure time cut them short). Of it, the attributes MISP does not hold count as failed: after a 5xx the writer looks the batch up in the event, and after a 429, or when that lookup fails, the whole batch counts as failed. A batch MISP stored in full despite a 5xx counts as pushed and is not counted here (`[STORED-AFTER-5XX]`). **Non-zero rate is the operator signal that backend is undersized.** Labelled by `source` only, without `event_id`, to keep cardinality bounded — each MISP run creates a date-stamped event, which would generate one new time series per source per day. |
| `edgeguard_misp_push_backoff_triggered_total` | `source` | Each increment = EdgeGuard entered an extended cooldown (up to 5 min by default; MISP answering a light request ends it) after N consecutive 5xx failures. Distinguishes "occasional flap" from "sustained backend overload." |
| `edgeguard_misp_push_stopped_total` | `source` | Each increment = one push that stopped because MISP kept failing for longer than its cap (`EDGEGUARD_MISP_PUSH_MAX_FAILING_SEC`, `EDGEGUARD_MISP_PUSH_MAX_FAILING_SEC_BASELINE`); its items not sent count as failed and are not counted in `edgeguard_misp_push_permanent_failure_total`. |

### Alert rules (shipped)

The three rules ship in `prometheus/alerts.yml` (group
`edgeguard_pipeline_observability`), one series per `source`:

```yaml
- alert: EdgeGuardMispBatchPermanentFailure
  expr: sum by (source) (rate(edgeguard_misp_push_permanent_failure_total[5m])) > 0
  for: 5m
  labels:
    severity: critical

- alert: EdgeGuardMispPushStopped
  expr: |
    sum by (source) (increase(edgeguard_misp_push_stopped_total[1h])) > 0
    or
    (
      sum by (source) (edgeguard_misp_push_stopped_total) > 0
        unless
      sum by (source) (edgeguard_misp_push_stopped_total offset 1h)
    )
  for: 0m
  labels:
    severity: critical

- alert: EdgeGuardMispSustainedBackoff
  expr: sum by (source) (increase(edgeguard_misp_push_backoff_triggered_total[15m])) > 1
  for: 15m
  labels:
    severity: warning
```

A push increments `edgeguard_misp_push_stopped_total` at most once, so
its rule fires on one increment: `increase()` over an hour, and the
second clause for a series that has just been created (`increase()` is 0
for it). See [RUNBOOK.md](RUNBOOK.md), "MISP push stopped (MISP kept
failing)".

Do not use `rate(...) > 1` for the backoff rule: `rate()` is per
second, so that expression means more than one cooldown per second
(900 per 15 minutes) and in practice never fires.

---

## Symptom → setting cheat-sheet

| What you see | What's wrong | What to change |
|---|---|---|
| HTTP 500 on every batch over a certain size | PHP `memory_limit` or `post_max_size` too small | `memory_limit = 4096M`, `post_max_size = 256M` |
| `[STORED-AFTER-5XX]` on every batch to one event (the OTX event of a long baseline) | MISP saves the batch, then runs out of PHP memory building its answer, which lists the whole event ([Event size](#event-size)) | `memory_limit = 4096M`; nothing is lost, the writer counted the batches as pushed |
| HTTP 500 with MySQL "Lost connection" or "Lock wait timeout" | InnoDB buffer pool too small for the attribute table | `innodb_buffer_pool_size = 4G`, `innodb_log_file_size = 512M` |
| HTTP 500 with "MySQL has gone away" | `max_allowed_packet` rejecting the JSON | `max_allowed_packet = 256M` |
| HTTP 504 / Apache hangs after ~30s | `max_execution_time` truncating the PHP | `max_execution_time = 600` |
| `Trying to access array offset on value of type null` | MISP attribute payload rejected as too many vars | `max_input_vars = 50000` |
| Push completes but only some attributes saved | Values the event already held, skipped by the writer before the push (`attrs_skipped_existing`), or values MISP answered HTTP 200 for without storing them: one an earlier request stored in another case (names, URLs and the other types whose case MISP keeps) or one failing MISP's validation (`[UNCONFIRMED]`, `attributes_unconfirmed`) | No action for the skipped values; for `[UNCONFIRMED]` lines see [AIRFLOW_DAGS.md](AIRFLOW_DAGS.md), MISP push accounting |
| MISP container restarts mid-push | Apache prefork OOMing the container | Raise the Docker compose `mem_limit` for `misp` AND apply the PHP / MySQL settings above |

---

## Rollback — if a tuning change makes things worse

The settings here are field-tested for the documented workload, but
host hardware varies. If after applying you see the MISP container
swapping, the host OOMing, or the `edgeguard_misp_push_permanent_failure_total`
rate going up rather than down, roll back in this order:

1. **Halve `innodb_buffer_pool_size`** first (it's the biggest RAM
   consumer; 4G → 2G). Restart `misp-db`.
2. If still bad, **halve `memory_limit`** (4096M → 2048M). Restart `misp`.
3. If still bad, revert `php.ini` and `my.cnf` to the previous values
   from your container image (typically `memory_limit=512M`,
   `innodb_buffer_pool_size=128M`).
4. With the backend fully reverted, raise EdgeGuard's caution by
   setting:
   ```bash
   EDGEGUARD_MISP_LARGE_EVENT_THRESHOLD=10000   # default 50000
   EDGEGUARD_MISP_PUSH_BATCH_SIZE=100           # default 500
   EDGEGUARD_MISP_BATCH_THROTTLE_SEC=15.0       # default 5.0
   ```
   Set them in the Airflow worker's environment (`.env` on Compose;
   `docker-compose.yml` forwards all three).
   This makes EdgeGuard work *with* the un-tuned MISP. It is slower
   (a 730-day baseline that takes 4 h against a tuned MISP takes
   8–10 h) but correctness is preserved.
5. File a host-capacity ticket. The combination of a >150K-attribute
   single event and a sub-8GB MISP host is unsustainable for a
   production deployment.

The `edgeguard_misp_push_backoff_triggered_total` metric is the
single best signal that you're in this hole — if it's non-zero
after the tuning is applied, the tuning isn't sufficient for your
host.

---

## Event size

The writer continues a source/date event in `EdgeGuard-<source>-<date>-part2`,
`-part3`, ... once it holds `EDGEGUARD_MISP_EVENT_SPLIT_ABOVE` (default
20000) attributes, each part holding at most that many, so a part loads with
one `/events/view` and, with the default thresholds, never reaches the
adaptive tiers above (an `EDGEGUARD_MISP_LARGE_EVENT_THRESHOLD` lowered below
the split, such as the 10000 of the small-host settings, applies them to
parts too). A (source, date) group with an attribute that names an OTX
report is not split, because the sync links report items only within one
event: the OTX event of a 365–730 day baseline passes 50K attributes, and
the adaptive batching and the server settings above apply to it, as to
every event with the split off. An event of an earlier day takes no new
attributes, only in-place edits, which `EDGEGUARD_MISP_BATCH_THROTTLE_SEC`
paces without the tiers
([COLLECTION_AND_SYNC_LIMITS.md § MISP event parts](COLLECTION_AND_SYNC_LIMITS.md#misp-event-parts)).
Splitting OTX events needs the sync to link report items across the parts
of a day:
[ROADMAP.md § Collection depth and scale](ROADMAP.md#collection-depth-and-scale).

MISP answers a push with the whole event (every attribute it holds), so an
event can outgrow the answer before it outgrows the store: MISP saves the
batch, runs out of PHP memory building the answer and responds HTTP 500.
The answer, and every view of the event, also carries the event's Event
Reports in full (the largest CISA ICS record is about 940 KB). So the
collectors write their report records after their items. When the day's event
holds more attributes than `EDGEGUARD_MISP_EVENT_SPLIT_ABOVE` (`0` = never),
new records go to `EdgeGuard-<source>-<date>-reports` instead; a revised
record is edited where MISP holds it
([MISP_SOURCES.md § Report records](MISP_SOURCES.md#report-records-event-reports)).
The answer grows with the event, so once an event passes the size its PHP
`memory_limit` can answer, every further batch to it ends this way: with
`memory_limit = 2048M` that happened on every batch to an OTX event past
about 148,800 attributes (730-day baseline of 2026-11-01). After a 5xx the
writer therefore looks the batch's values up in the event
(`attributes/restSearch` by `eventid` and value). A batch MISP holds in full
counts as pushed and is not sent again: a WARNING `[STORED-AFTER-5XX]`, the
writer stat `batches_stored_after_5xx` and a note on the push summary line.
Of a batch whose retries all fail, only the attributes MISP does not hold
count as failed. When the lookup fails too, the batch is retried; when every
retry fails and the lookup after the last one gives no answer, every attribute
of the batch counts as failed. `[STORED-AFTER-5XX]` on every batch means the event is past what
MISP can answer: raise `memory_limit` (the TL;DR's 4096M) so the pushes
answer 200 again and each batch is checked against the stored event.

---

## References

- Adaptive scaling: `src/collectors/misp_writer.py` (`MISPWriter.push_items`)
- Report records: `src/collectors/misp_writer.py` (`MISPWriter.push_reports`)
- MISP upstream tuning notes:
  https://misp.github.io/MISP/INSTALL.ubuntu2204/#performance-tuning
- PHP `memory_limit`: https://www.php.net/manual/en/ini.core.php
- InnoDB `innodb_buffer_pool_size`:
  https://dev.mysql.com/doc/refman/8.0/en/innodb-buffer-pool-resize.html

---

_Last updated: 2026-12-25_

## History

- 2026-12-25 — The three `EDGEGUARD_MISP_REFRESH_*` settings are in the table.
- 2026-11-08 — `EDGEGUARD_MISP_PUSH_MAX_FAILING_SEC`: the writer of the scheduled `collect_cisa_ics` (two hours) is given its task's end too, so a failing streak there also ends 10 minutes before the task's limit. `EDGEGUARD_MISP_REPORT_THROTTLE_SEC` (0.1 s) in the knob table: the pause between the report records of one `push_reports` call. Event size: the push answer and every event view carry the event's Event Reports, so records are written after the items, and new records of a day whose event is above the split go to the `-reports` event.
- 2026-11-07 — `EDGEGUARD_MISP_PUSH_MAX_FAILING_SEC`: the writer of the scheduled `collect_otx` is given its task's end, so a failing streak there also ends 10 minutes before the task's limit.
- 2026-11-03 — `EDGEGUARD_MISP_PUSH_MAX_FAILING_SEC` (900 s) and `EDGEGUARD_MISP_PUSH_MAX_FAILING_SEC_BASELINE` (3600 s, and 10 minutes before the baseline task's end): a push stops once MISP has kept failing that long, counts the items not sent as failed and lets the run go on, with `edgeguard_misp_push_stopped_total` and the alert `EdgeGuardMispPushStopped` (critical). Nothing stopped a push before, so a long push against a failing MISP ran until the task was killed. A batch has three retries (four attempts; it had five), and a cooldown ends early when MISP answers a light request, whose time counts toward the cooldown.
- 2026-11-02 — `edgeguard_misp_push_permanent_failure_total`: of a counted batch only the attributes MISP does not hold count as failed, and a batch MISP stored in full despite a 5xx is not counted (the row called every counted batch lost). Troubleshooting: a push that saved only some attributes is told apart into values skipped before the push and values MISP did not store (`[UNCONFIRMED]`) (the row named MISP's silent dedup only). Event size: the text states why every further batch to an event past that size fails, and how a batch counts when the lookup fails too (it said "as before").
- 2026-11-02 — Event size: MISP answers a push with the whole event and an event can outgrow that answer (HTTP 500 after the save; with 2048M, an OTX event past about 148,800 attributes on 2026-11-01); the writer looks a batch up after a 5xx and counts what MISP holds as pushed (`[STORED-AFTER-5XX]`); a row in the cheat-sheet.
- 2026-10-25 — Event size and audience: the writer continues a source/date event in `-partN` events of at most `EDGEGUARD_MISP_EVENT_SPLIT_ABOVE` (default 20000) attributes, except a group with OTX report ids, so the OTX event is the baseline event past 50,000 attributes; with the default thresholds no part reaches the adaptive tiers (a lowered `EDGEGUARD_MISP_LARGE_EVENT_THRESHOLD` applies them to parts); a knob row for the split, and the prefetch row says the split reads a part's size from it (the page said a baseline writes one event per source, URLhaus one event of about 63,000 URLs, and partitioning is planned).
- 2026-10-25 — Audience: URLhaus (its whole `recent.csv` export in one baseline event, about 63,000 URLs on 2026-10-24) named among the sources whose baseline events pass 50,000 attributes; ThreatFox (at most 10,000 IOCs per run) removed from them.
- 2026-10-23 — The page names no deployed MISP image: it said `harvarditsecurity/misp:latest` is deployed, which the repository cannot verify; the README points here for the MISP server settings; the planned event sharding (a shard per 25K attributes) gave way to a pointer to ROADMAP.md, which lists the partitioning of large baseline events by date range.
- 2026-10-17 — The reference `php-overrides.ini` for `coolacid` documented with its larger values (8G, 512M, 3600 s; for hosts with 16 GB or more), where the page said the values were identical for both images; `EDGEGUARD_MISP_BATCH_THROTTLE_SEC` also paces the CISA KEV in-place edits and the `last_seen` refresh; `EDGEGUARD_MISP_PREFETCH_EXISTING_ATTRS` described as the master switch of the per-event and cross-event duplicate checks; the alert rules shown as shipped in `prometheus/alerts.yml` (the documented backoff rule `rate(...) > 1` never fired); `docker-compose.yml` forwards `EDGEGUARD_MISP_PREFETCH_EXISTING_ATTRS` and the four threshold and back-off settings (a value set in `.env` for those five had not reached the container, so the code defaults applied); main text limited to current behaviour, with the change history in this section.
- 2026-10-15 — NVD incremental runs sleep `EDGEGUARD_MISP_BATCH_THROTTLE_SEC` after every 50 attribute edits.
- 2026-04-21 — First version, with adaptive batch size and throttle per event, the extended back-off and the two push metrics (the failure metric without an `event_id` label), after the 730-day baseline of 2026-04-21 in which the default MISP container answered HTTP 500 to most batch pushes above about 50K attributes per event and about 11,500 OTX and NVD attributes were lost (triage in `docs/flow_audits/09_comprehensive_audit.md`).
