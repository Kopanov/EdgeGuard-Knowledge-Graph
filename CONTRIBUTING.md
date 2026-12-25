# Contributing & pull requests

## Before you open a PR

Use **Python 3.12+** (see `pyproject.toml` `requires-python`; CI uses 3.12).

1. **Install dev deps:** `pip install -r requirements-dev.txt`
2. **Lint & format:** `make lint` (or `ruff check` / `ruff format --check` as in CI)
3. **Types (optional but recommended):** `make type-check` (checks `src/`; CI runs Mypy on `src/` and `scripts/`)
4. **Tests:** `make test` — same env vars as CI (`NEO4J_*`, `MISP_*` dummies are set by the Makefile)

CI runs **Ruff**, **Mypy** (`src/` and `scripts/`), **pytest** (with coverage floor 88% over all of `src/`), **promtool** and **amtool** (the Prometheus configuration with the alert rules, and the Alertmanager configuration), the **Neo4j integration** tests (`tests/*_neo4j.py` and the query catalogue `tests/test_cypher_query_catalog.py`, run against a throwaway Neo4j with APOC; locally they skip unless `EDGEGUARD_IT_NEO4J_URI`, with `EDGEGUARD_IT_NEO4J_USER` and `EDGEGUARD_IT_NEO4J_PASSWORD`, names such a database, and they refuse a database that holds nodes they did not write), **Docker builds** of both images with **Trivy** image scans, and **pip-audit** — see [`.github/workflows/ci.yml`](.github/workflows/ci.yml).

CI names each integration test file on the pytest line of the `Run the integration tests` step in `.github/workflows/ci.yml`: add a new `tests/*_neo4j.py` there in the same pull request (`tests/test_campaign_shared_malware.py::test_ci_runs_every_integration_test` fails otherwise).

## Writing tests

- **Nothing in the checkout.** Autouse fixtures in `tests/conftest.py` give every test its own baseline lock path (`EDGEGUARD_BASELINE_LOCK_PATH`), baseline checkpoint directory, pipeline lock path, state directory (`EDGEGUARD_STATE_DIR`), destructive-operations audit trail (`EDGEGUARD_DESTRUCTIVE_OPS_AUDIT_PATH`) and pipeline metrics file under pytest's temporary directory; a test of one of these paths sets its own. A test that reloads `baseline_checkpoint` or calls `monkeypatch.undo()` puts the checkpoint paths back into the checkout and fails at teardown; use `monkeypatch.context()` for a local undo. A run started with `PYTHONDONTWRITEBYTECODE=1` leaves no `__pycache__` in the checkout: a test that starts Python with an environment of its own keeps that variable in it, and one that starts Python with `-I`, which ignores the variable, turns bytecode off itself (`-B`); otherwise the child writes `__pycache__` next to the modules it imports from `src/` or `scripts/`.
- **Any file order.** Tests must pass in any order of the test files; check with the reverse order (`pytest $(ls tests/test_*.py | sort -r)`), since CI runs one order only. A test that needs fresh copies of modules calls `drop_modules_for_test(monkeypatch, *names)` from `tests/stub_cleanup.py`, which puts `sys.modules` back after the test, instead of deleting entries or reloading a module in place. Stand-in modules are installed inside `sys_modules_restored()`, and a DAG file is imported inside `dag_module_import()`, which skips the test only where Airflow is not installed.
- **Any start time.** A test run may cross midnight UTC. Where the code derives a UTC day that tests compare, it reads the clock in one function: `misp_writer._event_date` (the event names `EdgeGuard-<source>-<YYYY-MM-DD>`), `virustotal_budget._today` (the ledger's day), `abuseipdb_collector._cache_clock` (the blacklist cache's day and age) and `finance_feed_collector._utc_today` (the Feodo activity window). A test that compares such a day, or runs the code twice and expects the same day, pins that function with an autouse fixture to one value: the day or time read once at import (`TODAY`, `NOW`), or a fixed date. Each of these functions keeps one test that runs it without the pin (`tests/test_utc_clock_reads.py`): it reads the UTC clock just before and just after the call and accepts either day, in a time zone whose date differs from UTC, so a wrong or local clock read still fails.

## CLI and version behavior

- **`edgeguard version`** / **`edgeguard update`** — covered by `tests/test_edgeguard_cli_light.py` (update path mocks `subprocess.call` so `install.sh` is not executed in CI).
- **CalVer** — bump `[project].version` in `pyproject.toml` only when cutting a release; see [`docs/VERSIONING.md`](docs/VERSIONING.md).

## Documentation

Every document in the repository follows one convention:

- **Main text: current behavior, present tense.** The body of a document is a guide to how the system works today: settings, defaults, limits, commands, procedures, known limits, and the rationale for them ("because …"). It carries no pull request or issue numbers, no change dates, and no before/after narration.
- **Dates that are data stay.** A measurement stated with the dataset it came from, an external version (for example Airflow 3.4.1 or MISP 2.4.177), and a reference-data version are part of the main text.
- **Changes go to History.** Each change is recorded as a dated entry, newest first, one line each (`- YYYY-MM-DD — <what changed and why>`), in the document's `## History` section at the end, directly below a single `_Last updated: YYYY-MM-DD_` line. An entry whose day is not known carries `YYYY-MM` and follows the dated entries of that month.
- **The README has no History.** `README.md` ends with its single `_Last updated: YYYY-MM-DD_` line and carries no `## History` section; every other document keeps its History.
- **Planned work lives in [`docs/ROADMAP.md`](docs/ROADMAP.md).** Other documents describe the current behavior and state its limits; the roadmap is the one document whose main text may link the open GitHub issue that tracks an item.
- **No procedures for data written by earlier versions.** After larger changes the project wipes MISP and Neo4j and runs a fresh baseline, so the documents describe a fresh deployment only: repairs and one-off migrations of data kept across an upgrade are not documented (git history keeps earlier procedures). A change that a reader needs in order to understand the current system is recorded as one dated History line.
- **Historical records keep their text.** `docs/flow_audits/`, `migrations/*.md`, `docs/DOCUMENTATION_AUDIT.md` and the Sprint 1 pages `docs/demo.html` and `docs/architecture_presentation.html` record a past state; each opens with a one-line note that points to the current document. A design proposal is not kept once it is implemented: what stays true moves into the current document and git history keeps the proposal.

When a heading changes, its anchor changes too: update every link to the old anchor in the same pull request.

## Commits

Use clear messages (e.g. `test: add CLI smoke tests`, `ci: run PR workflow for all branches`). No secrets or real API keys in commits.

## Generated Airflow files (local installs)

If you run Airflow on the host (not only via repo `docker-compose.yml`), **do not commit** local metadata database files (Apache Airflow may create one in `AIRFLOW_HOME`), or any generated secrets/config you copy out of the container. Prefer Docker Compose metadata (**`airflow_postgres`**) for a clean, team-aligned setup. `airflow.cfg` and `webserver_config.py` remain listed in `.gitignore` for typical local layouts.

---

_Last updated: 2026-12-25_

## History

- 2026-12-25 — CI: coverage floor 88% over all of `src/`, `promtool` and `amtool`, and the query catalogue runs on the throwaway Neo4j.
- 2026-12-19 — CI names each integration test file in its integration step; the guide says to add a new `tests/*_neo4j.py` there.
- 2026-11-28 — Writing tests: a test that starts Python with an environment of its own keeps `PYTHONDONTWRITEBYTECODE=1`, and one that starts it with `-I` turns bytecode off itself, so a run with that variable leaves no `__pycache__` in the checkout.
- 2026-11-28 — Writing tests: a test run that crosses midnight UTC passes; the guide names the functions through which the code reads a UTC day, how a test pins them, and the one test per function that runs it without the pin.
- 2026-11-02 — Historical records: the Sprint 1 pages `docs/demo.html` and `docs/architecture_presentation.html` are listed with them. Writing tests: the per-test temporary paths of `tests/conftest.py`, the module helpers of `tests/stub_cleanup.py` and the file-order rule. CI runs the Neo4j integration tests (`tests/*_neo4j.py`), which skip locally without a throwaway database (the checklist named one integration test).
- 2026-10-23 — `README.md` carries only its `_Last updated` line, without a History section; planned work lives in `docs/ROADMAP.md` (created with this rule), the one document that may link the issue tracking an item.
- 2026-10-18 — The STIX exporter design proposal left the historical records: its current content moved into docs/RESILMESH_QUICKSTART_STIX.md and the proposal was deleted; an implemented proposal is not kept.
- 2026-10-18 — Documents no longer keep procedures for data written by earlier versions; the project re-baselines after larger changes.
- 2026-10-18 — A History entry whose day is not known carries `YYYY-MM`.
- 2026-10-17 — Added the documentation convention (current behavior in the present tense, dated History entries, an appendix for data written by earlier versions, historical records marked as such) and renamed the section "New CLI / version behavior" to "CLI and version behavior".
- 2026-10-17 — The CI and versioning links resolve from the repository root; the CI list names the Neo4j integration job, the Trivy scans of both images, and Mypy's scope (`src/` and `scripts/` in CI, `src/` in `make type-check`).
- 2026-03-20 — Earlier revision of the guide; no change details recorded.
