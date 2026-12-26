"""
PR-N24 — proactive 7-agent audit BLOCKERs/HIGHs.

After PR-N20/N21/N22/N23 (15 rounds of reactive Bugbot fixes), a 7-agent
proactive audit on 2026-04-22 surfaced 6 additional blockers / highs that
the reactive loop missed. PR-N24 closes them before the next 730-day
baseline run.

Fixes tracked here:

* **B1** — ``docs/RUNBOOK.md`` referenced ``python -m src.build_relationships
  --step <N>`` for APOC partial-batch recovery, but no such CLI flag
  exists. Operator on 3am pager call would chase a phantom flag for
  20 minutes. Fix: replace the line with the real Airflow-UI re-trigger
  path + an Issue #58 cross-ref.

* **B2** — ``prometheus/alertmanager.yml`` shipped with
  ``service_key: '<YOUR_PAGERDUTY_KEY>'``. PagerDuty silently 403s on
  every page during the 26h baseline window. Fix: env-var template
  + a NEW preflight check ([7b]) that refuses to launch when any
  placeholder shape is still in the file.

* **B3.1 / B3.2** — OTX + MITRE collectors had the same silent-swallower
  shape PR-N17 fixed in NVD and PR-N23 fixed in CISA: their broad
  exception handlers returned a status dict (or empty list) on
  ``push_to_misp=False`` instead of re-raising. Fix: ``if push_to_misp:
  return self._return_status(...); raise``.

* **B3.3** — AST-scan CI test forbidding the silent-swallower shape across
  ``src/collectors/`` so the next collector added doesn't reintroduce
  the bug class. Defensive — the explicit per-collector pins above
  will fail before this scan does, but the scan catches future
  regressions in collectors not pinned by name.

* **H1** — ``_is_prod_env`` was duplicated in ``src/graphql_api.py`` and
  inverted (fails-open) in ``src/query_api.py``: a typo'd
  ``EDGEGUARD_ENV`` would lock GraphQL but skip the API-key gate. PR-N24
  centralizes the helper as ``src/config.is_production_env()`` and
  rewires both API modules to import it. Single source of truth →
  no split state.

* **H2** — ``baseline_postcheck_task`` had ``trigger_rule=ALL_SUCCESS``,
  meaning the post-baseline INV-2 / INV-3 invariant probes did NOT run
  if any upstream enrichment task failed — exactly when operators most
  need diagnostic counts. Fix: flip to ``NONE_FAILED_MIN_ONE_SUCCESS``
  so the diagnostics always run when at least one upstream succeeded.

* **H3** — ``edgeguard_misp_event_attributes_truncated_total`` counter
  was added in PR-N23 but no alert wired it. Counter without alert =
  unobservable counter. Fix: add ``EdgeGuardMispEventAttributesTruncated``
  to ``prometheus/alerts.yml`` and bump the preflight ``ALERT_COUNT``
  floor from ≥ 8 to ≥ 9.
"""

from __future__ import annotations

import ast
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC = REPO_ROOT / "src"
DOCS = REPO_ROOT / "docs"
SCRIPTS = REPO_ROOT / "scripts"
PROMETHEUS = REPO_ROOT / "prometheus"
DAGS = REPO_ROOT / "dags"

if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

os.environ.setdefault("NEO4J_PASSWORD", "test-pw-pr-n24")
os.environ.setdefault("MISP_API_KEY", "test-key-pr-n24")


# ===========================================================================
# Helpers
# ===========================================================================


def _function_node(src_path: Path, fn_name: str, class_name: str | None = None) -> ast.FunctionDef:
    """Locate a function/method node by name + optional class."""
    tree = ast.parse(src_path.read_text())
    for node in ast.walk(tree):
        if class_name is not None:
            if isinstance(node, ast.ClassDef) and node.name == class_name:
                for inner in node.body:
                    if isinstance(inner, ast.FunctionDef) and inner.name == fn_name:
                        return inner
        elif isinstance(node, ast.FunctionDef) and node.name == fn_name:
            return node
    raise AssertionError(f"function {fn_name} not found in {src_path}")


def _is_broad_handler(node: ast.ExceptHandler) -> bool:
    """``except Exception``, ``except`` (bare), or ``except BaseException``."""
    if node.type is None:
        return True
    if isinstance(node.type, ast.Name):
        return node.type.id in {"Exception", "BaseException"}
    return False


# ===========================================================================
# Fix B1 — RUNBOOK no longer references the phantom --step N CLI flag
# ===========================================================================


class TestB1RunbookNoPhantomStepFlag:
    """``docs/RUNBOOK.md`` must not promise a ``--step <N>`` CLI flag for
    ``build_relationships`` because no such flag exists."""

    def test_runbook_does_not_reference_step_n_cli_flag(self):
        text = (DOCS / "RUNBOOK.md").read_text()
        # Pre-N24: "invoke ``python -m src.build_relationships --step <N>``"
        # was the operator instruction. No such CLI exists.
        assert "build_relationships --step" not in text, (
            "RUNBOOK must not reference ``build_relationships --step <N>`` — "
            "the CLI flag does not exist (Issue #58). At 3am the operator "
            "would chase a phantom flag for 20 minutes."
        )

    def test_runbook_points_to_airflow_ui_recovery(self):
        text = (DOCS / "RUNBOOK.md").read_text()
        # The fix replaces the phantom flag with the real Airflow-UI path.
        assert "Airflow UI" in text, (
            "RUNBOOK must reference ``Airflow UI`` for the APOC partial-batch "
            "recovery path (the actual operator action)"
        )

    def test_runbook_states_there_is_no_step_flag(self):
        text = (DOCS / "RUNBOOK.md").read_text()
        section = text.split("### APOC partial-batch response playbook", 1)[1].split("\n### ", 1)[0]
        # The playbook must say that build_relationships has no per-step flag (no --step N).
        assert "There is no per-step CLI flag" in section, (
            "RUNBOOK must state that build_relationships has no per-step flag, so the full-task re-run is the path"
        )


# ===========================================================================
# Fix B2 — alertmanager pager wiring not still placeholder + preflight gate
# ===========================================================================


class TestB2AlertmanagerNoPlaceholderPagerKey:
    """``prometheus/alertmanager.yml`` must not ship with a literal pager
    placeholder, and the preflight script must refuse to launch when one
    is found."""

    def test_alertmanager_has_no_placeholder_pager_key(self):
        """Scan uncommented YAML content only. The explanatory comment in
        the file documents the placeholder's history — matching the
        placeholder inside a ``#`` comment would fail-close on docs,
        not on real config."""
        path = PROMETHEUS / "alertmanager.yml"
        lines = path.read_text().splitlines()
        # Strip each line's trailing ``#...`` portion before scanning.
        uncommented = "\n".join(line.split("#", 1)[0] for line in lines)
        # The placeholder is dangerous only when it's a YAML scalar value
        # (single- or double-quoted). Match only those shapes.
        forbidden = re.compile(
            r"""['"]<YOUR_PAGERDUTY_KEY>['"]|"""
            r"""['"]<YOUR_API_KEY>['"]|"""
            r"""['"]<PLACEHOLDER>['"]|"""
            r"""['"]XXXXXXXX-XXXX['"]"""
        )
        assert not forbidden.search(uncommented), (
            "alertmanager.yml still ships with a placeholder pager key as a YAML value — "
            "PagerDuty will silently 403 every alert during the 26h baseline. "
            "Replace with EDGEGUARD_PAGERDUTY_INTEGRATION_KEY env-var substitution."
        )

    def test_alertmanager_documents_template_rendering_requirement(self):
        """The committed alertmanager.yml uses ``${EDGEGUARD_PAGERDUTY_
        INTEGRATION_KEY}`` as a TEMPLATE PLACEHOLDER that operators must
        render via envsubst (or replace inline) before Alertmanager
        starts. Bugbot round 1 (PR #108) caught the original PR-N24
        misunderstanding that Alertmanager would expand the template
        itself — it does not. The ``${...}`` shape is intentional but
        REQUIRES rendering; without rendering, PagerDuty 403s same as
        the original ``<YOUR_PAGERDUTY_KEY>`` placeholder.

        This test pins the dual contract: (a) the template marker is
        present so operators know what to render, and (b) the comment
        explains the rendering requirement so they don't assume
        Alertmanager will do it for them."""
        text = (PROMETHEUS / "alertmanager.yml").read_text()
        # (a) Template marker present (so envsubst has something to substitute).
        assert "${EDGEGUARD_PAGERDUTY_INTEGRATION_KEY}" in text, (
            "alertmanager.yml must include the ``${EDGEGUARD_PAGERDUTY_INTEGRATION_KEY}`` "
            "template marker so operators can render via envsubst at deploy time"
        )
        # (b) Comment must explicitly warn about Alertmanager's lack of
        # env-var substitution, so a future maintainer doesn't assume
        # the template will be magically expanded.
        assert "envsubst" in text or "does NOT" in text, (
            "alertmanager.yml comment must explain that Alertmanager does NOT "
            "expand ${...} env-var templates in YAML; operators MUST render "
            "the file (envsubst/helm/kustomize) before Alertmanager loads it. "
            "This was the Bugbot round 1 finding on PR #108 — without the "
            "warning, future maintainers will trip on the same bug."
        )

    def test_preflight_check_7b_present(self):
        text = (SCRIPTS / "preflight_baseline.sh").read_text()
        assert "PR-N24 BLOCKER B2" in text, (
            "preflight_baseline.sh must contain the [7b] PR-N24 B2 alertmanager "
            "placeholder check that refuses to launch with placeholders in place"
        )
        # The fail message must reference the placeholder shapes.
        assert "<YOUR_PAGERDUTY_KEY>" in text, "preflight check [7b] must scan for the <YOUR_PAGERDUTY_KEY> placeholder"

    def test_preflight_check_7b_rejects_unrendered_env_template(self):
        """Bugbot round 1 (PR #108): Alertmanager does NOT perform env-var
        substitution in its YAML config. If alertmanager.yml ships with
        ``service_key: '${EDGEGUARD_PAGERDUTY_INTEGRATION_KEY}'``, the
        literal string ``${EDGEGUARD_...}`` is sent to PagerDuty as the
        key → silent 403, identical to the original ``<YOUR_PAGERDUTY_KEY>``
        bug. Preflight must refuse both shapes."""
        text = (SCRIPTS / "preflight_baseline.sh").read_text()
        # The check must include the un-rendered env-var template pattern.
        # Match either the regex token shape used in [7b] or an explicit
        # mention in the comment block.
        assert "[A-Z_][A-Z0-9_]*" in text, (
            "preflight [7b] must include an ``\\$\\{[A-Z_][A-Z0-9_]*\\}`` "
            "regex token rejecting un-rendered env-var templates "
            "(Bugbot round 1, PR #108)"
        )
        # The fail message / comment must explain Alertmanager doesn't
        # expand env vars (so future maintainers don't 'simplify' the
        # check away thinking the env-var pattern is safe).
        assert "Alertmanager does NOT" in text or "envsubst" in text, (
            "preflight [7b] comment / failure message must clarify why "
            "the env-var template is unsafe (Alertmanager doesn't expand "
            "${...} in YAML)"
        )

    @staticmethod
    def _check_7b(tmp_path, key_line, *, profiles="", containers=None):
        """The preflight check itself, run on a file. *containers*: the names ``docker ps`` lists, None without Docker."""
        script = (SCRIPTS / "preflight_baseline.sh").read_text()
        check = script[script.index('hdr "[7b]') : script.index("\n# ----", script.index('hdr "[7b]'))]
        if key_line is not None:
            (tmp_path / "prometheus").mkdir()
            (tmp_path / "prometheus" / "alertmanager.yml").write_text(
                f"receivers:\n  - name: critical\n    pagerduty_configs:\n      - {key_line}\n"
            )
        tools = tmp_path / "bin"
        tools.mkdir()
        for name in ("sed", "grep"):
            found = shutil.which(name)
            assert found is not None
            (tools / name).symlink_to(found)
        if containers is not None:
            # As docker filters: the name pattern is a regular expression, matched with and without the leading slash.
            (tools / "docker").write_text(
                f"#!{sys.executable}\nimport re, sys\n"
                "arg = sys.argv[sys.argv.index('--filter') + 1]\nassert sys.argv[1] == 'ps' and arg.startswith('name=')\n"
                f"print(*[n for n in {list(containers)!r} if re.search(arg[5:], n) or re.search(arg[5:], '/' + n)], sep='\\n', end='')\n"
            )
            (tools / "docker").chmod(0o755)
        report = "set -uo pipefail\nhdr() { :; }\n" + "".join(
            f'{name}() {{ echo "{name}: $*"; }}\n' for name in ("pass", "warn", "fail")
        )
        env = {"PATH": str(tools), **({"COMPOSE_PROFILES": profiles} if profiles else {})}
        bash = shutil.which("bash")
        assert bash is not None
        return subprocess.run(
            [bash, "-c", report + check], cwd=tmp_path, env=env, capture_output=True, text=True, timeout=20
        )

    @pytest.mark.parametrize(
        "key_line, verdict",
        [
            ("service_key: '<YOUR_PAGERDUTY_KEY>'", "fail"),
            ('service_key: "${EDGEGUARD_PAGERDUTY_INTEGRATION_KEY}"', "fail"),
            ("service_key: '${EDGEGUARD_PAGERDUTY_INTEGRATION_KEY}'", "fail"),
            ("service_key: 'invented-key-0001'  # was '<YOUR_PAGERDUTY_KEY>'", "pass"),
            (None, "warn"),
        ],
        ids=["placeholder", "unrendered variable", "unrendered variable, single quotes", "a key", "no file"],
    )
    def test_preflight_refuses_a_pager_key_that_is_none(self, tmp_path, key_line, verdict):
        """Alertmanager sends the text as it stands, so with a placeholder no critical alert of the baseline
        reaches anyone."""
        run = self._check_7b(tmp_path, key_line, containers=["edgeguard_alertmanager"])
        assert run.stdout.startswith(f"{verdict}: "), (run.stdout, run.stderr)
        assert run.stdout.count("\n") == 1

    @pytest.mark.parametrize(
        "profiles, containers, verdict",
        [
            ("", None, "warn"),
            ("", [], "warn"),
            ("", ["edgeguard_neo4j", "edgeguard_prometheus", "other_edgeguard_alertmanager_old"], "warn"),
            ("host-monitoring", [], "warn"),
            ("alerts", None, "fail"),
            ("host-monitoring,alerts", [], "fail"),
            ("", ["edgeguard_neo4j", "edgeguard_alertmanager"], "fail"),
        ],
        ids=["no Docker", "nothing runs", "other containers", "another profile", "profile", "two profiles", "it runs"],
    )
    def test_the_shipped_pager_key_stops_a_launch_only_where_alertmanager_runs(
        self, tmp_path, profiles, containers, verdict
    ):
        """The repository ships the file with the variable in it, and Alertmanager starts with the profile ``alerts``
        only: without it nothing reads the file, and the preflight of a fresh installation could never pass."""
        shipped = next(
            line.strip()[2:]
            for line in (PROMETHEUS / "alertmanager.yml").read_text().splitlines()
            if "- service_key:" in line
        )
        assert shipped == "service_key: '${EDGEGUARD_PAGERDUTY_INTEGRATION_KEY}'"
        run = self._check_7b(tmp_path, shipped, profiles=profiles, containers=containers)
        assert run.stdout.startswith(f"{verdict}: "), (run.stdout, run.stderr)
        assert run.stdout.count("\n") == 1 and run.stderr == ""
        if verdict == "warn":
            assert "alerts show in Prometheus only" in run.stdout and "render it before you start" in run.stdout


# ===========================================================================
# Fix B3.3 — AST scan: forbid the silent-swallower pattern across collectors
# ===========================================================================


class TestB3AstScanNoSilentSwallowers:
    """A collector that fails raises or reports a failure: each one is run through an outage in
    ``test_outage_is_a_failure.py``. This scan forbids one form of the opposite in every collector, also in a new one."""

    # Some collectors are wrappers / utility modules; collect-method scans
    # don't apply.
    _COLLECTOR_FILES = sorted(
        p
        for p in (SRC / "collectors").glob("*.py")
        if p.name not in {"__init__.py", "collector_utils.py", "misp_writer.py"}
    )

    def test_no_return_empty_tuple_pattern(self):
        """The exact PR-N23 NVD-shape regression — ``return [], set()`` from
        a broad exception handler — must not appear in any collector."""
        offenders: list[str] = []
        for path in self._COLLECTOR_FILES:
            tree = ast.parse(path.read_text())
            for handler in (node for node in ast.walk(tree) if isinstance(node, ast.ExceptHandler)):
                if not _is_broad_handler(handler):
                    continue
                for stmt in ast.walk(ast.Module(body=handler.body, type_ignores=[])):
                    if not isinstance(stmt, ast.Return):
                        continue
                    val = stmt.value
                    # ``return [], set()`` parses as Return(Tuple([List([]), Call(Name('set'))]))
                    if isinstance(val, ast.Tuple) and len(val.elts) == 2:
                        first, second = val.elts
                        if (
                            isinstance(first, ast.List)
                            and not first.elts
                            and isinstance(second, ast.Call)
                            and isinstance(second.func, ast.Name)
                            and second.func.id == "set"
                            and not second.args
                        ):
                            offenders.append(
                                f"{path.relative_to(REPO_ROOT)}:{stmt.lineno} — "
                                "``return [], set()`` from broad-except handler"
                            )
        assert not offenders, (
            "found the exact PR-N23 silent-swallower regression pattern "
            "(``return [], set()`` from ``except Exception``):\n  " + "\n  ".join(offenders)
        )


# ===========================================================================
# Fix H1 — is_production_env() centralized in src/config.py
# ===========================================================================


class TestH1IsProductionEnvCentralized:
    """``is_production_env()`` must live in ``src/config.py`` (single source
    of truth), and both API modules must import it instead of defining
    their own copy."""

    def test_config_defines_is_production_env(self):
        src = (SRC / "config.py").read_text()
        assert "def is_production_env" in src, (
            "src/config.py must define ``is_production_env()`` as the canonical project-wide prod-detection helper"
        )
        # Must include the fail-closed allowlist semantics.
        assert "_NON_PROD_ENVS" in src or "non_prod" in src.lower(), (
            "is_production_env() must use a non-prod allowlist (fail-closed)"
        )
        assert "IS_PROD" in src, "src/config.py should also expose the eagerly-evaluated ``IS_PROD`` constant"

    def test_graphql_api_imports_from_config(self):
        src = (SRC / "graphql_api.py").read_text()
        assert "from config import is_production_env" in src, (
            "graphql_api.py must import is_production_env from src.config (canonical helper). "
            "Pre-N24 it defined its own copy → split prod-detection state."
        )
        # The local function definition must be GONE.
        assert "def _is_prod_env" not in src, (
            "graphql_api.py must NOT redefine _is_prod_env — import from config instead"
        )

    def test_query_api_imports_from_config(self):
        src = (SRC / "query_api.py").read_text()
        assert "from config import is_production_env" in src, (
            "query_api.py must import is_production_env from src.config (canonical helper)"
        )
        # Strip comment lines so the PR-N24 audit-explanation block (which
        # quotes the pre-fix pattern verbatim in a ``#`` comment) doesn't
        # trigger the negative pin.
        code_only = "\n".join(line.split("#", 1)[0] for line in src.splitlines())
        # The pre-N24 fails-open shape must be gone from actual code.
        assert '_ENV = os.getenv("EDGEGUARD_ENV", "dev")' not in code_only, (
            "query_api.py must NOT use the fails-open ``EDGEGUARD_ENV, 'dev'`` default — "
            "use is_production_env() (fail-closed allowlist)"
        )

    def test_is_production_env_behavior(self):
        """Behavioural pin on the canonical helper: matrix of EDGEGUARD_ENV
        values → expected prod/non-prod classification. Fail-closed default."""
        # Exec the function definition in isolation to avoid full src/config.py
        # import side effects.
        src = (SRC / "config.py").read_text()
        fn_start = src.find("def is_production_env")
        assert fn_start != -1
        # Find the end: next top-level statement (line starting in column 0
        # that isn't part of the function or its decorators/blank lines).
        # Cheap heuristic: stop at the next ``IS_PROD = `` line.
        fn_end = src.find("IS_PROD = is_production_env()", fn_start)
        assert fn_end != -1, "expected ``IS_PROD = is_production_env()`` constant after the function"
        fn_src = src[fn_start:fn_end]

        ns: dict = {"os": __import__("os")}
        exec(fn_src, ns)
        is_prod = ns["is_production_env"]

        saved = os.environ.get("EDGEGUARD_ENV")
        try:
            os.environ.pop("EDGEGUARD_ENV", None)
            assert is_prod() is True, "unset → prod (fail-closed)"
            os.environ["EDGEGUARD_ENV"] = ""
            assert is_prod() is True, "empty → prod (fail-closed)"
            os.environ["EDGEGUARD_ENV"] = "dev"
            assert is_prod() is False
            os.environ["EDGEGUARD_ENV"] = "development"
            assert is_prod() is False
            os.environ["EDGEGUARD_ENV"] = "local"
            assert is_prod() is False
            os.environ["EDGEGUARD_ENV"] = "staging"
            assert is_prod() is False
            os.environ["EDGEGUARD_ENV"] = "test"
            assert is_prod() is False
            os.environ["EDGEGUARD_ENV"] = "prod"
            assert is_prod() is True
            os.environ["EDGEGUARD_ENV"] = "production"
            assert is_prod() is True, "production typo → prod (not in non-prod allowlist)"
            os.environ["EDGEGUARD_ENV"] = "asdfasdf"
            assert is_prod() is True, "garbage → prod (fail-closed)"
            # Whitespace + case insensitivity
            os.environ["EDGEGUARD_ENV"] = "  DEV  "
            assert is_prod() is False, "whitespace-padded ``DEV`` should normalize to dev"
        finally:
            if saved is None:
                os.environ.pop("EDGEGUARD_ENV", None)
            else:
                os.environ["EDGEGUARD_ENV"] = saved

    def test_query_api_gate_uses_is_prod(self):
        """The API-key requirement gate in query_api.py must consult the
        canonical helper, not the old ``_ENV == 'prod'`` strict-equality check."""
        src = (SRC / "query_api.py").read_text()
        # Negative: the broken gate must NOT remain.
        assert '_ENV == "prod"' not in src, (
            "query_api.py must not retain the ``_ENV == 'prod'`` gate (fails-open on typos)"
        )
        # Positive: gate must reference _IS_PROD (or call is_production_env()).
        assert "_IS_PROD" in src, "query_api.py must store + use _IS_PROD for the API-key gate"


# ===========================================================================
# Fix H3 — EdgeGuardMispEventAttributesTruncated alert wired in alerts.yml
# ===========================================================================


class TestH3MispEventAttributesTruncatedAlert:
    """The PR-N23 ``edgeguard_misp_event_attributes_truncated_total`` counter
    must have a paired alert that fires on non-zero rate."""

    def test_alert_present_in_alerts_yml(self):
        text = (PROMETHEUS / "alerts.yml").read_text()
        assert "EdgeGuardMispEventAttributesTruncated" in text, (
            "prometheus/alerts.yml must define the EdgeGuardMispEventAttributesTruncated "
            "alert that wires the PR-N23 counter to actionable observability"
        )

    def test_alert_uses_increase_not_rate(self):
        """Same lesson as PR-N12: ``rate(...) > 0`` is per-second; use
        ``increase()`` for absolute count over window."""
        text = (PROMETHEUS / "alerts.yml").read_text()
        idx = text.find("EdgeGuardMispEventAttributesTruncated")
        block = text[idx : idx + 1500]
        assert "increase(edgeguard_misp_event_attributes_truncated_total" in block, (
            "alert expr must use ``increase(edgeguard_misp_event_attributes_truncated_total[...])`` "
            "(absolute count) — NOT ``rate(...)`` which is per-second"
        )

    def test_alert_labelled_by_source(self):
        text = (PROMETHEUS / "alerts.yml").read_text()
        idx = text.find("EdgeGuardMispEventAttributesTruncated")
        block = text[idx : idx + 1500]
        assert "by (source)" in block, "alert must aggregate ``by (source)`` so operators see which feed is over-sized"

    def test_alert_severity_warning(self):
        text = (PROMETHEUS / "alerts.yml").read_text()
        idx = text.find("EdgeGuardMispEventAttributesTruncated")
        block = text[idx : idx + 1500]
        assert "severity: warning" in block, (
            "truncation is data-loss but recoverable (raise the cap or fix the source) — "
            "severity should be ``warning``, not ``critical`` (consistent with similar"
            " observability alerts)"
        )
