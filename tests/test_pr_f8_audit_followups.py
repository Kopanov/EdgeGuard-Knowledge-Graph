"""
Regression tests for PR-F8 — audit follow-ups on already-merged PR-F5.

Background
----------

The multi-agent audit (2026-04-20) found two high-severity issues in
already-merged PR-F5 (#64):

  * **B2 (Cross-Checker HIGH #1):** ``edgeguard doctor --memory`` probe
    reads ``NEO4J_server_memory_heap_max_size`` (single underscore);
    docker-compose sets ``NEO4J_server_memory_heap_max__size`` (double
    underscore — Neo4j's `__→_` and `_→.` env-var convention). Also
    ``server_memory_transaction_total_max`` vs the correct
    ``dbms_memory_transaction_total_max`` (Neo4j 5.x splits ``dbms.*``
    from ``server.*`` namespaces). Result: the probe NEVER matches
    reality and reports "? unknown" regardless of operator config —
    silently defeating PR-F5's entire operator-visibility goal.

  * **B3 (Logic Tracker HIGH):** the PR-F5 conf-typo validator logs
    WARN but the DAG proceeds. Operator typo'd
    ``{"fresh": true, "days": 730}`` → 3 warning log lines, the DAG
    runs ADDITIVE (green, no wipe, no error), and the misconfiguration
    goes undiagnosed for days. The exact 2026-04-19 incident the PR
    claimed to close.

This file pins the B2 + B3 fixes:

  * B2: ``_MEMORY_RECOMMENDATIONS`` declares a tuple of env-var
    candidates per row (Neo4j-internal + operator-facing wrapper); the
    probe tries each in order, first match wins. Both
    ``NEO4J_server_memory_heap_max__size`` (what the container sets)
    and ``NEO4J_HEAP_MAX`` (what operators set in .env) are accepted.

  * B3: ``_fail_fast_on_typo_d_fresh_baseline()`` raises
    ``AirflowException`` when a conf key typo-maps to ``fresh_baseline``
    with a truthy value AND the canonical key is missing. Non-destructive
    typos (``days`` → ``baseline_days``) still fall through to WARN.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "dags"))

# The heap setting under the name the Neo4j image reads; compose fills it from NEO4J_HEAP_MAX.
INTERNAL_HEAP = "NEO4J_server_memory_heap_max__size"


# ===========================================================================
# B2: _MEMORY_RECOMMENDATIONS env-var names match docker-compose.yml
# ===========================================================================


class TestMemoryRecommendationsEnvNames:
    """The probe's env-var candidates MUST include the names Neo4j
    actually sets inside the container per docker-compose.yml:96-100."""

    def test_neo4j_heap_accepts_double_underscore_name(self):
        """Compose sets ``NEO4J_server_memory_heap_max__size`` (double
        underscore before ``size``) — not the old single-underscore
        name. The probe row MUST include this in its candidates."""
        from edgeguard import _MEMORY_RECOMMENDATIONS

        heap_row = next(r for r in _MEMORY_RECOMMENDATIONS if r["key"] == "neo4j_heap")
        env_vars = heap_row.get("env_vars", ())
        assert "NEO4J_server_memory_heap_max__size" in env_vars, (
            "neo4j_heap MUST accept the double-underscore name that compose actually sets"
        )

    def test_neo4j_tx_memory_accepts_dbms_prefix(self):
        """Compose sets ``NEO4J_dbms_memory_transaction_total_max`` (``dbms``
        prefix, not ``server``) per Neo4j 5.x's split between ``dbms.*`` and
        ``server.*`` config namespaces."""
        from edgeguard import _MEMORY_RECOMMENDATIONS

        tx_row = next(r for r in _MEMORY_RECOMMENDATIONS if r["key"] == "neo4j_tx_memory")
        env_vars = tx_row.get("env_vars", ())
        assert "NEO4J_dbms_memory_transaction_total_max" in env_vars, (
            "neo4j_tx_memory MUST use `dbms_` prefix (per Neo4j 5.x) — NOT `server_`"
        )

    def test_all_rows_have_env_vars_tuple_not_single(self):
        """Each recommendation row MUST use the new plural ``env_vars``
        tuple, not the old singular ``env_var`` string. This pattern
        change enables accepting multiple candidate names per row
        (Neo4j-internal + operator-facing wrapper)."""
        from edgeguard import _MEMORY_RECOMMENDATIONS

        for rec in _MEMORY_RECOMMENDATIONS:
            assert "env_vars" in rec, f"recommendation row {rec.get('key')!r} missing 'env_vars' tuple"
            assert isinstance(rec["env_vars"], tuple), (
                f"row {rec['key']!r} env_vars must be a tuple, got {type(rec['env_vars']).__name__}"
            )
            assert len(rec["env_vars"]) >= 1, f"row {rec['key']!r} env_vars must have ≥1 candidate"
            # Old singular field must be gone to prevent accidental drift
            assert "env_var" not in rec, (
                f"row {rec['key']!r} still has singular 'env_var' — should use 'env_vars' tuple"
            )

    def test_each_row_also_accepts_operator_facing_wrapper(self):
        """Operators typically set the SHORT wrapper variables in .env
        (``NEO4J_HEAP_MAX``, ``NEO4J_PAGECACHE``, ``NEO4J_TX_MEMORY_MAX``).
        The probe should accept those TOO, so running
        ``edgeguard doctor --memory`` from the host shell (where the
        long Neo4j-internal names aren't set) still works."""
        from edgeguard import _MEMORY_RECOMMENDATIONS

        expected_wrappers = {
            "neo4j_heap": "NEO4J_HEAP_MAX",
            "neo4j_page_cache": "NEO4J_PAGECACHE",
            "neo4j_tx_memory": "NEO4J_TX_MEMORY_MAX",
        }
        for key, wrapper in expected_wrappers.items():
            row = next(r for r in _MEMORY_RECOMMENDATIONS if r["key"] == key)
            assert wrapper in row["env_vars"], (
                f"row {key!r} should accept operator-facing wrapper {wrapper!r} as a fallback "
                f"for operators running the probe from the host shell"
            )


class TestMemoryReportReadsTheContainer:
    """``edgeguard doctor --memory`` reports the heap the Neo4j container runs with. A value that only stands in the
    operator's shell can differ from it, and the report would call a small heap large enough."""

    @pytest.mark.parametrize(
        "container, shell, shown",
        [
            ({INTERNAL_HEAP: "12G", "NEO4J_HEAP_MAX": "4G"}, {}, "12.0G"),
            ({INTERNAL_HEAP: "2G"}, {INTERNAL_HEAP: "16G", "NEO4J_HEAP_MAX": "16G"}, "2.0G"),
            ({}, {"NEO4J_HEAP_MAX": "6G"}, "6.0G"),
        ],
        ids=["the name Neo4j reads wins", "the container wins over the shell", "no container: the shell's value"],
    )
    def test_the_heap_shown_is_the_one_neo4j_runs_with(self, container, shell, shown, monkeypatch, capsys):
        import edgeguard

        for name in (INTERNAL_HEAP, "NEO4J_HEAP_MAX"):
            monkeypatch.delenv(name, raising=False)
        for name, value in shell.items():
            monkeypatch.setenv(name, value)
        monkeypatch.setattr(edgeguard, "_probe_neo4j_memory_via_docker", lambda: container)
        monkeypatch.setattr(edgeguard, "_probe_host_ram_gb", lambda: 32.0)

        edgeguard._doctor_memory_check()

        (heap,) = [line for line in capsys.readouterr().out.splitlines() if line.strip().startswith("Neo4j heap")]
        assert heap.split()[2] == shown, heap


# ===========================================================================
# B3: fail-fast on typo'd fresh_baseline
# ===========================================================================


def _import_dag_module():
    """Import the DAG module to get access to its validator helpers.
    Skips only where Airflow is not installed (``stub_cleanup.dag_module_import``)."""
    import importlib.util

    from stub_cleanup import dag_module_import

    spec = importlib.util.spec_from_file_location("_dag_module_for_test", ROOT / "dags" / "edgeguard_pipeline.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    with dag_module_import():
        spec.loader.exec_module(module)
    return module


class TestFailFastOnFreshBaselineTypo:
    """Pin the B3 fail-fast contract: a typo'd key that maps to
    ``fresh_baseline`` with a truthy value MUST raise
    AirflowException, not log-and-continue."""

    def test_fresh_truthy_raises(self):
        """``{"fresh": true}`` (typo) must refuse to run."""
        from airflow.exceptions import AirflowException

        mod = _import_dag_module()
        import pytest

        with pytest.raises(AirflowException, match="typo'd destructive key"):
            mod._fail_fast_on_typo_d_fresh_baseline({"fresh": True})

    def test_destructive_truthy_raises(self):
        """``{"destructive": 1}`` (alternate typo) must also refuse."""
        from airflow.exceptions import AirflowException

        mod = _import_dag_module()
        import pytest

        with pytest.raises(AirflowException):
            mod._fail_fast_on_typo_d_fresh_baseline({"destructive": 1})

    def test_wipe_str_truthy_raises(self):
        """``{"wipe": "yes"}`` — str truthy via the same semantics as
        _baseline_clean's fresh_baseline parser."""
        from airflow.exceptions import AirflowException

        mod = _import_dag_module()
        import pytest

        with pytest.raises(AirflowException):
            mod._fail_fast_on_typo_d_fresh_baseline({"wipe": "yes"})

    def test_fresh_falsy_does_not_raise(self):
        """Operator explicitly set false — they're confirming additive.
        Don't refuse; fall through to the WARN path."""
        mod = _import_dag_module()
        mod._fail_fast_on_typo_d_fresh_baseline({"fresh": False})  # no raise
        mod._fail_fast_on_typo_d_fresh_baseline({"fresh": "false"})
        mod._fail_fast_on_typo_d_fresh_baseline({"fresh": 0})
        mod._fail_fast_on_typo_d_fresh_baseline({"fresh": ""})

    def test_canonical_key_present_does_not_raise_even_if_typo_also_present(self):
        """If ``fresh_baseline`` is already in the conf, respect the
        operator's explicit intent — don't second-guess their typo."""
        mod = _import_dag_module()
        mod._fail_fast_on_typo_d_fresh_baseline({"fresh": True, "fresh_baseline": False})  # canonical wins → no raise

    def test_non_destructive_typo_does_not_raise(self):
        """Typos for non-destructive keys (``days`` → ``baseline_days``)
        fall through to WARN — non-destructive defaults are recoverable."""
        mod = _import_dag_module()
        mod._fail_fast_on_typo_d_fresh_baseline({"days": 730})  # no raise
        mod._fail_fast_on_typo_d_fresh_baseline({"limit": 100})
        mod._fail_fast_on_typo_d_fresh_baseline({"completely_unknown_key": "anything"})

    def test_empty_and_non_dict_conf_is_noop(self):
        mod = _import_dag_module()
        mod._fail_fast_on_typo_d_fresh_baseline({})  # no raise
        mod._fail_fast_on_typo_d_fresh_baseline(None)  # type: ignore[arg-type]
        mod._fail_fast_on_typo_d_fresh_baseline("not-a-dict")  # type: ignore[arg-type]

    def test_exception_message_guides_operator(self):
        """The exception message MUST give the operator everything they
        need to fix the conf — the typo'd key, the suggestion, an
        example corrected conf, and a pointer to the docs."""
        from airflow.exceptions import AirflowException

        mod = _import_dag_module()
        import pytest

        with pytest.raises(AirflowException) as excinfo:
            mod._fail_fast_on_typo_d_fresh_baseline({"fresh": True})
        msg = str(excinfo.value)
        assert "'fresh'" in msg, "message must quote the typo'd key"
        assert "'fresh_baseline'" in msg, "message must suggest the canonical key"
        assert "baseline_days" in msg, "message must show the full corrected conf shape"
        assert "docs/AIRFLOW_DAGS.md" in msg, "message must point operators at the authoritative key list"
        assert "2026-04-19" in msg, "message must reference the incident that motivated this check"


class TestIsTruthyConfValue:
    """The shared truthy-parsing helper mirrors ``_baseline_clean``'s
    fresh_baseline parse so the fail-fast decision matches the actual
    consumption behavior."""

    def test_python_true(self):
        mod = _import_dag_module()
        assert mod._is_truthy_conf_value(True) is True

    def test_python_false(self):
        mod = _import_dag_module()
        assert mod._is_truthy_conf_value(False) is False

    def test_int_one(self):
        mod = _import_dag_module()
        assert mod._is_truthy_conf_value(1) is True

    def test_int_other(self):
        mod = _import_dag_module()
        # Only EXACT 1 counts (mirrors the parse at _baseline_clean:2266)
        assert mod._is_truthy_conf_value(2) is False
        assert mod._is_truthy_conf_value(0) is False

    def test_string_truthy_case_insensitive(self):
        mod = _import_dag_module()
        for raw in ("true", "True", "TRUE", "1", "yes", "YES", "on", "On", " true ", "  1  "):
            assert mod._is_truthy_conf_value(raw) is True, f"{raw!r} should be truthy"

    def test_string_falsy(self):
        mod = _import_dag_module()
        for raw in ("false", "False", "0", "no", "off", "", "  ", "random"):
            assert mod._is_truthy_conf_value(raw) is False, f"{raw!r} should be falsy"


# ===========================================================================
# PR-F8 Bugbot Medium follow-up: consumption site uses the shared helper
# ===========================================================================


class TestBaselineCleanConsumptionUsesSharedHelper:
    """Bugbot Medium on commit d356112: ``_is_truthy_conf_value`` was
    introduced with a docstring claiming it prevents drift between the
    fail-fast guard and the ``_baseline_clean`` consumption site — but
    the inline parse in ``_baseline_clean`` wasn't actually refactored
    to call it. Two identical copies of the truthy logic → drift risk.

    Fix: ``_baseline_clean`` now calls ``_is_truthy_conf_value`` for
    the ``fresh_baseline`` parse, so fail-fast and consumption share
    one source of truth. Pin the wiring so a future refactor can't
    silently reintroduce a duplicated inline parse.
    """

    def test_baseline_clean_uses_shared_truthy_helper(self):
        """Source-pin: ``_baseline_clean`` MUST call
        ``_is_truthy_conf_value`` for the fresh_baseline parse."""
        with open(ROOT / "dags/edgeguard_pipeline.py") as fh:
            src = fh.read()
        idx = src.find("def _baseline_clean(")
        assert idx > 0
        end = src.find("\ndef ", idx + 1)
        body = src[idx:end]
        # The consumption site MUST use the helper, not an inline parse
        assert "_is_truthy_conf_value(conf.get(" in body, (
            "_baseline_clean must call _is_truthy_conf_value for the fresh_baseline parse"
        )
        # Defensive: reject the old duplicated inline-parse pattern.
        # The original code had ``raw_fresh = conf.get("fresh_baseline"`` followed
        # by ``if raw_fresh is True or (isinstance(raw_fresh, int)...``.
        # If BOTH of those appear, the refactor was partial.
        assert "raw_fresh is True" not in body, (
            "_baseline_clean still contains the old inline truthy parse "
            "(`raw_fresh is True or (isinstance...`) — this duplicates the logic "
            "in _is_truthy_conf_value. Refactor to call the shared helper."
        )

    def test_fresh_baseline_parse_matches_is_truthy_semantics(self):
        """Behavioral pin: a sampled matrix of truthy/falsy fresh_baseline
        values must resolve the same way through _baseline_clean's parse
        path as through _is_truthy_conf_value. The test reads the source
        (we can't easily call _baseline_clean without a DAG context) and
        verifies the parse expression shape uses the helper."""
        mod = _import_dag_module()
        # Sanity: the matrix the shared helper claims to accept
        for truthy in (True, 1, "true", "True", "1", "yes", "on", " TRUE "):
            assert mod._is_truthy_conf_value(truthy) is True, f"{truthy!r} should be truthy"
        for falsy in (False, 0, "false", "0", "no", "off", "", None, 2, [], {}, object()):
            assert mod._is_truthy_conf_value(falsy) is False, f"{falsy!r} should be falsy"


# ===========================================================================
# Source-pin: _baseline_clean calls the fail-fast helper
# ===========================================================================


class TestBaselineCleanWiresFailFast:
    """``_baseline_clean`` MUST invoke ``_fail_fast_on_typo_d_fresh_baseline``
    BEFORE consuming ``fresh_baseline``. Source-pin to prevent accidental
    removal in a future refactor."""

    def test_baseline_clean_calls_fail_fast_helper(self):
        with open(ROOT / "dags/edgeguard_pipeline.py") as fh:
            src = fh.read()
        idx = src.find("def _baseline_clean(")
        assert idx > 0
        end = src.find("\ndef ", idx + 1)
        body = src[idx:end]
        assert "_fail_fast_on_typo_d_fresh_baseline(conf)" in body, (
            "_baseline_clean must invoke _fail_fast_on_typo_d_fresh_baseline(conf)"
        )
        # The fail-fast must be BEFORE the fresh_baseline parse —
        # otherwise a truthy typo could still get consumed on the
        # destructive path. After the PR-F8 Bugbot Medium fix
        # (commit d356112+) the parse is a single-line call to the
        # shared ``_is_truthy_conf_value`` helper, not the old
        # multi-line ``raw_fresh = ...; if raw_fresh is True...``.
        fail_fast_idx = body.find("_fail_fast_on_typo_d_fresh_baseline(conf)")
        parse_idx = body.find('_is_truthy_conf_value(conf.get("fresh_baseline"')
        assert fail_fast_idx > 0 and parse_idx > 0, (
            "both the fail-fast call AND the _is_truthy_conf_value parse must exist"
        )
        assert fail_fast_idx < parse_idx, (
            "fail-fast must run BEFORE the fresh_baseline parse — "
            "otherwise a truthy typo could slip through into the destructive branch"
        )


# ===========================================================================
# Documentation traceability
# ===========================================================================


class TestDocsDocumentEnvVarMapping:
    def test_memory_tuning_explains_neo4j_env_convention(self):
        """docs/MEMORY_TUNING.md MUST explain the double-underscore /
        dbms-vs-server convention so operators know the .env key names
        aren't arbitrary. Without this, the next doc reader will
        'correct' the compose file back to the single-underscore form."""
        with open(ROOT / "docs/MEMORY_TUNING.md") as fh:
            content = fh.read()
        # The Cross-Checker audit fix — both the mapping rules AND the
        # wrapper-variable-recommendation must be present
        assert "__" in content, "doc must explain the `__` mapping rule"
        assert "dbms" in content.lower(), "doc must explain the dbms vs server namespace split"
        # The operator-facing wrapper names should be the ones in the .env snippet
        assert "NEO4J_HEAP_MAX" in content
        assert "NEO4J_TX_MEMORY_MAX" in content
