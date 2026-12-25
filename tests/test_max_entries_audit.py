"""``EDGEGUARD_MAX_ENTRIES`` is a limit only when it is above 0.

0 means "no global limit": the limit of the run applies, never a limit of zero items.
"""

from __future__ import annotations

import importlib

import pytest

import config


@pytest.fixture
def load_config():
    """Loads ``config`` with the given environment. Afterwards the environment is restored first and the module loaded
    again, so that no limit of a test stays for the tests that follow."""

    with pytest.MonkeyPatch.context() as environment:

        def load(**env: str):
            environment.setenv("NEO4J_PASSWORD", "audit-neo4j-pass")
            environment.setenv("MISP_API_KEY", "x" * 42)
            for name, value in env.items():
                environment.setenv(name, value)
            return importlib.reload(config)

        yield load
    importlib.reload(config)


def test_config_has_no_enable_max_entries_limit(load_config) -> None:
    """Stale boolean removed — use MAX_ENTRIES_PER_SOURCE=0 for 'no global override'."""
    fresh = load_config()
    assert not hasattr(fresh, "ENABLE_MAX_ENTRIES_LIMIT")
    assert hasattr(fresh, "MAX_ENTRIES_PER_SOURCE")


def test_get_effective_limit_max_zero_uses_incremental(load_config) -> None:
    """EDGEGUARD_MAX_ENTRIES=0 does not block incremental default."""
    fresh = load_config(EDGEGUARD_MAX_ENTRIES="0", EDGEGUARD_INCREMENTAL_LIMIT="203")
    assert fresh.get_effective_limit("otx") == 203


def test_get_effective_limit_max_nonzero_overrides(load_config) -> None:
    fresh = load_config(EDGEGUARD_MAX_ENTRIES="777", EDGEGUARD_INCREMENTAL_LIMIT="200")
    assert fresh.get_effective_limit("nvd") == 777


def test_get_effective_limit_negative_override_is_not_a_limit(load_config) -> None:
    """A negative number handed to a collector as a limit would cut items from the end (``items[:-1]``)."""
    fresh = load_config(EDGEGUARD_MAX_ENTRIES="-1", EDGEGUARD_INCREMENTAL_LIMIT="200")
    # otx: a source under the generic incremental limit (NVD applies its own per-run cap)
    assert fresh.get_effective_limit("otx") == 200
