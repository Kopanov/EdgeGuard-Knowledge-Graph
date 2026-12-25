"""EDGEGUARD_COLLECT_SOURCES allowlist parsing and gating."""

import logging
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from collector_allowlist import (  # noqa: E402
    collect_sources_allowlist_from_env,
    is_collector_enabled_by_allowlist,
)


@pytest.fixture
def clear_collect_sources_env(monkeypatch):
    monkeypatch.delenv("EDGEGUARD_COLLECT_SOURCES", raising=False)
    yield


def test_unset_means_all_enabled(clear_collect_sources_env):
    assert collect_sources_allowlist_from_env() is None
    assert is_collector_enabled_by_allowlist("otx") is True
    assert is_collector_enabled_by_allowlist("nvd") is True


def test_whitespace_unset(clear_collect_sources_env, monkeypatch):
    monkeypatch.setenv("EDGEGUARD_COLLECT_SOURCES", "   ")
    assert collect_sources_allowlist_from_env() is None


def test_none_sentinel_disables_all(monkeypatch):
    monkeypatch.setenv("EDGEGUARD_COLLECT_SOURCES", "none")
    assert collect_sources_allowlist_from_env() == frozenset()
    assert is_collector_enabled_by_allowlist("otx") is False


def test_subset_allowlist(monkeypatch):
    monkeypatch.setenv("EDGEGUARD_COLLECT_SOURCES", "otx,nvd")
    assert collect_sources_allowlist_from_env() == frozenset({"otx", "nvd"})
    assert is_collector_enabled_by_allowlist("otx") is True
    assert is_collector_enabled_by_allowlist("mitre") is False


def test_case_insensitive(monkeypatch):
    monkeypatch.setenv("EDGEGUARD_COLLECT_SOURCES", "OTX, NVD")
    assert collect_sources_allowlist_from_env() == frozenset({"otx", "nvd"})


def test_unknown_tokens_dropped_fail_open(monkeypatch):
    monkeypatch.setenv("EDGEGUARD_COLLECT_SOURCES", "not_a_real_collector")
    assert collect_sources_allowlist_from_env() is None
    assert is_collector_enabled_by_allowlist("otx") is True


@pytest.mark.parametrize(
    "value, enabled",
    [("virustotal_enrich", {"virustotal"}), ("otx, VirusTotal_Enrich", {"otx", "virustotal"})],
)
def test_a_former_collector_name_is_read_as_the_present_one(monkeypatch, caplog, value, enabled):
    """An allowlist with only the former name must not count as one without a valid name, which enables them all."""
    monkeypatch.setenv("EDGEGUARD_COLLECT_SOURCES", value)
    with caplog.at_level(logging.WARNING, logger="collector_allowlist"):
        assert collect_sources_allowlist_from_env() == enabled
    (record,) = caplog.records
    assert "'virustotal_enrich' is gone" in record.getMessage() and "'virustotal'" in record.getMessage()


def test_is_enabled_with_pre_parsed_allowlist(monkeypatch):
    """Second arg avoids re-parsing env each iteration (the collector loop of run_pipeline.py)."""
    monkeypatch.setenv("EDGEGUARD_COLLECT_SOURCES", "otx")
    parsed = collect_sources_allowlist_from_env()
    assert parsed == frozenset({"otx"})
    assert is_collector_enabled_by_allowlist("otx", parsed) is True
    assert is_collector_enabled_by_allowlist("nvd", parsed) is False
    # Explicit empty set disables all without reading env
    assert is_collector_enabled_by_allowlist("otx", frozenset()) is False
