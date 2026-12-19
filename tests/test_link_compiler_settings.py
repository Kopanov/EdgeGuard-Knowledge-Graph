"""The link compiler's settings, metrics and alerts (2026-12-19, build spec slice S2a: S2-12, 0.6.1, 0.6.4).

``EDGEGUARD_LINK_REMOVAL_MAX_SHARE`` (default 0.05; ``EDGEGUARD_OTX_TECHNIQUE_REMOVAL_MAX_SHARE`` read in its place
while it is unset or empty; 1 = no cap; 0 = close, never delete) and ``EDGEGUARD_LINK_REMOVAL_MIN_LINKS`` (default 50);
the counter ``edgeguard_link_removal_refused_total{kind}`` and the gauge ``edgeguard_link_compile_seconds{kind,pass}``;
the alerts on the refused counter and on ``edgeguard_link_inputs_oversize_total``; the docs and compose rows.
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path

import pytest
import yaml

TESTS = Path(__file__).resolve().parent
ROOT = TESTS.parent
for _p in (ROOT / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from prometheus_client import REGISTRY  # noqa: E402

import config  # noqa: E402
import link_tlp  # noqa: E402
import metrics_server as ms  # noqa: E402

NEW, OLD, FLOOR = (
    "EDGEGUARD_LINK_REMOVAL_MAX_SHARE",
    "EDGEGUARD_OTX_TECHNIQUE_REMOVAL_MAX_SHARE",
    "EDGEGUARD_LINK_REMOVAL_MIN_LINKS",
)


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    for name in (NEW, OLD, FLOOR):
        monkeypatch.delenv(name, raising=False)


# --------------------------------------------------------------------------- the share
def test_the_defaults():
    assert config.link_removal_max_share() == 0.05 == config.LINK_REMOVAL_MAX_SHARE_DEFAULT
    assert config.link_removal_min_links() == 50 == config.LINK_REMOVAL_MIN_LINKS_DEFAULT


@pytest.mark.parametrize("new", [None, "", "  "])
def test_the_old_name_is_read_while_the_new_one_is_unset_or_empty(monkeypatch, new):
    if new is not None:
        monkeypatch.setenv(NEW, new)
    monkeypatch.setenv(OLD, "0.2")
    assert config.link_removal_max_share() == 0.2


def test_the_new_name_wins(monkeypatch):
    monkeypatch.setenv(OLD, "0.2")
    monkeypatch.setenv(NEW, "0.3")
    assert config.link_removal_max_share() == 0.3
    monkeypatch.setenv(NEW, "0")
    assert config.link_removal_max_share() == 0.0, "0 is a value (close, never delete), not unset"


@pytest.mark.parametrize(
    "value, share",
    [("1", 1.0), ("0", 0.0), ("0.5", 0.5), ("1.5", 0.05), ("-0.1", 0.05), ("nan", 0.05), ("inf", 0.05), ("x", 0.05)],
)
def test_the_share_bounds(monkeypatch, value, share):
    monkeypatch.setenv(NEW, value)
    assert config.link_removal_max_share() == share


def test_an_empty_old_name_gives_the_default(monkeypatch):
    monkeypatch.setenv(OLD, "")
    assert config.link_removal_max_share() == 0.05


@pytest.mark.parametrize(
    "value, floor", [("0", 0), ("7", 7), (" 7 ", 7), ("", 50), ("-1", 50), ("x", 50), ("2.5", 50), ("1e3", 50)]
)
def test_the_floor(monkeypatch, caplog, value, floor):
    """A floor that is not a whole number of at least 0 uses the default with a WARNING (2026-12-19, S2a), as the
    share does; a valid or an empty value logs nothing."""
    monkeypatch.setenv(FLOOR, value)
    with caplog.at_level(logging.WARNING, logger="config"):
        assert config.link_removal_min_links() == floor
    warned = [r for r in caplog.records if FLOOR in r.getMessage()]
    if value.strip() and floor == 50:
        assert [r.levelno for r in warned] == [logging.WARNING]
    else:
        assert warned == []


# --------------------------------------------------------------------------- the metrics
def _sample(name, **labels):
    return REGISTRY.get_sample_value(name, labels) or 0.0


def test_the_refused_counter_by_kind():
    kind = link_tlp.kind_label(("INDICATES", "Indicator", "Malware"))
    assert kind == "INDICATES:Indicator->Malware"
    before = _sample("edgeguard_link_removal_refused_total", kind=kind)
    other = _sample("edgeguard_link_removal_refused_total", kind="other")
    ms.record_link_removal_refused(kind)
    ms.record_link_removal_refused("a title, not a kind")
    assert _sample("edgeguard_link_removal_refused_total", kind=kind) == before + 1
    assert _sample("edgeguard_link_removal_refused_total", kind="other") == other + 1


def test_the_compile_seconds_gauge():
    kind = link_tlp.kind_label(("TARGETS", "Indicator", "Sector"))
    ms.record_link_compile_seconds(kind, "settle", 2.5)
    ms.record_link_compile_seconds(kind, "build", -1)
    ms.record_link_compile_seconds(kind, "elsewhere", 4)
    assert _sample("edgeguard_link_compile_seconds", kind=kind, **{"pass": "settle"}) == 2.5
    assert _sample("edgeguard_link_compile_seconds", kind=kind, **{"pass": "build"}) == 0.0
    assert _sample("edgeguard_link_compile_seconds", kind=kind, **{"pass": "other"}) == 4.0


# --------------------------------------------------------------------------- the alerts
def _rules():
    groups = yaml.safe_load((ROOT / "prometheus" / "alerts.yml").read_text())["groups"]
    return {r["alert"]: r for g in groups for r in g["rules"] if "alert" in r}


@pytest.mark.parametrize(
    "alert, metric, by",
    [
        ("EdgeGuardLinkRemovalRefused", "edgeguard_link_removal_refused_total", "kind"),
        ("EdgeGuardLinkInputsOversize", "edgeguard_link_inputs_oversize_total", "list"),
    ],
)
def test_any_increase_fires_the_alert(alert, metric, by):
    rule = _rules()[alert]
    expr = " ".join(rule["expr"].split())
    assert expr == (
        f"sum by ({by}) (increase({metric}[26h])) > 0 or ( sum by ({by}) ({metric}) > 0 unless "
        f"sum by ({by}) ({metric} offset 26h) )"
    )
    assert rule["for"] == "0m" and rule["labels"]["severity"] == "warning"
    assert "'" not in rule["expr"]


# --------------------------------------------------------------------------- the docs and compose
def test_the_settings_are_documented_and_forwarded():
    doc = (ROOT / "docs" / "CONFIGURATION.md").read_text()
    assert f"| `{NEW}` | `0.05` |" in doc and f"| `{FLOOR}` | `50` |" in doc
    env = (ROOT / ".env.example").read_text()
    assert f"# {NEW}=0.05" in env and f"# {FLOOR}=50" in env
    compose = (ROOT / "docker-compose.yml").read_text()
    assert f"{NEW}: ${{{NEW}:-}}" in compose, "empty by default, so the old name still applies"
    assert f"{FLOOR}: ${{{FLOOR}:-50}}" in compose


def test_the_metrics_and_alerts_are_documented():
    setup = (ROOT / "docs" / "PROMETHEUS_SETUP.md").read_text()
    assert "| `edgeguard_link_removal_refused_total` | Counter | `kind` |" in setup
    assert "| `edgeguard_link_compile_seconds` | Gauge | `kind`, `pass` |" in setup
    assert "| `EdgeGuardLinkRemovalRefused` |" in setup and "| `EdgeGuardLinkInputsOversize` |" in setup
