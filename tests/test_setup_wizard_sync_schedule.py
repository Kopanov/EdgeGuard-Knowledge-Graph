"""``python src/setup.py`` asks for no MISP -> Neo4j sync interval (2026-11-28).

Nothing read ``intervals.neo4j_sync_interval``, and the sync runs daily at 03:00 UTC, fixed in
``dags/edgeguard_pipeline.py``; the wizard still offered 72 hours (2026-11-29 review). It now states the schedule, and
neither the config it writes nor ``credentials/config.example.yaml`` has the key. The wizard runs with every answer at
its default, its config path in a temporary directory, so nothing is written to the checkout.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

import yaml

_ROOT = Path(__file__).resolve().parent.parent


def _load_setup():
    """``src/setup.py`` under a private name (``setup`` would be another module on some paths)."""
    spec = importlib.util.spec_from_file_location("_edgeguard_setup_wizard", _ROOT / "src" / "setup.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_wizard_states_the_daily_schedule_and_asks_for_no_sync_interval(tmp_path, monkeypatch, capsys):
    setup = _load_setup()
    prompts: list[str] = []

    def answer(prompt, default, hidden=False):
        prompts.append(prompt)
        return "2" if prompt.startswith("Choose") else default  # credentials from environment variables

    monkeypatch.setattr(setup, "check_prerequisites", lambda: True)
    monkeypatch.setattr(setup, "get_credentials_dir", lambda: tmp_path)
    monkeypatch.setattr(setup, "prompt_with_default", answer)
    monkeypatch.setattr(setup, "prompt_yes_no", lambda prompt, default=True: default)
    monkeypatch.setattr(setup.getpass, "getpass", lambda prompt="": "")

    assert setup.run_setup() is True
    assert "MISP refresh interval (hours)" in prompts
    assert not [p for p in prompts if "sync" in p.lower()], prompts
    assert "daily at 03:00 UTC" in setup.NEO4J_SYNC_SCHEDULE_NOTE
    assert setup.NEO4J_SYNC_SCHEDULE_NOTE in capsys.readouterr().out
    written = (tmp_path / "config.yaml").read_text()
    intervals = yaml.safe_load(written)["intervals"]
    assert "neo4j_sync_interval" not in intervals and intervals["misp_refresh_interval"] == 8
    assert setup.NEO4J_SYNC_SCHEDULE_NOTE in written


def test_the_example_config_has_no_sync_interval():
    text = (_ROOT / "credentials" / "config.example.yaml").read_text()
    assert "neo4j_sync_interval" not in yaml.safe_load(text)["intervals"]
    assert "the MISP → Neo4j sync runs daily at 03:00 UTC" in text
