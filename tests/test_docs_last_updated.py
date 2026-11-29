"""Every Markdown file with a History section names in ``_Last updated`` the day of its newest History bullet.

``CONTRIBUTING.md`` § Documentation: History sits directly below a single ``_Last updated`` line, newest bullet first.
A change that adds a History bullet without moving ``_Last updated`` (four docs of 2026-11-28) fails here; the
per-file checks in ``tests/test_sync_text_caps.py`` cover only the docs of one change.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
_SKIP = {".git", ".venv", "venv", "node_modules", ".pytest_cache", ".mypy_cache"}


def _with_history():
    found = []
    for path in sorted(ROOT.rglob("*.md")):
        if _SKIP & set(path.relative_to(ROOT).parts):
            continue
        if "\n## History\n" in path.read_text(encoding="utf-8"):
            found.append(path)
    return found


DOCS_WITH_HISTORY = _with_history()


def test_the_scan_finds_the_docs():
    names = {p.relative_to(ROOT).as_posix() for p in DOCS_WITH_HISTORY}
    assert len(names) > 40 and {"docs/KNOWLEDGE_GRAPH.md", ".cursor/BUGBOT.md", "CONTRIBUTING.md"} <= names


@pytest.mark.parametrize("path", DOCS_WITH_HISTORY, ids=lambda p: p.relative_to(ROOT).as_posix())
def test_last_updated_is_the_newest_history_day(path):
    text = path.read_text(encoding="utf-8")
    history = text.split("\n## History\n", 1)[1]
    dates = re.findall(r"^- (\d{4}-\d{2}(?:-\d{2})?) — ", history, re.M)
    assert dates, "History without a dated bullet"
    assert dates == sorted(dates, reverse=True), "History is not newest first"
    last = re.findall(r"_Last updated: (\d{4}-\d{2}-\d{2})_", text)
    assert len(last) == 1, f"{len(last)} _Last updated lines"
    assert last[0] == dates[0], f"_Last updated {last[0]}, newest History bullet {dates[0]}"
