"""The documentation of the CVE and ATT&CK source facts (2026-11-28).

- No ``docs/*.md`` main text (the part before ``\\n## History``, whitespace collapsed) says "SSVC decision" without
  "points": no source gives a decision, only CISA's decision points. The History entry that records the change says
  it in other words, or sits after the split.
- The main text names the new properties where a consumer looks for them, and the History of each changed file
  opens with the change.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

DOCS = Path(__file__).resolve().parent.parent / "docs"


def _main_text(path: Path) -> str:
    return " ".join(path.read_text(encoding="utf-8").split("\n## History", 1)[0].split())


@pytest.mark.parametrize("path", sorted(DOCS.glob("*.md")), ids=lambda p: p.name)
def test_no_main_text_calls_the_decision_points_a_decision(path):
    assert not re.search(r"SSVC decision(?! points)", _main_text(path)), path.name


@pytest.mark.parametrize(
    ("name", "phrases"),
    [
        (
            "KNOWLEDGE_GRAPH.md",
            (
                "### CVE source facts",
                "`nvd_vuln_status`",
                "`exploit_urls_truncated`",
                "`cisa_notes`, `cisa_notes_truncated`",
                "**`cwe_names` names `cwe`.**",
                "`description_truncated`",
                "`revoked_ids` on the successor.",
                "`attack_url`",
                "`scored_by`",
            ),
        ),
        ("TECHNICAL_SPEC.md", ("cwe_names: LIST", "cvss_scored_by: STRING", "scored_by: STRING", "platforms: LIST")),
        (
            "BASELINE_LAUNCH_CHECKLIST.md",
            ("--require-cve-source-facts", "`cve_cwe_names_follow_cwe`", "`attack_revoked_ids_match_map`"),
        ),
        ("NEO4J_SAMPLE_QUERIES.md", ("### Exploit URLs of KEV CVEs", "### Revoked ATT&CK ids a technique replaces")),
        ("MISP_SOURCES.md", ("`cwe_names_version` and `version_constraints` stay in MISP",)),
    ],
)
def test_the_main_text_names_the_new_properties(name, phrases):
    text = _main_text(DOCS / name)
    for phrase in phrases:
        assert " ".join(phrase.split()) in text, (name, phrase)


@pytest.mark.parametrize(
    "name",
    [
        "KNOWLEDGE_GRAPH.md",
        "TECHNICAL_SPEC.md",
        "DATA_SOURCES.md",
        "COLLECTORS.md",
        "MISP_SOURCES.md",
        "NEO4J_SAMPLE_QUERIES.md",
        "RESILMESH_INTEROPERABILITY.md",
        "RESILMESH_QUICKSTART_STIX.md",
        "BASELINE_LAUNCH_CHECKLIST.md",
        "RUNBOOK.md",
        "ARCHITECTURE.md",
        "ROADMAP.md",
    ],
)
def test_each_changed_file_records_the_change_first_in_its_history(name):
    text = (DOCS / name).read_text(encoding="utf-8")
    history = text.split("\n## History", 1)[1].lstrip("\n")
    assert history.startswith("- 2026-11-28 — "), name
    assert "_Last updated: 2026-11-28_" in text, name
    assert not re.search(r"#\d{3}\b", history.split("\n- 2026-11-08", 1)[0]), "no PR numbers"
