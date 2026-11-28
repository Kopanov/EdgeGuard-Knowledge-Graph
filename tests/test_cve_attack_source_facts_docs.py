"""The documentation of the CVE and ATT&CK source facts (2026-11-28).

- No ``docs/*.md`` main text (the part before ``\\n## History``, whitespace collapsed) says "SSVC decision" without
  "points": no source gives a decision, only CISA's decision points. The History entry that records the change says
  it in other words, or sits after the split.
- The main text names the new properties where a consumer looks for them, and the History of each changed file
  records the change in a bullet of 2026-11-28 under its topic, without PR numbers, and its ``_Last updated`` is not
  older. No date is pinned to the top of a History: a later change adds a newer bullet above (the order and the
  ``_Last updated`` of each file are the convention test's, ``tests/test_sync_text_caps.py``).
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
        ("CLI.md", ("`--require-cve-source-facts`", "`cve_kev_source_facts`", "`cvss_scorer_attribution`")),
    ],
)
def test_the_main_text_names_the_new_properties(name, phrases):
    text = _main_text(DOCS / name)
    for phrase in phrases:
        assert " ".join(phrase.split()) in text, (name, phrase)


CHANGE_DATE = "2026-11-28"


@pytest.mark.parametrize(
    ("name", "topic"),
    [
        ("KNOWLEDGE_GRAPH.md", "CVE source facts"),
        ("TECHNICAL_SPEC.md", "CVE"),
        ("DATA_SOURCES.md", "CISA KEV (§ 4), NVD (§ 6), MITRE ATT&CK (§ 5), CWE list (§ 9b)"),
        ("COLLECTORS.md", "NVD, CISA KEV, MITRE ATT&CK"),
        ("MISP_SOURCES.md", "`NVD_META`"),
        ("NEO4J_SAMPLE_QUERIES.md", "Samples"),
        ("RESILMESH_INTEROPERABILITY.md", "What partners see change"),
        ("RESILMESH_QUICKSTART_STIX.md", "Wording"),
        ("BASELINE_LAUNCH_CHECKLIST.md", "Acceptance"),
        ("RUNBOOK.md", "Revoked map and CWE list"),
        ("ARCHITECTURE.md", "GraphQL example"),
        ("ROADMAP.md", "SoftwareVersion bridge"),
        ("CLI.md", "`verify_fresh_baseline.py`"),
    ],
)
def test_each_changed_file_records_the_change_in_its_history(name, topic):
    text = (DOCS / name).read_text(encoding="utf-8")
    history = text.split("\n## History", 1)[1]
    bullets = [b for b in re.split(r"\n(?=- \d{4}-\d{2}-\d{2} — )", history) if b.startswith(f"- {CHANGE_DATE} — ")]
    assert any(b.startswith(f"- {CHANGE_DATE} — {topic}:") for b in bullets), (name, topic)
    (updated,) = re.findall(r"_Last updated: (\d{4}-\d{2}-\d{2})_", text)
    assert updated >= CHANGE_DATE, name
    assert not [b for b in bullets if re.search(r"#\d{3}\b", b)], "no PR numbers"


def test_every_checklist_command_that_writes_the_kept_acceptance_json_applies_the_cve_gate():
    """The JSON kept with the baseline record applies the CVE source facts gate (2026-11-28 review): every acceptance
    command of the checklist that writes ``baseline_acceptance.json`` passes ``--require-cve-source-facts``, the
    command with ``--misp`` included."""
    text = (DOCS / "BASELINE_LAUNCH_CHECKLIST.md").read_text(encoding="utf-8").split("\n## History", 1)[0]
    joined = text.replace("\\\n", " ")
    commands = re.findall(r"verify_fresh_baseline\.py[^`\n]*>\s*baseline_acceptance\.json", joined)
    assert len(commands) >= 4 and any("--misp" in c for c in commands), commands
    assert [c for c in commands if "--require-cve-source-facts" not in c] == []
