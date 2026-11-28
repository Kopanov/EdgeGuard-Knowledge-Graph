"""The documentation of the report nodes where an operator or a partner looks (2026-11-28).

- ``docs/CLI.md``'s flag reference of ``verify_fresh_baseline.py`` (its bullet ``- **`verify_fresh_baseline.py`**:``)
  names every option the script's parser defines, read from ``scripts/verify_fresh_baseline.py`` without importing
  it, and its exit code 2 names the state file that cannot be read.
- ``docs/RESILMESH_INTEROPERABILITY.md``'s ``SOURCED_FROM`` row states that a report node's edge holds none of the
  properties the node write removes from it (the ``REMOVE`` clause of each report merge in
  ``src/neo4j_client.py``; ``source_id``, a key no edge contract names, aside), so the row does not promise
  ``raw_data`` or ``zones`` on every edge.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"


def _main_text(path: Path) -> str:
    return path.read_text(encoding="utf-8").split("\n## History", 1)[0]


def _parser_options(path: Path) -> list:
    """Every ``--option`` of an ``add_argument`` call in *path*."""
    options = []
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "add_argument":
            options += [a.value for a in node.args if isinstance(a, ast.Constant) and str(a.value).startswith("--")]
    return options


def test_the_cli_flag_reference_names_every_acceptance_option():
    options = _parser_options(ROOT / "scripts" / "verify_fresh_baseline.py")
    assert {"--json", "--require-otx-reports", "--report-state", "--sync-state"} <= set(options), options
    (bullet,) = [
        line
        for line in _main_text(DOCS / "CLI.md").splitlines()
        if line.startswith("- **`verify_fresh_baseline.py`**:")
    ]
    assert not [o for o in options if f"`{o}" not in bullet], "docs/CLI.md flag reference lacks an option"
    exit_two = bullet.split("2:", 1)[1]
    assert "`--report-state`" in exit_two and "`--sync-state`" in exit_two and "cannot be read" in exit_two


def _removed_edge_properties() -> set:
    src = (ROOT / "src" / "neo4j_client.py").read_text(encoding="utf-8")
    removed = set()
    for name in ("_THREAT_REPORT_MERGE", "_VULNERABILITY_ADVISORY_MERGE"):
        block = src.split(f'{name} = f"""', 1)[1].split('"""', 1)[0]
        (clause,) = re.findall(r"^REMOVE (r\.\w+(?:, r\.\w+)*)$", block, flags=re.MULTILINE)
        removed |= {p.strip()[2:] for p in clause.split(",")}
    return removed - {"source_id"}


def test_the_partner_contract_states_the_report_edge_shape():
    removed = _removed_edge_properties()
    assert {"raw_data", "zones", "stated_zones", "stated_refs"} <= removed, removed
    (row,) = [
        line
        for line in _main_text(DOCS / "RESILMESH_INTEROPERABILITY.md").splitlines()
        if line.startswith("| `SOURCED_FROM` |")
    ]
    sentence = row.split("`ThreatReport` or `VulnerabilityAdvisory` edge", 1)[1].split(". ", 1)[0]
    assert "`source_refs = [record_ref]`" in sentence
    assert not [p for p in removed if f"`{p}`" not in sentence.split("no ", 1)[1]], (removed, sentence)
    assert "On every edge" not in row
