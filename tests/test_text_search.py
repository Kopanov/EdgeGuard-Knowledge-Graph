"""The full-text index names and definitions (``src/text_search.py``; 2026-11-28, build spec PR9-2 item 4).

``Neo4jClient.create_indexes`` creates both indexes from these definitions and the search routes pass the index name
to ``db.index.fulltext.queryNodes``. ``CREATE FULLTEXT INDEX ... IF NOT EXISTS`` keeps an existing index whatever its
definition, so the definitions are pinned verbatim: a change to one needs a new index name.
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path

TESTS = Path(__file__).resolve().parent
SRC = TESTS.parent / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

import text_search  # noqa: E402


def test_the_names_and_definitions_are_pinned():
    assert text_search.REPORT_TEXT_INDEX == "report_text"
    assert text_search.ENTITY_TEXT_INDEX == "entity_text"
    assert text_search.REPORT_TEXT_INDEX_DEFINITION == (
        "CREATE FULLTEXT INDEX report_text IF NOT EXISTS FOR (n:ThreatReport|VulnerabilityAdvisory) "
        "ON EACH [n.title, n.summary]"
    )
    assert text_search.ENTITY_TEXT_INDEX_DEFINITION == (
        "CREATE FULLTEXT INDEX entity_text IF NOT EXISTS FOR (n:ThreatActor|Malware|Tool|Technique|Tactic) "
        "ON EACH [n.name, n.description]"
    )


def test_each_definition_names_its_index_constant():
    assert text_search.FULLTEXT_INDEX_DEFINITIONS == {
        text_search.REPORT_TEXT_INDEX: text_search.REPORT_TEXT_INDEX_DEFINITION,
        text_search.ENTITY_TEXT_INDEX: text_search.ENTITY_TEXT_INDEX_DEFINITION,
    }
    for name, definition in text_search.FULLTEXT_INDEX_DEFINITIONS.items():
        assert definition.startswith(f"CREATE FULLTEXT INDEX {name} IF NOT EXISTS FOR (n:"), name


def test_the_report_index_holds_no_restricted_text():
    """A restricted report node holds neither indexed property (``report_nodes.RESTRICTED_KEEP``)."""
    import report_nodes as rn

    for label in rn.REPORT_NODE_LABELS:
        assert not {"title", "summary"} & rn.RESTRICTED_KEEP[label]


def test_the_module_is_standard_library_only():
    tree = ast.parse((SRC / "text_search.py").read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {alias.name.split(".")[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
    assert imported <= {"__future__"}, imported
