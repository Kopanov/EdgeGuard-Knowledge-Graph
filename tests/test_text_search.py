"""The full-text index names and definitions and the search text rule (``src/text_search.py``; 2026-11-28, build
spec PR9-2 item 4, test T9-7).

``Neo4jClient.create_indexes`` creates both indexes from these definitions and the search routes pass the index name
to ``db.index.fulltext.queryNodes``. ``CREATE FULLTEXT INDEX ... IF NOT EXISTS`` keeps an existing index whatever its
definition, so the definitions are pinned verbatim: a change to one needs a new index name. ``lucene_query`` turns a
user's text into plain required terms (the table of T9-7); the search statements themselves are in
``tests/test_report_api.py`` and, on a real Neo4j, ``tests/test_export_paths_neo4j.py``.
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path

import pytest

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
    assert imported <= set(sys.stdlib_module_names) | {"__future__"}, imported


# --------------------------------------------------------------------------- lucene_query (T9-7)

# Each search text and the Lucene query it gives: plain terms, all required, every operator character escaped and
# the operator words searched as words. ``ValueError`` (422 at the route) for the texts that give no query.
LUCENE_TABLE = [
    ("title:x", "title\\:x"),  # no field-scoped query
    ("*", "\\*"),  # no wildcard
    ("foo~2", "foo\\~2"),  # no fuzzy query
    ('"unbalanced', '\\"unbalanced'),  # no phrase, no parse error
    ("(a", "\\(a"),
    ("a AND OR b", "a AND and AND or AND b"),
    ("NOT x", "not AND x"),
    ("x\\", "x\\\\"),  # the backslash first
    ("a/b", "a\\/b"),  # no regular expression
    ("&&", "\\&\\&"),
    ("||", "\\|\\|"),
    ("[a TO z]", "\\[a AND to AND z\\]"),  # no range
    ("{a TO z}", "\\{a AND to AND z\\}"),
    ("+must -not !bang ^boost ?one", "\\+must AND \\-not AND \\!bang AND \\^boost AND \\?one"),
    ("energy 🔥 ransomware", "energy AND 🔥 AND ransomware"),  # emoji kept as a term
    ("ran\u200bsom\u200dware\ufeff", "ransomware"),  # zero-width characters dropped
    ("line\nbreak\ttab", "line AND break AND tab"),  # control characters separate words
    ("and or not to", "and AND or AND not AND to"),  # lower-case words stay words
    ("Cafe\u0301", "Caf\u00e9"),  # NFC
]


def test_the_lucene_query_table():
    for text, expected in LUCENE_TABLE:
        assert text_search.lucene_query(text) == expected, text


def test_the_terms_are_the_words_before_escaping():
    assert text_search.search_terms("  IOCONTROL   title:x ") == ["IOCONTROL", "title:x"]
    assert text_search.search_terms("w " * 16) == ["w"] * 16
    assert len(text_search.lucene_query("x" * 200)) == 200


@pytest.mark.parametrize(
    "text",
    ["", "   ", "\u200b", "\u200b\u200c\u200d\u2060\ufeff", "\x00\x01", "x" * 201, " ".join(["w"] * 17), None],
)
def test_a_text_that_gives_no_query_is_refused(text):
    with pytest.raises(ValueError) as exc:
        text_search.lucene_query(text)
    assert str(exc.value).startswith("the search text")
    if isinstance(text, str) and text.strip():
        assert text not in str(exc.value)


def test_no_lucene_syntax_survives():
    """Every character Lucene reads as syntax is preceded by a backslash in the result; the result never holds a
    field separator, wildcard or operator word that is not escaped or lower-cased."""
    special = set('+-!(){}[]^"~*?:/&|\\')
    text = "".join(sorted(special)) + " AND OR NOT TO a"
    query = text_search.lucene_query(text)
    first = query.split(" AND ")[0]
    i = 0
    while i < len(first):
        assert first[i] == "\\" and first[i + 1] in special, (first, i)
        i += 2
    assert query.split(" AND ")[1:] == ["and", "or", "not", "to", "a"]
