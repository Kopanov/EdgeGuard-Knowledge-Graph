"""The full-text index names and definitions and the search text rule (``src/text_search.py``; 2026-11-28, build
spec PR9-2 item 4, test T9-7).

``Neo4jClient.create_indexes`` creates both indexes from these definitions and the search routes pass the index name
to ``db.index.fulltext.queryNodes``. ``CREATE FULLTEXT INDEX ... IF NOT EXISTS`` keeps an existing index whatever its
definition, so the definitions are pinned verbatim: a change to one needs a new index name. ``lucene_query`` turns a
user's text into required terms, each a quoted phrase (the table of T9-7; 2026-11-29: the index analyzer splits a
term such as a CVE id into several tokens, and outside quotes Lucene ORs them); the search statements themselves are in
``tests/test_report_api.py`` and, on a real Neo4j with the real analyzer, ``tests/test_export_paths_neo4j.py``.
"""

from __future__ import annotations

import ast
import sys
import unicodedata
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

# Each search text and the Lucene query it gives: every term a quoted phrase (only the backslash and the double quote
# escaped inside, the backslash first), all required. ``ValueError`` (422 at the route) for the texts that give no
# query.
LUCENE_TABLE = [
    ("title:x", '"title:x"'),  # no field-scoped query
    ("*", '"*"'),  # no wildcard
    ("foo~2", '"foo~2"'),  # no fuzzy query
    ('"unbalanced', '"\\"unbalanced"'),  # the double quote escaped: no parse error
    ("(a", '"(a"'),
    ("a AND OR b", '"a" AND "AND" AND "OR" AND "b"'),  # operator words inside a phrase are words
    ("NOT x", '"NOT" AND "x"'),
    ("x\\", '"x\\\\"'),  # a trailing backslash escaped: it cannot escape the closing quote
    ('a\\"b', '"a\\\\\\"b"'),  # the backslash first, then the double quote
    ("\\u0041", '"\\\\u0041"'),  # no unicode escape
    ("a/b", '"a/b"'),  # no regular expression
    ("&&", '"&&"'),
    ("||", '"||"'),
    ("[a TO z]", '"[a" AND "TO" AND "z]"'),  # no range
    ("{a TO z}", '"{a" AND "TO" AND "z}"'),
    ("+must -not !bang ^boost ?one", '"+must" AND "-not" AND "!bang" AND "^boost" AND "?one"'),
    ('"a b"~3', '"\\"a" AND "b\\"~3"'),  # no proximity query
    ("energy 🔥 ransomware", '"energy" AND "🔥" AND "ransomware"'),  # emoji kept as a term
    ("ran\u200bsom\u200dware\ufeff", '"ransomware"'),  # zero-width characters dropped
    ("line\nbreak\ttab", '"line" AND "break" AND "tab"'),  # control characters separate words
    ("and or not to", '"and" AND "or" AND "not" AND "to"'),
    ("Cafe\u0301", '"Caf\u00e9"'),  # NFC
    # The analyzer splits these terms into several tokens; each phrase requires all of them, in order.
    ("CVE-2021-41617", '"CVE-2021-41617"'),
    ("ICSA-26-295-11", '"ICSA-26-295-11"'),
    ("Storm-0558 APT-C-36", '"Storm-0558" AND "APT-C-36"'),
]


# The texts that give no query. The zero-width rows hold format characters only: ``search_terms`` drops them all.
REFUSED_TEXTS = [
    "",
    "   ",
    "\u200b",
    "\u200b\u200c\u200d\u2060\ufeff",
    "\x00\x01",
    "x" * 201,
    " ".join(["w"] * 17),
    None,
]


def test_the_lucene_query_table():
    for text, expected in LUCENE_TABLE:
        assert text_search.lucene_query(text) == expected, text


def test_the_invisible_characters_of_the_tables_are_written_as_escapes():
    """The zero-width and NFC rows are ``\\u`` escapes. Raw zero-width or decomposed characters do not show in the
    source, and an editor that strips them or saves as NFC changes those rows without a failure: their tests would
    pass and test nothing. Escapes are ASCII, so neither can change them."""
    source = Path(__file__).read_text(encoding="utf-8")
    assert unicodedata.normalize("NFC", source) == source
    assert [hex(ord(ch)) for ch in source if unicodedata.category(ch) in ("Cf", "Mn")] == []
    # The rows still hold the characters they test.
    assert {"ran\u200bsom\u200dware\ufeff", "Cafe\u0301"} <= {text for text, _query in LUCENE_TABLE}
    assert {"\u200b", "\u200b\u200c\u200d\u2060\ufeff"} <= set(REFUSED_TEXTS)


def test_the_terms_are_the_words_before_quoting():
    assert text_search.search_terms("  IOCONTROL   title:x ") == ["IOCONTROL", "title:x"]
    assert text_search.search_terms("w " * 16) == ["w"] * 16
    assert text_search.lucene_query("x" * 200) == '"' + "x" * 200 + '"'
    assert text_search.lucene_query("w " * 16) == " AND ".join(['"w"'] * 16)


@pytest.mark.parametrize("text", REFUSED_TEXTS)
def test_a_text_that_gives_no_query_is_refused(text):
    with pytest.raises(ValueError) as exc:
        text_search.lucene_query(text)
    assert str(exc.value).startswith("the search text")
    if isinstance(text, str) and text.strip():
        assert text not in str(exc.value)


def _phrases(query):
    """The phrases of a query that is quoted phrases joined by `` AND ``, read as Lucene's classic query parser reads
    a quoted string (a backslash escapes the next character, an unescaped double quote ends the phrase), unescaped.
    Fails on anything else: text outside a phrase, an unclosed phrase, a joiner other than `` AND ``."""
    phrases, i = [], 0
    while True:
        assert query[i] == '"', (query, i)
        i += 1
        chars = []
        while query[i] != '"':
            if query[i] == "\\":
                i += 1
            chars.append(query[i])
            i += 1
        phrases.append("".join(chars))
        i += 1
        if i == len(query):
            return phrases
        assert query[i : i + 5] == " AND ", (query, i)
        i += 5


@pytest.mark.parametrize(
    "text",
    [
        "".join(sorted('+-!(){}[]^"~*?:/&|\\')) + " AND OR NOT TO a",
        'x\\ "\\" \\\\" \\u00 \\" ""',
        "CVE-2021-41617 ICSA-26-295-11 a/b foo.bar",
        "\\" * 199 + '"',
        '" ' * 16,
    ],
)
def test_each_term_is_one_closed_phrase_holding_the_term(text):
    """No Lucene syntax survives: the query is exactly one closed phrase per term, joined by `` AND ``, and each phrase
    reads back as its term, so no character of the text ends a phrase early or escapes its closing quote."""
    assert _phrases(text_search.lucene_query(text)) == text_search.search_terms(text)
