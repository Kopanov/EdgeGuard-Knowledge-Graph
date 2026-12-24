"""The full-text indexes of the graph: their names and definitions, one source for the writer and the readers
(2026-11-28).

``Neo4jClient.create_indexes`` creates both indexes from the definitions here; a search route passes the index name
to ``db.index.fulltext.queryNodes`` as a parameter, so writer and reader name the same index.

* ``report_text`` (``REPORT_TEXT_INDEX``): the public text of the report nodes, ``title`` and ``summary`` of
  ``ThreatReport`` and ``VulnerabilityAdvisory``. A restricted (amber, red) report node holds neither, so the index
  holds no restricted text.
* ``entity_text`` (``ENTITY_TEXT_INDEX``): ``name`` and ``description`` of ``ThreatActor``, ``Malware``, ``Tool``,
  ``Technique`` and ``Tactic``.

``CREATE FULLTEXT INDEX ... IF NOT EXISTS`` keeps an index that exists under the name, whatever its definition: a
changed definition string under the same name would never reach a database that has the index. So any change to a
definition needs a new index name (and the readers follow the name constant).

The search route (``GET /search``) reads both indexes through the statements here. A user's text never reaches
Lucene as syntax: ``lucene_query`` turns each whitespace term into a quoted phrase, only the backslash and the double
quote escaped inside, and joins the phrases with ``AND``, so every term must occur as a whole and no field-scoped,
wildcard, fuzzy, range or malformed query can be built; the index name is bound as ``$index``.

Why a phrase per term (2026-11-29): the definitions name no analyzer, so both indexes use Neo4j's default
(``db.index.fulltext.default_analyzer``, ``standard-no-stop-words`` unless a deployment sets another). It splits a
term such as ``CVE-2021-41617``, ``ICSA-26-295-11``, ``Storm-0558`` or ``a/b`` into several tokens. Outside quotes,
Lucene's query parser ORs the tokens of one term, so an escaped CVE id would find every report that holds ``cve`` or
``2021``. A quoted phrase goes through the same analyzer as the stored text and requires its tokens next to each other
in that order: the id finds the reports that hold it. Splitting the term in Python instead would have to copy the
analyzer's word rules, which keep ``foo.bar``, ``snake_case`` and ``title:x`` as one token. A phrase also matches the
same tokens written apart (``zero-day`` finds ``zero day``). A term the analyzer gives no token (``*``, ``&&``) finds
nothing alone and is left out beside other terms.

A report hit must be open (``node.tlp IN $open``, a missing level excluded); an entity without a level counts at the
deployment default (``$default_tlp``, ``EDGEGUARD_DEFAULT_TLP``, the level the writer stamps on an item that arrives
without one). Standard library only.
"""

from __future__ import annotations

import unicodedata
from typing import List

REPORT_TEXT_INDEX = "report_text"
ENTITY_TEXT_INDEX = "entity_text"

REPORT_TEXT_INDEX_DEFINITION = (
    "CREATE FULLTEXT INDEX report_text IF NOT EXISTS FOR (n:ThreatReport|VulnerabilityAdvisory) "
    "ON EACH [n.title, n.summary]"
)
ENTITY_TEXT_INDEX_DEFINITION = (
    "CREATE FULLTEXT INDEX entity_text IF NOT EXISTS FOR (n:ThreatActor|Malware|Tool|Technique|Tactic) "
    "ON EACH [n.name, n.description]"
)

# Every full-text index the writer creates, by name.
FULLTEXT_INDEX_DEFINITIONS = {
    REPORT_TEXT_INDEX: REPORT_TEXT_INDEX_DEFINITION,
    ENTITY_TEXT_INDEX: ENTITY_TEXT_INDEX_DEFINITION,
}

# ``GET /search`` (build spec PR9-2 item 4).
QUERY_MAX_CHARS = 200
QUERY_MAX_TERMS = 16
# Control characters that separate words (``str.split`` splits on them); every other control or format character
# (zero-width space and joiner, BOM, bidi marks) is dropped.
_LINE_BREAKS = frozenset("\t\n\r\v\f\x1c\x1d\x1e\x1f\x85")


def search_terms(text: str) -> List[str]:
    """The terms of a search text: NFC, control and zero-width (format) characters dropped (a line break or tab
    separates terms), split on whitespace. Raises ``ValueError`` (fixed text) when nothing is left, when the text
    left is longer than ``QUERY_MAX_CHARS`` or holds more than ``QUERY_MAX_TERMS`` terms."""
    if not isinstance(text, str):
        raise ValueError("the search text must be a string")
    normalised = unicodedata.normalize("NFC", text)
    kept = "".join(
        " " if ch in _LINE_BREAKS else ch
        for ch in normalised
        if ch in _LINE_BREAKS or unicodedata.category(ch) not in ("Cc", "Cf")
    ).strip()
    if not kept:
        raise ValueError("the search text is empty")
    if len(kept) > QUERY_MAX_CHARS:
        raise ValueError(f"the search text is longer than {QUERY_MAX_CHARS} characters")
    terms = kept.split()
    if len(terms) > QUERY_MAX_TERMS:
        raise ValueError(f"the search text has more than {QUERY_MAX_TERMS} terms")
    return terms


def _phrase(term: str) -> str:
    """*term* as a quoted Lucene phrase. Inside quotes the classic query parser reads only the backslash (an escape)
    and the double quote (the end) as syntax: the backslash is escaped first, then the double quote."""
    return '"' + term.replace("\\", "\\\\").replace('"', '\\"') + '"'


def lucene_query(text: str) -> str:
    """The Lucene query of a search text: its terms (``search_terms``), each a quoted phrase (``_phrase``), joined
    with `` AND ``. Every term is required and matches as a whole: the analyzer splits it as it split the stored text
    and the phrase requires those tokens in order (``CVE-2021-41617`` finds the reports that hold the id, not those
    that hold ``cve`` or ``2021``). ``AND``, ``OR``, ``NOT`` and ``TO`` inside a phrase are words. Raises
    ``ValueError`` as ``search_terms`` does."""
    return " AND ".join(_phrase(term) for term in search_terms(text))


# One statement per index; the index name and the query are bound, never interpolated. Report hits are open reports
# (a missing level is not open); restricted reports hold no title or summary, so the index holds no restricted text.
REPORT_SEARCH_STATEMENT = """
CALL db.index.fulltext.queryNodes($index, $lucene) YIELD node, score
WHERE (node:ThreatReport OR node:VulnerabilityAdvisory)
  AND (node.edgeguard_managed = true OR node.edgeguard_enriched = true)
  AND node.tlp IN $open
RETURN node, labels(node) AS labels, score
ORDER BY score DESC, node.uuid
LIMIT $limit
"""
# Entity hits: an entity without a level counts at the deployment default (``$default_tlp``); a level is read without
# case, as every surface reads it (``link_tlp.node_open``).
ENTITY_SEARCH_STATEMENT = """
CALL db.index.fulltext.queryNodes($index, $lucene) YIELD node, score
WHERE (node.edgeguard_managed = true OR node.edgeguard_enriched = true)
  AND toLower(trim(toString(coalesce(node.tlp, $default_tlp)))) IN $open
RETURN labels(node) AS labels, node.name AS name, node.mitre_id AS mitre_id,
       toLower(trim(toString(coalesce(node.tlp, $default_tlp)))) AS tlp, score
ORDER BY score DESC, node.uuid
LIMIT $limit
"""
SEARCH_STATEMENTS = {REPORT_TEXT_INDEX: REPORT_SEARCH_STATEMENT, ENTITY_TEXT_INDEX: ENTITY_SEARCH_STATEMENT}
# The labels each index covers (an entity hit names its label among these).
ENTITY_LABELS = ("ThreatActor", "Malware", "Tool", "Technique", "Tactic")
