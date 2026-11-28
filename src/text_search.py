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
definition needs a new index name (and the readers follow the name constant). Standard library only.
"""

from __future__ import annotations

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
