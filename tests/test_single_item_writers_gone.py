"""The sync's link writers and ``Neo4jClient.link_to_source`` are gone (2026-12-19, build spec S1-7, S1-T13).

``create_indicator_vulnerability_relationship``, ``create_indicator_sector_relationship``,
``create_vulnerability_sector_relationship`` and their clause ``_single_link_write`` wrote a link with no record, and
``link_to_source`` a ``SOURCED_FROM`` edge with no record; none had a caller in the pipeline. The batch writer of the
sync (``create_misp_relationships_batch``) went on 2026-12-24: the link compiler writes every feed link. A grep over
``src``, ``dags`` and ``scripts`` (the code that runs) finds none of the names, as a definition, a call or a mention.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

GONE = (
    "create_indicator_vulnerability_relationship",
    "create_indicator_sector_relationship",
    "create_vulnerability_sector_relationship",
    "_single_link_write",
    "_single_link_params",
    "_single_link_levels",
    "link_to_source",
    "create_misp_relationships_batch",
    "_create_relationships",
    "RelationshipBatchResult",
)
FOLDERS = ("src", "dags", "scripts")


def _hits(root: Path):
    pattern = re.compile(r"\b(" + "|".join(re.escape(name) for name in GONE) + r")\b")
    for folder in FOLDERS:
        base = root / folder
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*")):
            if not path.is_file() or path.suffix not in (".py", ".sh", ".cypher", ".sql", ".yml", ".yaml"):
                continue
            for number, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
                if pattern.search(line):
                    yield f"{path.relative_to(root)}:{number}"


def test_no_code_names_a_removed_writer():
    assert list(_hits(ROOT)) == []


def test_the_grep_finds_a_mention(tmp_path):
    # the grep is not vacuous: a definition, a call and a comment each count
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.py").write_text(
        "def link_to_source(x):\n    pass\n\nclient.create_vulnerability_sector_relationship(1)\n# _single_link_write\n",
        encoding="utf-8",
    )
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts" / "b.py").write_text("other_link_to_source_x = 1\n", encoding="utf-8")
    assert list(_hits(tmp_path)) == ["src/a.py:1", "src/a.py:4", "src/a.py:5"]


def test_the_client_has_none_of_them():
    import neo4j_client

    for name in GONE:
        assert not hasattr(neo4j_client.Neo4jClient, name), name
        assert not hasattr(neo4j_client, name), name
