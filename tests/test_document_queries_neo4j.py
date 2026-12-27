"""The Cypher a reader copies from the documents is Cypher Neo4j accepts (2026-12-24): every statement of ``DOCUMENTS``
is planned (``EXPLAIN``) on a real Neo4j, none runs. A missing parenthesis, an old syntax or two statements without a
``;`` between them fail here, not in the reader's browser. The other documents show fragments and node shapes."""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Iterator, List, Tuple

import pytest

TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS.parent / "src"))
sys.path.insert(0, str(TESTS))

from test_actor_alias_merge_neo4j import URI, open_test_database  # noqa: E402

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

DOCUMENTS = [
    TESTS.parent / "docs" / f
    for f in ("NEO4J_SAMPLE_QUERIES.md", "RESILMESH_INTEROPERABILITY.md", "DEMO.md", "TLP_LEVELS.md")
]


def statements(text: str) -> Iterator[Tuple[int, str]]:
    """``(line, statement)`` of every statement in the ``cypher`` blocks of *text*."""
    for block in re.finditer(r"^([ \t>]*)```cypher\n(.*?)^[ \t>]*```", text, re.M | re.S):
        line = text.count("\n", 0, block.start()) + 2
        body = "\n".join(row[len(block.group(1)) :] for row in block.group(2).split("\n"))
        for code in re.sub(r"//.*$", "", body, flags=re.M).split(";"):
            if code.strip():
                yield line, code.strip()


@pytest.fixture(scope="module")
def raw_driver():
    yield from open_test_database()


def test_the_documents_queries_are_valid_cypher(raw_driver):
    failed: List[str] = []
    seen = 0
    with raw_driver.session() as session:
        for path in DOCUMENTS:
            for line, code in statements(path.read_text(encoding="utf-8")):
                seen += 1
                try:
                    session.run(f"EXPLAIN {code}", {name: None for name in re.findall(r"\$(\w+)", code)}).consume()
                except Exception as exc:  # noqa: BLE001 - every invalid example is reported at once
                    failed.append(
                        f"{path.name}:{line}: {str(getattr(exc, 'message', None) or exc)[:200]} | {code[:80]!r}"
                    )
    assert not failed, "\n".join(failed)
    assert seen > 45, "the examples were not found"
