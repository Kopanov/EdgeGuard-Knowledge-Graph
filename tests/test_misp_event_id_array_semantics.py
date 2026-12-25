"""What a build of the links may write: a link of a compiled type comes from the link compiler only, and never from
a shared MISP event. A source's day event holds everything it reported that day, so two items in one event are not
linked by anybody's word."""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Any, Dict, List

import pytest

_SRC = Path(__file__).resolve().parent.parent / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

import build_relationships as br  # noqa: E402
import link_compiler as lc  # noqa: E402
import link_tlp  # noqa: E402
from neo4j_client import Neo4jClient  # noqa: E402

SPECS = [lc.get_kind(kind) for kind in link_tlp.COMPILED_KINDS]
# The one statement per kind that may write its links.
COMPILER_WRITES = {lc.compile_statement(spec) for spec in SPECS}

# A relationship written by a statement, with its type: ``MERGE (a)-[r:TYPE ...]`` or the procedures of APOC.
WRITTEN = re.compile(r"\b(?:MERGE|CREATE)\s*\([^()]*\)\s*<?-\s*\[\s*\w*\s*:\s*`?(\w+)")
APOC_WRITTEN = re.compile(r"apoc\.(?:create|merge)\.relationship\b")
# A row per event id, or a test whether an id is among another node's: the two ways to join through an event.
EVENT_JOIN = re.compile(
    r"\bUNWIND\s+(?:coalesce\(\s*)?\w+\.misp_event_id|\bIN\s+(?:coalesce\(\s*)?\w+\.misp_event_ids\b"
)
# The former single id: an item is in many events, so a read of it misses all but one.
SCALAR = re.compile(r"\bmisp_event_id\b")


class _Row(dict):
    """A row that answers every column: the ones the build counts with a number, any other with null."""

    def __missing__(self, key: str) -> None:
        return None


class _Graph(Neo4jClient):
    """A client of a graph that gives every read one row, so that every step of the build has work to do. It keeps
    the statements it is sent."""

    sent: List[str] = []

    def __init__(self) -> None:
        self.driver = None
        counts = ("c", "count", "own", "malformed", "lost", "yielded", *lc._BATCH_COUNTS, *br._NODE_LIST_COUNT_KEYS)
        self.row = {**dict.fromkeys(counts, 0), "stale": 1, "id": "4:graph:1"}
        self.cites = {lc.plan_statement(spec): [0] * len(spec.report_feeds) for spec in SPECS}

    def connect(self) -> bool:
        return True

    def close(self) -> None:
        pass

    def read_link_levels(self) -> Any:
        return link_tlp.EMPTY_LINK_LEVELS

    def run(self, query: str, parameters: Any = None, **_kwargs: Any) -> List[Dict[str, Any]]:
        self.sent.append(query)
        return [_Row(self.row, cites=self.cites.get(query))]

    def _strict_rows(self, query: str, params: Any = None, **_kwargs: Any) -> List[Dict[str, Any]]:
        return self.run(query, params)


@pytest.fixture(scope="module")
def sent() -> List[str]:
    """Every statement one whole build sends, each step finished."""
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(br, "Neo4jClient", _Graph)
        patch.setattr(br, "query_pause", lambda: None)
        patch.setattr(_Graph, "sent", [])
        assert br.build_relationships() is True
        statements = list(dict.fromkeys(_Graph.sent))
    assert COMPILER_WRITES <= set(statements), "the build compiled every kind"
    return statements


def test_only_the_link_compiler_writes_a_link_of_a_compiled_type(sent):
    """A second writer would add links without assertions, levels or an owner, which no later build takes back."""
    compiled = {spec.rel_type for spec in SPECS}
    for statement in COMPILER_WRITES:
        assert set(WRITTEN.findall(statement)) & compiled, "the check reads the compiler's own writes"
    for statement in sent:
        if statement in COMPILER_WRITES:
            continue
        assert not set(WRITTEN.findall(statement)) & compiled, statement[:400]
        assert not APOC_WRITTEN.search(statement), statement[:400]


def test_no_step_joins_two_nodes_through_a_misp_event(sent):
    assert any("misp_event_ids" in statement for statement in sent), "the links do state their events"
    for statement in sent:
        for wrong in (EVENT_JOIN, SCALAR):
            found = wrong.search(statement)
            assert not found, statement[max(0, found.start() - 200) : found.end() + 200]
