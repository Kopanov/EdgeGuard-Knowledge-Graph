"""Every property a writer sets on a node with records is in exactly one class of ``node_view``: derived (the node
compile computes it), gated (the compile removes it once no record is open) or local (written as before). A property in no
class would keep a restricted record's value on a node after the record was made stricter."""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set
from unittest.mock import MagicMock

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from restricted_records import RECORDS, rich_attribute  # noqa: E402

import build_relationships as br  # noqa: E402
import cve_feed_enrichment  # noqa: E402
import enrichment_jobs  # noqa: E402
import feed_facts  # noqa: E402
import neo4j_client as nc  # noqa: E402
import node_view  # noqa: E402
import report_links  # noqa: E402
from run_misp_to_neo4j import MISPToNeo4jSync  # noqa: E402


class _Driver:
    """A driver, session and transaction in one that keeps the statements it is given."""

    def __init__(self) -> None:
        self.statements: List[str] = []

    def session(self, *_a: Any, **_k: Any) -> "_Driver":
        return self

    begin_transaction = session

    def __enter__(self) -> "_Driver":
        return self

    def __exit__(self, *_a: Any) -> bool:
        return False

    def commit(self) -> None:
        pass

    def run(self, statement: Any, *_a: Any, **_k: Any) -> Any:
        self.statements.append(str(statement))
        result = MagicMock()
        result.single.return_value = None
        result.__iter__.return_value = iter(())
        return result


class _Answering(dict):
    """An item that has a value for every key a writer asks for, so a property set only when the item carries it is
    written too."""

    def get(self, key: Any, default: Any = None) -> Any:
        value = super().get(key, default)
        return "x" if value in (None, "", [], {}) else value

    def __missing__(self, key: Any) -> str:
        return "x"


def _sent(method: str, *args: Any, item: Optional[Dict[str, Any]] = None) -> List[str]:
    """The statements the client's *method* sends. *item*: what the shared node write reads when the method itself was
    given an ``_Answering`` item."""
    client = nc.Neo4jClient.__new__(nc.Neo4jClient)
    client.driver = _Driver()
    if item is not None:
        write = client.merge_node_with_source
        client.merge_node_with_source = lambda label, key, _data, *a, **k: write(label, key, item, *a, **k)
    assert getattr(client, method)(*args), "the write was refused"
    return client.driver.statements


def _set_by(statement: str, var: str) -> Set[str]:
    """The properties *statement* sets on the node *var*: the items of its ``SET`` clauses, the keys of the maps it
    adds."""
    text = re.sub(r"//[^\n]*", "", statement)
    found = set(re.findall(rf"(?:\bSET\s+|,\s*){var}\.(\w+)\s*=(?!=)", text))
    for added in re.findall(rf"\b{var} \+= (.*?)(?=\b(?:SET|FOREACH|WITH|MATCH|RETURN)\b|$)", text, re.S):
        found |= set(re.findall(r"[{,]\s*(\w+): ", re.sub(r"duration\(\{.*?\}\)", "", added)))
    return found


def _item(name: str) -> Dict[str, Any]:
    event = {"id": "82", "info": "EdgeGuard-test-2031-01-01", "Tag": []}
    item = MISPToNeo4jSync(neo4j_client=MagicMock()).parse_attribute(rich_attribute(name, "white"), event)
    assert item is not None
    return item


def _written(label: str) -> Set[str]:
    """What the writers of *label* set: the sync's, then the build's, the enrichment's and the other writers'."""
    out: Set[str] = set()
    for name, record in RECORDS.items():
        if record.label != label:
            continue
        item = _item(name)
        source_id = item["tag"]
        if label == "CVE":
            for props in (
                *nc._cve_node_props(_Answering(item), source_id),
                *nc._cve_node_props(_Answering(item), "misp"),
            ):
                out |= set(props)
            for statement in _sent("merge_cve", item, source_id) + _sent("merge_cves_batch", [(item, source_id)]):
                out |= _set_by(statement, "n" if "MERGE (n:CVE " in statement else "c")
        else:
            for statement in _sent(f"merge_{name}", _Answering(item), source_id, item=item):
                out |= _set_by(statement, "n")
    if label == "CVE":
        for statement in _sent("merge_resilmesh_cve", {"cve_id": "CVE-2031-10001"}):
            out |= _set_by(statement, "c")
        out |= _set_by(cve_feed_enrichment._EPSS_CYPHER, "c")
    if label == "Indicator":
        for source_id in (*feed_facts.LIST_SOURCES, "alienvault_otx", "misp"):
            row = {"indicator_type": "domain", "value": "a.example.com"}
            for statement in _sent("merge_indicators_batch", [row], source_id):
                out |= _set_by(statement, "n")
        for statement in _sent("create_indicator_from_alert", "a.example.com", "domain", "energy"):
            out |= _set_by(statement, "i")
        out |= _set_by(report_links.report_link_delete_query("REPORTS_INDICATOR"), "_end")
    if label in dict(br._REVOKED_IDS_LABELS):
        out |= _set_by(br._revoked_ids_set_query(label), "n")
    if label in br._NODE_LIST_LABELS:
        out |= _set_by(br._node_list_inner(), "n")
    merges = {
        "ThreatActor": enrichment_jobs._ACTOR_ALIAS_MERGE_STATEMENTS,
        "Malware": enrichment_jobs._MALWARE_TWIN_MERGE_STATEMENTS,
    }
    if label in merges:
        # What a duplicate gives the kept node; the lists of ``node`` are only wrapped again, whichever the label has.
        out |= _set_by(merges[label].apply, "c")
    return out


@pytest.mark.parametrize("label", node_view.NODE_LABELS)
def test_every_property_a_writer_sets_is_in_one_class(label):
    """A new property that nobody puts into a class is found here, not on a node that serves a restricted value."""
    derived = set(node_view.derived_properties(label))
    gated, local = set(node_view.GATED_PROPERTIES[label]), set(node_view.LOCAL_PROPERTIES[label])
    assert not derived & gated and not derived & local and not gated & local, "a property has one class"
    written = _written(label)
    compiled = _set_by(node_view.compile_statement(label), "n")
    assert sorted((written | compiled) - derived - gated - local) == [], "written, but in no class of node_view"
    assert sorted(gated - written) == [], "a gated property the writers read here do not give: its loss is not seen"
