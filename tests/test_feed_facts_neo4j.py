"""The list-source facts on a real Neo4j with APOC (2026-11-28, ``src/feed_facts.py``).

A mocked session shows the statement and the rows ``merge_indicators_batch`` sends, not what they leave on a stored
edge. Here the statements run: the facts of real MISP attributes (the captured attributes of
``tests/test_feed_facts.py``) through the sync's parser and the batch; the write rules on one edge over several
copies (a copy written before the facts existed, list unions, the time-variant group in both orders, equal dates,
a newer copy without a fact, undated copies); the Cypher types of the stored values; the node's ``url_status``
following the URLhaus edge; one hash from two sources keeping each source's family on its own edge with the file
facts on the node. Then the acceptance statements of checks 17v, 17x and 17y count what they must on this graph:
nothing on the facts the writers wrote, each defect written beside them.

Same guards as ``tests/test_actor_alias_merge_neo4j.py``: runs only with ``EDGEGUARD_IT_NEO4J_URI`` and refuses a
database holding a node it did not write. The writers create Indicator nodes without the test label; teardown
labels every node the module created and removes them.
"""

from __future__ import annotations

import importlib.util
import json
import os
import sys
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional
from unittest.mock import MagicMock

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from test_actor_alias_merge_neo4j import LABEL, URI, open_test_database  # noqa: E402  (same guards)

import feed_facts as ff  # noqa: E402
import neo4j_client  # noqa: E402

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

SOURCES = ("threatfox", "urlhaus", "feodo_tracker", "ssl_blacklist", "abuseipdb", "malwarebazaar", "virustotal", "nvd")
FIXTURE = "\n".join(f"CREATE (:Source:{LABEL} {{source_id: '{s}', edgeguard_managed: true}})" for s in SOURCES)
SHA = "6e7d9b33f1e72ea1ede71373a604ecdb060dab7d42055179c1eede9ecd1fd239"
T1, T2, T3 = "2026-11-08T15:17:28+00:00", "2026-11-09T15:17:28+00:00", "2026-11-10T15:17:28+00:00"
T4 = "2026-11-11T15:17:28+00:00"
SSL = "2bd2f03a3b80945764e4f552162c5529447af270"  # the ssl_blacklist_family case of the written graph


@pytest.fixture(scope="module")
def raw_driver():
    yield from open_test_database()


@pytest.fixture
def client(raw_driver):
    with raw_driver.session() as session:
        session.run(f"MATCH (n:{LABEL}) DETACH DELETE n").consume()
        session.run(FIXTURE).consume()
    c = neo4j_client.Neo4jClient(
        URI, os.getenv("EDGEGUARD_IT_NEO4J_USER", "neo4j"), os.getenv("EDGEGUARD_IT_NEO4J_PASSWORD", "")
    )
    assert c.connect()
    yield c
    c.close()
    with raw_driver.session() as session:
        # The writers created the Indicator nodes without the test label: label every node of this module's
        # run, so the module's teardown removes them.
        session.run(f"MATCH (n) WHERE NOT n:{LABEL} SET n:{LABEL}").consume()


def _write(client, source: str, value: str, facts: Optional[Dict[str, Any]] = None, *, node=None, **extra) -> None:
    item = {
        "indicator_type": extra.pop("indicator_type", "ipv4"),
        "value": value,
        "tag": source,
        "zone": ["global"],
        "confidence_score": 0.5,
        **extra,
    }
    if facts:
        item["feed_facts"] = facts
    if node:
        item["file_facts"] = node
    assert client.merge_indicators_batch([item], source_id=source) == (1, 0)


def _edge(raw_driver, source: str, value: str) -> Dict[str, Any]:
    with raw_driver.session() as session:
        rec = session.run(
            "MATCH (n:Indicator {value: $v})-[r:SOURCED_FROM]->(:Source {source_id: $s}) "
            "RETURN properties(r) AS r, properties(n) AS n",
            v=value,
            s=source,
        ).single()
    assert rec is not None, (source, value)
    return {"r": rec["r"], "n": rec["n"]}


def _facts(props: Dict[str, Any], source: str, place: str = ff.PLACE_EDGE) -> Dict[str, Any]:
    out = {}
    for fact in ff.facts_for(source, place):
        if fact.prop in props:
            value = props[fact.prop]
            out[fact.prop] = value.isoformat() if hasattr(value, "isoformat") else value
    return out


def _iso(value: Any) -> str:
    return value.to_native().isoformat() if hasattr(value, "to_native") else value.isoformat()


# -------------------------------------------------------------------------------------------- real attributes
def test_real_attributes_land_as_parsed(client, raw_driver):
    from test_feed_facts import CASES, EXPECTED

    from run_misp_to_neo4j import MISPToNeo4jSync

    sync = MISPToNeo4jSync(neo4j_client=MagicMock())
    for case in sorted(CASES):
        item = sync.parse_attribute(dict(CASES[case]["attribute"]), dict(CASES[case]["event"]))
        assert client.merge_indicators_batch([item], source_id=item["tag"]) == (1, 0), case
        got = _edge(raw_driver, item["tag"], item["value"])
        edge, node = EXPECTED[case]
        stored = _facts(got["r"], item["tag"])
        if "values_as_of" in stored:
            stored["values_as_of"] = _iso(got["r"]["values_as_of"])
        assert stored == edge, case
        assert _facts(got["n"], item["tag"], ff.PLACE_NODE) == node, case
        assert "pulse_name" not in json.loads(got["r"]["raw_data"]), case
    tf = _edge(raw_driver, "threatfox", "192.255.149.226")["r"]
    # 2026-12-19 (S1b): every ref of the merged value, sorted (the union of the record's entry; the primary was first)
    assert tf["source_refs"] == ["threatfox:2016390", "threatfox:2016853", "threatfox:2017265", "threatfox:2017266"]


# ------------------------------------------------------------------------------------------------ write rules
def test_a_copy_without_facts_leaves_the_stored_values(client, raw_driver):
    reference = "https://feodotracker.abuse.ch/browse/host/203.0.113.10/"
    first = {"c2_status": "online", "ports": [443], "values_as_of": T1, "reference": reference}
    _write(client, "feodo_tracker", "203.0.113.10", first)
    _write(client, "feodo_tracker", "203.0.113.10")  # a copy written before the facts existed
    r = _edge(raw_driver, "feodo_tracker", "203.0.113.10")["r"]
    assert (r["c2_status"], r["ports"], _iso(r["values_as_of"]), r["reference"]) == ("online", [443], T1, reference)
    assert {k for k in r if k in ff.edge_props()} == set(first), "no fact the copies lack, never an empty list"
    # the file facts of a hash: a copy of the same source without them leaves the node's
    md5, sha1 = "c" * 32, "d" * 40
    _write(
        client,
        "malwarebazaar",
        "b" * 64,
        {"reference": reference},
        node={"file_md5": md5, "file_sha1": sha1},
        indicator_type="hash",
    )
    _write(client, "malwarebazaar", "b" * 64, indicator_type="hash")
    n = _edge(raw_driver, "malwarebazaar", "b" * 64)["n"]
    assert (n["file_md5"], n["file_sha1"]) == (md5, sha1) and "file_size" not in n


def test_lists_union_over_copies(client, raw_driver):
    _write(client, "threatfox", "203.0.113.11", {"feed_tags": ["c2", "sliver"], "ports": [443]})
    _write(client, "threatfox", "203.0.113.11", {"feed_tags": ["sliver", "havoc"], "ports": [8080]})
    r = _edge(raw_driver, "threatfox", "203.0.113.11")["r"]
    assert set(r["feed_tags"]) == {"c2", "sliver", "havoc"} and len(r["feed_tags"]) == 3
    assert set(r["ports"]) == {443, 8080}


def test_the_newer_dated_group_wins_in_either_order(client, raw_driver):
    _write(client, "feodo_tracker", "203.0.113.12", {"c2_status": "offline", "values_as_of": T1})
    _write(client, "feodo_tracker", "203.0.113.12", {"c2_status": "online", "values_as_of": T2})
    _write(client, "feodo_tracker", "203.0.113.13", {"c2_status": "online", "values_as_of": T2})
    _write(client, "feodo_tracker", "203.0.113.13", {"c2_status": "offline", "values_as_of": T1})
    for value in ("203.0.113.12", "203.0.113.13"):
        r = _edge(raw_driver, "feodo_tracker", value)["r"]
        assert (r["c2_status"], _iso(r["values_as_of"])) == ("online", T2), value


def test_equal_dates_replace_and_a_newer_copy_without_a_fact_removes_it(client, raw_driver):
    _write(client, "feodo_tracker", "203.0.113.14", {"c2_status": "offline", "values_as_of": T1})
    _write(client, "feodo_tracker", "203.0.113.14", {"c2_status": "online", "values_as_of": T1})
    assert _edge(raw_driver, "feodo_tracker", "203.0.113.14")["r"]["c2_status"] == "online", "equal dates replace"
    _write(client, "feodo_tracker", "203.0.113.14", {"ports": [447], "values_as_of": T3})  # last_online only
    r = _edge(raw_driver, "feodo_tracker", "203.0.113.14")["r"]
    assert "c2_status" not in r and _iso(r["values_as_of"]) == T3, "a value is never dated by another copy"
    assert r["ports"] == [447], "the static facts are not part of the group"


def test_undated_copies_fill_only_an_undated_edge(client, raw_driver):
    _write(client, "urlhaus", "http://198.51.100.20/a", {"url_status": "offline"}, indicator_type="url")
    _write(client, "urlhaus", "http://198.51.100.20/a", {"url_status": "online"}, indicator_type="url")
    got = _edge(raw_driver, "urlhaus", "http://198.51.100.20/a")
    assert got["r"]["url_status"] == "offline" and "values_as_of" not in got["r"], (
        "an undated edge keeps its first fill"
    )
    assert got["n"]["url_status"] == "offline", "the node follows the edge"
    _write(
        client, "urlhaus", "http://198.51.100.20/a", {"url_status": "online", "values_as_of": T1}, indicator_type="url"
    )
    _write(client, "urlhaus", "http://198.51.100.20/a", {"url_status": "offline"}, indicator_type="url")
    got = _edge(raw_driver, "urlhaus", "http://198.51.100.20/a")
    assert (got["r"]["url_status"], _iso(got["r"]["values_as_of"])) == ("online", T1), "undated never beats dated"
    assert got["n"]["url_status"] == "online"
    # a dated copy that removed a fact: an undated copy never brings it back undated
    _write(client, "feodo_tracker", "203.0.113.16", {"c2_status": "online", "values_as_of": T1})
    _write(client, "feodo_tracker", "203.0.113.16", {"ports": [447], "values_as_of": T2})
    _write(client, "feodo_tracker", "203.0.113.16", {"c2_status": "offline"})
    r = _edge(raw_driver, "feodo_tracker", "203.0.113.16")["r"]
    assert "c2_status" not in r and _iso(r["values_as_of"]) == T2


def _url_row(value: str, facts: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "indicator_type": "url",
        "value": value,
        "tag": "urlhaus",
        "zone": ["global"],
        "confidence_score": 0.5,
        "feed_facts": facts,
    }


@pytest.mark.parametrize("stored", [None, "older", "newer"])
@pytest.mark.parametrize("newer_first", [True, False])
def test_two_copies_of_one_edge_in_one_batch_end_as_the_newest(client, raw_driver, stored, newer_first):
    """Two rows of one edge in one statement: URLs whose host differs only in case, one node and one edge
    (``canonicalize_merge_key``), which the event's dedup keeps apart. Neo4j decides every row against the edge
    as stored before the statement, so the batch writes them in date order: the newest group wins in either
    order, against no stored edge, an older one and a newer one; the node follows the edge."""
    host = f"pb7-batch-{stored}-{newer_first}.example".lower()
    url = f"http://{host}/Path"
    if stored:
        as_of = T1 if stored == "older" else T4
        _write(client, "urlhaus", url, {"url_status": "unknown", "values_as_of": as_of}, indicator_type="url")
    older = _url_row(f"http://{host.upper()}/Path", {"url_status": "online", "values_as_of": T2})
    newer = _url_row(url, {"url_status": "offline", "values_as_of": T3})
    rows = [newer, older] if newer_first else [older, newer]
    assert client.merge_indicators_batch(rows, source_id="urlhaus") == (2, 0)
    got = _edge(raw_driver, "urlhaus", url)
    expected = ("unknown", T4) if stored == "newer" else ("offline", T3)
    assert (got["r"]["url_status"], _iso(got["r"]["values_as_of"])) == expected
    assert got["n"]["url_status"] == expected[0], "the node follows the edge"


@pytest.mark.parametrize("dated_first", [True, False])
def test_an_undated_row_never_fills_the_group_a_dated_row_of_its_batch_replaced(client, raw_driver, dated_first):
    """A dated copy without ``url_status`` and an undated copy with one, in one statement on an undated edge: as
    written one after the other, the dated group replaces the fill, so the edge holds no ``url_status``."""
    url = f"http://198.51.100.40/{dated_first}"
    dated = _url_row(url, {"values_as_of": T2})
    undated = _url_row(url, {"url_status": "online"})
    rows = [dated, undated] if dated_first else [undated, dated]
    assert client.merge_indicators_batch(rows, source_id="urlhaus") == (2, 0)
    got = _edge(raw_driver, "urlhaus", url)
    assert "url_status" not in got["r"] and _iso(got["r"]["values_as_of"]) == T2
    assert "url_status" not in got["n"]


def test_the_node_url_status_follows_the_newest_urlhaus_copy(client, raw_driver):
    url = "http://198.51.100.21/b"
    _write(client, "urlhaus", url, {"url_status": "online", "values_as_of": T2}, indicator_type="url")
    _write(client, "urlhaus", url, {"url_status": "offline", "values_as_of": T1}, indicator_type="url")
    got = _edge(raw_driver, "urlhaus", url)
    assert got["n"]["url_status"] == got["r"]["url_status"] == "online", "the older copy changes neither"
    _write(client, "threatfox", url, {"threat_type": "payload_delivery"}, indicator_type="url")
    assert _edge(raw_driver, "urlhaus", url)["n"]["url_status"] == "online", "another source never touches it"


def test_types_of_the_stored_values(client, raw_driver):
    _write(
        client,
        "virustotal",
        SHA,
        {"file_type": "ZIP", "detection_malicious": 43, "detection_total": 64, "values_as_of": T1},
        node={"file_md5": "b" * 32, "file_sha1": "7" * 40, "file_size": 134661, "threat_category": "trojan"},
        indicator_type="hash",
    )
    _write(client, "threatfox", "203.0.113.15", {"ports": [443, 8080], "confidence_level": 75, "threat_types": ["x"]})
    with raw_driver.session() as session:
        vt = session.run(
            "MATCH (n:Indicator {value: $v})-[r:SOURCED_FROM]->(:Source {source_id: 'virustotal'}) "
            "RETURN apoc.meta.cypher.type(r.values_as_of) AS as_of, apoc.meta.cypher.type(r.detection_total) AS total, "
            "apoc.meta.cypher.type(n.file_size) AS size, apoc.meta.cypher.type(n.file_sha1) AS sha1",
            v=SHA,
        ).single()
        tf = session.run(
            "MATCH (n:Indicator {value: '203.0.113.15'})-[r:SOURCED_FROM]->(:Source {source_id: 'threatfox'}) "
            "RETURN apoc.meta.cypher.type(r.ports) AS ports, apoc.meta.cypher.type(r.confidence_level) AS level, "
            "apoc.meta.cypher.type(r.threat_types) AS types"
        ).single()
    assert dict(vt) == {"as_of": "DATE_TIME", "total": "INTEGER", "size": "INTEGER", "sha1": "STRING"}
    assert dict(tf) == {"ports": "LIST OF INTEGER", "level": "INTEGER", "types": "LIST OF STRING"}


def test_one_hash_from_two_sources_keeps_each_family_on_its_edge(client, raw_driver):
    value = "a0796de3b0f3b80b721a15e1b4cb523d617e53541f8a2ef00e95864c4300f710"
    _write(client, "threatfox", value, {"malware_family": "Remcos"}, indicator_type="hash")
    _write(
        client,
        "malwarebazaar",
        value,
        {"malware_family": "GolstaStealer", "file_type": "exe"},
        node={"file_md5": "1" * 32, "file_sha1": "8" * 40},
        indicator_type="hash",
    )
    tf, mb = _edge(raw_driver, "threatfox", value), _edge(raw_driver, "malwarebazaar", value)
    assert (tf["r"]["malware_family"], mb["r"]["malware_family"]) == ("Remcos", "GolstaStealer")
    assert "file_type" not in tf["r"] and mb["r"]["file_type"] == "exe"
    assert (mb["n"]["file_md5"], mb["n"]["file_sha1"]) == ("1" * 32, "8" * 40)
    assert "file_md5" not in tf["r"] and "file_md5" not in mb["r"], "file facts are node properties"


def test_no_empty_rule_list_is_written(client, raw_driver):
    _write(client, "virustotal", "f" * 64, indicator_type="hash")
    _write(client, "virustotal", "e" * 64, indicator_type="hash", yara_rules=["Rule_A"])
    _write(client, "virustotal", "e" * 64, indicator_type="hash", yara_rules=["Rule_B"])
    with raw_driver.session() as session:
        rows = {
            r["v"]: (r["yara"], r["sigma"], r["abuse"])
            for r in session.run(
                "MATCH (n:Indicator) WHERE n.value IN $v RETURN n.value AS v, n.yara_rules AS yara, "
                "n.sigma_rules AS sigma, n.abuse_categories AS abuse",
                v=["f" * 64, "e" * 64],
            )
        }
    assert rows["f" * 64] == (None, None, None)
    assert set(rows["e" * 64][0]) == {"Rule_A", "Rule_B"} and rows["e" * 64][1:] == (None, None)


# ------------------------------------------------------------------------------------- acceptance statements
@pytest.fixture(scope="module")
def vfb():
    spec = importlib.util.spec_from_file_location(
        "verify_fresh_baseline", TESTS.parent / "scripts" / "verify_fresh_baseline.py"
    )
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def _one(raw_driver, statement: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    with raw_driver.session(default_access_mode="READ") as session:
        rec = session.run(statement, **(params or {})).single()
    return dict(rec) if rec else {}


def _checks(vfb, raw_driver) -> Dict[str, Any]:
    rows = {s: _one(raw_driver, vfb.list_source_facts_statement(s), {"source": s}) for s in ff.LIST_SOURCES}
    edge_props = list(ff.edge_props())
    edge_rows = {
        s: _one(
            raw_driver,
            vfb.LIST_SOURCE_PRECISION_STATEMENT,
            {"source": s, "edge_props": edge_props, "allowed": [f.prop for f in ff.facts_for(s, ff.PLACE_EDGE)]},
        )
        for s in SOURCES
    }
    precision = vfb.feed_fact_precision_verdict(
        edge_rows,
        _one(raw_driver, vfb.LIST_SOURCE_NODE_PRECISION_STATEMENT),
        _one(raw_driver, vfb.LIST_SOURCE_ABUSEIPDB_ONLY_STATEMENT),
        _one(raw_driver, vfb.LIST_SOURCE_URL_STATUS_STATEMENT),
        _one(raw_driver, vfb.LIST_SOURCE_EMPTY_LISTS_STATEMENT),
    )
    return {
        "rows": rows,
        "17v": vfb.list_source_edge_facts_verdict(rows),
        "17x": vfb.feed_fact_shapes_verdict(rows),
        "17y": precision,
    }


def test_17x_reads_the_types_right_while_another_query_asks_apoc_for_types(raw_driver, vfb):
    """APOC keeps the element type of a list in a field all queries share: a query that asks for the type of a list of
    strings beside the check made correct lists of integers defects (a few of 144,000 links on 2026-12-29)."""
    ports = next(f for f in ff.facts_for("threatfox") if f.prop == "ports")
    types = next(f for f in ff.facts_for("threatfox") if f.prop == "threat_types")
    for source in ff.LIST_SOURCES:
        for fact in ff.facts_for(source):
            assert "apoc." not in vfb._fact_defect_expr("r.x", fact), f"{source}.{fact.prop}"

    def defects(value: List[Any], fact) -> int:
        statement = (
            "UNWIND range(1, 200000) AS i WITH CASE WHEN i > 0 THEN $value END AS v "
            f"RETURN sum({vfb._fact_defect_expr('v', fact)}) AS bad"
        )
        return _one(raw_driver, statement, {"value": value})["bad"]

    stop = threading.Event()
    failures: List[BaseException] = []

    def noise(value: List[Any]) -> None:
        try:
            while not stop.is_set():
                _one(
                    raw_driver,
                    "UNWIND range(1, 50000) AS i WITH CASE WHEN i > 0 THEN $value END AS v "
                    "RETURN count(DISTINCT apoc.meta.cypher.type(v)) AS n",
                    {"value": value},
                )
        except BaseException as exc:  # shown by the assertion below
            failures.append(exc)

    threads = [threading.Thread(target=noise, args=(value,)) for value in (["a"], [1], [1.5])]
    for thread in threads:
        thread.start()
    try:
        assert defects([443, 8080], ports) == 0 and defects(["x"], types) == 0
        assert defects(["443"], ports) == 200000 and defects([1], types) == 200000, "a wrong type is still one"
    finally:
        stop.set()
        for thread in threads:
            thread.join()
    assert not failures, failures


CASES_WRITTEN = (
    "abuseipdb",
    "feodo_multi_family",
    "malwarebazaar_labelled",
    "malwarebazaar_unlabelled",
    "ssl_blacklist_family",
    "ssl_blacklist_malware_cc",
    "ssl_blacklist_reason_without_role",
    "threatfox_merged_value",
    "urlhaus_comma_tags",
    "virustotal_lookup",
)


def _written_graph(client) -> None:
    from test_feed_facts import CASES

    assert tuple(sorted(CASES)) == CASES_WRITTEN

    from run_misp_to_neo4j import MISPToNeo4jSync

    sync = MISPToNeo4jSync(neo4j_client=MagicMock())
    for case in sorted(CASES):
        item = sync.parse_attribute(dict(CASES[case]["attribute"]), dict(CASES[case]["event"]))
        assert client.merge_indicators_batch([item], source_id=item["tag"]) == (1, 0)


def test_the_acceptance_statements_pass_what_the_writers_wrote(client, raw_driver, vfb):
    _written_graph(client)
    found = _checks(vfb, raw_driver)
    for name in ("17v", "17x", "17y"):
        ok, detail = found[name]
        assert ok is True, (name, detail)
    assert found["rows"]["threatfox"]["edges_citing_several_records"] == 1
    assert found["rows"]["feodo_tracker"]["largest_ports"] == 2
    assert found["17y"][1]["judged"]["edges_with_facts"] == len(CASES_WRITTEN)


# 17v: each fact the spec names as given by every item of its source, removed from every edge (or node) of that
# source on the written graph (a literal list, so a fact dropped from the check's list fails here too).
_ALWAYS_GIVEN_REMOVED = [
    ("threatfox", "r", "threat_type"),
    ("ssl_blacklist", "r", "listing_reason"),
    ("ssl_blacklist", "r", "reference"),
    ("feodo_tracker", "r", "ports"),
    ("feodo_tracker", "r", "values_as_of"),
    ("urlhaus", "r", "url_status"),
    ("urlhaus", "r", "values_as_of"),
    ("abuseipdb", "r", "abuse_confidence_score"),
    ("abuseipdb", "r", "values_as_of"),
    ("malwarebazaar", "r", "reference"),
    ("malwarebazaar", "n", "file_sha1"),
    ("virustotal", "r", "values_as_of"),
    ("virustotal", "n", "file_sha1"),
]


@pytest.mark.parametrize("source,var,prop", _ALWAYS_GIVEN_REMOVED)
def test_17v_fails_when_an_always_given_fact_is_missing(client, raw_driver, vfb, source, var, prop):
    _written_graph(client)
    # the node follows the URLhaus edge's url_status (B43): remove it there too, so only 17v judges the loss
    removed = f"{var}.{prop}" + (f", n.{prop}" if var == "r" and prop in ff.NODE_FOLLOWS_EDGE else "")
    with raw_driver.session() as session:
        session.run(
            f"MATCH (n:Indicator)-[r:SOURCED_FROM]->(:Source {{source_id: $s}}) REMOVE {removed}", s=source
        ).consume()
    found = _checks(vfb, raw_driver)
    ok, detail = found["17v"]
    assert ok is False and detail["short"] == [f"{source}.{prop}"], detail
    place = "edge" if var == "r" else "node"
    assert detail["by_source"][source]["always_given_shares"][f"{place}.{prop}"] == 0.0
    assert found["17x"][0] is True and found["17y"][0] is True, "a missing fact is 17v's only"


@pytest.mark.parametrize(
    "statement,params,verdict,defect",
    [
        # 17x: the shapes 17x must catch
        (
            "MATCH (n:Indicator {value: '195.159.28.230'})-[r:SOURCED_FROM]->() SET r.ports = []",
            {},
            "17x",
            "feodo_tracker.ports",
        ),
        (
            "MATCH (n:Indicator {value: '195.159.28.230'})-[r:SOURCED_FROM]->() SET r.ports = ['443']",
            {},
            "17x",
            "feodo_tracker.ports",
        ),
        (
            "MATCH (n:Indicator {value: '195.159.28.230'})-[r:SOURCED_FROM]->() SET r.ports = [443, 70000]",
            {},
            "17x",
            "feodo_tracker.ports",
        ),
        (
            "MATCH (n:Indicator {value: '195.159.28.230'})-[r:SOURCED_FROM]->() SET r.values_as_of = '2026-11-08T15:17:28+00:00'",
            {},
            "17x",
            "feodo_tracker.values_as_of",
        ),
        (
            "MATCH (n:Indicator {value: '112.151.168.124'})-[r:SOURCED_FROM]->() SET r.ip_country_code = 'kr'",
            {},
            "17x",
            "abuseipdb.ip_country_code",
        ),
        (
            "MATCH (n:Indicator {value: '112.151.168.124'})-[r:SOURCED_FROM]->() SET r.abuse_confidence_score = 101",
            {},
            "17x",
            "abuseipdb.abuse_confidence_score",
        ),
        (
            "MATCH (n:Indicator {value: '192.255.149.226'})-[r:SOURCED_FROM]->() SET r.threat_type = ''",
            {},
            "17x",
            "threatfox.threat_type",
        ),
        (
            "MATCH (n:Indicator {value: '192.255.149.226'})-[r:SOURCED_FROM]->() SET r.feed_tags = []",
            {},
            "17x",
            "threatfox.feed_tags",
        ),
        (
            "MATCH (n:Indicator {value: '192.255.149.226'})-[r:SOURCED_FROM]->() SET r.feed_tags = ['ok', ' ']",
            {},
            "17x",
            "threatfox.feed_tags",
        ),
        (
            f"MATCH (n:Indicator {{value: '{SHA}'}})-[r:SOURCED_FROM]->() SET r.detection_malicious = 70",
            {},
            "17x",
            "virustotal.detection_counts",
        ),
        (
            f"MATCH (n:Indicator {{value: '{SHA}'}}) SET n.file_md5 = 'B53F5D8BAF6840FA3A5EA8E56D208DDF'",
            {},
            "17x",
            "virustotal.file_md5",
        ),
        (
            f"MATCH (n:Indicator {{value: '{SSL}'}})-[r:SOURCED_FROM]->() SET r.reference = 'ftp://sslbl.example/x'",
            {},
            "17x",
            "ssl_blacklist.reference",
        ),
        (
            f"MATCH (n:Indicator {{value: '{SSL}'}})-[r:SOURCED_FROM]->() SET r.listing_reason = '{'x' * 101}'",
            {},
            "17x",
            "ssl_blacklist.listing_reason",
        ),
        # 17y: the places 17y must catch
        (
            "MATCH (n:Indicator {value: '192.255.149.226'})-[r:SOURCED_FROM]->() SET r.listing_reason = 'Vidar C&C'",
            {},
            "17y",
            "a_foreign_fact_edges",
        ),
        (
            f"CREATE (c:CVE:{LABEL} {{cve_id: 'CVE-2026-0001'}}) WITH c MATCH (s:Source {{source_id: 'nvd'}}) "
            "CREATE (c)-[:SOURCED_FROM {ports: [443]}]->(s)",
            {},
            "17y",
            "a_foreign_fact_edges,b_non_indicator_fact_edges",
        ),
        (
            "MATCH (n:Indicator {value: 'http://180.190.240.131:44875/i'}) SET n.file_md5 = 'a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0'",
            {},
            "17y",
            "d_file_facts_off_hash",
        ),
        (
            "MATCH (n:Indicator {value: '112.151.168.124'}) SET n.ip_country_code = 'KR'",
            {},
            "17y",
            "c_nodes_with_ip_country_code",
        ),
        (
            "MATCH (n:Indicator {value: '112.151.168.124'}) SET n.targeted_countries = ['Korea']",
            {},
            "17y",
            "c_abuseipdb_only_with_targeted_countries",
        ),
        (
            "MATCH (n:Indicator {value: 'http://180.190.240.131:44875/i'}) SET n.url_status = 'offline'",
            {},
            "17y",
            "e_url_status_differs",
        ),
        (
            "MATCH (n:Indicator {value: 'http://180.190.240.131:44875/i'}) REMOVE n.url_status",
            {},
            "17y",
            "e_url_status_differs",
        ),
        (
            "MATCH (n:Indicator {value: 'http://180.190.240.131:44875/i'})-[r:SOURCED_FROM]->() REMOVE r.url_status",
            {},
            "17y",
            "e_url_status_differs",
        ),
        (
            f"MATCH (n:Indicator {{value: '{SHA}'}}) SET n.yara_rules = []",
            {},
            "17y",
            "f_indicators_with_empty_rule_lists",
        ),
        (
            f"MATCH (n:Indicator {{value: '{SHA}'}}) SET n.sigma_rules = []",
            {},
            "17y",
            "f_indicators_with_empty_rule_lists",
        ),
        (
            f"MATCH (n:Indicator {{value: '{SHA}'}}) SET n.abuse_categories = []",
            {},
            "17y",
            "f_indicators_with_empty_rule_lists",
        ),
    ],
)
def test_each_defect_is_counted(client, raw_driver, vfb, statement, params, verdict, defect):
    _written_graph(client)
    with raw_driver.session() as session:
        session.run(statement, **params).consume()
    ok, detail = _checks(vfb, raw_driver)[verdict]
    assert ok is False, detail
    if verdict == "17x":
        assert list(detail["defects"]) == [defect], detail
    else:
        assert [k for k, v in detail["defects"].items() if v] == defect.split(","), detail


# ---------------------------------------------------------------------------------- stored empty lists
def test_a_full_sync_keeps_stored_empty_lists(client, raw_driver, vfb):
    """Before 2026-11-28 the batch wrote ``[]`` for each rule list an Indicator lacked. A rewrite of the same rows
    (a full sync) keeps them, so 17y(f) still fails, and its hint names the wipe and fresh baseline: a graph kept
    from an earlier release is not supported (S2c, 2026-12-19)."""
    _written_graph(client)
    with raw_driver.session() as session:
        session.run(  # what a write of 6959f33 left on every Indicator without the lists
            "MATCH (n:Indicator) SET n.yara_rules = coalesce(n.yara_rules, []), "
            "n.sigma_rules = coalesce(n.sigma_rules, []), n.abuse_categories = coalesce(n.abuse_categories, [])"
        ).consume()
    _written_graph(client)  # the full sync: the same attributes through the same batch
    ok, detail = _checks(vfb, raw_driver)["17y"]
    assert ok is False and detail["defects"]["f_indicators_with_empty_rule_lists"] == len(CASES_WRITTEN), detail
    assert "full sync keeps them" in detail["hint"] and "fresh baseline" in detail["hint"]


@pytest.mark.parametrize("closed_first", [True, False])
def test_the_node_takes_the_status_of_the_newest_open_record_only(client, raw_driver, closed_first):
    """The edge holds the newest record's value, a restricted one's too; the node never takes it from there, in either
    order and when the open record is read again."""
    url = f"http://198.51.100.21/{closed_first}"
    rows = [
        ("white", {"url_status": "online", "values_as_of": T1}),
        ("amber", {"url_status": "offline", "values_as_of": T2}),
    ]
    for level, facts in [*(rows[::-1] if closed_first else rows), rows[0]]:
        _write(client, "urlhaus", url, facts, indicator_type="url", tlp=level)
    got = _edge(raw_driver, "urlhaus", url)
    assert (got["r"]["url_status"], _iso(got["r"]["values_as_of"])) == ("offline", T2)
    assert (got["n"]["url_status"], _iso(got["n"]["url_status_as_of"])) == ("online", T1)
    _write(client, "urlhaus", url, {"url_status": "unknown", "values_as_of": T3}, indicator_type="url", tlp="white")
    got = _edge(raw_driver, "urlhaus", url)
    assert (got["n"]["url_status"], _iso(got["n"]["url_status_as_of"])) == ("unknown", T3)
