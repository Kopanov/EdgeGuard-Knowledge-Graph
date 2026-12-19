"""The report phase's result on the report feeds' ``Source`` nodes, on a real Neo4j (2026-12-19, build spec slice S2a:
S2-15).

``Neo4jClient.write_report_phase_result`` sets ``report_phase_failed_at`` to now on the feeds named failed and to
null on the others; ``read_report_phase_failed`` reads it back per report feed. A feed whose ``Source`` node is absent
stores nothing (the statement never creates a node) and reads as not failed.

Same guards as ``tests/test_actor_alias_merge_neo4j.py``: runs only with ``EDGEGUARD_IT_NEO4J_URI``; every node it
writes holds the test label, and it deletes them.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from test_actor_alias_merge_neo4j import LABEL, URI, open_test_database  # noqa: E402  (same guards)

import neo4j_client  # noqa: E402

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")


@pytest.fixture(scope="module")
def raw_driver():
    yield from open_test_database()


@pytest.fixture
def client(raw_driver):
    with raw_driver.session() as session:
        session.run(f"MATCH (n:{LABEL}) DETACH DELETE n").consume()
        for source_id in ("alienvault_otx", "cisa_ics", "misp"):
            session.run(f"CREATE (:Source:{LABEL} {{source_id: $s}})", s=source_id).consume()
    c = neo4j_client.Neo4jClient(
        URI, os.getenv("EDGEGUARD_IT_NEO4J_USER", "neo4j"), os.getenv("EDGEGUARD_IT_NEO4J_PASSWORD", "")
    )
    assert c.connect()
    yield c
    c.close()
    with raw_driver.session() as session:
        session.run(f"MATCH (n:{LABEL}) DETACH DELETE n").consume()
        foreign = session.run(f"MATCH (n) WHERE NOT n:{LABEL} RETURN count(n) AS c").single()["c"]
    assert foreign == 0, "the test wrote a node without the test label"


def _stored(raw_driver):
    with raw_driver.session() as session:
        return {
            r["s"]: r["t"]
            for r in session.run(
                f"MATCH (s:Source:{LABEL}) RETURN s.source_id AS s, s.report_phase_failed_at AS t",
            )
        }


def test_a_failed_feed_gets_now_and_a_succeeded_one_null(client, raw_driver):
    assert client.read_report_phase_failed() == {"alienvault_otx": False, "cisa_ics": False}, "never recorded"
    assert client.write_report_phase_result(["cisa_ics"]) == 2
    stored = _stored(raw_driver)
    assert stored["alienvault_otx"] is None and stored["cisa_ics"] is not None and stored["misp"] is None
    assert hasattr(stored["cisa_ics"], "tzinfo"), "a datetime"
    assert client.read_report_phase_failed() == {"alienvault_otx": False, "cisa_ics": True}
    # The next run succeeded for cisa_ics and failed for the OTX feed.
    client.write_report_phase_result(["alienvault_otx"])
    assert client.read_report_phase_failed() == {"alienvault_otx": True, "cisa_ics": False}
    assert _stored(raw_driver)["cisa_ics"] is None
    client.write_report_phase_result([])
    assert client.read_report_phase_failed() == {"alienvault_otx": False, "cisa_ics": False}


def test_a_feed_without_its_source_node_stores_nothing(client, raw_driver):
    with raw_driver.session() as session:
        session.run(f"MATCH (s:Source:{LABEL} {{source_id: 'cisa_ics'}}) DETACH DELETE s").consume()
        before = session.run("MATCH (n) RETURN count(n) AS c").single()["c"]
    assert client.write_report_phase_result(["cisa_ics", "alienvault_otx"]) == 1
    with raw_driver.session() as session:
        assert session.run("MATCH (n) RETURN count(n) AS c").single()["c"] == before
    assert client.read_report_phase_failed() == {"alienvault_otx": True, "cisa_ics": False}


def test_a_feed_that_is_no_report_feed_is_refused(client):
    with pytest.raises(ValueError):
        client.write_report_phase_result(["misp"])
