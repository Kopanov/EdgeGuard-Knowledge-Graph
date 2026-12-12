"""The record entries on a real Neo4j (2026-12-11, build spec S1-T4, 0.2.4, S1-10).

The writers keep ``SOURCED_FROM.record_tlps`` and ``SOURCED_FROM.link_facts`` sorted with ``apoc.coll.sort`` in Cypher
(build spec 0.2.2), the Python side with ``sorted``; the entries are ASCII (``link_records.encode``), so both orders
must be one (the sort test writes nothing). Check 18f's statements run on a small graph of their own. Same guards as
``tests/test_actor_alias_merge_neo4j.py``: runs only with ``EDGEGUARD_IT_NEO4J_URI``, writes only nodes labelled
``EdgeGuardIT``.
"""

from __future__ import annotations

import random
import sys
from pathlib import Path

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from test_actor_alias_merge_neo4j import LABEL, URI, open_test_database  # noqa: E402  (same guards)

import link_records as lr  # noqa: E402
import link_tlp  # noqa: E402

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

_HARD = ["|", ":", '"', "\\", "\x00", "\x1f", "\n", "é", "Ж", "😀", "{", "}", ",", " ", "~", "A", "a", "0", "/"]


@pytest.fixture(scope="module")
def driver():
    yield from open_test_database()


def _entries(seed: int, n: int):
    rng = random.Random(seed)
    out = []
    for i in range(n):
        a = "".join(rng.choice(_HARD) for _ in range(rng.randint(0, 6))) or f"{i}/{rng.randint(0, 99)}"
        entry = {"a": a, "e": str(rng.randint(0, 999)), "l": rng.choice(["white", "amber", "amber+strict"]), "r": []}
        if rng.random() < 0.5:
            entry["z"] = sorted({rng.choice(["energy", "finance", "health care"]) for _ in range(2)})
        out.append(lr.encode(entry))
    return out


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_apoc_sort_equals_python_sorted(driver, seed):
    entries = _entries(seed, 400)
    entries += [lr.record_prefix(lr.decode(e)["a"]) for e in entries[:50]]  # prefixes sort among the entries
    with driver.session() as session:
        stored = session.run("RETURN apoc.coll.sort($xs) AS s", xs=entries).single()["s"]
        native = session.run("UNWIND $xs AS x WITH x ORDER BY x RETURN collect(x) AS s", xs=entries).single()["s"]
    assert stored == sorted(entries) == native


def _vfb():
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "vfb_link_records_it", TESTS.parent / "scripts" / "verify_fresh_baseline.py"
    )
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def test_check_18f_runs_on_a_small_graph(driver, monkeypatch):
    """Check 18f's statements on a live graph (build spec S1-10): the count, the pages (three per node here), the place
    of each edge (item, curated, report) and the verdict. Writes only nodes labelled ``EdgeGuardIT``."""
    u1, u2 = "5f1e3b2c-0d4a-4c8e-9b1a-2f3c4d5e6f70", "5f1e3b2c-0d4a-4c8e-9b1a-2f3c4d5e6f71"
    rec1 = lr.encode({"a": u1, "e": "52", "l": "white", "r": []})
    rec2 = lr.encode({"a": u2, "e": "53", "l": "amber", "r": ["alienvault_otx:p1"]})
    claim = lr.encode(
        {
            "a": u1,
            "t": "USES_MALWARE",
            "to": "Malware",
            "k": "m",
            "q": "C",
            "f": "coreideas",
            "r": [],
            "l": "white",
            "e": "31",
        }
    )
    with driver.session() as session:
        session.run(f"MATCH (n:{LABEL}) DETACH DELETE n").consume()
        # 18f's statements read the whole database: the counts below hold only if no other edge carries a list (the
        # integration tests write only test-labelled nodes, deleted above). Fail here, clearly, if one does.
        before = session.run(link_tlp.LINK_INPUTS_COUNT_QUERY).single()
        assert before["edges"] == 0, "an edge outside this test carries a list: the exact counts below would not hold"
        session.run(
            f"CREATE (misp:Source:{LABEL} {{source_id: 'misp'}}), (cur:Source:{LABEL} {{source_id: 'coreideas'}}), "
            f"(otx:Source:{LABEL} {{source_id: 'alienvault_otx'}}) "
            "WITH misp, cur, otx UNWIND range(1, 5) AS i "
            f"CREATE (n:ThreatActor:{LABEL} {{uuid: 'u-' + toString(i)}}) "
            "CREATE (n)-[:SOURCED_FROM {record_tlps: $recs}]->(misp) "
            "CREATE (n)-[:SOURCED_FROM {link_facts: [$claim]}]->(cur) "
            "CREATE (n)-[:SOURCED_FROM {source_refs: []}]->(otx)",
            recs=sorted([rec1, rec2]),
            claim=claim,
        ).consume()
        session.run(
            f"MATCH (otx:Source:{LABEL} {{source_id: 'alienvault_otx'}}) "
            f"CREATE (:ThreatReport:{LABEL} {{uuid: 'u-report'}})-[:SOURCED_FROM {{record_tlps: [$rec]}}]->(otx)",
            rec=rec1,
        ).consume()

    vfb = _vfb()

    def post(statement, params=None, timeout=180):
        with driver.session() as session:
            return session.run(statement, params or {}).data()

    monkeypatch.setattr(vfb, "_post", post)
    monkeypatch.setattr(link_tlp, "LINK_INPUTS_PAGE_SIZE", 2)
    monkeypatch.setattr(
        link_tlp, "link_inputs_params", lambda after="": {"after": after, "page": 2, "curated": ["coreideas"]}
    )
    rep = vfb.Report()
    vfb._link_input_checks(rep)
    detail = rep.checks[-1]["detail"]
    assert rep.checks[-1]["ok"] is False, "the report node's entry is a defect"
    assert (detail["judged_edges"], detail["edges_read"], detail["nodes"]) == (11, 11, 6)
    assert (detail["edges_with_record_tlps"], detail["edges_with_link_facts"]) == (6, 5)
    assert detail["defects"] == 1 and detail["entries_on_report_edge"] == 1 and detail["examples"] == ["u-report"]
    with driver.session() as session:
        session.run(f"MATCH (:ThreatReport:{LABEL})-[r:SOURCED_FROM]->() DELETE r").consume()
    rep = vfb.Report()
    vfb._link_input_checks(rep)
    assert rep.checks[-1]["ok"] is True and rep.checks[-1]["detail"]["judged_edges"] == 10
    with driver.session() as session:
        session.run(f"MATCH (n:{LABEL}) DETACH DELETE n").consume()
