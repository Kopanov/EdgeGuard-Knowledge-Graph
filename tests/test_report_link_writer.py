"""The report link writer without a database (2026-11-28, build spec PR5-5 / PR5-6 / B37, tests T5-11 and T5-12).

``Neo4jClient.write_report_links(plans)`` writes the links a report record states (``report_links.plan_links``): per
batch of records one transaction (opened with the statement timeout) that runs, per link type being rebuilt, the
type's template (``report_links._REPORT_LINK_CYPHER``), for a capped record the capped join, the token delete and the
type's node counters, then each report's link state. A transient error retries the whole batch; a permanent failure
rolls it back and writes its records one at a time; a record that still fails keeps its old link state and is
counted. ``join_capped_report_indicators`` is the capped join outside a rebuild. ``create_misp_relationships_batch``
counts and logs the rows of a type no group writes (B37).

T5-11 and the statement checks read the statements and drive the writer with a recording double; T5-12 drives the
real driver against ``tests/fake_bolt.py``, which fails a chosen statement as a Neo4j server reports an execution
error, and reads the transactions it received. The live halves are in ``tests/test_report_link_writer_neo4j.py``.

Real data: the OTX record ``alienvault_otx_otx_actor_malware_energy`` of ``tests/fixtures/
report_records_live_2026_11_27`` (TLP:WHITE); rows marked constructed change it through ``report_records.build_record``.
"""

from __future__ import annotations

import dataclasses
import json
import logging
import os
import re
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Dict, List, Optional, Tuple
from unittest.mock import MagicMock

import pytest

TESTS = Path(__file__).resolve().parent
SRC = TESTS.parent / "src"
for _p in (SRC, TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))
os.environ.setdefault("NEO4J_PASSWORD", "unit-test")
os.environ.setdefault("MISP_API_KEY", "unit-test")

from stub_cleanup import clear_graphql_api_magicmock_stubs  # noqa: E402

if any(isinstance(m, MagicMock) for k, m in list(sys.modules.items()) if k == "neo4j_client" or k.startswith("neo4j")):
    clear_graphql_api_magicmock_stubs()

from fake_bolt import FakeBolt, count, fail  # noqa: E402

import neo4j_client as nc  # noqa: E402
import report_links as rl  # noqa: E402
import report_records as rr  # noqa: E402
from attack_revoked import RevokedAttackIds  # noqa: E402

LIVE = TESTS / "fixtures" / "report_records_live_2026_11_27" / "records"
RI, RC, RM, RA, RT, RS = (
    rl.REPORTS_INDICATOR,
    rl.REPORTS_CVE,
    rl.REPORTS_MALWARE,
    rl.REPORTS_ACTOR,
    rl.REPORTS_TECHNIQUE,
    rl.STATES_TARGETED_SECTOR,
)
TYPES = rl.THREAT_REPORT_LINK_TYPES
DEADLOCK = "Neo.TransientError.Transaction.DeadlockDetected"  # retryable
TYPE_ERROR = "Neo.ClientError.Statement.TypeError"  # terminal
# What the contract harness (``tests/test_verify_fresh_baseline.py``) reads a writer's MERGE by.
REL_MERGE = re.compile(r"MERGE \(\w+\)-\[(\w+):(\w+)\]->\(\w+\)")
CONTRACT = ("sources", "source_refs", "misp_event_ids", "match_type", "confidence_score", "tlp", "link_version")
LEGACY = ("source", "source_id", "source_ids", "report_ids")


@pytest.fixture(autouse=True)
def _no_waiting(monkeypatch):
    monkeypatch.setattr(nc.time, "sleep", lambda *_a, **_k: None)
    monkeypatch.delenv("EDGEGUARD_REPORT_LINK_BATCH_ROWS", raising=False)


@pytest.fixture
def failures(monkeypatch):
    """The permanent-failure metric's increments (``label``, ``source_id``, ``reason``)."""
    seen: List[Tuple[str, str, str]] = []
    monkeypatch.setattr(
        nc, "_emit_batch_permanent_failure", lambda *, label, source_id, reason: seen.append((label, source_id, reason))
    )
    return seen


def _energy() -> Dict[str, Any]:
    payload = json.loads((LIVE / "alienvault_otx_otx_actor_malware_energy.json").read_text("utf-8"))
    record = rr.record_from_content(payload["event_report_index_row"]["EventReport"]["content"])
    assert record is not None
    return record


def _record(record_id: Optional[str] = None, **fields: Any) -> Dict[str, Any]:
    """Constructed: the energy record (CyberAv3ngers, IOCONTROL, 5 pairs, ATT&CK ids, Energy) with *fields* replaced
    and, by default, a CVE added, so every link type has rows."""
    record = _energy()
    given = {k: v for k, v in record.items() if k not in ("schema", "source", "record_ref", "digest")}
    given["cve_ids"] = ["CVE-2024-3400"]
    if record_id is not None:
        given["record_id"] = record_id
    given.update(fields)
    return rr.build_record(rr.SOURCE_OTX, given, max_indicators=rr.INDICATORS_HARD_MAX)


CTX = rl.build_link_context(
    reference=None, revoked=RevokedAttackIds(), actor_rows=[{"name": "cyberav3ngers", "merged_from": None}]
)


def _plan(record: Optional[Dict[str, Any]] = None, **kw: Any) -> rl.ReportLinkPlan:
    return rl.plan_links(record or _record(), CTX, misp_event_ids=["137"], **kw)


def _plans(n: int = 2) -> List[rl.ReportLinkPlan]:
    return [_plan(_record(f"{i:024x}")) for i in range(1, n + 1)]


# --------------------------------------------------------------------------- a recording double


class _Result:
    def __init__(self, records: List[Dict[str, Any]], created: int = 0):
        self._records = records
        self._created = created
        self.consumed = False

    def __iter__(self):
        return iter(self._records)

    def consume(self):
        self.consumed = True
        return SimpleNamespace(counters=SimpleNamespace(relationships_created=self._created))


def _echo(
    query: str, params: Dict[str, Any], exists: Callable[[Dict[str, Any]], bool], nodes_found: bool = True
) -> _Result:
    """What Neo4j would return, from what was sent: a template links every row whose target *exists*; the capped join
    links two members per record; a token delete deletes one link per record; the link state finds every node."""
    if "rows" in params:
        out: Dict[str, Dict[str, Any]] = {}
        for row in params["rows"]:
            if exists(row):
                rec = out.setdefault(row["record_ref"], {"record_ref": row["record_ref"], "linked": 0, "members": []})
                rec["linked"] += 1
                rec["members"].append(row["members"])
        return _Result(list(out.values()), sum(r["linked"] for r in out.values()))
    if "capped" in params:
        return _Result([{"record_ref": ref, "beyond": 2} for ref in params["capped"]], 2 * len(params["capped"]))
    if "reports" in params:
        return _Result([{"record_ref": rep["record_ref"], "deleted": 1} for rep in params["reports"]])
    if "nodes" in params and "unresolved_total" in query and nodes_found:
        return _Result([{"record_ref": n["record_ref"], "unresolved_total": 0} for n in params["nodes"]])
    return _Result([])


class _Tx:
    def __init__(self, driver: "_Driver"):
        self.driver = driver
        self.runs: List[Tuple[str, Dict[str, Any]]] = []
        self.results: List[_Result] = []
        self.end = "open"

    def run(self, query, parameters=None, **params):
        params = dict(parameters or {}, **params)
        self.runs.append((query, params))
        if self.driver.raise_for is not None:
            error = self.driver.raise_for(query, params)
            if error is not None:
                raise error
        result = _echo(query, params, self.driver.exists, self.driver.nodes_found)
        self.results.append(result)
        return result

    def commit(self):
        self.end = "commit"

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        if self.end == "open":
            self.end = "rollback"
        return False


class _Session:
    def __init__(self, driver: "_Driver"):
        self.driver = driver

    def begin_transaction(self, timeout=None):
        if self.driver.begin_error is not None:
            raise self.driver.begin_error
        tx = _Tx(self.driver)
        self.driver.transactions.append((timeout, tx))
        return tx

    def run(self, query, parameters=None, **kwargs):
        self.driver.auto.append((query, dict(parameters or {}, **kwargs)))
        return _Result([{"record_ref": "alienvault_otx:capped", "created": 2}])

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _Driver:
    def __init__(self, exists=lambda row: True, raise_for=None, begin_error=None, nodes_found=True):
        self.exists = exists
        self.nodes_found = nodes_found
        self.raise_for = raise_for
        self.begin_error = begin_error
        self.transactions: List[Tuple[Any, _Tx]] = []
        self.auto: List[Tuple[str, Dict[str, Any]]] = []
        self.sessions = 0

    def session(self, **kw):
        self.sessions += 1
        return _Session(self)


def _client(driver: Optional[_Driver] = None) -> Tuple[nc.Neo4jClient, _Driver]:
    client = nc.Neo4jClient.__new__(nc.Neo4jClient)
    client.driver = driver or _Driver()
    return client, client.driver


def _statement_of(runs, head: str) -> List[Dict[str, Any]]:
    return [params for query, params in runs if head in query]


# --------------------------------------------------------------------------- T5-11 the statements


@pytest.mark.parametrize("rel_type", rl.REPORT_LINK_TYPES)
def test_every_template_has_the_harness_shape_and_assigns_the_contract(rel_type):
    """T5-11: each template is one literal ``MERGE (r)-[e:<TYPE>]->(t)`` (the contract harness reads it), MATCHes its
    report and target by key (no node is created), assigns every contract property after its MERGE, and no key 12c
    forbids. 2026-11-28: the two VulnerabilityAdvisory types too (build spec PR6b-5)."""
    query = rl.report_link_query(rel_type)
    merges = REL_MERGE.findall(query)
    assert merges == [("e", rel_type)]
    assert query.count("MERGE") == 1 and "CREATE" not in query, "MATCH-only: the only MERGE is the link"
    target = rl.LINK_TARGETS[rel_type]
    start = rl.START_LABELS[rel_type]
    assert f"MATCH (t:{target.label} {{" in query and f"MATCH (r:{start} {{record_ref: row.record_ref}})" in query
    block = query.split(f"MERGE (r)-[e:{rel_type}]->(t)", 1)[1]
    for prop in CONTRACT + ("links_write_id", "edgeguard_managed", "imported_at", "updated_at", "src_uuid", "trg_uuid"):
        assert re.search(rf"\be\.{prop}\s*=(?!=)", block), (rel_type, prop)
    for prop in LEGACY:
        assert not re.search(rf"\be\.{prop}\b(?!_)", query), (rel_type, prop)
    assert "$write_id" in block and "count(e) AS linked" in query and "collect(row.members) AS members" in query
    # a partner's edge of the type between the same nodes is never matched, so never changed
    assert f"NOT EXISTS {{ MATCH (r)-[p:{rel_type}]->(t) WHERE coalesce(p.edgeguard_managed, false) <> true }}" in query
    cited = rl.CITED_LISTS.get(rel_type)
    assert [m for m in re.findall(r"\be\.(cited_\w+)\s*=", query)] == ([cited] if cited else [])
    # ADVISES_ON_CVE: the pair's text, categories and products, each SET from its row (build spec PR6b-5)
    pairs = {p for p in rl.ADVISORY_PAIR_PROPS if re.search(rf"\be\.{p}\s*=\s*row\.{p}\b", block)}
    assert pairs == (set(rl.ADVISORY_PAIR_PROPS) if rel_type == rl.ADVISES_ON_CVE else set())


@pytest.mark.parametrize("name", ["capped join rebuild", "capped join update"])
def test_the_capped_joins_have_the_harness_shape_and_the_beyond_list_label(name):
    query = rl.REPORT_LINK_STATEMENTS[name]
    assert REL_MERGE.findall(query) == [("e", RI)]
    assert query.count("MERGE") == 1 and "CREATE" not in query.replace("ON CREATE SET", "")
    block = query.split("MERGE (r)-[e:REPORTS_INDICATOR]->(i)", 1)[1]
    for prop in CONTRACT + ("links_write_id", "edgeguard_managed", "src_uuid", "trg_uuid"):
        assert re.search(rf"\be\.{prop}\s*=(?!=)", block), (name, prop)
    for prop in LEGACY:
        assert not re.search(rf"\be\.{prop}\b(?!_)", query), (name, prop)
    assert "e.match_type = 'otx_pulse_attribute', e.confidence_score = 0.9" in block
    assert "MATCH (:Source {source_id: 'alienvault_otx'})<-[sf:SOURCED_FROM]-(i:Indicator)" in query
    assert "DELETE" not in query, "a join never deletes"


def test_the_rebuild_join_skips_the_listed_members_and_partner_edges():
    """Mode (i) skips the members this write linked from the list (the template's ``source_report`` links of its
    token; 2026-11-28: not its own beyond-list links, so a transaction run again with the same token matches and counts
    them again) and every pair a partner's REPORTS_INDICATOR joins; each link counts once."""
    query = rl.CAPPED_JOIN_REBUILD_CYPHER
    assert (
        "NOT EXISTS { MATCH (r)-[x:REPORTS_INDICATOR]->(i) WHERE x.links_write_id = $write_id\n"
        "    AND coalesce(x.match_type, '') <> 'otx_pulse_attribute' }"
    ) in query
    assert "NOT EXISTS { MATCH (r)-[p:REPORTS_INDICATOR]->(i) WHERE coalesce(p.edgeguard_managed, false) <> true }" in (
        query
    ), "a partner's edge is never matched by the join's MERGE"
    assert "e.links_write_id = $write_id" in query and "e.link_version = $versions[toString(ref)]" in query
    assert "$capped[toString(ref)] IS NOT NULL" in query
    assert "e.tlp = r.tlp" in query, "a joined link carries the report's TLP"
    assert query.rstrip().endswith("RETURN ref AS record_ref, count(DISTINCT e) AS beyond")


def test_the_update_join_creates_only_and_stamps_the_report():
    """PR5-6 mode (ii), PR9-7 item 2: only members with no REPORTS_INDICATOR from the report, set on create only, with
    the report's last token; a report that got a link has ``links_updated_at`` stamped. 2026-11-28: only reports whose
    listed members are all linked (a listed member synced late would otherwise be joined as one beyond the list), and
    each link counts once."""
    query = rl.CAPPED_JOIN_UPDATE_CYPHER
    assert "WHERE NOT EXISTS { MATCH (r)-[:REPORTS_INDICATOR]->(i) }" in query
    merge_to_with = query.split("MERGE (r)-[e:REPORTS_INDICATOR]->(i)", 1)[1].split("WITH r, count(DISTINCT e)", 1)[0]
    assert merge_to_with.lstrip().startswith("ON CREATE SET") and "\nSET " not in merge_to_with
    assert "e.links_write_id = r.links_write_id_indicators" in query and "e.tlp = r.tlp" in query
    assert "WITH r, count(DISTINCT e) AS created" in query and "r.links_updated_at = datetime()" in query
    assert "NOT c.record_ref IN $rebuilt" in query and "c.links_write_id_indicators IS NOT NULL" in query
    assert "AND coalesce(c.unresolved_indicators, 0) = 0" in query


def test_the_token_delete_spares_partner_edges_and_this_writes_links():
    """2026-12-24: the delete of an indicator's link stamps the indicator, so that the settle reads it again."""
    for rel_type in rl.REPORT_LINK_TYPES:
        query = rl.report_link_delete_query(rel_type)
        assert f"-[e:{rel_type}]->(_end)" in query
        stamped = "SET _end.report_link_removed_at = datetime()" in query
        assert stamped is (rel_type == "REPORTS_INDICATOR")
        assert "WHERE e.edgeguard_managed = true AND coalesce(e.links_write_id, '') <> $write_id" in query
        assert "DELETE e" in query and "DETACH" not in query


def test_an_unknown_type_raises_before_any_session_opens():
    """T5-11: a plan or a rebuild entry with a type that is no report link type of the plan's label raises
    ValueError before the writer opens a session (the double records 0 sessions)."""
    client, driver = _client()
    plan = _plan()
    with pytest.raises(ValueError):
        rl.report_link_query("REPORTS_SOMETHING")
    with pytest.raises(ValueError):
        rl.report_link_query(None)  # type: ignore[arg-type]
    bad = dataclasses.replace(plan, types={**plan.types, "REPORTS_SOMETHING": plan.types[RI]})
    cases = [
        lambda: client.write_report_links([plan, bad]),
        lambda: client.write_report_links([plan], rebuild={plan.record_ref: ["REPORTS_SOMETHING"]}),
        lambda: client.write_report_links([plan], rebuild={plan.record_ref: ["STATES_DEPLOYMENT_SECTOR"]}),
        lambda: client.write_report_links([plan, {"record_ref": "alienvault_otx:x"}]),  # type: ignore[list-item]
        lambda: client.write_report_links([dataclasses.replace(plan, label="Indicator")]),
    ]
    for call in cases:
        with pytest.raises(ValueError):
            call()
    advisory = dataclasses.replace(plan, label=rr.REPORT_LABELS[rr.SOURCE_CISA_ICS])
    with pytest.raises(ValueError, match="no link type of VulnerabilityAdvisory"):
        client.write_report_links([advisory])
    assert driver.sessions == 0 and driver.transactions == []


def test_one_transaction_opened_with_the_timeout_runs_every_statement_in_order():
    """T5-11, PR5-5 item 2: per type the template, for REPORTS_INDICATOR of a capped record the join, the token
    delete and the counters; then the link state; one transaction with ``timeout=``, every result read."""
    capped = _plan(_record("0" * 23 + "2", indicator_count=40))
    plans = [_plan(), capped]
    client, driver = _client()
    result = client.write_report_links(plans, write_id="w1")
    assert result.failed == {} and result.written == {p.record_ref for p in plans}
    ((timeout, tx),) = driver.transactions
    assert timeout == float(nc.NEO4J_READ_TIMEOUT) and tx.end == "commit"
    heads = []
    for query, _params in tx.runs:
        name = next(n for n, s in rl.REPORT_LINK_STATEMENTS.items() if s == query)
        heads.append(name)
    expected = []
    for rel_type in TYPES:
        expected.append(f"template {rel_type}")
        if rel_type == RI:
            expected.append("capped join rebuild")
        expected += [f"delete {rel_type}", f"counters {rel_type}"]
    expected.append("state ThreatReport")
    assert heads == expected
    assert all(r.consumed for r in tx.results), "every result is read inside the transaction"
    assert all(params.get("write_id") == "w1" for query, params in tx.runs if "$write_id" in query)
    (join,) = _statement_of(tx.runs, "AS beyond")
    assert join["capped"] == {capped.record_ref: True} and join["versions"] == {
        capped.record_ref: capped.version_of(RI)
    }


def test_the_counters_and_link_state_follow_what_the_statements_returned():
    """The node counters come from the template's linked members, the join's count and the plan; ``unresolved`` is
    members without a linked target; the link state carries the plan's versions and rules."""
    plan = _plan(_record("0" * 23 + "3", indicator_count=40))
    missing_value = plan.types[RI].rows[0]["value"]
    client, driver = _client(
        _Driver(exists=lambda row: row.get("value") != missing_value and row.get("name") != "iocontrol")
    )
    result = client.write_report_links([plan], write_id="w2")
    ((_t, tx),) = driver.transactions
    counters = {
        rel_type: _statement_of(tx.runs, f"r.{rl.TYPE_NODE_COUNTERS[rel_type][0]} = n.")[0] for rel_type in TYPES
    }
    ind = counters[RI]["nodes"][0]
    keys = plan.types[RI].counters["indicator_keys"]
    assert ind == {
        "record_ref": plan.record_ref,
        "indicator_keys": keys,
        "indicators_unkeyable": plan.types[RI].counters["indicators_unkeyable"],
        "indicators_linked": keys - 1,
        "unresolved_indicators": 1,
        "indicators_beyond_list": 2,
        "indicators_beyond_cap_unlinked": 40 - plan.indicators_listed - 2,
        "links_write_id_indicators": "w2",
    }
    mal = counters[RM]["nodes"][0]
    assert mal["malware_linked"] == 0 and mal["unresolved_malware"] == 1 and mal["malware_names"] == ["IOCONTROL"]
    for rel_type in TYPES:
        assert set(counters[rel_type]["nodes"][0]) == {"record_ref", *rl.TYPE_NODE_COUNTERS[rel_type]}
    (state,) = _statement_of(tx.runs, "r.unresolved_total =")
    assert state["nodes"] == [
        {"record_ref": plan.record_ref, "link_versions": plan.link_versions, "link_rules": plan.link_rules}
    ]
    assert result.unresolved[RI] == 1 and result.unresolved[RM] == 1 and result.linked[RI] == keys - 1
    assert result.unresolved_by_source == {
        rr.SOURCE_OTX: {
            "indicators": 1,
            "cves": 0,
            "malware": 1,
            "actors": 0,
            "techniques": 0,
            "sectors": 0,
        }
    }
    assert result.rows_written == sum(len(t.rows) for t in plan.types.values()) and result.beyond_list == 2
    assert result.deleted == len(TYPES), "the double deletes one link per type"


def test_the_result_counts_the_names_and_attack_values_set_aside_of_the_types_rebuilt():
    """PR5-7 item 4: ``actor_names_dropped`` sums the adversary names the plans set aside and ``attack_ids_invalid``
    their ATT&CK values that are no id, over the records whose REPORTS_ACTOR / REPORTS_TECHNIQUE the write rebuilt
    (constructed: ``Iran`` is a country, not an actor; ``Initial Access``, ``T12345`` and ``Execution`` are no ids)."""
    a = _plan(
        _record("0" * 23 + "5", adversary="CyberAv3ngers, Iran", attack_ids=["T1059", "Initial Access", "T12345"])
    )
    b = _plan(_record("0" * 23 + "6", adversary="Iran", attack_ids=["T1059", "Execution"]))
    assert [p.types[RA].counters["actor_names_dropped"] for p in (a, b)] == [1, 1]
    assert [p.types[RT].notes["invalid_ids"] for p in (a, b)] == [2, 1]
    client, _driver = _client()
    result = client.write_report_links([a, b])
    assert (result.actor_names_dropped, result.attack_ids_invalid) == (2, 3)
    result = client.write_report_links([a, b], rebuild={b.record_ref: [RC]})
    assert (result.actor_names_dropped, result.attack_ids_invalid) == (1, 2), "only the types rebuilt count"
    result = client.write_report_links([a, b], rebuild={a.record_ref: [RA], b.record_ref: [RT]})
    assert (result.actor_names_dropped, result.attack_ids_invalid) == (1, 1)


def test_a_restricted_plan_sends_no_stated_text():
    plan = _plan(tlp="amber")
    client, driver = _client()
    client.write_report_links([plan])
    ((_t, tx),) = driver.transactions
    sent = json.dumps([params for _q, params in tx.runs], default=str)
    for text in ("IOCONTROL", "CyberAv3ngers", "Energy"):
        assert text not in sent, text
    assert {row["tlp"] for _q, p in tx.runs for row in p.get("rows", [])} == {"amber"}


def test_rebuild_names_the_types_a_record_rebuilds():
    """A record named in *rebuild* rebuilds those types only (in ``LINK_TYPES`` order); one named with no type is left
    out; one not named rebuilds every type."""
    a, b, c = _plans(3)
    client, driver = _client()
    result = client.write_report_links([a, b, c], rebuild={a.record_ref: [RT, RC], b.record_ref: []})
    assert result.written == {a.record_ref, c.record_ref}
    ((_t, tx),) = driver.transactions
    templates = {rel_type: _statement_of(tx.runs, f"MERGE (r)-[e:{rel_type}]->(t)") for rel_type in TYPES}
    for rel_type in TYPES:
        refs = {row["record_ref"] for params in templates[rel_type] for row in params["rows"]}
        assert refs == ({a.record_ref, c.record_ref} if rel_type in (RT, RC) else {c.record_ref}), rel_type
    (state,) = _statement_of(tx.runs, "r.unresolved_total =")
    assert [n["record_ref"] for n in state["nodes"]] == [a.record_ref, c.record_ref]


def test_batches_hold_at_most_the_row_bound_and_never_split_a_record(monkeypatch, caplog):
    plans = _plans(3)
    rows = [sum(len(t.rows) for t in p.types.values()) for p in plans]
    monkeypatch.setenv("EDGEGUARD_REPORT_LINK_BATCH_ROWS", str(rows[0] + rows[1]))
    client, driver = _client()
    assert client.write_report_links(plans).written == {p.record_ref for p in plans}
    batches = [
        sorted({n["record_ref"] for n in _statement_of(tx.runs, "r.unresolved_total =")[0]["nodes"]})
        for _t, tx in driver.transactions
    ]
    assert batches == [sorted([plans[0].record_ref, plans[1].record_ref]), [plans[2].record_ref]]
    monkeypatch.setenv("EDGEGUARD_REPORT_LINK_BATCH_ROWS", "1")
    client, driver = _client()
    client.write_report_links(plans)
    assert len(driver.transactions) == 3, "a record larger than the bound has a transaction of its own"
    for bad in ("zero", "0", "-5"):
        monkeypatch.setenv("EDGEGUARD_REPORT_LINK_BATCH_ROWS", bad)
        with caplog.at_level(logging.WARNING, logger="neo4j_client"):
            assert nc.report_link_batch_rows() == nc.REPORT_LINK_BATCH_ROWS_DEFAULT == 20000
    assert any("EDGEGUARD_REPORT_LINK_BATCH_ROWS" in r.getMessage() for r in caplog.records)


def test_a_capped_record_counts_its_members_beyond_the_list_toward_the_bound(monkeypatch):
    """Review fix 2026-11-28: the capped join writes a capped record's members beyond its list in the same
    transaction, so they count toward ``EDGEGUARD_REPORT_LINK_BATCH_ROWS`` (``indicator_count - indicators_listed``):
    a large capped pulse gets a transaction of its own instead of joining up to 20,000 other rows."""
    small = _plans(2)
    capped = _plan(_record("0" * 23 + "c", indicator_count=30000))
    assert capped.capped and capped.indicator_count - capped.indicators_listed > 20000
    rows = [sum(len(t.rows) for t in p.types.values()) for p in small + [capped]]
    assert sum(rows) < 20000, "by template rows alone all three fit one transaction"
    client, driver = _client()
    assert client.write_report_links([small[0], capped, small[1]]).written == {p.record_ref for p in small + [capped]}
    batches = [
        [n["record_ref"] for n in _statement_of(tx.runs, "r.unresolved_total =")[0]["nodes"]]
        for _t, tx in driver.transactions
    ]
    assert batches == [[small[0].record_ref], [capped.record_ref], [small[1].record_ref]]
    work, _dups = nc._report_link_work([capped], {capped.record_ref: [RT]})
    assert nc._link_work_rows(work[0]) == len(capped.types[RT].rows), "no join without a REPORTS_INDICATOR rebuild"
    work, _dups = nc._report_link_work([capped], None)
    assert nc._link_work_rows(work[0]) == rows[2] + capped.indicator_count - capped.indicators_listed


def test_the_writer_logs_one_line_per_type_and_names_at_most_ten_unresolved_reports(caplog, monkeypatch):
    """PR5-7 item 4 (the writer's lines): one INFO ``[REPORT-LINK] <type>: N rows, M linked, K unresolved`` per type
    rebuilt, with the counts the statements returned, and one WARNING naming at most 10 reports with unresolved members
    (refs only, never a member's text)."""
    plans = [_plan(_record(f"{i:024x}")) for i in range(1, 12)]
    driver = _Driver(exists=lambda row: row.get("name") != "iocontrol")
    real_echo = _echo

    def echo(query, params, exists, nodes_found=True):
        if "nodes" in params and "unresolved_total" in query:
            return _Result([{"record_ref": n["record_ref"], "unresolved_total": 1} for n in params["nodes"]])
        return real_echo(query, params, exists, nodes_found)

    client, _driver = _client(driver)
    monkeypatch.setitem(globals(), "_echo", echo)
    with caplog.at_level(logging.INFO, logger="neo4j_client"):
        result = client.write_report_links(plans)
    messages = [r.getMessage() for r in caplog.records if r.name == "neo4j_client"]
    for rel_type in TYPES:
        rows = sum(len(p.types[rel_type].rows) for p in plans)
        line = f"[REPORT-LINK] {rel_type}: {rows} rows, {result.linked[rel_type]} linked, "
        line += f"{result.unresolved[rel_type]} unresolved"
        assert messages.count(line) == 1, line
    assert result.unresolved[RM] == 11 and result.linked[RM] == 0
    (warning,) = [r for r in caplog.records if "reports have unresolved members" in r.getMessage()]
    assert warning.levelno == logging.WARNING
    refs = sorted(p.record_ref for p in plans)
    assert warning.getMessage().endswith("first refs: " + ", ".join(refs[:10]))
    assert warning.getMessage().startswith("[REPORT-LINK] 11 reports have unresolved members")
    assert refs[10] not in warning.getMessage()
    for text in ("IOCONTROL", "CyberAv3ngers"):
        assert all(text not in m for m in messages), text


def test_a_plan_given_twice_is_written_once():
    plan = _plan()
    client, driver = _client()
    result = client.write_report_links([plan, plan])
    assert result.written == {plan.record_ref}
    ((_t, tx),) = driver.transactions
    assert len(_statement_of(tx.runs, "r.unresolved_total =")[0]["nodes"]) == 1


def test_a_report_without_a_node_is_missing_not_written():
    """The link state finds no node (its node write failed): the report is ``missing``, neither written nor failed,
    and none of its rows count."""
    plan = _plan()
    client, driver = _client(_Driver(nodes_found=False))
    result = client.write_report_links([plan])
    assert result.written == frozenset() and result.missing == {plan.record_ref} and result.failed == {}
    assert result.rows_written == 0 and result.linked == dict.fromkeys(rl.REPORT_LINK_TYPES, 0)


# --------------------------------------------------------------------------- failures (recording double)


def test_a_permanent_failure_rolls_back_and_retries_each_record_alone(failures, caplog):
    a, b = _plans(2)

    def raise_for(query, params):
        refs = {n["record_ref"] for n in params.get("nodes", [])}
        if "r.cves_linked = n.cves_linked" in query and a.record_ref in refs:
            return nc.neo4j_exceptions.ClientError("a value of the record: secret text")
        return None

    client, driver = _client(_Driver(raise_for=raise_for))
    with caplog.at_level(logging.INFO, logger="neo4j_client"):
        result = client.write_report_links([a, b])
    assert [tx.end for _t, tx in driver.transactions] == ["rollback", "rollback", "commit"]
    alone = [
        sorted({n["record_ref"] for n in _statement_of(tx.runs, "r.unresolved_total =")[0]["nodes"]})
        for _t, tx in driver.transactions[2:]
    ]
    assert alone == [[b.record_ref]]
    assert [n["record_ref"] for n in _statement_of(driver.transactions[1][1].runs, "r.cves_linked =")[0]["nodes"]] == [
        a.record_ref
    ]
    assert result.failed == {a.record_ref: "non_retryable ClientError"} and result.errors == 1
    assert result.written == {b.record_ref}
    assert failures == [(RC, rr.SOURCE_OTX, "non_retryable"), (RC, rr.SOURCE_OTX, "non_retryable")]
    text = caplog.text
    assert "secret text" not in text, "an error's message never reaches the logs"
    assert "[REPORT-LINK-FAILED] stage=write REPORTS_CVE" in text and a.record_ref in text


def test_a_batch_holds_one_label_so_a_failure_names_its_own_label_and_source(failures, caplog):
    """Review fix 2026-11-28: a ThreatReport and a VulnerabilityAdvisory never share a link transaction (one label per
    batch), so the failure line and the permanent-failure metric of an advisory's batch name ``VulnerabilityAdvisory``
    / ``cisa_ics``, never the first report's label and source; the OTX report's batch commits."""
    from test_advisory_links import _plan as advisory_plan
    from test_advisory_links import _record as advisory_record

    record, row = advisory_record("ICSA-26-281-02")
    otx, advisory = _plans(1)[0], advisory_plan(record, row["event_id"])
    batches = nc._report_link_batches(nc._report_link_work([otx, advisory], None)[0], 20000)
    assert [[w.plan.label for w in b] for b in batches] == [["ThreatReport"], ["VulnerabilityAdvisory"]]
    state = rl.report_link_state_query("VulnerabilityAdvisory")

    def raise_for(query, params):
        return nc.neo4j_exceptions.ClientError("a value of the record") if query == state else None

    client, driver = _client(_Driver(raise_for=raise_for))
    with caplog.at_level(logging.INFO, logger="neo4j_client"):
        result = client.write_report_links([otx, advisory])
    assert result.written == {otx.record_ref} and set(result.failed) == {advisory.record_ref}
    assert failures and set(failures) == {("VulnerabilityAdvisory", rr.SOURCE_CISA_ICS, "non_retryable")}
    assert "[REPORT-LINK-FAILED] stage=write VulnerabilityAdvisory" in caplog.text
    assert "stage=write ThreatReport" not in caplog.text


def test_a_transient_error_retries_the_whole_batch(failures):
    a, b = _plans(2)
    calls = {"n": 0}

    def raise_for(query, params):
        if "AS deleted" not in query:
            return None
        calls["n"] += 1
        return nc.neo4j_exceptions.TransientError("deadlock") if calls["n"] <= 2 else None

    client, driver = _client(_Driver(raise_for=raise_for))
    result = client.write_report_links([a, b], write_id="w3")
    assert [tx.end for _t, tx in driver.transactions] == ["rollback", "rollback", "commit"]
    clean_client, clean = _client()
    clean_client.write_report_links([a, b], write_id="w3")
    assert driver.transactions[-1][1].runs == clean.transactions[0][1].runs, "the same end state"
    assert result.failed == {} and failures == []


def test_retries_spent_on_an_unreachable_neo4j_attempt_no_record_alone(failures):
    plans = _plans(3)
    driver = _Driver(begin_error=nc.neo4j_exceptions.ServiceUnavailable("gone"))
    client, _ = _client(driver)
    result = client.write_report_links(plans)
    assert driver.sessions == nc.REPORT_LINK_MAX_RETRIES + 1, "one batch, retried, never record by record"
    assert set(result.failed.values()) == {"retries_exhausted ServiceUnavailable"}
    assert set(result.failed) == {p.record_ref for p in plans}
    assert failures == [("ThreatReport", rr.SOURCE_OTX, "retries_exhausted")]


def test_no_driver_links_nothing_and_counts_every_report():
    client, _ = _client()
    client.driver = None
    plans = _plans(2)
    result = client.write_report_links(plans)
    assert result.failed == {p.record_ref: "no connection to Neo4j" for p in plans}


# --------------------------------------------------------------------------- mode (ii)


def test_the_capped_join_update_runs_one_statement_with_a_timeout():
    client, driver = _client()
    result = client.join_capped_report_indicators(rebuilt=["alienvault_otx:b", "alienvault_otx:a", ""])
    assert result == nc.CappedJoinResult(True, 2, ("alienvault_otx:capped",))
    ((query, params),) = driver.auto
    assert query == rl.CAPPED_JOIN_UPDATE_CYPHER
    assert params == {"rebuilt": ["alienvault_otx:a", "alienvault_otx:b"], "timeout": nc.NEO4J_READ_TIMEOUT}


def test_a_failed_capped_join_update_is_counted_and_logs_no_message(failures, caplog):
    client, driver = _client()

    class _Failing(_Session):
        def run(self, query, parameters=None, **kwargs):
            raise nc.neo4j_exceptions.ClientError("secret text")

    driver.session = lambda **kw: _Failing(driver)  # type: ignore[method-assign]
    with caplog.at_level(logging.ERROR, logger="neo4j_client"):
        assert client.join_capped_report_indicators() == nc.CappedJoinResult(False, 0, ())
    assert failures == [(RI, rr.SOURCE_OTX, "non_retryable")]
    assert "stage=capped_join" in caplog.text and "secret text" not in caplog.text


# --------------------------------------------------------------------------- T5-12 the real driver, fake_bolt


@pytest.fixture
def bolt():
    opened = []

    def start(*rules):
        server = FakeBolt(list(rules))
        client = nc.Neo4jClient(uri=server.uri, user="neo4j", password="pw")
        opened.append((server, client))
        assert client.connect() is True
        return server, client

    yield start
    for server, client in opened:
        client.close()
        server.close()


def _transactions(events):
    """The explicit transactions in ``FakeBolt.events``: ``(BEGIN's extra, [(statement, ...)], how it ended)``."""
    out = []
    current = None
    for name, payload in events:
        if name == "BEGIN":
            current = (payload or {}, [])
        elif name == "RUN" and current is not None:
            current[1].append(payload)
        elif current is not None and name in ("COMMIT", "ROLLBACK", "RESET"):
            out.append((current[0], current[1], name))
            current = None
    assert current is None, "a transaction was left open"
    return out


def _state_refs(server, start: int) -> List[List[str]]:
    """Per state statement the server received after *start*, the refs it named."""
    refs = []
    for query, params in list(zip(server.runs, server.parameters, strict=True))[start:]:
        if "r.unresolved_total =" in query:
            refs.append([n["record_ref"] for n in params["nodes"]])
    return refs


def test_t5_12_a_failure_in_the_token_delete_rolls_the_batch_back_and_retries_alone(bolt, failures):
    server, client = bolt(fail("AS deleted", TYPE_ERROR, times=1))
    begin = len(server.events)
    runs = len(server.runs)
    a, b = _plans(2)
    result = client.write_report_links([a, b])
    transactions = _transactions(server.events[begin:])
    assert [end for _extra, _stmts, end in transactions] == ["RESET", "COMMIT", "COMMIT"]
    assert all(extra.get("tx_timeout") == nc.NEO4J_READ_TIMEOUT * 1000 for extra, _s, _e in transactions)
    first = transactions[0][1]
    assert (
        count(first, "AS linked") == 1 and count(first, "AS deleted") == 1 and count(first, "r.unresolved_total") == 0
    )
    assert _state_refs(server, runs) == [[a.record_ref], [b.record_ref]], "each record retried alone, after the batch"
    assert result.failed == {} and failures == [(RI, rr.SOURCE_OTX, "non_retryable")]


def test_t5_12_a_record_that_still_fails_keeps_its_link_state_and_is_counted(bolt, failures):
    server, client = bolt(fail("r.techniques_linked = n.techniques_linked", TYPE_ERROR, times=2))
    begin = len(server.events)
    runs = len(server.runs)
    a, b = _plans(2)
    result = client.write_report_links([a, b])
    transactions = _transactions(server.events[begin:])
    assert [end for _x, _s, end in transactions] == ["RESET", "RESET", "COMMIT"]
    # the failed record's link state statement was never sent (its link_versions and links_pending stay); the other
    # record's was, alone, in the transaction that committed
    assert _state_refs(server, runs) == [[b.record_ref]]
    assert all(count(stmts, "r.unresolved_total =") == 0 for _x, stmts, end in transactions if end != "COMMIT")
    assert result.failed == {a.record_ref: "non_retryable CypherTypeError"} and result.errors == 1
    assert failures == [(RT, rr.SOURCE_OTX, "non_retryable")] * 2


def test_t5_12_a_transient_error_gives_the_same_end_state(bolt):
    server, client = bolt()
    begin = len(server.events)
    a, b = _plans(2)
    client.write_report_links([a, b], write_id="tok")
    clean = _transactions(server.events[begin:])
    clean_params = server.parameters[len(server.parameters) - len(clean[0][1]) :]

    server2, client2 = bolt(fail("AS linked", DEADLOCK, times=2))
    begin2 = len(server2.events)
    result = client2.write_report_links([a, b], write_id="tok")
    retried = _transactions(server2.events[begin2:])
    assert [end for _x, _s, end in retried] == ["RESET", "RESET", "COMMIT"]
    assert retried[-1][1] == clean[0][1], "the batch ran again from its start"
    assert server2.parameters[len(server2.parameters) - len(retried[-1][1]) :] == clean_params
    assert result.failed == {}


# --------------------------------------------------------------------------- B37


def test_an_unknown_relationship_type_is_counted_and_logged(caplog):
    """B37: a row of a type no group writes is dropped, counted and logged ERROR ``[REL-UNKNOWN-TYPE]``; the known
    rows of the batch are written."""
    sent: List[str] = []

    class _S:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def run(self, query, *args, **kwargs):
            sent.append(query)
            return _Result([])

    client = nc.Neo4jClient.__new__(nc.Neo4jClient)
    client.driver = SimpleNamespace(session=lambda **kw: _S())
    rows = [
        {"rel_type": "RELATED_TO", "from_type": "Indicator", "from_key": {"value": "1.2.3.4", "indicator_type": "ipv4"},
         "to_type": "Malware", "to_key": {"name": "emotet"}, "match_type": "m"},
        {"rel_type": "RELATED_TO", "from_type": "Indicator", "from_key": {"value": "1.2.3.5", "indicator_type": "ipv4"},
         "to_type": "Malware", "to_key": {"name": "emotet"}, "match_type": "m"},
        {"rel_type": "INDICATES", "from_type": "Indicator", "from_key": {"value": "1.2.3.4", "indicator_type": "ipv4"},
         "to_type": "Vulnerability", "to_key": {"cve_id": "CVE-2024-1"}, "match_type": "m"},
        {"rel_type": "EMPLOYS_TECHNIQUE", "from_type": "Campaign", "from_key": {"name": "operation one"},
         "to_type": "Technique", "to_key": {"mitre_id": "T1059"}, "match_type": "m"},
    ]  # fmt: skip
    with caplog.at_level(logging.INFO, logger="neo4j_client"):
        result = client.create_misp_relationships_batch(rows, source_id="misp")
    # (the known row is a campaign's technique row; INDICATES to Malware is the link compiler's)
    assert result.unknown_type == 3 and int(result) == 1 and result.failed == 0
    errors = [r.getMessage() for r in caplog.records if r.levelno == logging.ERROR]
    assert errors == [
        "[REL-UNKNOWN-TYPE] INDICATES/Vulnerability: 1 rows dropped",
        "[REL-UNKNOWN-TYPE] RELATED_TO/Malware: 2 rows dropped",
    ]
    assert len(sent) == 1 and "MERGE (c)-[r:EMPLOYS_TECHNIQUE]->(t)" in sent[0]


def test_known_types_log_no_unknown_type_line(caplog):
    client = nc.Neo4jClient.__new__(nc.Neo4jClient)
    client.driver = SimpleNamespace(session=lambda **kw: MagicMock())
    with caplog.at_level(logging.ERROR, logger="neo4j_client"):
        result = client.create_misp_relationships_batch(
            [{"rel_type": "EMPLOYS_TECHNIQUE", "from_type": "Campaign", "from_key": {"name": "operation one"},
              "to_type": "Technique", "to_key": {"mitre_id": "T1059"}, "match_type": "m"}],
            source_id="misp",
        )  # fmt: skip
    assert result.unknown_type == 0 and "[REL-UNKNOWN-TYPE]" not in caplog.text
