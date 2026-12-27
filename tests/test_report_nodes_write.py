"""Report node writes (``Neo4jClient.merge_reports_batch``, ``report_node_states``, ``delete_report_nodes``; 2026-11-28).

Build spec PR4-7 and PR4-8: the statement contract of the two node writes (T4-25), the rows refused before any
write, a row sent but not written, a failed batch written again row by row (T4-26), the batch bounds, the state read
and the delete with its audit line. No database: a recording driver answers each statement as Neo4j would, and the
behaviour on a real Neo4j is ``tests/test_report_nodes_neo4j.py`` (T4-27).

The rows are ``report_nodes.node_row`` of records read from the test MISP (``tests/fixtures/
report_records_live_2026_11_27``, see its PROVENANCE.md).
"""

from __future__ import annotations

import json
import logging
import os
import re
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))
os.environ.setdefault("NEO4J_PASSWORD", "unit-test")
os.environ.setdefault("MISP_API_KEY", "unit-test")

from stub_cleanup import clear_graphql_api_magicmock_stubs  # noqa: E402

# tests/test_graphql_api.py replaces neo4j_client (and neo4j) with MagicMocks when it is collected first.
if any(isinstance(m, MagicMock) for k, m in list(sys.modules.items()) if k == "neo4j_client" or k.startswith("neo4j")):
    clear_graphql_api_magicmock_stubs()

import neo4j_client as nc  # noqa: E402
import report_links as rl  # noqa: E402
import report_nodes as rn  # noqa: E402
import report_records as rr  # noqa: E402

LIVE = TESTS / "fixtures" / "report_records_live_2026_11_27"
TR, VA = "ThreatReport", "VulnerabilityAdvisory"
OTX_RECORDS = (
    "alienvault_otx_otx_actor_malware_energy",
    "alienvault_otx_otx_actor_malware_industries",
    "alienvault_otx_otx_tlp_green",
    "alienvault_otx_otx_defanged_url",
)
ICS_RECORDS = ("cisa_ics_ics_medical_kind", "cisa_ics_ics_dotted_version")


def _fixture(name):
    fixture = json.loads((LIVE / "records" / f"{name}.json").read_text(encoding="utf-8"))
    row = fixture["event_report_index_row"]["EventReport"]
    return rr.record_from_content(row["content"]), row


def _node_row(name, *, tlp=None):
    record, row = _fixture(name)
    return rn.node_row(
        record,
        misp_event_id=row["event_id"],
        misp_report_timestamp=int(row["timestamp"]),
        tlp=tlp or record["tlp"],
        report_tag_tlp=record["tlp"],
        description_edited=False,
    )


def _rows(label):
    return [_node_row(name) for name in (OTX_RECORDS if label == TR else ICS_RECORDS)]


class _Result:
    def __init__(self, record):
        self._record = record
        self.single_calls = 0
        self.consumed = 0

    def single(self):
        self.single_calls += 1
        return self._record

    def consume(self):
        self.consumed += 1
        return SimpleNamespace(counters=SimpleNamespace(nodes_created=0, properties_set=1))

    def __iter__(self):
        return iter(self._record or [])


class _Driver:
    """Records every statement; *answer(query, params)* returns the result record (or raises). The default
    answer returns every ref it was sent, as the node write does when every Source node exists."""

    def __init__(self, answer=None):
        self.calls = []
        self.results = []
        self.sessions = []
        self.answer = answer or (lambda query, params: {"refs": [r["record_ref"] for r in params["rows"]]})

    def session(self, **kwargs):
        self.sessions.append(kwargs)
        return _Session(self)


class _Session:
    def __init__(self, driver):
        self.driver = driver

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def run(self, query, parameters=None, **kwargs):
        params = dict(parameters or {}, **{k: v for k, v in kwargs.items() if k != "timeout"})
        self.driver.calls.append((query, params, kwargs.get("timeout")))
        result = _Result(self.driver.answer(query, params))
        self.driver.results.append(result)
        return result


def _client(answer=None):
    client = nc.Neo4jClient.__new__(nc.Neo4jClient)
    client.driver = _Driver(answer)
    return client


@pytest.fixture(autouse=True)
def _no_waiting(monkeypatch):
    monkeypatch.setattr(nc.time, "sleep", lambda *_a, **_k: None)
    monkeypatch.delenv("EDGEGUARD_DISABLE_MERGE_COUNTER_INSPECTION", raising=False)


# --------------------------------------------------------------------------- T4-25 the statement contract


def _keep_entries(query):
    match = re.search(r"WITH n, row, s, n \{([^}]*)\} AS keep", query)
    assert match, "the keep projection"
    return [entry.strip() for entry in match.group(1).split(",")]


def _keep_keys(query):
    """The keys the keep projection copies whatever the row (``.key``)."""
    return {entry[1:] for entry in _keep_entries(query) if entry.startswith(".")}


def _keep_unless_restricted(query):
    """The keys it copies only for a row that is not restricted (``key: CASE WHEN row.restricted THEN null ELSE
    n.key END``)."""
    out = set()
    for entry in _keep_entries(query):
        if entry.startswith("."):
            continue
        key, _, value = entry.partition(":")
        assert value.strip() == f"CASE WHEN row.restricted THEN null ELSE n.{key.strip()} END", entry
        out.add(key.strip())
    return out


@pytest.mark.parametrize("label", [TR, VA])
def test_the_node_write_statement_contract(label):
    query = nc.REPORT_MERGE_QUERIES[label]
    assert f"MERGE (n:{label} {{record_ref: row.record_ref}})" in query
    assert "ON CREATE SET n.uuid = row.uuid, n.edgeguard_managed = true, n.first_imported_at = datetime()" in query
    assert nc._enriched_on_match_clause("n") in query, "the shared-database ON MATCH clause, verbatim"
    assert query.index("MATCH (s:Source {source_id: row.source_id})") < query.index(f"MERGE (n:{label}")
    # closed schema: an EdgeGuard node keeps its markers and the link-phase properties, then gets the row; the
    # link-phase lists of stated names only while the row is not restricted (an amber or red record loses them)
    assert _keep_keys(query) == {"uuid", "first_imported_at", "edgeguard_managed", "edgeguard_enriched"} | set(
        rn.LINK_PHASE_NODE_PROPS[label] - rn.LINK_PHASE_STATED_LISTS[label]
    )
    assert _keep_unless_restricted(query) == set(rn.LINK_PHASE_STATED_LISTS[label])
    assert "FOREACH (_ IN CASE WHEN n.edgeguard_managed = true THEN [1] ELSE [] END | SET n = keep)" in query
    assert "SET n += row.props, n.uuid = coalesce(n.uuid, row.uuid), n.last_updated = datetime()" in query
    assert (
        "n.links_pending = CASE WHEN row.content_changed THEN true ELSE coalesce(n.links_pending, false) END" in query
    )
    assert "+= $" not in query, "never a parameter map merged into a node or edge"
    # tlp is the row's current level: no most-restrictive rule, no tlp of its own. 2026-11-28: the stored tlp is read
    # (``old_tlp``) only to decide whether the node's EdgeGuard links get the row's tlp and lose their stated text in
    # the same statement (a restricted row, or one whose tlp changed)
    restamp = nc._report_link_restamp_clause(label, "row.props.tlp", nc._REPORT_RESTAMP_CONDITION, "row.restricted")
    assert nc._REPORT_RESTAMP_CONDITION == "row.restricted OR coalesce(old_tlp, '') <> coalesce(row.props.tlp, '')"
    assert re.search(r"AS keep, n\.tlp AS old_tlp\n", query)
    if rl.LINK_TYPES[label]:
        assert restamp and restamp in query
        assert (
            query.index("SET n += row.props")
            < query.index(restamp)
            < query.index("MERGE (n)-[r:SOURCED_FROM {edgeguard_managed: true}]")
        )
        assert "x.edgeguard_managed = true" in restamp and "SET e.tlp = row.props.tlp" in restamp
        # every stated text of the label's link types (``RESTRICTED_EDGE_TEXT``), only while the row is restricted
        stated = set().union(*(rl.RESTRICTED_EDGE_TEXT[t] for t in rl.LINK_TYPES[label]))
        assert stated and set(re.findall(r"e\.(\w+) = CASE WHEN row\.restricted", restamp)) == stated
        for prop in stated:
            assert f"e.{prop} = CASE WHEN row.restricted THEN null ELSE e.{prop} END" in restamp, prop
    else:
        assert restamp == "" and "FOREACH (e IN" not in query
    # 2026-11-29: the keep projection carries the settler's stamp ``link_tlp_settled`` (a key, not a level rule)
    rest = query.replace(restamp, "").replace("n.tlp AS old_tlp", "").replace(".link_tlp_settled", "")
    assert ".link_tlp_settled" in query
    assert "tlp" not in rest
    assert not re.search(r"\bn\.tlp\s*=", query), "the node's tlp comes from row.props alone"
    # the SOURCED_FROM edge
    assert "MERGE (n)-[r:SOURCED_FROM {edgeguard_managed: true}]->(s)" in query
    assert "r.source = row.source_id" in query and not re.search(r"r\.source_id\s*=", query)
    assert "r.source_refs = [row.record_ref]" in query
    assert "r.misp_event_ids = row.props.misp_event_ids" in query
    assert "r.src_uuid = coalesce(r.src_uuid, n.uuid), r.trg_uuid = coalesce(r.trg_uuid, s.uuid)" in query
    assert "REMOVE r.raw_data, r.zones, r.stated_zones, r.stated_refs, r.source_id" in query
    assert not re.search(r"raw_data\s*=", query), "no raw_data copy of the record"
    assert "apoc." not in query
    assert query.rstrip().endswith("RETURN collect(n.record_ref) AS refs")


def test_only_threat_reports_carry_sector_labels():
    tr, va = nc.REPORT_MERGE_QUERIES[TR], nc.REPORT_MERGE_QUERIES[VA]
    for label in ("Energy", "Finance", "Healthcare"):
        zone = label.lower()
        assert (
            f"FOREACH (_ IN CASE WHEN n.edgeguard_managed = true AND '{zone}' IN coalesce(row.props.zone, []) "
            f"THEN [1] ELSE [] END | SET n:{label})"
        ) in tr
        assert (
            f"FOREACH (_ IN CASE WHEN n.edgeguard_managed = true AND NOT '{zone}' IN coalesce(row.props.zone, []) "
            f"THEN [1] ELSE [] END | REMOVE n:{label})"
        ) in tr
        assert f"n:{label}" not in va
    assert "row.props.zone" not in va


@pytest.mark.parametrize("label", [TR, VA])
def test_the_write_passes_a_timeout_reads_its_result_and_sends_the_row_keys(label):
    client = _client()
    rows = _rows(label)
    result = client.merge_reports_batch(label, rows)
    assert result.written == {row.record_ref for row in rows} and result.failed == {}
    (call,) = client.driver.calls
    query, params, timeout = call
    assert query == nc.REPORT_MERGE_QUERIES[label]
    assert timeout and timeout > 0, "a server-side transaction timeout"
    (read,) = client.driver.results
    assert read.single_calls == 1 and read.consumed == 1, "the result is read where its error is seen"
    sent = params["rows"]
    assert [r["record_ref"] for r in sent] == [row.record_ref for row in rows]
    for cypher_row, row in zip(sent, rows, strict=True):
        assert set(cypher_row) == {"record_ref", "uuid", "source_id", "content_changed", "restricted", "props"}
        assert cypher_row["restricted"] is row.restricted is False
        assert set(cypher_row["props"]) == rn.ROW_KEYS[label]
        assert cypher_row["uuid"] == rr.report_uuid(row.record_ref, label)
        assert cypher_row["source_id"] == rr.REPORT_SOURCES[0 if label == TR else 1]
        assert cypher_row["content_changed"] is True, "no stored state given: every row counts as changed"


def test_content_changed_follows_the_stored_state():
    rows = _rows(TR)
    same, digest, tlp, rules = rows
    states = {
        same.record_ref: dict(same.props),
        digest.record_ref: dict(digest.props, record_digest="0" * 64),
        tlp.record_ref: dict(tlp.props, tlp="amber"),
        rules.record_ref: dict(rules.props, node_rules_version="nodes-v1|000000000000"),
    }
    client = _client()
    client.merge_reports_batch(TR, rows, states=states)
    changed = {r["record_ref"]: r["content_changed"] for r in client.driver.calls[0][1]["rows"]}
    assert changed == {same.record_ref: False, digest.record_ref: True, tlp.record_ref: True, rules.record_ref: True}
    client = _client()
    client.merge_reports_batch(TR, rows, states={})
    assert all(r["content_changed"] for r in client.driver.calls[0][1]["rows"]), "a node absent from the states"


def test_an_unknown_label_raises_before_any_statement():
    client = _client()
    with pytest.raises(ValueError):
        client.merge_reports_batch("Indicator", _rows(TR))
    with pytest.raises(ValueError):
        client.delete_report_nodes("Indicator", ["x"], "row_deleted")
    assert client.driver.calls == []


# --------------------------------------------------------------------------- T4-26 refused rows, failures


def _with_props(row, **changes):
    props = dict(row.props)
    for key, value in changes.items():
        if value is _DROP:
            props.pop(key)
        else:
            props[key] = value
    return row._replace(props=props)


_DROP = object()


def _bad_rows():
    good = _node_row("alienvault_otx_otx_actor_malware_energy")
    ics = _node_row("cisa_ics_ics_medical_kind")
    return {
        "unknown key": (_with_props(good, legacy_prop="x"), "unknown ['legacy_prop']"),
        "missing key": (_with_props(good, summary=_DROP), "missing ['summary']"),
        "wrong uuid": (good._replace(uuid=rr.report_uuid("alienvault_otx:other", TR)), "uuid is not the uuid"),
        "upper-case uuid of another record": (good._replace(uuid=ics.uuid.upper()), "uuid is not the uuid"),
        "other label's row": (ics, "row of label"),
        "wrong source": (
            good._replace(source_id="cisa_ics", props=dict(good.props, source=["cisa_ics"])),
            "is not the ThreatReport source",
        ),
        "props of another record": (_with_props(good, record_ref="alienvault_otx:other"), "another record_ref"),
        "props of another source": (_with_props(good, source=["cisa_ics"]), "another record_ref or source"),
        "a stored source_id": (_with_props(good, source_id="alienvault_otx"), "unknown ['source_id']"),
        "not a node row": ({"record_ref": good.record_ref}, "not a node row"),
    }


@pytest.mark.parametrize("case", sorted(_bad_rows()))
def test_a_bad_row_is_refused_and_never_sent(case, caplog):
    row, reason = _bad_rows()[case]
    client = _client()
    with caplog.at_level(logging.DEBUG):
        result = client.merge_reports_batch(TR, [row])
    assert client.driver.calls == [], "nothing is sent"
    assert result.written == frozenset()
    (why,) = result.failed.values()
    assert reason in why
    refused = [r.getMessage() for r in caplog.records if "[REPORT-NODE-REFUSED]" in r.getMessage()]
    assert len(refused) == 1 and reason in refused[0]


def test_a_source_missing_from_sources_is_refused(monkeypatch):
    monkeypatch.setattr(nc, "SOURCES", {k: v for k, v in nc.SOURCES.items() if k != "cisa_ics"})
    client = _client()
    result = client.merge_reports_batch(VA, _rows(VA))
    assert client.driver.calls == []
    assert set(result.failed.values()) == {"source_id is not in SOURCES"}


def test_good_rows_are_sent_beside_refused_ones():
    good = _rows(TR)
    bad, _reason = _bad_rows()["unknown key"]
    bad = bad._replace(
        record_ref="alienvault_otx:000000000000000000000000",
        uuid=rr.report_uuid("alienvault_otx:000000000000000000000000", TR),
        props=dict(bad.props, record_ref="alienvault_otx:000000000000000000000000"),
    )
    client = _client()
    result = client.merge_reports_batch(TR, [good[0], bad, *good[1:]])
    assert result.written == {row.record_ref for row in good}
    assert list(result.failed) == [bad.record_ref]
    assert [r["record_ref"] for r in client.driver.calls[0][1]["rows"]] == [row.record_ref for row in good]


def test_a_duplicate_row_is_written_once():
    rows = _rows(TR)
    client = _client()
    result = client.merge_reports_batch(TR, [rows[0], rows[0], *rows[1:]])
    assert result.written == {row.record_ref for row in rows} and result.failed == {}
    assert [r["record_ref"] for r in client.driver.calls[0][1]["rows"]] == [row.record_ref for row in rows]


def test_a_ref_sent_but_not_returned_is_not_written(caplog):
    rows = _rows(TR)
    missing = rows[1].record_ref
    client = _client(lambda q, p: {"refs": [r["record_ref"] for r in p["rows"] if r["record_ref"] != missing]})
    with caplog.at_level(logging.ERROR, logger="neo4j_client"):
        result = client.merge_reports_batch(TR, rows)
    assert result.failed == {missing: "not written"}
    assert result.written == {row.record_ref for row in rows} - {missing}
    assert len(client.driver.calls) == 1, "a row the statement did not write (no Source node) is not retried"
    failed = [r.getMessage() for r in caplog.records if "[REPORT-SYNC-FAILED] stage=node_write" in r.getMessage()]
    assert len(failed) == 1 and missing in failed[0]


def test_no_returned_row_means_nothing_was_written():
    rows = _rows(VA)
    client = _client(lambda q, p: None)
    result = client.merge_reports_batch(VA, rows)
    assert result.written == frozenset() and set(result.failed.values()) == {"not written"}


SECRET = "MARKER-SECRET-VALUE-7f3a"


def test_a_failed_batch_is_written_again_row_by_row(caplog):
    rows = _rows(TR)
    poisoned = rows[2].record_ref

    def answer(query, params):
        sent = [r["record_ref"] for r in params["rows"]]
        if len(sent) > 1 or sent == [poisoned]:
            raise nc.neo4j_exceptions.ClientError(f"cannot store {SECRET}")
        return {"refs": sent}

    client = _client(answer)
    caplog.set_level(logging.INFO, logger="neo4j_error_text")  # at DEBUG this module prints the texts, as documented
    with caplog.at_level(logging.DEBUG):
        result = client.merge_reports_batch(TR, rows)
    assert result.written == {row.record_ref for row in rows} - {poisoned}
    assert result.failed == {poisoned: "non_retryable ClientError"}
    sizes = [len(call[1]["rows"]) for call in client.driver.calls]
    assert sizes == [len(rows)] + [1] * len(rows), "the batch once, then every row alone"
    assert not any(SECRET in r.getMessage() for r in caplog.records), "an error message is never logged"


def test_a_transient_error_is_retried():
    rows = _rows(VA)
    attempts = []

    def answer(query, params):
        attempts.append(1)
        if len(attempts) == 1:
            raise nc.neo4j_exceptions.TransientError("deadlock")
        return {"refs": [r["record_ref"] for r in params["rows"]]}

    client = _client(answer)
    result = client.merge_reports_batch(VA, rows)
    assert result.written == {row.record_ref for row in rows} and result.failed == {}
    assert len(client.driver.calls) == 2


def test_neo4j_unavailable_stops_the_row_by_row_writes(monkeypatch):
    monkeypatch.setattr(nc, "REPORT_BATCH_ROWS", 2)
    rows = _rows(TR)

    def answer(query, params):
        raise nc.neo4j_exceptions.ServiceUnavailable("down")

    client = _client(answer)
    result = client.merge_reports_batch(TR, rows)
    assert result.written == frozenset()
    assert result.failed[rows[0].record_ref] == "retries_exhausted ServiceUnavailable"
    assert {result.failed[row.record_ref] for row in rows[1:]} == {"not attempted (Neo4j unavailable)"}
    # 4 attempts of the first batch, 4 of its first row, and nothing after
    assert len(client.driver.calls) == 8


def test_batches_are_bounded_by_rows_and_by_bytes(monkeypatch):
    base = _node_row("alienvault_otx_otx_tlp_green")
    rows = []
    for n in range(250):
        ref = f"alienvault_otx:{n:024x}"
        rows.append(base._replace(record_ref=ref, uuid=rr.report_uuid(ref, TR), props=dict(base.props, record_ref=ref)))
    client = _client()
    assert len(client.merge_reports_batch(TR, rows).written) == 250
    assert [len(call[1]["rows"]) for call in client.driver.calls] == [100, 100, 50]
    one = nc._report_param_bytes(client.driver.calls[0][1]["rows"][0])
    monkeypatch.setattr(nc, "REPORT_BATCH_BYTES", one * 3)
    client = _client()
    assert len(client.merge_reports_batch(TR, rows[:10]).written) == 10
    assert [len(call[1]["rows"]) for call in client.driver.calls] == [3, 3, 3, 1]


def test_the_log_holds_counts_and_refs_only(caplog):
    record, _row = _fixture("alienvault_otx_otx_actor_malware_energy")
    amber = _node_row("alienvault_otx_otx_actor_malware_energy", tlp="amber")
    white = _node_row("alienvault_otx_otx_actor_malware_industries")
    client = _client()
    with caplog.at_level(logging.DEBUG):
        result = client.merge_reports_batch(TR, [amber, white])
    assert len(result.written) == 2
    lines = [r.getMessage() for r in caplog.records]
    assert f"[REPORT-NODES] {TR}: 2 written (1 public, 1 restricted), 0 failed" in lines
    texts = [record["title"], record["description"][:60], white.props["title"]]
    assert not any(text in line for text in texts for line in lines)


def test_without_a_connection_every_row_fails():
    client = nc.Neo4jClient.__new__(nc.Neo4jClient)
    client.driver = None
    result = client.merge_reports_batch(TR, _rows(TR))
    assert result.written == frozenset() and set(result.failed.values()) == {"no connection to Neo4j"}


# --------------------------------------------------------------------------- PR4-8 state read and delete


def test_the_state_read_is_one_read_only_statement():
    stored = {key: None for key in nc.REPORT_NODE_STATE_KEYS}
    stored.update(uuid="u-1", label=TR, record_ref="alienvault_otx:1", misp_event_ids=["137"], tlp="white")
    client = _client(lambda q, p: [stored])
    states = client.report_node_states()
    assert states == [stored]
    ((query, _params, timeout),) = client.driver.calls
    assert query == nc.REPORT_NODE_STATES_QUERY and timeout and timeout > 0
    assert client.driver.sessions == [{"default_access_mode": nc.READ_ACCESS}]
    assert not re.search(r"\b(CREATE|MERGE|SET|DELETE|REMOVE)\b", query)
    returned = set(re.findall(r"AS (\w+)", query))
    assert returned == set(nc.REPORT_NODE_STATE_KEYS)
    assert "r:ThreatReport OR r:VulnerabilityAdvisory" in query


def test_a_failed_state_read_returns_none_and_logs_the_type_only(caplog):
    def answer(query, params):
        raise nc.neo4j_exceptions.ClientError(f"bad {SECRET}")

    client = _client(answer)
    caplog.set_level(logging.INFO, logger="neo4j_error_text")  # at DEBUG this module prints the texts, as documented
    with caplog.at_level(logging.DEBUG):
        assert client.report_node_states() is None
    assert any("[REPORT-SYNC-FAILED] stage=node_states: ClientError" in r.getMessage() for r in caplog.records)
    assert not any(SECRET in r.getMessage() for r in caplog.records)
    attempts = []

    def flaky(query, params):
        attempts.append(1)
        if len(attempts) < 3:
            raise nc.neo4j_exceptions.TransientError("lock")
        return []

    assert _client(flaky).report_node_states() == []


def test_the_state_read_gives_python_datetimes():
    from datetime import datetime, timezone

    from neo4j.time import DateTime

    stored = {key: None for key in nc.REPORT_NODE_STATE_KEYS}
    stored["links_retry_after"] = DateTime(2026, 12, 1, 0, 0, 0, tzinfo=timezone.utc)
    (state,) = _client(lambda q, p: [stored]).report_node_states()
    assert state["links_retry_after"] == datetime(2026, 12, 1, tzinfo=timezone.utc)
    assert type(state["links_retry_after"]) is datetime


def test_the_delete_statement_and_its_audit_line(monkeypatch, caplog):
    seen = []
    monkeypatch.setattr(nc, "record_destructive_op", lambda op, **kw: seen.append((op, kw)))
    refs = [f"alienvault_otx:{n:024x}" for n in range(130)]
    gone = set(refs[5:])
    client = _client(lambda q, p: {"deleted": [r for r in p["refs"] if r in gone]})
    with caplog.at_level(logging.INFO, logger="neo4j_client"):
        result = client.delete_report_nodes(TR, refs + refs[:3], "absent_in_event", event_id=137)
    assert result.ok is True and list(result.deleted) == refs[5:]
    query = nc.report_delete_query(TR)
    assert query == (
        "UNWIND $refs AS ref MATCH (n:ThreatReport {record_ref: ref}) WHERE n.edgeguard_managed = true "
        "CALL (n) { MATCH (n)-[:REPORTS_INDICATOR]->(_end:Indicator) SET _end.report_link_removed_at = datetime() } "
        "DETACH DELETE n WITH collect(ref) AS deleted "
        'CALL (deleted) { MATCH (s:Source {source_id: "misp"}) WHERE size(deleted) > 0 '
        "SET s.settle_refs_due = apoc.coll.toSet(coalesce(s.settle_refs_due, []) + deleted) } RETURN deleted"
    )
    assert [len(p["refs"]) for _q, p, _t in client.driver.calls] == [100, 30], "duplicates once, 100 per statement"
    assert all(q == query and t and t > 0 for q, _p, t in client.driver.calls)
    assert seen == [
        (
            "report_node_delete",
            {
                "target": "neo4j",
                "affected": 125,
                "scope": TR,
                "details": {"reason": "absent_in_event", "requested": 130, "event_id": "137"},
            },
        )
    ]
    lines = [r.getMessage() for r in caplog.records if r.getMessage().startswith("[REPORT-SYNC-DELETED]")]
    assert len(lines) == 3 and all(line.startswith(f"[REPORT-SYNC-DELETED] {TR} 125: ") for line in lines)
    assert [len(line.split(": ", 1)[1].split(", ")) for line in lines] == [50, 50, 25]


def test_a_failed_delete_still_records_what_it_deleted(monkeypatch, caplog):
    seen = []
    monkeypatch.setattr(nc, "record_destructive_op", lambda op, **kw: seen.append((op, kw)))
    refs = [f"cisa_ics:ICSA-26-{n:03d}-01" for n in range(150)]

    def answer(query, params):
        if params["refs"][0] == refs[100]:
            raise nc.neo4j_exceptions.TransientError(f"lock {SECRET}")
        return {"deleted": params["refs"]}

    client = _client(answer)
    caplog.set_level(logging.INFO, logger="neo4j_error_text")  # at DEBUG this module prints the texts, as documented
    with caplog.at_level(logging.DEBUG):
        result = client.delete_report_nodes(VA, refs, "event_gone")
    assert result.ok is False and len(result.deleted) == 100
    assert seen[0][1]["affected"] == 100 and seen[0][1]["details"]["outcome"] == "failed"
    assert any("[REPORT-SYNC-FAILED] stage=delete" in r.getMessage() for r in caplog.records)
    assert not any(SECRET in r.getMessage() for r in caplog.records)


def test_nothing_to_delete_runs_nothing(monkeypatch):
    seen = []
    monkeypatch.setattr(nc, "record_destructive_op", lambda op, **kw: seen.append(op))
    client = _client()
    assert client.delete_report_nodes(TR, [], "row_deleted") == nc.ReportDeleteResult((), True)
    assert client.driver.calls == [] and seen == []


# --------------------------------------------------------------------------- 2026-11-28 review


def test_a_lasting_lock_timeout_fails_its_row_alone(monkeypatch):
    """A row whose statement keeps failing with a TransientError (a lock held on its node) fails alone: Neo4j is
    reachable, so the rows after it and the later batches are still written."""
    monkeypatch.setattr(nc, "REPORT_BATCH_ROWS", 2)
    rows = _rows(TR)
    poisoned = rows[0].record_ref

    def answer(query, params):
        sent = [r["record_ref"] for r in params["rows"]]
        if poisoned in sent:
            error = nc.neo4j_exceptions.TransientError("lock")
            error.code = "Neo.TransientError.Transaction.LockAcquisitionTimeout"
            raise error
        return {"refs": sent}

    client = _client(answer)
    result = client.merge_reports_batch(TR, rows)
    assert result.failed == {poisoned: "retries_exhausted TransientError"}
    assert result.written == {row.record_ref for row in rows[1:]}
    assert "not attempted (Neo4j unavailable)" not in result.failed.values()


@pytest.mark.parametrize(
    "error, unreachable",
    [
        (nc.neo4j_exceptions.ServiceUnavailable("down"), True),
        (nc.neo4j_exceptions.SessionExpired("lost"), True),
        (ConnectionResetError("reset"), True),
        (nc.neo4j_exceptions.TransientError("deadlock"), False),
        (nc.neo4j_exceptions.ClientError("bad"), False),
        (None, False),
    ],
)
def test_unreachable_is_judged_by_the_error(error, unreachable):
    assert nc._neo4j_unreachable(error) is unreachable


def test_an_unavailable_database_code_is_unreachable():
    error = nc.neo4j_exceptions.TransientError("x")
    error.code = "Neo.TransientError.General.DatabaseUnavailable"
    assert nc._neo4j_unreachable(error) is True


def _stated_list_row(label, *, tlp):
    return _node_row(OTX_RECORDS[0] if label == TR else ICS_RECORDS[0], tlp=tlp)


@pytest.mark.parametrize("tlp, restricted", [("white", False), ("amber", True), ("red", True)])
def test_the_row_says_whether_it_is_restricted(tlp, restricted):
    client = _client()
    row = _stated_list_row(TR, tlp=tlp)
    client.merge_reports_batch(TR, [row])
    (cypher_row,) = client.driver.calls[0][1]["rows"]
    assert cypher_row["restricted"] is restricted is row.restricted


# --------------------------------------------------------------------------- restrict in place


@pytest.mark.parametrize("label", [TR, VA])
def test_the_restrict_statement_contract(label):
    query = nc.REPORT_RESTRICT_QUERIES[label]
    assert f"MATCH (n:{label} {{record_ref: row.record_ref}}) WHERE n.edgeguard_managed = true" in query
    keep = re.search(r"WITH n, row, n \{([^}]*)\} AS keep", query)
    assert keep and {k.strip().lstrip(".") for k in keep.group(1).split(",")} == set(rn.RESTRICTED_KEEP[label])
    assert "SET n = keep" in query
    assert "SET n.tlp = row.tlp, n.report_tag_tlp = row.report_tag_tlp, n.last_updated = datetime()" in query
    # 2026-11-28: the links are re-stamped below, so links_pending keeps its stored value (``keep``)
    assert "links_pending =" not in query and "links_pending" in keep.group(1)
    from sector_labels import SECTOR_LABELS

    if label == TR:
        assert "REMOVE " + ", ".join(f"n:{sector}" for sector in SECTOR_LABELS) in query
    else:
        assert "REMOVE" not in query
    assert "apoc." not in query and "MERGE" not in query and "DELETE" not in query
    assert query.rstrip().endswith("RETURN collect(n.record_ref) AS refs")
    # 2026-11-28: the node's EdgeGuard links get its TLP and lose their stated text in the same statement
    edges = re.search(
        r"FOREACH \(e IN \[\(n\)-\[x\]->\(\) WHERE type\(x\) IN \[([^\]]*)\] AND x\.edgeguard_managed = true \| x\] \|",
        query,
    )
    if rl.LINK_TYPES[label]:
        assert edges and [t.strip(" '") for t in edges.group(1).split(",")] == list(rl.LINK_TYPES[label])
        clause = query[edges.end() :]
        assert "SET e.tlp = row.tlp" in clause
        stated = set().union(*(rl.RESTRICTED_EDGE_TEXT[t] for t in rl.LINK_TYPES[label]))
        assert set(re.findall(r"e\.(\w+) = null", clause)) == stated
        # build spec §3.2: the edges of a restricted report hold no stated text; ids and counts stay
        expected = {
            TR: {"cited_names", "cited_industries"},
            VA: {
                "cited_sectors",
                "summary",
                "summary_truncated",
                "remediation_categories",
                "affected_product_names",
                "affected_products_truncated",
            },
        }
        assert stated == expected[label]
        assert "cited_ids" not in clause and "affected_product_count" not in clause
    else:
        assert edges is None and "FOREACH (e IN" not in query


def test_restrict_sends_only_restricted_levels_with_a_timeout():
    client = _client()
    rows = [
        {"record_ref": "cisa_ics:ICSA-26-001-01", "tlp": "amber", "report_tag_tlp": "amber"},
        {"record_ref": "cisa_ics:ICSA-26-001-02", "tlp": "TLP:RED", "report_tag_tlp": None},
        {"record_ref": "cisa_ics:ICSA-26-001-03", "tlp": "white", "report_tag_tlp": None},
    ]
    result = client.restrict_report_nodes(VA, rows)
    (call,) = client.driver.calls
    query, params, timeout = call
    assert query == nc.REPORT_RESTRICT_QUERIES[VA] and timeout and timeout > 0
    assert params["rows"] == [
        {"record_ref": "cisa_ics:ICSA-26-001-01", "tlp": "amber", "report_tag_tlp": "amber"},
        {"record_ref": "cisa_ics:ICSA-26-001-02", "tlp": "red", "report_tag_tlp": None},
    ]
    assert result.written == {"cisa_ics:ICSA-26-001-01", "cisa_ics:ICSA-26-001-02"}
    assert result.failed == {"cisa_ics:ICSA-26-001-03": "not a restricted level"}
    (read,) = client.driver.results
    assert read.single_calls == 1 and read.consumed == 1


def test_restrict_counts_a_ref_not_returned_and_a_failed_statement():
    client = _client(lambda query, params: {"refs": []})
    result = client.restrict_report_nodes(VA, [{"record_ref": "cisa_ics:ICSA-26-001-01", "tlp": "amber"}])
    assert result.written == frozenset() and result.failed == {"cisa_ics:ICSA-26-001-01": "not written"}

    def raising(query, params):
        raise nc.neo4j_exceptions.ClientError("cannot store a value")

    client = _client(raising)
    result = client.restrict_report_nodes(VA, [{"record_ref": "cisa_ics:ICSA-26-001-01", "tlp": "amber"}])
    assert result.failed == {"cisa_ics:ICSA-26-001-01": "non_retryable ClientError"}
    with pytest.raises(ValueError):
        client.restrict_report_nodes("Indicator", [])


# --------------------------------------------------------------------------- the re-link hold (2026-11-28)


@pytest.mark.parametrize("label", [TR, VA])
def test_the_relink_hold_statement_contract(label):
    """The hold sets ``relink_held_at`` alone, keeps an earlier hold, matches only an EdgeGuard node of *label*; no
    node write keeps it (closed schema), a restricted node does."""
    query = nc.REPORT_RELINK_HOLD_QUERIES[label]
    assert f"MATCH (n:{label} {{record_ref: ref}}) WHERE n.edgeguard_managed = true" in query
    assert "SET n.relink_held_at = coalesce(n.relink_held_at, datetime())" in query
    assert _written_props(query) == {("n", rn.RELINK_HELD_AT)}
    assert "MERGE" not in query and "DELETE" not in query and "apoc." not in query
    assert query.rstrip().endswith("RETURN collect(n.record_ref) AS refs")
    assert rn.RELINK_HELD_AT not in _keep_keys(nc.REPORT_MERGE_QUERIES[label]) | _keep_unless_restricted(
        nc.REPORT_MERGE_QUERIES[label]
    ), "a node write removes the hold"
    assert rn.RELINK_HELD_AT in rn.RESTRICTED_KEEP[label] and rn.RELINK_HELD_AT in rn.ALLOWED[label]
    with pytest.raises(ValueError):
        nc._report_relink_hold_query("Indicator")


def test_the_relink_hold_sends_each_ref_once_and_counts_a_ref_not_returned():
    refs = ["cisa_ics:ICSA-26-001-01", "cisa_ics:ICSA-26-001-02", "cisa_ics:ICSA-26-001-01", "", None]
    client = _client(lambda query, params: {"refs": params["refs"][:1]})
    result = client.hold_report_relinks(VA, refs)
    ((query, params, timeout),) = client.driver.calls
    assert query == nc.REPORT_RELINK_HOLD_QUERIES[VA] and timeout and timeout > 0
    assert params == {"refs": ["cisa_ics:ICSA-26-001-01", "cisa_ics:ICSA-26-001-02"]}
    assert result.written == {"cisa_ics:ICSA-26-001-01"} and result.failed == {"cisa_ics:ICSA-26-001-02": "not written"}

    def raising(query, params):
        raise nc.neo4j_exceptions.ClientError("cannot store a value")

    result = _client(raising).hold_report_relinks(TR, ["alienvault_otx:1"])
    assert result.failed == {"alienvault_otx:1": "non_retryable ClientError"}
    client = _client()
    client.driver = None
    result = client.hold_report_relinks(TR, ["alienvault_otx:1"])
    assert result.failed == {"alienvault_otx:1": "no connection to Neo4j"}
    with pytest.raises(ValueError):
        _client().hold_report_relinks("Indicator", [])


# --------------------------------------------------------------------------- the writer pin (PR4-6 item 1)

_REPORT_LABEL_RE = r"(?:ThreatReport|VulnerabilityAdvisory)"
_CLAUSE_RE = re.compile(
    r"\b(ON CREATE SET|ON MATCH SET|SET|REMOVE|MATCH|MERGE|WITH|UNWIND|WHERE|RETURN|FOREACH|DETACH DELETE|DELETE|"
    r"CALL|ORDER BY|LIMIT|CREATE)\b"
)


def _report_statements():
    """Every statement that may write a report node: the runtime statements of the report writers (the node writes
    and, 2026-11-28, every statement of the link writer), and every string literal (f-strings with their placeholders)
    of the writer modules that names a report label."""
    import ast

    statements = {f"merge {label}": nc.REPORT_MERGE_QUERIES[label] for label in rn.REPORT_NODE_LABELS}
    statements.update({f"restrict {label}": nc.REPORT_RESTRICT_QUERIES[label] for label in rn.REPORT_NODE_LABELS})
    statements.update({f"hold {label}": nc.REPORT_RELINK_HOLD_QUERIES[label] for label in rn.REPORT_NODE_LABELS})
    statements.update({f"delete {label}": nc.report_delete_query(label) for label in rn.REPORT_NODE_LABELS})
    statements.update({f"links {name}": statement for name, statement in rl.REPORT_LINK_STATEMENTS.items()})
    # 2026-11-29: the settler's stamp (``link_tlp.STAMP_QUERIES``).
    import link_tlp

    statements.update({f"stamp {label}": link_tlp.STAMP_QUERIES[label] for label in rn.REPORT_NODE_LABELS})
    for module in ("neo4j_client.py", "enrichment_jobs.py", "report_links.py"):
        tree = ast.parse((TESTS.parent / "src" / module).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                text = node.value
            elif isinstance(node, ast.JoinedStr):
                text = "".join(v.value if isinstance(v, ast.Constant) else "{}" for v in node.values)
            else:
                continue
            if re.search(_REPORT_LABEL_RE, text):
                statements[f"{module}:{node.lineno}"] = text
    return statements


def _report_vars(statement):
    bound = {"rep"}
    bound |= set(re.findall(rf"\((\w+)(?::\w+)*:{_REPORT_LABEL_RE}\b", statement))
    bound |= set(re.findall(rf"\b(\w+):{_REPORT_LABEL_RE}\b", statement))
    return bound - {"n_", ""}


def _written_props(statement):
    """``(var, prop)`` of every property a SET (``ON CREATE`` / ``ON MATCH``, in a FOREACH too) or REMOVE clause
    writes."""
    parts = _CLAUSE_RE.split(statement)
    out = set()
    for keyword, body in zip(parts[1::2], parts[2::2], strict=True):
        if keyword.endswith("SET"):
            out |= set(re.findall(r"\b(\w+)\.(\w+)\s*=(?!=)", body))
        elif keyword == "REMOVE":
            out |= set(re.findall(r"\b(\w+)\.(\w+)\b", body))
    return out


def test_every_report_writer_sets_only_allowed_keys():
    """PR4-6 item 1: no statement sets or removes a property of a report node outside ``ALLOWED[label]`` (row keys,
    markers, link-phase keys). The SOURCED_FROM edge of the node write is ``r`` and is not a report node."""
    statements = _report_statements()
    judged = {}
    for name, statement in statements.items():
        vars_ = _report_vars(statement)
        labels = set(re.findall(r"\b(ThreatReport|VulnerabilityAdvisory)\b", statement))
        allowed = set().union(*(rn.ALLOWED[label] for label in labels)) if labels else set()
        if name.startswith(("merge ", "restrict ")):
            allowed = set(rn.ALLOWED[name.split()[1]])
        for var, prop in _written_props(statement):
            if var not in vars_:
                continue
            judged.setdefault(name, set()).add(prop)
            assert prop in allowed, (name, var, prop)
    assert {"merge ThreatReport", "merge VulnerabilityAdvisory"} <= set(judged), "the node writes are judged"
    assert {"tlp", "report_tag_tlp", "last_updated"} <= judged["restrict ThreatReport"]
    assert {"uuid", "edgeguard_managed", "first_imported_at", "last_updated"} <= judged["merge ThreatReport"]
    for label in rn.REPORT_NODE_LABELS:
        assert judged[f"hold {label}"] == set(rn.RELINK_HOLD_KEYS), "2026-11-28: the re-link hold"
    # 2026-11-28: the link writer's node counters and link state, and the capped join's stamp (PR9-7 item 2)
    for rel_type in rl.REPORT_LINK_TYPES:
        assert set(rl.TYPE_NODE_COUNTERS[rel_type]) == judged[f"links counters {rel_type}"], rel_type
    for label in rn.REPORT_NODE_LABELS:
        assert set(rl.NODE_LINK_STATE) == judged[f"links state {label}"], label
        assert judged[f"stamp {label}"] == {rn.LINK_TLP_SETTLED}, "2026-11-29: the settler sets its stamp only"
    assert {"indicators_beyond_list", "indicators_beyond_cap_unlinked", "links_updated_at"} == judged[
        "links capped join update"
    ]


def test_the_writer_pin_finds_a_stray_property(monkeypatch):
    """Not vacuous: a property no list allows, set by a node write, fails the pin."""
    stray = nc.REPORT_MERGE_QUERIES[TR].replace(
        "n.last_updated = datetime(),", "n.last_updated = datetime(), n.stray_prop = row.record_ref,"
    )
    assert stray != nc.REPORT_MERGE_QUERIES[TR]
    monkeypatch.setitem(nc.REPORT_MERGE_QUERIES, TR, stray)
    with pytest.raises(AssertionError, match="stray_prop"):
        test_every_report_writer_sets_only_allowed_keys()


def test_the_writer_pin_judges_the_merge_stamp_of_reports():
    """2026-11-28 (PR9-7 item 4): the alias and twin merges stamp ``rep.links_updated_at`` on the reports linking a
    duplicate; the pin finds that literal of ``enrichment_jobs.py``, takes ``rep`` for a report node and allows the key,
    and a stray key through the same variable fails it."""
    import enrichment_jobs

    stamp = enrichment_jobs._REPORT_LINKS_OF_DUPLICATES_STAMP
    found = [
        name for name, text in _report_statements().items() if name.startswith("enrichment_jobs.py:") and text == stamp
    ]
    assert found, "the pin reads the literal"
    assert "rep" in _report_vars(stamp)
    assert _written_props(stamp) == {("rep", "links_updated_at")}
    assert "links_updated_at" in rn.ALLOWED[TR]
    stray = _written_props(stamp.replace("rep.links_updated_at", "rep.stray_prop"))
    assert stray == {("rep", "stray_prop")} and "stray_prop" not in rn.ALLOWED[TR]


def test_the_writer_pin_finds_a_stray_property_of_the_link_writer(monkeypatch):
    """2026-11-28: the link writer's statements are judged too (a counter outside ``ALLOWED`` fails the pin)."""
    name = "counters REPORTS_CVE"
    stray = rl.REPORT_LINK_STATEMENTS[name].replace("r.cves_linked = n.cves_linked", "r.cve_names = n.cves_linked")
    assert stray != rl.REPORT_LINK_STATEMENTS[name]
    monkeypatch.setitem(rl.REPORT_LINK_STATEMENTS, name, stray)
    with pytest.raises(AssertionError, match="cve_names"):
        test_every_report_writer_sets_only_allowed_keys()
