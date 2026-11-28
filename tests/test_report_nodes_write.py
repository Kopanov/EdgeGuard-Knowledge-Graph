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


def _keep_keys(query):
    match = re.search(r"WITH n, row, s, n \{([^}]*)\} AS keep", query)
    assert match, "the keep projection"
    return {key.strip().lstrip(".") for key in match.group(1).split(",")}


@pytest.mark.parametrize("label", [TR, VA])
def test_the_node_write_statement_contract(label):
    query = nc.REPORT_MERGE_QUERIES[label]
    assert f"MERGE (n:{label} {{record_ref: row.record_ref}})" in query
    assert "ON CREATE SET n.uuid = row.uuid, n.edgeguard_managed = true, n.first_imported_at = datetime()" in query
    assert nc._enriched_on_match_clause("n") in query, "the shared-database ON MATCH clause, verbatim"
    assert query.index("MATCH (s:Source {source_id: row.source_id})") < query.index(f"MERGE (n:{label}")
    # closed schema: an EdgeGuard node keeps its markers and the link-phase properties, then gets the row
    assert _keep_keys(query) == {"uuid", "first_imported_at", "edgeguard_managed", "edgeguard_enriched"} | set(
        rn.LINK_PHASE_NODE_PROPS[label]
    )
    assert "FOREACH (_ IN CASE WHEN n.edgeguard_managed = true THEN [1] ELSE [] END | SET n = keep)" in query
    assert "SET n += row.props, n.uuid = coalesce(n.uuid, row.uuid), n.last_updated = datetime()" in query
    assert (
        "n.links_pending = CASE WHEN row.content_changed THEN true ELSE coalesce(n.links_pending, false) END" in query
    )
    assert "+= $" not in query, "never a parameter map merged into a node or edge"
    # tlp is the row's current level: no most-restrictive rule, no tlp of its own
    assert "tlp" not in query
    # the SOURCED_FROM edge
    assert "MERGE (n)-[r:SOURCED_FROM]->(s)" in query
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
        assert set(cypher_row) == {"record_ref", "uuid", "source_id", "content_changed", "props"}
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
        "DETACH DELETE n RETURN collect(ref) AS deleted"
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
