"""No log line at INFO or above names what a restricted record states (2026-12-27).

The rule (docs/TLP_LEVELS.md, "What the logs name"): a line names a record by its MISP attribute uuid, event id, report
id or graph node uuid, a failed write by the error's class and code. A CVE id, a name, an indicator value, a MISP title
or tag text, and the text of an exception (PyMISP and Neo4j quote data in it) are not logged unless the record's level
is known to be open there. Each case feeds amber data that holds ``MARK`` through one code path that logs, checks that
the path was taken (its line is in the log) and that no line holds ``MARK``. A record of an open level is the control
where the line names it.
"""

import ast
import contextlib
import json
import logging
import re
import sys
import traceback
from pathlib import Path
from unittest.mock import MagicMock

import pytest

_SRC = Path(__file__).resolve().parent.parent / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

import neo4j_client as nc  # noqa: E402
import run_misp_to_neo4j as rm  # noqa: E402
from collectors import misp_writer as mw  # noqa: E402

MARK = "zzmarkzz"
CVE = "CVE-2026-7654321"  # a constructed id, the mark of the CVE cases
UUID = "5d7c3b0e-3d6b-4c39-9a51-0f3b2f6b1777"
EVENT = {"id": 77, "info": "report", "date": "2026-12-01", "Tag": []}


def _attribute(kind: str, value: str, comment: str = "", *tags: str, tlp: str = "amber") -> dict:
    return {
        "type": kind,
        "value": value,
        "comment": comment,
        "uuid": UUID,
        "Tag": [{"name": n} for n in (*tags, f"tlp:{tlp}")],
    }


def _nvd(**meta) -> str:
    return "NVD_META:" + json.dumps(meta)


@pytest.fixture
def sync() -> rm.MISPToNeo4jSync:
    return rm.MISPToNeo4jSync(neo4j_client=MagicMock())


def _assert_not_named(text: str) -> None:
    for mark in (MARK, CVE):
        assert mark not in text.lower() and mark not in text, f"{mark} is in the log:\n{text}"


# --------------------------------------------------------------------------- reading one attribute
PARSED = {
    "NVD_META is no JSON": (_attribute("vulnerability", CVE, "NVD_META:{" + MARK, "source:NVD"), "NVD_META"),
    "a CVSS payload is no object": (
        _attribute("vulnerability", CVE, _nvd(cvss_v31_data=MARK), "source:NVD"),
        "is a JSON str",
    ),
    "a CVSS payload without a base score": (
        _attribute("vulnerability", CVE, _nvd(cvss_v31_data={MARK: "x", "bad key " + MARK: 1}), "source:NVD"),
        "has no base score",
    ),
    "CVSS entries that are no properties": (
        _attribute("vulnerability", CVE, _nvd(cvss_v31_data={"base_score": 9.8, MARK + " key": 1}), "source:NVD"),
        "entries that are not CVSS properties",
    ),
    "a score out of range": (
        _attribute("vulnerability", CVE, _nvd(cvss_v31_data={"base_score": 99.0}), "source:NVD"),
        "rejected by clamp",
    ),
    "a rewritten ATT&CK value": (
        _attribute("text", f"T1059.00%WINDIR%\\{MARK} Shell", "", "source:MITRE-ATT&CK"),
        "[ATTACK-VALUE]",
    ),
    "a composite actor name": (
        _attribute("threat-actor", f"{MARK} one, {MARK} two", "", "source:AlienVault-OTX"),
        "Skipping threat-actor attribute",
    ),
    "an unreadable actor block": (
        _attribute("threat-actor", f"{MARK} team", "MITRE_USES_TECHNIQUES:{" + MARK, "source:AlienVault-OTX"),
        "Unreadable MITRE_USES_TECHNIQUES",
    ),
    "an unreadable phase block": (
        _attribute("text", f"T1059 - {MARK}", "MITRE_TACTIC_PHASES:{" + MARK, "source:MITRE-ATT&CK"),
        "Unreadable MITRE_TACTIC_PHASES",
    ),
    "an unreadable tool block": (
        _attribute("text", f"S0002 - {MARK}", "MITRE_USES_TECHNIQUES:{" + MARK, "source:MITRE-ATT&CK"),
        "Unreadable MITRE_USES_TECHNIQUES",
    ),
    "an unreadable malware block": (
        _attribute("malware-type", f"{MARK}bot", "MITRE_USES_TECHNIQUES:{" + MARK, "source:AlienVault-OTX"),
        "Failed to parse MITRE_USES_TECHNIQUES",
    ),
    "an unreadable OTX block": (
        _attribute("domain", f"{MARK}.example", "OTX_META:{" + MARK, "source:AlienVault-OTX"),
        "Failed to parse OTX_META",
    ),
    "an unreadable ThreatFox block": (
        _attribute("domain", f"{MARK}.example", "TF_META:{" + MARK, "source:ThreatFox"),
        "Failed to parse TF_META",
    ),
    "a source tag no feed has": (
        _attribute("domain", f"{MARK}.example", "", f"source:{MARK}"),
        "not in SOURCE_MAPPING",
    ),
}


@pytest.mark.parametrize("attribute, line", PARSED.values(), ids=PARSED.keys())
def test_a_restricted_attribute_is_named_by_its_uuid(sync, caplog, attribute, line):
    with caplog.at_level(logging.DEBUG, logger="run_misp_to_neo4j"):
        sync.parse_attribute(attribute, EVENT)
    messages = [m for r in caplog.records if line in (m := r.getMessage())]
    assert any(UUID in m or "<restricted>" in m for m in messages), messages
    _assert_not_named(caplog.text)
    assert not any(attribute["value"].split()[0] in m for m in messages), "an ATT&CK id is what the record states too"


def test_a_property_left_out_is_counted_under_the_attribute(sync):
    """The run's ``[ATTACK-PROPERTIES]`` line prints this; the ATT&CK id is what the restricted record states."""
    attribute = _attribute("text", "T1059 - Command", "", "source:MITRE-ATT&CK", "platform:None", tlp="red")
    assert sync.parse_attribute(attribute, EVENT)["mitre_id"] == "T1059"
    assert sync.stats["attack_property_values_skipped_first"] == {"platforms_none": UUID}


def test_a_name_the_reference_lists_as_no_actor_is_not_repeated(sync, caplog):
    with caplog.at_level(logging.INFO, logger="run_misp_to_neo4j"):
        assert sync.parse_attribute(_attribute("threat-actor", "ClickFix", "", "source:AlienVault-OTX"), EVENT) is None
    assert f"Skipping threat-actor attribute {UUID}: the canonical threat-actor reference" in caplog.text
    assert "clickfix" not in caplog.text.lower()


@pytest.mark.parametrize(
    "attribute_tlp, event_tags, named",
    [
        ("white", [], True),
        ("green", [], True),
        ("amber", [], False),
        ("white", [{"name": "tlp:red"}], False),  # the event's tag makes the record stricter
        ("nonsense", [], False),  # a level nobody knows counts as amber
    ],
)
def test_an_unknown_source_tag_is_named_for_an_open_attribute_only(sync, attribute_tlp, event_tags, named, caplog):
    attribute = _attribute("domain", "a.example", "", f"source:{MARK}", tlp=attribute_tlp)
    with pytest.MonkeyPatch.context() as mp, caplog.at_level(logging.WARNING):
        labels = []
        mp.setattr("metrics_server.record_misp_unmapped_source_tag", labels.append)
        assert sync.parse_attribute(attribute, {**EVENT, "Tag": event_tags})["tag"] == "misp"
    assert labels == [MARK if named else "<restricted>"]
    assert (MARK in caplog.text) is named


# --------------------------------------------------------------------------- the revoked ids of a curated package
@pytest.mark.parametrize("tlp, named", [("white", True), ("green", True), ("amber", False), ("", False)])
def test_the_revoked_ids_a_package_names_are_logged_for_an_open_package_only(tlp, named, caplog):
    claims = [{"p": "uses_technique", "o": "T1086", "id": "c-1"}]  # ATT&CK revoked T1086 in favour of T1059.001
    with caplog.at_level(logging.INFO, logger="run_misp_to_neo4j"):
        (row,) = rm._curated_claim_rows(claims, "ThreatActor", {"name": MARK}, "core_ideas_cti", "77", tlp)
    assert row["to_key"] == {"mitre_id": "T1059.001"} and row["cited_ids"] == ["T1086"]
    (line,) = [m for r in caplog.records if "ATT&CK revoked" in (m := r.getMessage())]
    assert "of event 77: 1 claim(s)" in line
    assert ("T1086 -> T1059.001" in line) is named and ("a restricted package" in line) is not named
    _assert_not_named(caplog.text)


# --------------------------------------------------------------------------- writing the items
ITEMS = {
    "CVE with CVSS": {"type": "vulnerability", "cve_id": CVE, "cvss_v31_data": {"base_score": 9.8}},
    "CVE without CVSS": {"type": "vulnerability", "cve_id": CVE},
    "tactic": {"type": "tactic", "mitre_id": "TA0001", "name": MARK},
    "technique": {"type": "technique", "mitre_id": "T1059", "name": MARK},
    "tool": {"type": "tool", "mitre_id": "S0002", "name": MARK},
    "malware": {"type": "malware", "name": MARK},
    "actor": {"type": "actor", "name": MARK},
}
MERGES = ("merge_tactic", "merge_technique", "merge_tool", "merge_malware", "merge_actor", "merge_cve")


@pytest.mark.parametrize("item", ITEMS.values(), ids=ITEMS.keys())
@pytest.mark.parametrize(
    "answer", [False, RuntimeError(f"the server quotes {MARK} and {CVE}")], ids=["false", "raises"]
)
def test_a_failed_write_names_the_attribute_and_the_error_class(sync, caplog, item, answer):
    item = {**item, "tag": "alienvault_otx", "tlp": "amber", "misp_attribute_id": UUID, "zone": ["global"]}
    for merge in MERGES:
        getattr(sync.neo4j, merge).configure_mock(
            **({"side_effect": answer} if isinstance(answer, Exception) else {"return_value": answer})
        )
    sync.neo4j.merge_cves_batch.side_effect = lambda records, **_kw: [answer for _ in records]
    with caplog.at_level(logging.INFO, logger="run_misp_to_neo4j"):
        done, errors = sync._sync_to_neo4j_chunk([item])
    assert (done, errors) == (0, 1)
    assert UUID in caplog.text
    _assert_not_named(caplog.text)


def test_a_batch_writer_that_raises_is_logged_by_its_class(sync, caplog):
    sync.neo4j.merge_cves_batch.side_effect = RuntimeError(f"the server quotes {CVE}")
    sync.neo4j.merge_cve.return_value = True
    with caplog.at_level(logging.INFO, logger="run_misp_to_neo4j"):
        assert sync._merge_cves([{"cve_id": CVE, "tag": "nvd"}]) == [True]
    assert "merge_cves_batch raised RuntimeError" in caplog.text
    _assert_not_named(caplog.text)


# --------------------------------------------------------------------------- reading MISP
def test_pymisp_errors_are_logged_by_their_class(sync, caplog, monkeypatch):
    """PyMISP's exceptions quote MISP's whole answer: every attribute, comment and report text of the event."""

    def refuse(*_args, **_kwargs):
        raise RuntimeError(f"Unexpected response from server: {MARK} {CVE}")

    monkeypatch.setitem(sys.modules, "pymisp", MagicMock(PyMISP=refuse))
    monkeypatch.setattr(sync, "_fetch_event_view_without_galaxies", lambda _event_id: None)
    sync.session = MagicMock()
    sync.session.get.return_value = MagicMock(status_code=404, text="")
    with caplog.at_level(logging.INFO, logger="run_misp_to_neo4j"):
        assert sync.fetch_event_details("77") is None
    assert "PyMISP error for event 77: RuntimeError" in caplog.text
    _assert_not_named(caplog.text)


def test_an_event_is_named_by_its_id_not_its_title(sync, caplog, monkeypatch):
    monkeypatch.setattr(sync, "fetch_event_details", lambda _event_id: None)
    with caplog.at_level(logging.INFO, logger="run_misp_to_neo4j"):
        sync._process_single_event("77", f"EdgeGuard {MARK}")
    assert "Processing event 77" in caplog.text
    _assert_not_named(caplog.text)


# --------------------------------------------------------------------------- the Neo4j client
TYPE_ERROR = "Neo.ClientError.Statement.TypeError"


def _server_error(code: str = TYPE_ERROR, message: str = f"Cannot convert '{MARK}' of {CVE}"):
    """The error the driver raises for a server's answer with *code* and *message*."""
    return nc.neo4j_exceptions.Neo4jError._hydrate_neo4j(code=code, message=message)


def _client_that_fails() -> nc.Neo4jClient:
    client = nc.Neo4jClient.__new__(nc.Neo4jClient)
    session = MagicMock()
    session.__enter__.return_value.run.side_effect = _server_error()
    client.driver = MagicMock()
    client.driver.session.return_value = session
    return client


BATCH = {"label": "CVE", "source_id": "nvd", "batch_len": 1, "query_kwargs": {}}
CLIENT_CALLS = {
    "constraints": lambda c: c.create_constraints.__wrapped__(c),
    "CVE score": lambda c: c._set_cve_score_from_cvss(CVE),
    "NVD data": lambda c: c._replace_nvd_owned_cve_data(CVE, {"cwe": ["CWE-79"]}),
    "node": lambda c: c.merge_node_with_source("CVE", {"cve_id": CVE}, {"tlp": "amber"}, "alienvault_otx"),
    "technique": lambda c: c.merge_node_with_source("Malware", {"name": MARK}, {"tlp": "amber"}, "alienvault_otx"),
    "read": lambda c: c.run("RETURN 1"),
    "source link": lambda c: c._upsert_sourced_relationship("CVE", {"cve_id": CVE}, "alienvault_otx", None, 0.5),
    "batch": lambda c: nc._execute_batch_with_retry(c.driver, "RETURN 1", **BATCH),
    "batch with an answer": lambda c: nc._execute_batch_with_retry_rows(c.driver, "RETURN 1", **BATCH),
}


@pytest.mark.parametrize("call", CLIENT_CALLS.values(), ids=CLIENT_CALLS.keys())
def test_a_refused_write_gives_the_error_class_and_code(caplog, call):
    with caplog.at_level(logging.INFO, logger="neo4j_client"), contextlib.suppress(nc.neo4j_exceptions.Neo4jError):
        call(_client_that_fails())
    assert "CypherTypeError" in caplog.text or TYPE_ERROR in caplog.text, "the failure is logged"
    _assert_not_named(caplog.text)


def _chained(error: BaseException) -> str:
    """*error* as a traceback prints it, the exceptions it came from included: what Airflow logs for a failed task."""
    return "".join(traceback.format_exception(error))


def test_a_traceback_does_not_hold_the_servers_text():
    """The enrichment jobs, the relationship build and Airflow log the traceback of an error that ends a task."""
    try:
        try:
            raise _server_error()
        except nc.neo4j_exceptions.Neo4jError as exc:
            raise RuntimeError(f"Enrichment failed: {exc}") from exc
    except RuntimeError as exc:
        text = _chained(exc)
    assert text.count(TYPE_ERROR) == 2 and "not shown" in text
    _assert_not_named(text)


def test_the_servers_own_causes_are_named_by_their_status():
    """Neo4j 5.26 and later give the causes of an error (GQLSTATUS), which a traceback prints one by one."""
    cause = {"gql_status": "22N01", "description": f"error: expected '{MARK}'", "message": f"22N01: {MARK}"}
    error = nc.neo4j_exceptions.Neo4jError._hydrate_gql(
        gql_status="22NB1", description=f"error: '{MARK}'", message=f"'{MARK}'", neo4j_code=TYPE_ERROR, cause=cause
    )
    text = _chained(error)
    assert TYPE_ERROR in text and "{gql_status: 22N01}" in text
    _assert_not_named(text)


@pytest.mark.parametrize(
    "code, message, shown",
    [
        ("Neo.ClientError.Statement.SyntaxError", "Invalid input 'RETRUN'", True),
        ("Neo.ClientError.Procedure.ProcedureNotFound", "There is no procedure with the name `apoc.x`", True),
        ("Neo.TransientError.Transaction.DeadlockDetected", "ForsetiClient[3] can't acquire ExclusiveLock", True),
        ("Neo.ClientError.Schema.ConstraintValidationFailed", f"Node(7) already exists with `name` = '{MARK}'", False),
        ("Neo.ClientError.Schema.ConstraintCreationFailed", f"Both Node(1) and Node(2) have `name` = '{MARK}'", False),
        ("Neo.ClientError.Statement.ArgumentError", f"{MARK}", False),
        ("Neo.ClientError.Procedure.ProcedureCallFailed", f"Failed to invoke: {MARK}", False),
        ("Neo.DatabaseError.Statement.ExecutionFailed", f"{MARK}", False),
        ("Neo.ClientError.Statement.ACodeOfALaterRelease", f"{MARK}", False),
    ],
)
def test_the_message_is_shown_for_the_codes_that_hold_no_value(code, message, shown):
    text = str(_server_error(code, message))
    assert f"{{code: {code}}}" in text
    assert (message in text) is shown and ("not shown" in text) is not shown


def test_at_debug_the_servers_text_is_complete(caplog):
    with caplog.at_level(logging.DEBUG):
        assert MARK in str(_server_error())
        CLIENT_CALLS["CVE score"](_client_that_fails())
    assert MARK in caplog.text


@pytest.mark.parametrize("call", CLIENT_CALLS.values(), ids=CLIENT_CALLS.keys())
def test_the_switch_reaches_every_failure_line_of_the_client(caplog, monkeypatch, call):
    monkeypatch.setenv("EDGEGUARD_LOG_FULL_ERRORS", "true")
    with caplog.at_level(logging.INFO, logger="neo4j_client"), contextlib.suppress(nc.neo4j_exceptions.Neo4jError):
        call(_client_that_fails())
    assert MARK in caplog.text


@pytest.mark.parametrize("value, shown", [("true", True), ("1", True), ("false", False), ("", False)])
def test_the_operator_can_ask_for_the_texts(monkeypatch, value, shown):
    """``EDGEGUARD_LOG_FULL_ERRORS``: read when a line is written, and by a child process too (the environment)."""
    monkeypatch.setenv("EDGEGUARD_LOG_FULL_ERRORS", value)
    fault = ValueError(MARK)
    answer = mw._loggable_answer(_pushed("amber"), MARK, 100)
    for text in (str(_server_error()), nc.error_for_log(_server_error()), nc.error_for_log(fault), answer):
        assert (MARK in text) is shown, text


def test_a_fault_of_our_code_is_named_by_its_place():
    """Without its text, the class alone would leave an operator without a trace of where a ``TypeError`` came from."""
    with pytest.raises(Exception) as raised:
        nc.canonicalize_merge_key("Indicator", None)  # type: ignore[arg-type]
    text = nc.error_for_log(raised.value)
    assert text.startswith(f"{type(raised.value).__name__} at ") and ".py:" in text
    assert nc.error_for_log(ValueError(MARK)) == "ValueError", "raised outside src: the class"
    assert nc.error_for_log(None) == "UNKNOWN"
    transient = nc.neo4j_exceptions.Neo4jError._hydrate_neo4j(
        code="Neo.TransientError.Transaction.DeadlockDetected", message="ForsetiClient[3] can't acquire a lock"
    )
    assert nc.error_for_log(transient).endswith(
        "[Neo.TransientError.Transaction.DeadlockDetected]: " + transient.message
    )


def test_an_error_of_the_driver_is_named_by_the_statement_that_met_it():
    """The driver raises inside the function every statement goes through, whose line says nothing."""
    client = _client_that_fails()

    def refuse(*_args, **_kwargs):
        raise nc.neo4j_exceptions.ResultError(None, "x")

    client.driver.session.return_value.__enter__.return_value.run.side_effect = refuse
    client.driver = nc._TimeoutDriver(client.driver)
    places = []
    for statement in (client.read_link_tlp_changed, lambda: client.stamp_link_tlp_settled(["r"])):
        with pytest.raises(nc.neo4j_exceptions.ResultError) as raised:
            statement()
        places.append(nc.error_for_log(raised.value).split(" at ")[1])
    lines = (_SRC / "neo4j_client.py").read_text(encoding="utf-8").splitlines()
    assert "CHANGED_QUERY" in lines[int(places[0].split(":")[1]) - 1], places
    assert places[0] != places[1]


def _logged_type_names(path: Path) -> list:
    """The lines of *path* where a logging call at INFO or above is given ``type(x).__name__`` without the text of x."""
    found = []
    for call in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)):
            continue
        if call.func.attr not in ("info", "warning", "error", "critical") or ast.unparse(call.func.value) != "logger":
            continue
        given = [ast.unparse(a) for a in call.args]
        for argument in given:
            named = re.fullmatch(r"type\((e|exc|err|error|last|last_exc)\)\.__name__", argument)
            if named and named.group(1) not in given:
                found.append(call.lineno)
    return found


@pytest.mark.parametrize("module", ["neo4j_client", "run_misp_to_neo4j", "link_compiler", "node_view", "graphql_api"])
def test_a_failure_line_gives_more_than_the_class(module):
    """``error_for_log`` adds the server's code or the place, and the text when the operator asks for it; a class
    written by hand leaves all three out."""
    assert _logged_type_names(_SRC / f"{module}.py") == []


def test_the_raw_query_endpoint_logs_its_error_by_the_same_rule(caplog, monkeypatch):
    query_api = pytest.importorskip("query_api")
    for asked, shown in (("", False), ("true", True)):
        monkeypatch.setenv("EDGEGUARD_LOG_FULL_ERRORS", asked)
        caplog.clear()
        with pytest.raises(Exception) as raised:
            query_api._raise_api_error(_server_error(), "Admin query failed", log_text=False)
        assert raised.value.status_code == 500 and TYPE_ERROR in caplog.text
        assert (MARK in caplog.text) is shown


def test_a_missing_apoc_function_is_recognised_behind_the_shortened_text():
    import enrichment_jobs

    wrapped = nc.neo4j_exceptions.Neo4jError._hydrate_neo4j(
        code="Neo.ClientError.Procedure.ProcedureCallFailed", message="Unknown function 'apoc.coll.sort'"
    )
    assert "apoc.coll" not in str(wrapped)
    assert enrichment_jobs._is_apoc_missing_error(wrapped) is True


def test_an_error_no_server_sent_keeps_its_text():
    assert str(nc.neo4j_exceptions.ClientError("made here")) == "made here"
    assert str(nc.neo4j_exceptions.ServiceUnavailable("no route")) == "no route"


@pytest.mark.parametrize(
    "message, text",
    [
        ("/ by zero", "/ by zero"),
        ("java.lang.OutOfMemoryError: Java heap space", "java.lang.OutOfMemoryError: Java heap space"),
        (
            "org.neo4j.memory.MemoryLimitExceededException: The allocation of an extra 2.0 MiB would use more than the "
            "limit 8.0 GiB. dbms.memory.transaction.total.max threshold reached",
            "dbms.memory.transaction.total.max threshold reached",
        ),
        (
            "org.neo4j.graphdb.TransactionFailureException: ForsetiClient[transactionId=6, clientId=1] can't acquire "
            "ExclusiveLock{owner=ForsetiClient[transactionId=6]} on NODE(9)",
            "can't acquire ExclusiveLock",
        ),
        (f"org.neo4j.graphdb.ConstraintViolationException: `name` = '{MARK}'", "org.neo4j.graphdb.Constraint"),
        (f'Can\'t coerce `String("{MARK}")` to Float', "text not shown"),
        (f"The allocation of an extra 2 MiB for '{MARK}'", "text not shown"),
    ],
)
def test_the_error_of_a_failed_batch_does_not_quote_a_value(message, text):
    """``apoc.periodic.iterate`` returns the texts of its failed batches; the jobs raise and log them."""
    row = {"errorMessages": {message: 2}, "failedBatches": 1, "batch": {"errors": {message: 1}}}
    failures = " ".join(nc.apoc_iterate_failures(row))
    assert failures.count(text) == 2 and "failedBatches=1" in failures
    _assert_not_named(failures)


@pytest.mark.parametrize("key", [{"cve_id": CVE}, {"mitre_id": "T1059"}, {"name": MARK}], ids=["CVE", "ATT&CK", "name"])
def test_a_node_is_named_by_its_uuid(key):
    label = {"cve_id": "CVE", "mitre_id": "Technique", "name": "Malware"}[next(iter(key))]
    assert nc._log_node_key(label, key) == nc.compute_node_uuid(label, key)


# --------------------------------------------------------------------------- the writer of the collectors
def _pushed(tlp: str) -> list:
    return [_attribute("domain", f"{MARK}.example", "", "source:AlienVault-OTX", tlp=tlp)]


def _push(monkeypatch, tlp: str, status: int, body: dict) -> None:
    from test_sync_loss_accounting import _FakeResponse, _writer

    writer, _posted = _writer(monkeypatch, body)
    response = _FakeResponse(body, status)
    response.text = json.dumps(body)
    writer.session.post = lambda *_a, **_k: response
    writer._push_batch("5", _pushed(tlp))


@pytest.mark.parametrize("tlp, named", [("white", True), ("green", True), ("amber", False), ("red", False)])
@pytest.mark.parametrize("status, line", [(200, "[UNCONFIRMED]"), (400, "Failed to add attributes")])
def test_misps_answer_and_a_sample_are_logged_for_an_open_batch_only(monkeypatch, caplog, tlp, named, status, line):
    body = {
        "Event": {"Attribute": [{"type": "domain", "value": "other.example"}]},
        "errors": {"Attribute": [{"value": [f"{MARK}.example is no domain"]}]},
    }
    with caplog.at_level(logging.INFO, logger="collectors.misp_writer"):
        _push(monkeypatch, tlp, status, body)
    assert line in caplog.text
    assert (MARK in caplog.text) is named


@pytest.mark.parametrize("tlp, named", [("white", True), ("amber", False)])
def test_a_value_misp_cannot_hold_is_named_for_an_open_item_only(caplog, tlp, named):
    writer = mw.MISPWriter.__new__(mw.MISPWriter)
    too_long = {
        "indicator_type": "url",
        "value": f"http://{MARK}.example/" + "a" * mw.MAX_ATTR_VALUE_BYTES,
        "pulse_tlp": tlp,
    }
    with caplog.at_level(logging.WARNING, logger="collectors.misp_writer"):
        assert writer.create_attribute(too_long) is None
        assert mw._make_attributes_storable([_attribute("filename", f"{MARK} \U0001f600", tlp=tlp)]) == []
    lines = [r.getMessage() for r in caplog.records]
    assert len(lines) == 2 and "not sent to MISP" in lines[0] and "[SKIP]" in lines[1]
    assert [MARK in m for m in lines] == [named, named]


@pytest.mark.parametrize("tlp, named", [("clear", True), ("amber", False)])
def test_a_shrunk_nvd_comment_names_the_cve_of_an_open_item_only(caplog, monkeypatch, tlp, named):
    monkeypatch.setattr(mw._fit_nvd_meta, "__defaults__", (400, ""))
    writer = mw.MISPWriter.__new__(mw.MISPWriter)
    item = {"cve_id": CVE, "tag": "cisa_ics", "tlp": tlp, "description": "text " * 200, "cwe": ["CWE-79"]}
    with caplog.at_level(logging.WARNING, logger="collectors.misp_writer"):
        assert writer.create_vulnerability_attribute(item)["value"] == CVE
    lines = [m for r in caplog.records if "[NVD_META]" in (m := r.getMessage())]
    assert lines and all((CVE in m) is named for m in lines)


@pytest.mark.parametrize("tlp, named", [("white", True), ("amber", False)])
def test_two_spellings_of_one_value_are_named_for_open_items_only(monkeypatch, caplog, tlp, named):
    from test_sync_loss_accounting import _writer

    writer, _posted = _writer(monkeypatch, {})
    spellings = [f"{MARK.upper()}.example", f"{MARK}.example"]
    items = [
        {"indicator_type": "domain", "value": value, "pulse_tlp": tlp, "tag": "alienvault_otx", "source": ["otx"]}
        for value in spellings
    ]
    with caplog.at_level(logging.WARNING, logger="collectors.misp_writer"), contextlib.suppress(Exception):
        writer.push_items(items)
    (line,) = [m for r in caplog.records if "[CASE-VARIANT]" in (m := r.getMessage())]
    assert (MARK in line) is named and ("domain <restricted>" in line) is not named


@pytest.mark.parametrize(
    "answer, says",
    [
        ({"errors": {"value": [f"{MARK} is no domain"], "comment": [MARK]}}, "refused fields: comment, value"),
        ({"errors": MARK, "message": MARK}, "refused fields: none named"),
        (f"<html>{MARK}</html>", "refused fields: none named"),
        ("[" * 200_000 + MARK, "refused fields: none named"),  # Python's JSON reader gives up on the depth
    ],
)
def test_a_refused_edit_names_the_fields_not_misps_text(monkeypatch, caplog, answer, says):
    from test_sync_loss_accounting import _FakeResponse, _writer

    writer, _posted = _writer(monkeypatch, {})
    response = _FakeResponse({}, 403)
    response.text = answer if isinstance(answer, str) else json.dumps(answer)
    monkeypatch.setattr(writer, "_post_with_retries", lambda *_a, **_k: response)
    with caplog.at_level(logging.INFO, logger="collectors.misp_writer"):
        assert writer.update_attribute(UUID, {"comment": MARK}) is False
    assert f"[UPDATE-FAILED] attribute {UUID}: HTTP 403" in caplog.text and says in caplog.text
    _assert_not_named(caplog.text)


def test_a_suspicious_date_does_not_name_the_item(caplog):
    from datetime import datetime, timezone

    now = datetime.now(timezone.utc).isoformat()
    with caplog.at_level(logging.WARNING, logger="collectors.misp_writer"):
        mw._validate_honest_null({"type": "malware", "name": MARK, "first_seen": now, "tag": "alienvault_otx"})
    assert "[honest-NULL]" in caplog.text and "source=alienvault_otx" in caplog.text
    _assert_not_named(caplog.text)


# --------------------------------------------------------------------------- the OTX collector
def test_what_only_a_restricted_pulse_names_as_adversary_is_not_logged(caplog):
    from test_otx_adversary_names import _HARNESS, _pulse

    from collectors import otx_collector as oc

    def pulse(pid: str, tlp: str, families, adversary: str, ip: str) -> dict:
        return {**_pulse(pid, families, adversary, [ip]), "tlp": tlp}

    with caplog.at_level(logging.INFO, logger=oc.logger.name):
        _HARNESS._collect(
            [
                pulse("p-1", "white", ["Lumma Stealer"], "ClickFix, Russia", "203.0.113.1"),
                pulse("p-2", "amber", ["Zzmarkzz Stealer"], "Zzmarkzz Stealer", "203.0.113.2"),
                pulse("p-3", "amber", ["ROKRAT"], "ClickFix, Proton66", "203.0.113.3"),
                pulse("p-4", "red", ["ROKRAT"], "Russia; North Korea", "203.0.113.4"),
            ]
        )
    texts = [r.getMessage() for r in caplog.records if "[ACTOR-NAMES]" in r.getMessage()]
    (family,) = [m for m in texts if "as a malware family" in m]
    (country,) = [m for m in texts if "country, state, nationality" in m]
    (listed,) = [m for m in texts if "lists as no actors" in m]
    assert family.endswith(": 1 not named, of restricted pulses only: p-2")
    assert country.endswith(": russia (1 pulse: p-1); 1 not named, of restricted pulses only: p-4")
    assert listed.endswith(": clickfix (1 pulse: p-1); 1 not named, of restricted pulses only: p-3")
    assert "north korea" not in caplog.text.lower() and "proton66" not in caplog.text.lower()
    _assert_not_named(caplog.text)


# --------------------------------------------------------------------------- the CISA ICS collector
@pytest.mark.parametrize("tlp, named", [("WHITE", True), ("AMBER", False)])
def test_a_cut_list_names_the_cve_of_an_open_advisory_only(monkeypatch, caplog, tlp, named):
    from test_cisa_ics_report_records import DICOM, _record

    import report_records as rr
    from collectors import cisa_ics_collector as ics

    monkeypatch.setattr(rr, "_MAX_REMEDIATIONS", 3)
    monkeypatch.setattr(ics, "advisory_tlp_label", lambda _document: tlp)
    with caplog.at_level(logging.WARNING):
        record = _record(DICOM)
    (line,) = [m for r in caplog.records if "[REPORTS]" in (m := r.getMessage())]
    cve = record["vulnerabilities"][0]["cve_id"]
    assert ".remediations (its cap)" in line
    assert (cve in line) is named and ("vulnerabilities[]" in line) is not named


# --------------------------------------------------------------------------- the REST API's raw query
def test_a_failed_admin_query_is_logged_by_its_class_and_code(caplog, monkeypatch):
    """Through the route itself. The error is not the driver's, so that only the route can keep its text out."""
    from fastapi.testclient import TestClient

    import query_api

    def session(**_options):
        raise ValueError(MARK)

    driver = type("Driver", (), {"session": staticmethod(session)})()
    monkeypatch.setattr(query_api, "neo4j_client", type("Client", (), {"driver": driver})())
    monkeypatch.setattr(query_api, "_require_neo4j", lambda: None)
    monkeypatch.setattr(query_api, "_API_KEY", None)
    monkeypatch.setattr(query_api, "ADMIN_QUERY_ENABLED", True)
    monkeypatch.setattr(query_api, "ADMIN_QUERY_TOKEN", "admin-token")
    monkeypatch.setattr(query_api.limiter, "enabled", False)
    client = TestClient(query_api.app, raise_server_exceptions=False)
    with caplog.at_level(logging.INFO, logger=query_api.logger.name):
        answer = client.post("/admin/query", json={"cypher": "RETURN 1"}, headers={"X-Admin-Token": "admin-token"})
    assert answer.status_code == 500 and MARK not in answer.text
    assert "Admin query failed: ValueError" in caplog.text
    _assert_not_named(caplog.text)
