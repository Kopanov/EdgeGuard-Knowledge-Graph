"""A sync whose Neo4j goes away stops, and an event it could not write is written again (2026-12-25).

The writes catch their errors and return a count. An event that met a database that was gone went on through all its
items, each with its retries, and counted as processed: the run never reached the stop after three lost connections in a
row, and an event caught by a short outage was not tried again in the run.
"""

from __future__ import annotations

import socket
import sys
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from neo4j.exceptions import ClientError, ServiceUnavailable, SessionExpired, TransientError

_SRC = Path(__file__).resolve().parent.parent / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

import neo4j_client  # noqa: E402
import run_misp_to_neo4j as rm  # noqa: E402
from neo4j_client import Neo4jClient  # noqa: E402


def _client(run_error) -> Neo4jClient:
    """A client whose driver raises *run_error* for every statement (None: answers)."""
    session = MagicMock()
    session.__enter__.return_value = session
    session.run.side_effect = session.begin_transaction.side_effect = run_error
    client = Neo4jClient.__new__(Neo4jClient)
    client.driver = neo4j_client._TimeoutDriver(MagicMock(session=lambda **_kwargs: session))
    return client


def _database_unavailable() -> TransientError:
    """A server that answers that its database is not available."""
    error = TransientError("Database 'neo4j' is unavailable")
    error._neo4j_code = "Neo.TransientError.General.DatabaseUnavailable"
    return error


def _no_address() -> ValueError:
    """What the driver raises for a host name without an address."""
    error = ValueError("Cannot resolve address neo4j:7687")
    error.__cause__ = socket.gaierror(-2, "Name or service not known")
    return error


@pytest.mark.parametrize(
    "error, reachable",
    [
        (None, True),
        (ClientError("There is no procedure with the name `apoc.x`"), True),
        (TransientError("deadlock"), True),
        (ServiceUnavailable("Couldn't connect to localhost:7687 (resolved to ('127.0.0.1:7687',))"), False),
        (SessionExpired("Failed to read from defunct connection"), False),
        (_database_unavailable(), False),
        (ConnectionRefusedError("refused"), False),
        (_no_address(), False),
    ],
    ids=[
        "answers",
        "refused statement",
        "deadlock",
        "no server",
        "lost connection",
        "no database",
        "refused",
        "no address",
    ],
)
def test_reachable_means_that_the_database_answers(error, reachable):
    assert _client(error).is_reachable() is reachable


def test_a_client_without_a_connection_is_not_reachable():
    client = Neo4jClient.__new__(Neo4jClient)
    client.driver = None
    assert client.is_reachable() is False


class TestAServerNameWithoutAnAddress:
    """The name of a stopped container has no address; the driver answers a plain ``ValueError``, which no retry and no
    outage answer of the APIs knows."""

    def test_it_is_an_outage_for_every_statement(self):
        session = _client(_no_address()).driver.session()
        for ask in (
            lambda: session.run("RETURN 1"),
            lambda: session.run("RETURN 1", timeout=5),
            lambda: session.begin_transaction(timeout=5),
        ):
            with pytest.raises(ServiceUnavailable, match="Cannot resolve address"):
                ask()

    def test_the_driver_s_error_has_the_form_that_is_looked_for(self, monkeypatch):
        def no_address(*_args, **_kwargs):
            raise socket.gaierror(-2, "Name or service not known")

        monkeypatch.setattr(socket, "getaddrinfo", no_address)
        driver = neo4j_client._TimeoutDriver(
            neo4j_client.GraphDatabase.driver("bolt://neo4j.example:7687", auth=("neo4j", "test"))
        )
        with pytest.raises(ServiceUnavailable, match="Cannot resolve address"), driver.session() as session:
            session.run("RETURN 1", timeout=5)
        driver.close()

    def test_a_connection_attempt_that_meets_it_is_an_outage(self, monkeypatch):
        """It is tried again, as with a server that refuses; it was answered at once with "not connected"."""
        attempts = []

        def no_address(*_args, **_kwargs):
            attempts.append(1)
            raise socket.gaierror(-2, "Name or service not known")

        monkeypatch.setattr(socket, "getaddrinfo", no_address)
        monkeypatch.setattr(neo4j_client.time, "sleep", lambda _s: None)
        client = Neo4jClient(uri="bolt://neo4j.example:7687", user="neo4j", password="test")
        with pytest.raises(ServiceUnavailable, match="Cannot resolve address"):
            client.connect()
        assert client.driver is None and len(attempts) > 1

    def test_a_parameter_may_have_any_name(self):
        """The CVSS values are sent as keywords under their own names."""
        session = _client(None).driver.session()
        for name in ("call", "args", "kwargs"):
            session.run("RETURN 1", timeout=5, **{name: 1})
            assert session._inner.run.call_args.kwargs == {name: 1}

    def test_another_value_error_stays_what_it_is(self):
        with pytest.raises(ValueError, match="a wrong parameter"):
            _client(ValueError("a wrong parameter")).driver.session().run("RETURN 1", timeout=5)


KINDS = {
    "indicator": ("merge_indicators_batch", {"indicator_type": "ipv4", "value": "203.0.113.%d"}),
    "rich CVE": ("merge_cves_batch", {"type": "vulnerability", "cve_id": "CVE-2026-100%d", "cvss_v31_data": {"a": 1}}),
    "plain CVE": ("merge_cves_batch", {"type": "vulnerability", "cve_id": "CVE-2026-100%d"}),
    "tactic": ("merge_tactic", {"type": "tactic", "mitre_id": "TA000%d"}),
    "technique": ("merge_technique", {"type": "technique", "mitre_id": "T100%d"}),
    "malware": ("merge_malware", {"type": "malware", "name": "Family %d"}),
    "actor": ("merge_actor", {"type": "actor", "name": "Group %d"}),
    "tool": ("merge_tool", {"type": "tool", "mitre_id": "S000%d", "name": "Tool %d"}),
}


@pytest.mark.parametrize(
    "state, how, lost",
    [
        ("gone", "counts its error", True),
        ("gone", "raises", True),
        ("back", "raises", True),  # Neo4j answers again when it is asked: the write was lost all the same
        ("refused", "counts its error", False),
        ("refused", "raises", False),
    ],
)
@pytest.mark.parametrize("kind", KINDS)
def test_the_items_after_a_write_that_met_no_database_are_not_tried(kind, state, how, lost):
    """Each would use up its retries first: an event of a thousand techniques took hours to fail. A write that Neo4j
    refused is the item's own error."""
    method, item = KINDS[kind]
    neo4j = MagicMock(is_reachable=lambda: state != "gone")
    write = getattr(neo4j, method)
    error = ClientError("refused") if state == "refused" else ServiceUnavailable("gone")
    if how == "raises":
        write.side_effect = error
    elif kind == "indicator":
        write.side_effect = lambda rows, **_kwargs: (0, len(rows))
    elif method == "merge_cves_batch":
        write.side_effect = lambda records, **_kwargs: [False] * len(records)
    else:
        write.return_value = False
    neo4j.merge_cve.side_effect = error
    items = [
        # one feed per item: the indicators of a feed are one batch
        {k: v.replace("%d", str(n)) if isinstance(v, str) else v for k, v in item.items()} | {"tag": f"feed-{n}"}
        for n in (1, 2, 3)
    ]
    sync = rm.MISPToNeo4jSync(neo4j_client=neo4j)
    if lost:
        with pytest.raises(ConnectionError, match="Neo4j connection lost"):
            sync.sync_to_neo4j(items)
        assert write.call_count == 1
    else:
        assert sync.sync_to_neo4j(items) == (0, 3)
        assert write.call_count == (1 if method == "merge_cves_batch" else 3)


class TestTheCveWriter:
    """It writes a batch that failed one CVE at a time, each with its retries: hours for 500 of them without Neo4j."""

    RECORDS = [({"type": "vulnerability", "cve_id": f"CVE-2026-100{n}"}, "nvd") for n in range(1, 6)]

    @pytest.fixture
    def client(self, monkeypatch):
        client = _client(None)
        client.up = True
        monkeypatch.setattr(client, "is_reachable", lambda: client.up)
        monkeypatch.setattr(neo4j_client, "CVE_BATCH_SIZE", 2)
        monkeypatch.setattr(client, "_write_cve_batch", MagicMock(side_effect=ClientError("refused")))
        monkeypatch.setattr(client, "merge_cve", MagicMock(return_value=True))
        return client

    @pytest.mark.parametrize("error", [ServiceUnavailable("gone"), SessionExpired("lost")], ids=lambda e: str(e))
    def test_a_batch_that_met_no_database_ends_the_list(self, client, error):
        client.up = False
        client._write_cve_batch.side_effect = error
        fallbacks: list = []
        results = client.merge_cves_batch(self.RECORDS, on_fallback=fallbacks.append)
        assert len(results) == 5 and all(isinstance(result, ServiceUnavailable) for result in results)
        assert (client._write_cve_batch.call_count, client.merge_cve.call_count, fallbacks) == (1, 0, [])

    @pytest.mark.parametrize("answer", [ServiceUnavailable("gone"), False], ids=["raises", "returns False"])
    def test_a_single_write_that_met_no_database_ends_the_list(self, client, answer):
        """The batch was refused by a database that answers, which then goes away."""

        def merge_cve(data, **_kwargs):
            if data["cve_id"] != "CVE-2026-1002":
                return True
            client.up = False
            if answer is False:
                return False
            raise answer

        client.merge_cve.side_effect = merge_cve
        results = client.merge_cves_batch(self.RECORDS)
        assert results[:2] == [True, answer]
        assert all(isinstance(result, ServiceUnavailable) for result in results[2:]), "not tried: lost, not refused"
        assert (client._write_cve_batch.call_count, client.merge_cve.call_count) == (1, 2)

    @pytest.mark.parametrize("where", ["batch", "single write"])
    def test_cves_that_were_not_tried_are_lost_also_when_neo4j_answers_again(self, client, monkeypatch, where):
        """Neo4j misses one question after a refused write and answers the next: the event has to be written again."""
        answers = iter([False] if where == "batch" else [True, False])
        monkeypatch.setattr(client, "is_reachable", lambda: next(answers, True))
        client.merge_cve.return_value = False
        sync = rm.MISPToNeo4jSync(neo4j_client=client)
        with pytest.raises(ConnectionError, match="Neo4j connection lost"):
            sync.sync_to_neo4j([{**data, "tag": source} for data, source in self.RECORDS])
        assert client.merge_cve.call_count == (0 if where == "batch" else 1)

    def test_a_refused_write_is_the_cve_s_own(self, client):
        """The control: Neo4j answers, so every batch and every CVE is tried."""
        client.merge_cve.side_effect = [True, False, ClientError("refused"), True, True]
        fallbacks: list = []
        results = client.merge_cves_batch(self.RECORDS, on_fallback=fallbacks.append)
        assert results[:2] == [True, False] and isinstance(results[2], ClientError) and results[3:] == [True, True]
        assert (client._write_cve_batch.call_count, client.merge_cve.call_count, fallbacks) == (3, 5, [2, 2, 1])


ATTRIBUTE = "11111111-1111-4111-8111-111111111111"


@pytest.mark.parametrize("error", [ServiceUnavailable("gone"), ConnectionRefusedError("refused")], ids=lambda e: str(e))
@pytest.mark.parametrize("kind", ["indicators", "claims", "claims, subjects read"])
def test_a_batch_that_met_no_database_is_lost_also_when_neo4j_answers_again(monkeypatch, kind, error):
    """The real writers of a batch: they counted the lost rows as errors, which a refused batch does too, and the
    question after it was answered."""
    client = _client(error)
    monkeypatch.setattr(neo4j_client.time, "sleep", lambda _s: None)
    monkeypatch.setattr(client, "is_reachable", lambda: True)
    if kind == "claims":
        monkeypatch.setattr(client, "_curated_subjects", lambda *_args: {})
    item = {"indicator_type": "ipv4", "value": "203.0.113.1", "tag": "urlhaus"}
    if kind != "indicators":
        subject = {"subject": ["Malware", "name", "x"], "facts": []}
        item = {"curated": True, "tag": "misp", "misp_attribute_id": ATTRIBUTE, "curated_facts": subject}
    with pytest.raises(ConnectionError, match="Neo4j connection lost"):
        rm.MISPToNeo4jSync(neo4j_client=client).sync_to_neo4j([item])


@pytest.mark.parametrize("kind", ["indicators", "claims"])
def test_a_batch_the_database_refused_is_counted(monkeypatch, kind):
    """The control: the rows are errors of the event, and nothing is raised."""
    client = _client(ClientError("refused"))
    monkeypatch.setattr(client, "_curated_subjects", lambda *_args: {})
    if kind == "indicators":
        item = {"indicator_type": "ipv4", "value": "203.0.113.1", "tag": "urlhaus"}
        assert client.merge_indicators_batch([item], source_id="urlhaus") == (0, 1)
    else:
        row = {"a": ATTRIBUTE, "subject": ["Malware", "name", "x"], "facts": []}
        assert client.merge_curated_claim_facts([row])["attributes_failed"] == 1


def test_a_large_event_ends_soon_when_the_database_is_gone(monkeypatch):
    """The real writers over a driver that reaches nothing: a few statements, not a few for each of 1,200 items."""
    client = _client(ServiceUnavailable("gone"))
    waited: list = []
    monkeypatch.setattr(neo4j_client.time, "sleep", waited.append)
    sync = rm.MISPToNeo4jSync(neo4j_client=client)
    for kind, (_method, item) in KINDS.items():
        items = [
            {k: v.replace("%d", str(n)) if isinstance(v, str) else v for k, v in item.items()} | {"tag": "nvd"}
            for n in range(1, 151)
        ]
        waited.clear()
        with pytest.raises(ConnectionError, match="Neo4j connection lost"):
            sync.sync_to_neo4j(items)
        assert sum(waited) < 60, f"{kind}: {sum(waited)} seconds of waiting"


class Neo4j(MagicMock):
    """A client that is down while ``down`` says so; a failed ``connect`` leaves no driver, as the real one does."""

    down = False

    def is_reachable(self):
        return self.driver is not None and not self.down

    def connect(self):
        self.driver = None if self.down else object()
        if self.down:
            raise ServiceUnavailable("gone")
        return True

    def merge_indicators_batch(self, rows, source_id=""):
        self.write(rows[0]["value"].rsplit(".", 1)[1])
        failed = not self.is_reachable() or self.now in self.refused
        return (0, len(rows)) if failed else (len(rows), 0)

    def merge_curated_claim_facts(self, rows):
        self.write("claims")
        return {"attributes_failed": 0 if self.is_reachable() else len(rows)}

    def write(self, name):
        self.now = name
        self.written.append(name)
        self.before(name)


@pytest.fixture
def sync(monkeypatch):
    """A sync of the events 1 to 6, each with one indicator; ``neo4j.before(<event>)`` runs before the event's write."""
    neo4j = Neo4j()
    neo4j.written, neo4j.refused, neo4j.before, neo4j.driver = [], set(), lambda _name: None, object()
    sync = rm.MISPToNeo4jSync(neo4j_client=neo4j)
    monkeypatch.setattr(sync, "check_services_available", lambda: (True, "ok"))
    monkeypatch.setattr(sync, "connect", lambda: True)
    monkeypatch.setattr(rm.time, "sleep", lambda *_a, **_k: None)
    events = [{"id": str(n), "info": "EdgeGuard-test"} for n in range(1, 7)]
    monkeypatch.setattr(sync, "fetch_edgeguard_events", lambda since=None, sector=None: events)

    def details(event_id):
        value = f"203.0.113.{event_id}"
        attribute = {"id": event_id, "type": "ip-dst", "value": value, "category": "Network activity", "to_ids": True}
        return {"id": event_id, "info": "EdgeGuard-test", "Attribute": [attribute]}

    monkeypatch.setattr(sync, "fetch_event_details", details)
    return sync


def _settled(sync) -> tuple:
    return sync.stats["events_processed"], sync.stats["events_failed"]


def test_a_run_whose_database_is_gone_stops_after_three_events(sync):
    sync.neo4j.before = lambda event: setattr(sync.neo4j, "down", event != "1")
    assert sync.run(incremental=False) is False
    assert sync.neo4j.written == ["1", "2", "3", "4"], "the events after the third lost connection are not tried"
    assert _settled(sync) == (1, 5), "every listed event is processed or failed"


@pytest.mark.parametrize("other", ["nothing to write", "not delivered by MISP"])
def test_events_that_write_nothing_do_not_keep_such_a_run_going(sync, monkeypatch, other):
    """They end without an error of Neo4j, which is away all the time."""
    fetch = sync.fetch_event_details

    def details(event_id):
        if int(event_id) % 2:
            return fetch(event_id)
        return {**fetch(event_id), "Attribute": []} if other == "nothing to write" else None

    monkeypatch.setattr(sync, "fetch_event_details", details)
    sync.neo4j.down = True
    assert sync.run(incremental=False) is False
    assert sync.neo4j.written == ["1", "3", "5"]
    assert _settled(sync) == ((2, 4) if other == "nothing to write" else (0, 6))


def test_outages_with_events_written_between_them_do_not_stop_the_run(sync):
    sync.neo4j.before = lambda event: setattr(
        sync.neo4j, "down", event in "135" and sync.neo4j.written.count(event) == 1
    )
    _back_at_connect(sync, 1)
    assert sync.run(incremental=False) is True
    assert sync.neo4j.written == ["1", "2", "3", "4", "5", "6", "1", "3", "5"]
    assert _settled(sync) == (6, 0)


def _back_at_connect(sync, nth):
    """Neo4j answers again from the *nth* attempt to connect on."""
    connect, attempts = sync.neo4j.connect, []

    def back():
        attempts.append(1)
        sync.neo4j.down = sync.neo4j.down and len(attempts) < nth
        return connect()

    sync.neo4j.connect = back


def _down_once(sync, event):
    """Neo4j is away for the first write of *event*."""

    def before(name):
        sync.neo4j.down = name == event and sync.neo4j.written.count(name) == 1

    sync.neo4j.before = before


def test_an_event_caught_by_a_short_outage_is_written_again(sync):
    _down_once(sync, "2")
    _back_at_connect(sync, 1)
    assert sync.run(incremental=False) is True
    assert sync.neo4j.written == ["1", "2", "3", "4", "5", "6", "2"]
    assert _settled(sync) == (6, 0)


def test_the_last_event_is_written_again_when_neo4j_comes_back_after_the_reconnect_failed(sync, monkeypatch):
    """The failed reconnect leaves no driver, and no later event of the first pass connects again."""
    _down_once(sync, "6")
    monkeypatch.setattr(rm.time, "sleep", lambda *_a, **_k: setattr(sync.neo4j, "down", False))
    assert sync.run(incremental=False) is True
    assert sync.neo4j.written == ["1", "2", "3", "4", "5", "6", "6"]
    assert _settled(sync) == (6, 0)


def test_a_deferred_large_event_is_written_when_neo4j_is_back(sync, monkeypatch):
    monkeypatch.setenv("EDGEGUARD_MAX_EVENT_ATTRIBUTES", "100")
    sync.fetch_edgeguard_events()[2]["attribute_count"] = "1000"
    _down_once(sync, "6")
    _back_at_connect(sync, 2)
    assert sync.run(incremental=False) is True
    assert sync.neo4j.written == ["1", "2", "4", "5", "6", "3", "6"], "event 3 is not tried without a connection"
    assert _settled(sync) == (6, 0)


def test_the_curated_packages_are_written_when_neo4j_is_back(sync, monkeypatch):
    """The last of the other events failed twice and left no connection."""
    monkeypatch.setattr(sync, "_is_curated_package_event", lambda event: event["id"] in ("5", "6"))
    sync.neo4j.before = lambda event: event == "4" and setattr(sync.neo4j, "down", True)
    _back_at_connect(sync, 3)
    assert sync.run(incremental=False) is False
    assert sync.neo4j.written == ["1", "2", "3", "4", "4", "5", "6"]
    assert _settled(sync) == (5, 1)


def test_the_pages_written_of_a_lost_large_event_count_once(sync, monkeypatch):
    fetch = sync.fetch_event_details

    def details(event_id):
        event = fetch(event_id)
        [first] = event["Attribute"]
        if str(event_id) == "6":
            event["Attribute"] += [{**first, "id": n, "value": f"203.0.113.{n}"} for n in ("60", "61")]
        return event

    monkeypatch.setattr(sync, "fetch_event_details", details)
    monkeypatch.setattr(sync, "_ATTR_PAGE_SIZE", 2)
    _down_once(sync, "61")
    _back_at_connect(sync, 1)
    assert sync.run(incremental=False) is True
    assert sync.neo4j.written == ["1", "2", "3", "4", "5", "6", "61", "6", "61"]
    assert sync.stats["indicators_synced"] == 8 and _settled(sync) == (6, 0)


def test_what_an_event_counted_before_it_was_tried_again_counts_once(sync, monkeypatch):
    _down_once(sync, "6")
    _back_at_connect(sync, 1)
    # an incremental run that reads every event in full, because its tags are not known
    monkeypatch.setattr(sync, "_attribute_filter_since", lambda: datetime(2026, 12, 1, tzinfo=timezone.utc))
    sync.known_event_tags = {}
    parse = sync.parse_attribute

    def counted(attribute, event):
        sync.stats["sector_tags_untracked"] += 1
        sync.stats["feed_facts_dropped"]["a feed"] = sync.stats["feed_facts_dropped"].get("a feed", 0) + 1
        return parse(attribute, event)

    monkeypatch.setattr(sync, "parse_attribute", counted)
    assert sync.run(incremental=False) is True
    assert sync.stats["sector_tags_untracked"] == 6 and sync.stats["feed_facts_dropped"] == {"a feed": 6}
    assert sync.stats["indicators_synced"] == sync.stats["events_reread_for_tags"] == 6


def test_the_claims_of_a_package_that_met_no_database_are_an_event_to_try_again(sync):
    """They are counted apart from the other errors, so the event counted as processed."""
    claims = {
        "curated": True,
        "misp_attribute_id": "a",
        "curated_facts": {"subject": ["Malware", "name", "x"], "facts": [1]},
    }
    sync.neo4j.down = True
    with pytest.raises(ConnectionError, match="Neo4j connection lost"):
        sync.sync_to_neo4j([claims])
    sync.neo4j.down = False
    assert sync.sync_to_neo4j([claims]) == (0, 0)


def test_the_claims_of_a_client_without_a_connection_are_not_written():
    client = Neo4jClient.__new__(Neo4jClient)
    client.driver = None
    assert client.merge_curated_claim_facts([{"a": "1"}, {"a": "2"}])["attributes_failed"] == 2


def test_a_write_the_database_refused_is_no_lost_connection(sync):
    """Neo4j answers: the errors are the events' own, the run goes on and fails at its end."""
    sync.neo4j.refused = {"1", "2", "3", "4"}
    assert sync.run(incremental=False) is False
    assert sync.neo4j.written == ["1", "2", "3", "4", "5", "6"]
    assert _settled(sync) == (6, 0)


def test_an_event_that_could_not_be_fetched_is_counted_once(sync, monkeypatch):
    """MISP and Neo4j are both away while event 2 is read: it is failed already, and not tried again."""
    fetch = sync.fetch_event_details

    def details(event_id):
        sync.neo4j.down = str(event_id) == "2"
        return None if sync.neo4j.down else fetch(event_id)

    monkeypatch.setattr(sync, "fetch_event_details", details)
    assert sync.run(incremental=False) is False
    assert sync.neo4j.written == ["1", "3", "4", "5", "6"]
    assert _settled(sync) == (5, 1)
