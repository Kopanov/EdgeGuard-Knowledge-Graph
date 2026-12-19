"""The wiring of the link compiler into the sync and the build (2026-12-19, build spec slice S2c: S2-6, S2-8, S2-9).

Static and with doubles (the Neo4j parts are in ``tests/test_link_compiler_wiring_neo4j.py``):

* S2-T15: no statement the wiring sends for the compiled kinds (the touched read, the visit statements, the kinds'
  lookups and per-run reads, the generators) reads a feed link: they read records, facts and report links only;
* S2-T13, the settle's failure semantics: a failed per-run value read is a plan failure of its kind (its visit set
  closes, the next kind still runs); a failed touched read is retried once, then fails the run and closes nothing; a
  failed kind fails the run and writes no stamp; the stamp follows every kind;
* S2-6: the sync's writer sends no row of a compiled kind and has no template for one.
"""

from __future__ import annotations

import dataclasses
import re
import sys
from pathlib import Path
from typing import Any, Dict, List

import pytest

ROOT = Path(__file__).resolve().parent.parent
for _p in (ROOT / "src", ROOT / "tests"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import link_compiler as lc  # noqa: E402
import link_kinds  # noqa: E402
import link_records  # noqa: E402
import link_tlp  # noqa: E402
import neo4j_client  # noqa: E402
from run_misp_to_neo4j import MISPToNeo4jSync  # noqa: E402

COMPILED = [lc.get_kind(k) for k in link_tlp.COMPILED_KINDS]
FEED_TYPES = sorted(set(link_tlp.FEED_LINK_TYPES + link_tlp.CAMPAIGN_LINK_TYPES))


def _link_types_read(statement: str) -> List[str]:
    """The feed link types a statement names as a relationship type (``[:T``, ``[r:T``, ``|T``)."""
    return sorted({t for t in FEED_TYPES if re.search(rf"\[[A-Za-z_0-9]*:{t}\b|\|{t}\b", statement)})


def _wiring_statements() -> Dict[str, str]:
    out: Dict[str, str] = {}
    labels, created = lc._declared(COMPILED)
    for name, statement in lc.touched_statements(labels, created).items():
        out[f"touched {name}"] = statement
    for spec in COMPILED:
        out[f"{spec.label} cited"] = lc.visit_cited_statement(spec)
        out[f"{spec.label} visit feed"] = lc.visit_feed_statement(spec)
        for g in spec.generators:
            out[f"{spec.label} {g.gid}"] = g.body
            for line in g.reads:
                if line.path:
                    out[f"{spec.label} {g.gid} visit {line.label}"] = lc._visit_path_statement(spec, line)
    for name in dir(link_kinds):
        value = getattr(link_kinds, name)
        if name.endswith("_QUERY") and isinstance(value, str):
            out[name] = value
    out[f"{lc.get_kind(link_kinds.K6).label} visit created"] = link_kinds.K6_CREATED_MALWARE_LINKS_VISIT
    out["run start"] = lc.RUN_START_QUERY
    return out


class TestS2T15NoStatementReadsAFeedLink:
    def test_the_statements_exist(self):
        statements = _wiring_statements()
        assert {"touched written", "touched refs", "touched reports", "touched ends"} <= set(statements)
        assert {"PAIR_TABLE_QUERY", "K6_CREATED_MALWARE_QUERY", "K5_ACTOR_PIDS_QUERY"} <= set(statements)
        assert any(k.endswith(" g9") for k in statements) and any(k.endswith(" g2d") for k in statements)

    def test_no_wiring_statement_reads_a_feed_link(self):
        """The compiled kinds read their inputs only: a feed link (theirs or another kind's) is never an input of a
        value, so a link written before the settle cannot carry a level into another (graft 12). The visit statements
        alone read the kind's own links, to find their start nodes (the own links that cite a touched report ref, the
        malware of an actor's own links): a start node, never a value."""
        read = {name: _link_types_read(s) for name, s in _wiring_statements().items()}
        own_link_visits = {
            name: types for name, types in read.items() if types and (" cited" in name or " visit " in name)
        }
        for name, types in own_link_visits.items():
            (spec,) = [s for s in COMPILED if name.startswith(s.label + " ")]
            assert types == [spec.rel_type], name
        assert {name: types for name, types in read.items() if types and name not in own_link_visits} == {}
        assert {n for n in own_link_visits if n.endswith(" cited")} == {f"{s.label} cited" for s in COMPILED}

    def test_the_check_sees_a_feed_link_read(self):
        assert _link_types_read("MATCH (i)-[r:INDICATES]->(m) RETURN r") == ["INDICATES"]
        assert _link_types_read("MATCH (i)-[:ATTRIBUTED_TO|TARGETS]->(m)") == ["ATTRIBUTED_TO", "TARGETS"]
        assert _link_types_read("MATCH (i)-[_lc_sf:SOURCED_FROM]->(s)") == []


class TestS26TheSyncWritesNoCompiledKind:
    def test_the_writer_has_no_template_for_a_compiled_kind(self):
        text = (ROOT / "src" / "neo4j_client.py").read_text(encoding="utf-8")
        assert "MERGE (m)-[r:ATTRIBUTED_TO]->(a)" not in text
        assert "MERGE (i)-[r:INDICATES]->(m)" not in text and "MERGE (i)-[r:INDICATES]->(c)" not in text

    @pytest.mark.parametrize("kind", link_tlp.COMPILED_KINDS, ids=lambda k: f"{k[0]}-{k[2]}")
    def test_a_row_of_a_compiled_kind_is_dropped_as_unknown(self, kind, caplog):
        rel, start, end = kind
        client = neo4j_client.Neo4jClient.__new__(neo4j_client.Neo4jClient)
        sent: List[Any] = []

        class _Session:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def run(self, *a, **k):
                sent.append(a)
                raise AssertionError("no statement for a compiled kind")

        client.driver = type("D", (), {"session": lambda self, **k: _Session()})()
        keys = {"Malware": {"name": "emotet"}, "ThreatActor": {"name": "turla"}, "Indicator": {"value": "1.2.3.4"}}
        keys["CVE"] = {"cve_id": "CVE-2024-0001"}
        row = {"rel_type": rel, "from_type": start, "to_type": end, "from_key": keys[start], "to_key": keys[end]}
        with caplog.at_level("WARNING"):
            client.create_misp_relationships_batch([row], source_id="misp")
        assert sent == []
        assert f"[REL-UNKNOWN-TYPE] {rel}/{end}: 1 rows dropped" in caplog.text


# --------------------------------------------------------------------------- #
# S2-T13: the settle's failure semantics, with doubles
# --------------------------------------------------------------------------- #


class _Client:
    """A strict-read double: answers the run start, the touched reads with one node per label, and nothing else;
    *fail* names statements (by a substring) that raise; every statement is recorded in ``calls``."""

    def __init__(self, calls: List[str], fail: Dict[str, int] = None):
        self.calls = calls
        self.fail = dict(fail or {})

    def run_strict(self, query, params=None):
        for needle, left in list(self.fail.items()):
            if needle in query and left != 0:
                self.fail[needle] = left - 1
                self.calls.append(f"raise {needle}")
                raise RuntimeError("down")
        if query == lc.RUN_START_QUERY:
            return [{"now": "2026-12-19T00:00:00Z"}]
        if "_lc_sf.updated_at >= $run_start" in query:
            self.calls.append("touched")
            return [{"labels": [label], "id": f"{label}-1"} for label in params["labels"]]
        if query in {lc.close_statement(spec) for spec in COMPILED}:
            self.calls.append("close")
            return [{"closed": 0}]
        return []


@pytest.fixture(autouse=True)
def _no_per_run_reads(monkeypatch):
    """The kinds' per-run values and lookups read nothing here (the double answers no generator read)."""
    for spec in COMPILED:
        reader = None if spec.read_params is None else _empty_values
        monkeypatch.setitem(lc._REGISTRY, spec.kind, dataclasses.replace(spec, read_params=reader, visit_lookup=None))


def _empty_values(_client) -> Dict[str, Any]:
    return {}


def _settled_sync(client, monkeypatch, compile_kind=None):
    import run_misp_to_neo4j

    sync = MISPToNeo4jSync.__new__(MISPToNeo4jSync)
    sync.neo4j = client
    sync.stats = dict(run_misp_to_neo4j._report_phase_stats())
    sync._run_start = "2026-12-19T00:00:00Z"
    if compile_kind is not None:
        monkeypatch.setattr(lc, "compile_kind", compile_kind)
    return sync


def _ok_compile(calls):
    def compile_kind(client, kind, params, visit=None, **kw):
        spec = lc.get_kind(kind)
        calls.append(f"compile {spec.label}")
        assert kw["pass_name"] == "settle" and visit
        return lc.CompileResult(kind=spec.label, pass_name="settle")

    return compile_kind


def test_the_touched_read_takes_the_nodes_whose_edge_a_write_deleted():
    """0.7.2 (2026-12-19, S2c): a node whose ``SOURCED_FROM`` edge a write deleted since the run start (its
    ``sourced_removed_at``) is touched, and kept apart in ``removed``; the read marks itself a sync run's."""
    sent: List[Any] = []

    class Reads:
        def run_strict(self, query, params=None):
            sent.append((query, params))
            if f"n.{link_records.SOURCED_REMOVED_AT} >= $run_start" in query:
                return [{"labels": ["Indicator"], "id": "i-moved"}]
            return []

    touched = lc.read_touched(Reads(), COMPILED, "2026-12-19T00:00:00Z")
    assert touched.removed == {"Indicator": frozenset({"i-moved"})}
    assert "i-moved" in touched.of("Indicator") and touched.sync_run is True
    (query, params) = next(x for x in sent if link_records.SOURCED_REMOVED_AT in x[0])
    assert params["run_start"] == "2026-12-19T00:00:00Z"
    labels, _created = lc._declared(COMPILED)
    assert all(f"MATCH (n:{label}) WHERE n.sourced_removed_at >= $run_start" in query for label in labels)
    assert lc.Touched().sync_run is False, "a Touched built by hand (the merge's) is not a sync run's"


class TestS2T13SettleFailures:
    LEVELS = link_tlp.LinkLevels({}, {"alienvault_otx": [], "cisa_ics": []}, ())

    def test_a_failed_per_run_value_read_is_a_plan_failure_and_the_next_kind_still_runs(self, monkeypatch, caplog):
        calls: List[str] = []
        client = _Client(calls)
        compile_kind = _ok_compile(calls)
        monkeypatch.setattr(lc, "compile_kind", compile_kind)

        def broken(_client):
            raise RuntimeError("down")

        k5 = lc.get_kind(link_kinds.K5)
        monkeypatch.setitem(lc._REGISTRY, k5.kind, dataclasses.replace(k5, read_params=broken))
        result = lc.settle_kinds(client, self.LEVELS, run_start="t")
        by_kind = {r.kind: r for r in result.results}
        assert [r.kind for r in result.results] == [s.label for s in COMPILED]
        assert by_kind[k5.label].ok is False and by_kind[k5.label].failed == ["plan"]
        assert calls.count("close") == 1, "the visit set of the failed kind takes the closed form"
        assert f"[LINK-COMPILE-FAILED] {k5.label} stage=plan RuntimeError" in caplog.text
        assert [c for c in calls if c.startswith("compile")] == [f"compile {s.label}" for s in COMPILED[1:]]
        assert result.ok is False
        assert "down" not in caplog.text.replace("stage=plan", "")

    def test_a_failed_touched_read_is_retried_once_then_fails_and_closes_nothing(self, monkeypatch, caplog):
        calls: List[str] = []
        client = _Client(calls, fail={"_lc_sf.updated_at >= $run_start": 2})
        sync = _settled_sync(client, monkeypatch, _ok_compile(calls))
        assert sync._settle_compiled_kinds(self.LEVELS, [], []) == {}
        assert calls == ["raise _lc_sf.updated_at >= $run_start"] * 2, "no visit, no compile, no close"
        assert sync.stats["link_tlp_errors"] == 1 and sync._compiled_settle_ok is False
        assert "[LINK-COMPILE-RETRY] touched nodes: RuntimeError" in caplog.text
        assert "[LINK-TLP-FAILED] stage=touched RuntimeError" in caplog.text

    def test_a_touched_read_that_fails_once_is_retried(self, monkeypatch):
        calls: List[str] = []
        client = _Client(calls, fail={"_lc_sf.updated_at >= $run_start": 1})
        sync = _settled_sync(client, monkeypatch, _ok_compile(calls))
        sync._settle_compiled_kinds(self.LEVELS, [], [])
        assert calls[:2] == ["raise _lc_sf.updated_at >= $run_start", "touched"]
        assert sync._compiled_settle_ok is True and sync.stats.get("link_tlp_errors", 0) == 0

    def test_an_unreadable_run_start_fails_the_settle_and_closes_nothing(self, monkeypatch, caplog):
        calls: List[str] = []
        sync = _settled_sync(_Client(calls), monkeypatch, _ok_compile(calls))
        sync._run_start = None
        sync._settle_compiled_kinds(self.LEVELS, [], [])
        assert calls == [] and sync._compiled_settle_ok is False, "no touched read, no visit, no compile, no close"
        assert "[LINK-TLP-FAILED] stage=touched ValueError" in caplog.text
        # 2026-12-19 (S2c): no retry of a read that cannot have a run start.
        assert "[LINK-COMPILE-RETRY]" not in caplog.text and caplog.text.count("[LINK-TLP-FAILED]") == 1

    def test_the_settle_times_its_touched_read_and_itself(self, monkeypatch, caplog):
        # 2026-12-19 (S2c): a clock that moves half a second per read, so a time left at its 0.0 default fails.
        ticks = iter(range(100_000))
        monkeypatch.setattr(lc.time, "monotonic", lambda: next(ticks) * 0.5)
        result = lc.settle_kinds(_Client([]), self.LEVELS, run_start="t")
        assert 0.0 < result.touched_seconds < result.seconds
        calls: List[str] = []
        sync, _double = self._sync_with_settler(monkeypatch, calls)
        with caplog.at_level("INFO"):
            sync._settle_link_tlp()
        touched, total = sync.stats["link_compile_touched_seconds"], sync.stats["link_tlp_settle_seconds"]
        assert isinstance(touched, float) and isinstance(total, float)
        assert 0.0 < touched < total, (touched, total)
        assert f"; touched read {touched:.2f} s; settle {total:.2f} s" in caplog.text

    def _sync_with_settler(self, monkeypatch, calls, failing_label=None):
        from test_link_tlp import _SettlerDouble

        double = _SettlerDouble(self.LEVELS, changed=["alienvault_otx:a"])
        double.calls = calls
        double.run_strict = _Client(calls).run_strict

        def compile_kind(client, kind, params, visit=None, **kw):
            spec = lc.get_kind(kind)
            calls.append(f"compile {spec.label}")
            result = lc.CompileResult(kind=spec.label, pass_name="settle")
            if spec.label == failing_label:
                result.ok, result.failed = False, ["batch"]
            return result

        return _settled_sync(double, monkeypatch, compile_kind), double

    def test_the_stamp_follows_every_kind(self, monkeypatch):
        calls: List[str] = []
        sync, double = self._sync_with_settler(monkeypatch, calls)
        sync._settle_link_tlp()
        compiled = [c for c in calls if c.startswith("compile")]
        assert compiled == [f"compile {s.label}" for s in COMPILED]
        assert calls[-1] == "stamp" and calls.index("stamp") > max(calls.index(c) for c in compiled)
        assert double.stamped == ["alienvault_otx:a"] and sync.stats["link_tlp_errors"] == 0

    @pytest.mark.parametrize("failing", range(len(COMPILED)), ids=lambda i: COMPILED[i].label)
    def test_a_failed_kind_fails_the_run_writes_no_stamp_and_the_next_kinds_run(self, monkeypatch, caplog, failing):
        calls: List[str] = []
        sync, _double = self._sync_with_settler(monkeypatch, calls, COMPILED[failing].label)
        sync._settle_link_tlp()
        assert [c for c in calls if c.startswith("compile")] == [f"compile {s.label}" for s in COMPILED]
        assert "stamp" not in calls
        assert sync.stats["link_tlp_errors"] == 1
        label = COMPILED[failing].label
        assert f"[LINK-TLP-FAILED] stage=compile batch rel_type={label}" in caplog.text
        # the next run settles again and stamps
        calls2: List[str] = []
        sync2, _ = self._sync_with_settler(monkeypatch, calls2)
        sync2._settle_link_tlp()
        assert calls2[-1] == "stamp"


class TestTheRunStartIsAnOffsetValue:
    """The run start goes back to Neo4j as a fixed UTC offset (2026-12-19, S2c): the driver hands ``datetime()`` back
    with a named zone (``UTC``), and Cypher orders a named-zone value after an offset value of the same instant, so a
    stamp the sync writes in the run start's millisecond would read as before it."""

    def test_a_named_zone_comes_back_as_the_utc_offset(self):
        import datetime as dt

        import pytz
        from neo4j.time import DateTime

        named = DateTime(2026, 12, 19, 13, 35, 0.995, tzinfo=pytz.UTC)

        class Client:
            def run_strict(self, statement, params=None, **kw):
                assert statement == lc.RUN_START_QUERY
                return [{"now": named}]

        start = lc.read_run_start(Client())
        assert start.tzinfo is dt.timezone.utc
        assert start == named, "the same instant"


# --------------------------------------------------------------------------- #
# The run start is read before any event (2026-12-19, S2c)
# --------------------------------------------------------------------------- #


class TestTheRunStartIsReadBeforeAnyEvent:
    """``run`` reads the run start on Neo4j's clock before it fetches an event; a failed read is read once more, and
    when that fails too the run ends there (ERROR ``[LINK-TLP-FAILED] stage=run_start <type>``, the run fails), so no
    record is written that no settle would carry to its links. A test double that is no ``Neo4jClient`` keeps None."""

    @staticmethod
    def _sync(monkeypatch, client):
        import run_misp_to_neo4j as rm

        monkeypatch.setenv("EDGEGUARD_SYNC_MIN_EVENTS", "0")
        sync = rm.MISPToNeo4jSync(neo4j_client=client)
        monkeypatch.setattr(sync, "check_services_available", lambda: (True, "ok"))
        monkeypatch.setattr(sync, "connect", lambda: True)
        monkeypatch.setattr(sync, "_run_report_phase", lambda *_a, **_k: None)
        monkeypatch.setattr(sync, "_settle_link_tlp", lambda *_a, **_k: None)
        monkeypatch.setattr(rm, "record_collection_success", lambda *a, **k: None)
        monkeypatch.setattr(rm, "record_collection_failure", lambda *a, **k: None)
        fetched: List[Any] = []

        def fetch(since=None, sector=None):
            fetched.append(since)
            return []

        monkeypatch.setattr(sync, "fetch_edgeguard_events", fetch)
        return sync, fetched

    @staticmethod
    def _client(fails: int):
        import datetime as dt

        from neo4j.exceptions import ServiceUnavailable

        client = neo4j_client.Neo4jClient.__new__(neo4j_client.Neo4jClient)
        reads = {"n": 0}

        def run_strict(query, params=None, **kw):
            assert query == lc.RUN_START_QUERY
            reads["n"] += 1
            if reads["n"] <= fails:
                raise ServiceUnavailable("SENTINEL-NEO4J-TEXT")
            return [{"now": dt.datetime(2026, 12, 19, tzinfo=dt.timezone.utc)}]

        client.run_strict = run_strict
        client.read_link_levels = lambda: link_tlp.EMPTY_LINK_LEVELS
        client.close = lambda: None
        return client, reads

    def test_two_failed_reads_end_the_run_before_any_event(self, monkeypatch, caplog):
        client, reads = self._client(fails=2)
        sync, fetched = self._sync(monkeypatch, client)
        assert sync.run(incremental=False) is False
        assert reads["n"] == 2 and fetched == [], "read twice; no event fetched"
        assert sync.stats["link_tlp_errors"] == 1
        assert "[LINK-TLP-FAILED] stage=run_start ServiceUnavailable" in caplog.text
        assert "reading it once more" in caplog.text and "SENTINEL-NEO4J-TEXT" not in caplog.text
        assert "run start could not be read" in sync.get_stats()["last_failure_reason"]

    def test_one_failed_read_is_read_once_more_and_the_run_goes_on(self, monkeypatch, caplog):
        client, reads = self._client(fails=1)
        sync, fetched = self._sync(monkeypatch, client)
        sync.run(incremental=False)
        assert reads["n"] == 2 and fetched == [None], "the events are fetched"
        assert sync._run_start is not None and "stage=run_start" not in caplog.text

    def test_a_test_double_keeps_none(self, monkeypatch, caplog):
        from unittest.mock import MagicMock

        sync, fetched = self._sync(monkeypatch, MagicMock())
        sync.run(incremental=False)
        assert fetched == [None] and sync._run_start is None and "stage=run_start" not in caplog.text
