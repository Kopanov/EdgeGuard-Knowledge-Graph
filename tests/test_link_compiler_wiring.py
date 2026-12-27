"""The wiring of the link compiler into the sync and the build (2026-12-19, build spec slice S2c: S2-6, S2-8, S2-9).

Static and with doubles (the Neo4j parts are in ``tests/test_link_compiler_wiring_neo4j.py``):

* S2-T15: no statement the wiring sends for the compiled kinds (the touched read, the visit statements, the kinds'
  lookups and per-run reads, the generators) reads a feed link: they read records, facts and report links only;
* S2-T13, the settle's failure semantics: a failed per-run value read is a plan failure of its kind (its visit set
  closes, the next kind still runs); a failed touched read is retried once, then fails the run and closes nothing; a
  failed kind fails the run and writes no stamp; the stamp follows every kind;
* S2-6: no module but the link compiler writes a link of a compiled kind; an attribute states facts, never a link row.
"""

from __future__ import annotations

import dataclasses
import re
import sys
from pathlib import Path
from typing import Any, Dict, List
from unittest.mock import MagicMock

import pytest

ROOT = Path(__file__).resolve().parent.parent
for _p in (ROOT / "src", ROOT / "tests"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from test_vulnerability_findings import _CLAUSE, _strings, _trees  # noqa: E402

import link_compiler as lc  # noqa: E402
import link_kinds  # noqa: E402
import link_records  # noqa: E402
import link_tlp  # noqa: E402
import neo4j_client  # noqa: E402
import node_view  # noqa: E402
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


# A relationship pattern (its bracket, up to the end of the string when the text goes on in another one) with the types it
# names, and the APOC procedures that make a relationship with the type they are given.
_RELATIONSHIP = re.compile(r"-\s*\[([^\]]*)")
_TYPES_NAMED = re.compile(r"\s*`?\w*`?\s*:([\w`|&\s]*\w`?)(?:\s*$|\s+\{|\{[^}])|\s*(['\"]\w+['\"])\s*$")
_APOC_RELATIONSHIP = re.compile(
    r"apoc\.(?:create\.v?[rR]elationship|merge\.relationship(?:\.\w+)?|refactor\.setType)\s*\([^,]*,\s*([^,)]*)"
)
_COMPILED_TYPES = {rel_type for rel_type, _start, _end in link_tlp.COMPILED_KINDS}
# The writers whose type the text does not name: the two links of a CVE's CVSS sub-node, and the links of another system
# that an actor or malware merge puts back with the type they had; in ``report_links``, a check of its own templates.
_TYPE_GIVEN_ELSEWHERE = {
    ("src/neo4j_client.py", "r1:{}"),
    ("src/neo4j_client.py", "r2:{}"),
    ("src/enrichment_jobs.py", "p.type"),
    ("src/enrichment_jobs.py", "l.type"),
    ("src/report_links.py", "e:{}"),
}


def _compiled_links_written(cypher: str) -> List[str]:
    """The relationships *cypher* merges or creates that have a type the link compiler writes, or no readable type."""
    marks = list(_CLAUSE.finditer(cypher))
    ends = [mark.start() for mark in marks[1:]] + [len(cypher)]
    made = _APOC_RELATIONSHIP.findall(cypher)
    for mark, end in zip(marks, ends, strict=False):
        if mark.group(0).upper() in ("MERGE", "CREATE", "INSERT"):
            made += _RELATIONSHIP.findall(cypher[mark.end() : end])
    out = []
    for text in made:
        named = _TYPES_NAMED.match(text)
        if named is None or _COMPILED_TYPES & set(re.findall(r"\w+", named[1] or named[2])):
            out.append(text.strip())
    return out


class TestOnlyTheLinkCompilerWritesACompiledKind:
    """A link written past the compiler has no record entries and no level, so a restricted report would show in it."""

    @pytest.mark.parametrize(
        "cypher",
        [
            "MATCH (a:ThreatActor), (m:Malware) MERGE (a)-[rel:USES_MALWARE {edgeguard_managed: true}]->(m)",
            "UNWIND $rows AS row MATCH (i), (c) CREATE (i)-[:EXPLOITS]->(c)",
            "MATCH (t:Tool), (x:Technique) merge (x) <- [r:`IMPLEMENTS_TECHNIQUE`] - (t)",
            "MERGE (a)-[r:{}]->(b)",
            "MERGE (a)-[r:USES_{} {edgeguard_managed: true}]->(b)",
            "MERGE (a)-[r:",
            "CALL apoc.create.relationship(a, 'TARGETS', {}, s) YIELD rel RETURN rel",
            "CALL apoc.merge.relationship(a, $type, {}, {}, s) YIELD rel RETURN rel",
        ],
    )
    def test_the_scan_finds_a_writer(self, cypher):
        assert len(_compiled_links_written(cypher)) == 1

    @pytest.mark.parametrize(
        "cypher",
        [
            "MATCH (a)-[r:USES_MALWARE]->(m) MERGE (a)-[x:RUNS {edgeguard_managed: true}]->(c)",
            "MERGE (r)-[e:REPORTS_MALWARE]->(t) SET e.names = [x IN $names WHERE x <> 'INDICATES']",
            "MATCH (i)-[r:INDICATES]->(m) DELETE r",
            "CALL apoc.create.relationship(a, 'RUNS', {}, c) YIELD rel RETURN rel",
        ],
    )
    def test_the_scan_leaves_reads_and_other_types(self, cypher):
        assert _compiled_links_written(cypher) == []

    def test_no_other_module_writes_one(self):
        hits, written = set(), 0
        for path, tree in _trees():
            name = path.relative_to(ROOT).as_posix()
            if name == "src/link_compiler.py":
                continue
            for _lineno, text in _strings(tree):
                written += "MERGE (" in text
                hits |= {(name, link) for link in _compiled_links_written(text)}
        assert written > 50, "the scan reads the modules' Cypher"
        assert hits == _TYPE_GIVEN_ELSEWHERE


class TestAnAttributeStatesFactsOnly:
    @pytest.fixture
    def sync(self):
        return MISPToNeo4jSync(neo4j_client=MagicMock())

    def test_an_attribute_gives_facts_and_no_row(self, sync):
        event = {"id": "71", "info": "EdgeGuard-test", "Tag": [{"name": "tlp:white"}]}
        actor = {
            "type": "threat-actor",
            "value": "turla",
            "uuid": "77777777-7777-4777-8777-000000000001",
            "id": "1",
            "Tag": [{"name": "tlp:white"}, {"name": 'misp-galaxy:mitre-attack-pattern="Phishing - T1566"'}],
        }
        address = {
            "type": "ip-dst",
            "value": "198.51.100.7",
            "uuid": "77777777-7777-4777-8777-000000000002",
            "id": "2",
            "Tag": [{"name": "tlp:white"}, {"name": "target-sector:energy"}],
        }
        stated = []
        for attribute in (actor, address):
            item = sync.parse_attribute(attribute, event)
            stated += [(f["t"], f["to"], f["k"]) for f in item["facts"]]
        assert stated == [("EMPLOYS_TECHNIQUE", "Technique", "T1566"), ("TARGETS", "Sector", "energy")]

    def test_a_stated_link_of_a_kind_the_compiler_does_not_write_is_an_error(self, caplog):
        import run_misp_to_neo4j as rm

        rows = [dict(zip(("rel_type", "from_type", "to_type"), kind, strict=True)) for kind in link_tlp.COMPILED_KINDS]
        with caplog.at_level("INFO"):
            rm._report_rows_without_a_kind(rows)
        assert caplog.text == "", "every kind the compiler writes is taken"
        campaign = {"rel_type": "EMPLOYS_TECHNIQUE", "from_type": "Campaign", "to_type": "Technique"}
        with caplog.at_level("INFO"):
            rm._report_rows_without_a_kind([*rows, campaign, campaign])
        assert [(r.levelname, r.getMessage()) for r in caplog.records] == [
            ("ERROR", "[REL-UNKNOWN-TYPE] EMPLOYS_TECHNIQUE/Campaign/Technique: 2 rows no link kind takes")
        ]

    def test_the_parser_reports_a_link_it_states_that_no_kind_takes(self, sync, monkeypatch, caplog):
        """An address whose tag names a sector, with the sector kind taken out of the compiler's list."""
        address = {
            "type": "ip-dst",
            "value": "198.51.100.7",
            "uuid": "77777777-7777-4777-8777-000000000002",
            "id": "2",
            "Tag": [{"name": "tlp:white"}, {"name": "target-sector:energy"}],
        }
        kinds = [kind for kind in link_tlp.COMPILED_KINDS if kind != ("TARGETS", "Indicator", "Sector")]
        assert len(kinds) == len(link_tlp.COMPILED_KINDS) - 1
        monkeypatch.setattr(link_tlp, "COMPILED_KINDS", kinds)
        with caplog.at_level("ERROR", logger="run_misp_to_neo4j"):
            assert sync.parse_attribute(address, {"id": "71", "info": "EdgeGuard-test", "Tag": []}) is not None
        assert [r.getMessage() for r in caplog.records] == [
            "[REL-UNKNOWN-TYPE] TARGETS/Indicator/Sector: 1 rows no link kind takes"
        ]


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
        if query in _NODE_COMPILES:  # 2026-12-24: the node compile over the touched nodes (``node_view``)
            return [{"nodes": len(params["nv_ids"]), "written": 0, "restricted": 0}]
        return []


_NODE_COMPILES = {node_view.compile_statement(label): label for label in node_view.NODE_LABELS}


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
        assert re.search(
            rf"\[LINK-COMPILE-FAILED\] {re.escape(k5.label)} stage=plan \d+ nodes: RuntimeError", caplog.text
        )
        assert [c for c in calls if c.startswith("compile")] == [f"compile {s.label}" for s in COMPILED[1:]]
        assert result.ok is False
        assert "down" not in caplog.text.replace("stage=plan", "")

    @pytest.mark.parametrize("levels", [LEVELS, None])
    def test_the_visit_sets_that_follow_another_kinds_links_are_read_before_any_compile(self, monkeypatch, levels):
        """2026-12-25: K23's compile moves the link K24's lookup finds the pair by (and the reverse)."""
        first = [s.label for s in COMPILED if s.visit_first]
        assert first == [lc.get_kind(k).label for k in (link_kinds.K23, link_kinds.K24)]
        calls: List[str] = []

        def visit_set(_client, spec, _touched, _values):
            calls.append(f"visit {spec.label}")
            return ["n"]

        def fail_kind(_client, spec, visit, error, **_kw):
            assert visit == ["n"] and str(error) == "no levels map"
            calls.append(f"compile {spec.label}")
            return lc.CompileResult(kind=spec.label, pass_name="settle", ok=False)

        monkeypatch.setattr(lc, "visit_set", visit_set)
        monkeypatch.setattr(lc, "compile_kind", _ok_compile(calls))
        monkeypatch.setattr(lc, "fail_kind", fail_kind)
        result = lc.settle_kinds(_Client([]), levels, run_start="t")
        assert [r.kind for r in result.results] == [s.label for s in COMPILED]
        assert result.visited == len(COMPILED)
        # K21's lookup follows the same links: it is compiled before both.
        labels = [s.label for s in COMPILED]
        assert labels.index(lc.get_kind(link_kinds.K21).label) < min(labels.index(x) for x in first)
        others = [x for s in COMPILED if not s.visit_first for x in (f"visit {s.label}", f"compile {s.label}")]
        assert calls == [f"visit {x}" for x in first] + others + [f"compile {x}" for x in first]

    def test_the_settle_reads_once_which_refs_are_no_longer_read_red(self, monkeypatch):
        """2026-12-22: one read per settle, and its refs join the report refs whose links the kinds visit; none
        without a levels map (every kind closes what it visits then)."""
        otx, ics = "alienvault_otx:", "cisa_ics:"
        levels = link_tlp.LinkLevels({f"{otx}red": "red"}, {"alienvault_otx": [f"{otx}f"]}, ("cisa_ics",), (f"{otx}f",))
        statement = lc.red_entries_statement(COMPILED)
        types = "|".join(sorted({spec.rel_type for spec in COMPILED}))
        assert statement.startswith(f"MATCH ()-[_lc_r:{types}]->() ")
        sent: List[Any] = []

        class Reads(_Client):
            def run_strict(self, query, params=None):
                if query != statement:
                    return super().run_strict(query, params)
                sent.append(params)
                return [{"refs": [f"{otx}good", f"{otx}red", f"{otx}f", f"{ics}x", "threatfox:1", None]}]

        seen: List[Any] = []

        def visit_set(_client, _spec, touched, _values):
            seen.append(touched.report_refs)
            return ["n"]

        monkeypatch.setattr(lc, "visit_set", visit_set)
        monkeypatch.setattr(lc, "compile_kind", _ok_compile([]))
        assert lc.settle_kinds(Reads([]), levels, run_start="t", report_refs=[f"{otx}c"]).ok
        assert sent == [{"lc_red": "red|"}]
        assert seen == [frozenset({f"{otx}c", f"{otx}good"})] * len(COMPILED)
        sent.clear()
        lc.settle_kinds(Reads([]), None, run_start="t")
        assert sent == []

    def test_a_failed_touched_read_is_retried_once_then_fails_and_closes_nothing(self, monkeypatch, caplog):
        calls: List[str] = []
        client = _Client(calls, fail={"_lc_sf.updated_at >= $run_start": 2})
        sync = _settled_sync(client, monkeypatch, _ok_compile(calls))
        assert sync._settle_compiled_kinds(self.LEVELS, [], []) == {}
        assert calls == ["raise _lc_sf.updated_at >= $run_start"] * 2, "no visit, no compile, no close"
        assert sync.stats["link_tlp_errors"] == 1 and sync._compiled_settle_ok is False
        assert "[LINK-COMPILE-RETRY] touched nodes: RuntimeError" in caplog.text
        assert "[LINK-TLP-FAILED] stage=touched RuntimeError" in caplog.text

    def test_the_links_of_each_kind_are_counted_under_its_own_name(self, monkeypatch):
        """2026-12-21: the two kinds of ``INDICATES`` are not summed: the settle's count, and the gauge
        ``edgeguard_sync_link_tlp_links_settled`` the sync exports it to, tell them apart; a kind that wrote nothing
        is 0, so a value of the run before is reset."""
        from test_link_tlp import _SettlerDouble

        import metrics_server
        from run_misp_to_neo4j import _no_links_settled

        counts = {spec.label: {"written": 10 * i, "deleted": i, "closed": 1} for i, spec in enumerate(COMPILED, 1)}

        def compile_kind(client, kind, params, visit=None, **kw):
            result = lc.CompileResult(kind=lc.get_kind(kind).label, pass_name="settle")
            result.stats.update(counts[result.kind])
            return result

        double = _SettlerDouble(self.LEVELS, changed=[])
        double.run_strict = _Client([]).run_strict
        sync = _settled_sync(double, monkeypatch, compile_kind)
        sync._settle_link_tlp()
        want = {label: sum(c.values()) for label, c in counts.items()}
        settled = sync.stats["link_tlp_links_settled"]
        assert {k: n for k, n in settled.items() if ":" in k} == want and len(set(want.values())) == len(COMPILED)

        def exported():
            sample = metrics_server.REGISTRY.get_sample_value
            name = "edgeguard_sync_link_tlp_links_settled"
            return {k: sample(name, {"rel_type": k.split(":")[0], "kind": k}) for k in want}

        metrics_server.record_sync_link_tlp(settled, 0, 0, {}, 0, 0)
        assert exported() == want
        metrics_server.record_sync_link_tlp(_no_links_settled(), 0, 0, {}, 0, 0)
        assert exported() == dict.fromkeys(want, 0), "a run that settles nothing resets every kind"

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

    def test_the_links_without_a_stating_report_are_the_compiled_kinds_count(self, monkeypatch, caplog):
        """2026-12-23: the run's count, its summary line and the gauge read the compiler's ``unjoined``: only a compiled
        kind has the report join, so the settler of the other links has none to count."""
        sync, _double = self._sync_with_settler(
            monkeypatch, [], unjoined={lc.get_kind(link_kinds.K5).label: 2, lc.get_kind(link_kinds.K7).label: 3}
        )
        with caplog.at_level("INFO"):
            sync._settle_link_tlp()
        assert sync.stats["link_tlp_unjoined"] == 5
        assert "; 5 link(s) without a stating report (fail closed)" in caplog.text

    def _sync_with_settler(self, monkeypatch, calls, failing_label=None, unjoined=None):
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
            result.stats["unjoined"] = (unjoined or {}).get(spec.label, 0)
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

    @pytest.mark.parametrize("fails", [False, True], ids=["ok", "failed"])
    def test_the_nodes_are_compiled_before_the_kinds_and_a_failed_batch_fails_the_run(self, monkeypatch, caplog, fails):
        """2026-12-24: the touched nodes take their fields from their open records first; a node batch that fails twice is
        closed, the kinds still run, nothing is stamped and the run fails."""
        calls: List[str] = []
        sync, double = self._sync_with_settler(monkeypatch, calls)
        inner = double.run_strict

        def run_strict(query, params=None):
            if query in _NODE_COMPILES:
                calls.append(f"nodes {_NODE_COMPILES[query]} {params['nv_ids']}")
                if fails and _NODE_COMPILES[query] == "Malware":
                    raise RuntimeError("down")
            elif query == node_view.close_statement("Malware"):
                calls.append("nodes closed")
                return [{"closed": 1}]
            return inner(query, params)

        double.run_strict = run_strict
        sync._settle_link_tlp()
        nodes = [c for c in calls if c.startswith("nodes")]
        compiled = [c for c in calls if c.startswith("compile")]
        assert compiled == [f"compile {s.label}" for s in COMPILED]
        assert calls.index(nodes[-1]) < calls.index(compiled[0])
        once = [f"nodes {label} ['{label}-1']" for label in node_view.NODE_LABELS]
        malware = "nodes Malware ['Malware-1']"
        assert sorted(nodes) == sorted(once + ([malware, "nodes closed"] if fails else []))
        assert ("stamp" in calls) is not fails and sync.stats["link_tlp_errors"] == int(fails)
        assert ("[LINK-TLP-FAILED] stage=node_view failed rel_type=nodes" in caplog.text) is fails
        assert ("[NODE-VIEW-FAILED] Malware stage=batch 1 nodes: RuntimeError" in caplog.text) is fails

    def test_every_kind_is_given_this_runs_report_phase_result(self, monkeypatch):
        """Also when the result could not be stored: the graph then holds the one of an earlier run, and a kind that reads
        a failed feed as healthy deletes the links it should only close."""
        given: List[Any] = []

        def compile_kind(_client, kind, _params, visit=None, **kw):
            given.append(kw.get("report_phase_failed"))
            return lc.CompileResult(kind=lc.get_kind(kind).label, pass_name="settle")

        sync = _settled_sync(_Client([]), monkeypatch, compile_kind)
        sync._report_phase_failed = {"alienvault_otx": True, "cisa_ics": False}
        sync._settle_compiled_kinds(self.LEVELS, [], [])
        assert given == [{"alienvault_otx": True, "cisa_ics": False}] * len(COMPILED)

    def test_a_failed_node_batch_is_in_the_result_of_a_settle_and_of_a_merge(self, monkeypatch):
        """Both tell their caller, whatever the kinds answer: without it a merge or a settle whose nodes were closed
        reads as complete."""

        class NodesFail(_Client):
            def read_link_levels(self):
                return TestS2T13SettleFailures.LEVELS

        def settled_and_merged(fail):
            client = NodesFail([], fail=fail)
            settled = lc.settle_kinds(client, self.LEVELS, run_start="t")
            client = NodesFail([], fail=fail)
            return settled, lc.compile_after_merge(client, "Malware", ["Malware-1"], {})

        ok = lambda _client, kind, *_a, **_kw: lc.CompileResult(kind=lc.get_kind(kind).label, pass_name="settle")  # noqa: E731
        monkeypatch.setattr(lc, "compile_kind", ok)
        settled, merged = settled_and_merged({})
        assert settled.ok and [r.kind for r in merged] == [s.label for s in lc.merged_kinds("Malware")]
        assert all(r.ok for r in merged)
        settled, merged = settled_and_merged({node_view.compile_statement("Malware"): 2})
        assert all(r.ok for r in settled.results) and not settled.ok
        assert [(r.kind, r.failed) for r in merged if not r.ok] == [("Malware node view", ["nodes"])]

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


class TestS2T13SettleInputReads:
    """2026-12-19 (S2c review, build spec 0.8 'Levels map unreadable (settle)'): the settle reads the levels map, the
    changed report refs and the feeds without report nodes apart, so a failed read loses only its own value. Without
    the map the compiled kinds still visit the changed refs (as refs and as report refs, the way a good settle passes
    them) and close the own links that cite them; a failed changed read is read once more, then the kinds compile with
    the map, every report above white standing in for the changed refs; a failed feed-refs read keeps the map. Each
    failed read counts once (``stage=levels``), the run fails, the feed and campaign links are not visited and nothing
    is stamped."""

    P = "alienvault_otx:5f0c0ffee0000000000000aa"
    X = "alienvault_otx:5f0c0ffee0000000000000bb"
    LEVELS = link_tlp.LinkLevels({P: "amber"}, {"alienvault_otx": [X], "cisa_ics": []}, ())

    def _sync(self, monkeypatch, fails, levels=None, real_compile=False, changed=None, counts=None):
        """*changed*: the changed refs the double answers ([P] when None); *counts*: what the recorded compile returns
        (the links written, deleted or closed per kind). With *real_compile* the touched reads find a node per
        label only through the reads given P (the refs read and the report read): the run wrote nothing."""
        from test_link_tlp import _SettlerDouble

        class Double(_SettlerDouble):
            def _maybe(self, name):
                self.calls.append(name)
                if fails.get(name, 0) != 0:
                    fails[name] -= 1
                    raise RuntimeError(name)

        double = Double(self.LEVELS if levels is None else levels, changed=[self.P] if changed is None else changed)
        sent: List[Any] = []
        if real_compile:
            strict = _Client(double.calls).run_strict
            p = self.P

            def run_strict(query, params=None):
                sent.append(params or {})
                if "_lc_sf.updated_at >= $run_start" in query:
                    return []
                if "WHERE _lc_x IN $refs" in query:
                    if p not in params["refs"]:
                        return []
                    return [{"labels": [label], "id": f"{label}-p"} for label in params["labels"]]
                if "UNWIND $report_refs AS _lc_ref" in query:
                    return [{"id": "report-p"}] if p in params["report_refs"] else []
                return strict(query, params)

            double.run_strict = run_strict
        sync = _settled_sync(double, monkeypatch)
        compiled: List[Any] = []
        if not real_compile:

            def record(levels, refs, changed):
                compiled.append((levels, refs, changed))
                sync._compiled_settle_ok = True  # every compiled kind succeeded
                return dict(counts or {})

            monkeypatch.setattr(sync, "_settle_compiled_kinds", record)
        return sync, double, compiled, sent

    @staticmethod
    def _l1_and_stamp(double) -> List[str]:
        return [c for c in double.calls if c in ("settle", "stamp")]

    def test_an_unreadable_levels_map_passes_the_changed_refs(self, monkeypatch, caplog):
        sync, double, compiled, _sent = self._sync(monkeypatch, {"levels": -1})
        sync._settle_link_tlp()
        assert compiled == [(None, [self.P], [self.P])], "the changed refs, as refs and as report refs"
        assert double.calls == ["levels", "changed"] and self._l1_and_stamp(double) == []
        assert sync.stats["link_tlp_errors"] == 1
        assert caplog.text.count("[LINK-TLP-FAILED] stage=levels RuntimeError") == 1

    def test_an_unreadable_levels_map_closes_the_visit_set_of_the_changed_refs(self, monkeypatch, caplog):
        # 2026-12-20 (S2c follow-up): the run wrote nothing, so only the reads given the changed ref P find a node:
        # each kind's visit set, and so its close, comes from P alone (without P nothing is touched, nothing closed).
        sync, double, _compiled, sent = self._sync(monkeypatch, {"levels": -1}, real_compile=True)
        sync._settle_link_tlp()
        assert any(p.get("refs") == [self.P] for p in sent), "the touched read is given the changed ref"
        assert any(p.get("report_refs") == [self.P] for p in sent), "and its report's ends"
        assert double.calls.count("close") == len(COMPILED), "every kind closes its visit set (no levels map)"
        for spec in COMPILED:
            assert re.search(
                rf"\[LINK-COMPILE-FAILED\] {re.escape(spec.label)} stage=plan \d+ nodes: ValueError", caplog.text
            )
            assert f"[LINK-TLP-FAILED] stage=compile plan rel_type={spec.label}" in caplog.text
        # The levels read, the nodes (closed too) and every kind.
        assert sync.stats["link_tlp_errors"] == 2 + len(COMPILED) and self._l1_and_stamp(double) == []
        assert caplog.text.count("[LINK-TLP-FAILED] stage=levels RuntimeError") == 1

    def test_a_changed_read_that_fails_twice_visits_every_report_above_white(self, monkeypatch, caplog):
        # Q is above white and did not change: without the changed refs, every report above white stands in for them,
        # so the one that tightened (P) is visited and compiled against the map.
        q = "alienvault_otx:5f0c0ffee0000000000000cc"
        levels = self.LEVELS._replace(levels={self.P: "amber", q: "green"})
        sync, double, compiled, _sent = self._sync(monkeypatch, {"changed": 2}, levels=levels)
        sync._settle_link_tlp()
        assert compiled == [(levels, sorted([self.P, q, self.X]), sorted([self.P, q]))]
        assert double.calls == ["levels", "changed", "changed"] and self._l1_and_stamp(double) == []
        assert sync.stats["link_tlp_errors"] == 1
        assert caplog.text.count("[LINK-TLP] the unsettled report nodes could not be read: RuntimeError") == 1
        assert caplog.text.count("[LINK-TLP-FAILED] stage=levels RuntimeError") == 1

    def test_a_changed_read_that_fails_once_is_read_once_more(self, monkeypatch, caplog):
        sync, double, compiled, _sent = self._sync(monkeypatch, {"changed": 1})
        sync._settle_link_tlp()
        assert compiled == [(self.LEVELS, sorted([self.P, self.X]), [self.P])]
        assert self._l1_and_stamp(double) == ["settle", "stamp"] and double.stamped == [self.P]
        assert sync.stats["link_tlp_errors"] == 0 and "[LINK-TLP-FAILED]" not in caplog.text
        assert caplog.text.count("[LINK-TLP] the unsettled report nodes could not be read: RuntimeError") == 1

    def test_both_reads_failing_count_twice_and_still_compile(self, monkeypatch, caplog):
        sync, double, compiled, _sent = self._sync(monkeypatch, {"levels": -1, "changed": -1})
        sync._settle_link_tlp()
        assert compiled == [(None, [], [])]
        assert sync.stats["link_tlp_errors"] == 2 and self._l1_and_stamp(double) == []
        assert caplog.text.count("[LINK-TLP-FAILED] stage=levels RuntimeError") == 2

    def test_a_failed_feed_refs_read_keeps_the_levels_map(self, monkeypatch, caplog):
        # 2026-12-20 (S2c follow-up): W was loosened to white (not in the map): the changed refs that were read are
        # kept, so W is visited too; every report above white standing in for them would drop it.
        w = "alienvault_otx:5f0c0ffee0000000000000dd"
        levels = self.LEVELS._replace(feeds_without_nodes=("cisa_ics",))
        sync, double, compiled, _sent = self._sync(monkeypatch, {"has_refs": -1}, levels=levels, changed=[self.P, w])
        sync._settle_link_tlp()
        assert w not in levels.levels
        assert compiled == [(levels, sorted([self.P, w, self.X]), sorted([self.P, w]))], "what a good settle passes"
        assert double.calls == ["levels", "changed", "has_refs"] and self._l1_and_stamp(double) == []
        assert sync.stats["link_tlp_errors"] == 1
        assert caplog.text.count("[LINK-TLP-FAILED] stage=levels RuntimeError") == 1

    @pytest.mark.parametrize("levels_fail", [False, True], ids=["map", "no map"])
    def test_a_changed_read_that_answers_none_is_no_failed_read(self, monkeypatch, caplog, levels_fail):
        """2026-12-20 (S2c follow-up): only a double's changed read answers None (the real client answers a list or
        raises): it answers no list, so with the levels map the settle does nothing, and it is not counted."""
        sync, double, compiled, _sent = self._sync(monkeypatch, {"levels": -1} if levels_fail else {})

        def answer_none():
            double.calls.append("changed")
            return None

        double.read_link_tlp_changed = answer_none
        sync._settle_link_tlp()
        assert double.calls == ["levels", "changed"] and self._l1_and_stamp(double) == []
        if levels_fail:
            assert compiled == [(None, [], [])] and sync.stats["link_tlp_errors"] == 1
            assert caplog.text.count("[LINK-TLP-FAILED]") == 1, "the levels read only"
        else:
            assert compiled == [] and sync.stats["link_tlp_errors"] == 0
            assert "[LINK-TLP-FAILED]" not in caplog.text and "could not be read" not in caplog.text

    @pytest.mark.parametrize("fails", [{"levels": -1}, {"changed": 2}, {"has_refs": -1}], ids=lambda f: next(iter(f)))
    def test_a_failed_read_keeps_the_compiled_links_and_the_seconds(self, monkeypatch, fails):
        """2026-12-20 (S2c follow-up): after a failed read of step 1 the compiled kinds' links (written, deleted or
        closed) are counted in ``link_tlp_links_settled`` and the settle's seconds are kept, as after a failed visit;
        the feed and campaign types stay at 0 (not visited)."""
        import run_misp_to_neo4j

        ticks = iter(range(100_000))
        monkeypatch.setattr(run_misp_to_neo4j.time, "monotonic", lambda: next(ticks) * 0.5)
        levels = self.LEVELS._replace(feeds_without_nodes=("cisa_ics",))
        counts = {spec.label: 5 + i for i, spec in enumerate(COMPILED)}
        sync, double, compiled, _sent = self._sync(monkeypatch, dict(fails), levels=levels, counts=counts)
        assert "link_tlp_settle_seconds" not in sync.stats
        sync._settle_link_tlp()
        assert len(compiled) == 1 and sync.stats["link_tlp_errors"] == 1 and self._l1_and_stamp(double) == []
        settled = sync.stats["link_tlp_links_settled"]
        types = link_tlp.FEED_LINK_TYPES + link_tlp.CAMPAIGN_LINK_TYPES
        assert settled == {**dict.fromkeys(types, 0), **counts}, "each kind under its own name (2026-12-21)"
        seconds = sync.stats["link_tlp_settle_seconds"]
        assert isinstance(seconds, float) and seconds > 0.0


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
    record is written that no settle would carry to its links. The settle starts from the first run since the last settle
    that succeeded (``link_compiler.open_settle``, 2026-12-26). A test double that is no ``Neo4jClient`` keeps None."""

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

        left_out = {node_view.left_out_statement(label) for label in node_view.NODE_LABELS}

        def run_strict(query, params=None, **kw):
            if query in left_out:
                assert reads["n"] > fails, "read after the run start"
                return []
            if query == lc.SETTLE_OPEN_QUERY:
                assert params == {"now": dt.datetime(2026, 12, 19, tzinfo=dt.timezone.utc)}
                return [{"now": dt.datetime(2026, 12, 18, tzinfo=dt.timezone.utc)}]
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
        assert sync._run_start.day == 18, "an earlier run ended before its settle"
        assert "stage=run_start" not in caplog.text

    def test_a_test_double_keeps_none(self, monkeypatch, caplog):
        from unittest.mock import MagicMock

        sync, fetched = self._sync(monkeypatch, MagicMock())
        sync.run(incremental=False)
        assert fetched == [None] and sync._run_start is None and "stage=run_start" not in caplog.text
