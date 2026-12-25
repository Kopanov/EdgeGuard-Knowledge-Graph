"""The OTX node lists without a database (2026-11-30, build spec L4).

A Malware's or ThreatActor's ``pulse_ids`` and ``reported_techniques`` come from the report links: step 1c of
``build_relationships`` recomputes them on every node it judges from the open
``alienvault_otx`` reports with an EdgeGuard ``REPORTS_MALWARE`` or ``REPORTS_ACTOR`` to the node, and is their only
writer (the sync no longer writes them). ``canonical_threat_actors.REPORT_ACTORS_QUERY`` reads the report layer at
every level and the pulses on the actors' OTX ``SOURCED_FROM`` edges.

Here: the statement contract of step 1c, its place in the build and its failure rules, the contract of
``REPORT_ACTORS_QUERY`` (L4-T2), check 19c (L4-T3), the one writer of the lists in the code, the actor export of
``scripts/build_canonical_threat_actors.py`` (L4-4) and the docs. The behaviour on a real Neo4j (L4-T4 to L4-T10) is in
``tests/test_otx_node_lists_neo4j.py``; the sync's writers (L4-T1) are pinned in
``tests/test_fresh_baseline_provenance.py``.
"""

from __future__ import annotations

import inspect
import logging
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

os.environ.setdefault("NEO4J_PASSWORD", "test-pw-otx-node-lists")
os.environ.setdefault("MISP_API_KEY", "test-key-otx-node-lists")

import build_relationships as br  # noqa: E402
import canonical_threat_actors as cta  # noqa: E402
import link_compiler  # noqa: E402
import link_records  # noqa: E402
import link_tlp  # noqa: E402
import node_view  # noqa: E402

LABELS = ("ThreatActor", "Malware")
OPEN_LEVELS = "[" + ", ".join(f'"{lvl}"' for lvl in sorted(link_tlp.PUBLIC_TLP)) + "]"


def _squash(text: str) -> str:
    return " ".join(text.split())


# --------------------------------------------------------------------------- the statements of step 1c


class TestTheStatements:
    @pytest.mark.parametrize("label", LABELS)
    def test_double_quotes_only(self, label):
        """The outer and inner statements run inside ``apoc.periodic.iterate('...', '...')``."""
        for statement in (br._node_list_count_query(label), br._node_list_outer(label), br._node_list_inner()):
            assert "'" not in statement

    def test_the_reports_are_edgeguards_open_otx_reports(self):
        reports = link_tlp.otx_node_open_reports("n")
        assert "(n)<-[_nl_l:REPORTS_ACTOR|REPORTS_MALWARE]-(_nl_rp:ThreatReport)" in reports
        assert "_nl_l.edgeguard_managed = true" in reports
        assert 'toString(_nl_rp.record_ref) STARTS WITH "alienvault_otx:"' in reports
        # the level rule of every build step: the levels map, a ref not in it is white; open = PUBLIC_TLP
        assert f'coalesce($link_levels[_nl_rp.record_ref], "white") IN {OPEN_LEVELS}' in reports
        assert ".tlp" not in reports, "the levels map decides, not a second reading of the node's tlp"

    def test_the_lists_are_sorted_distinct_capped_and_null_when_empty(self):
        pulses = link_tlp.otx_node_pulse_ids("_r")
        techniques = link_tlp.otx_node_reported_techniques("_p")
        for expr in (pulses, techniques):
            assert "apoc.coll.sort(apoc.coll.toSet(" in expr
            assert f"[0..{link_tlp.OTX_NODE_LIST_MAX}]" in expr and link_tlp.OTX_NODE_LIST_MAX == 512
            assert "THEN null" in expr
        assert 'substring(_np_r.record_ref, size("alienvault_otx:"))' in pulses

    def test_the_stated_ids(self):
        per_report = link_tlp.otx_node_report_techniques("_rs")
        assert "-[_nr_l:REPORTS_TECHNIQUE]->(_nr_t:Technique) WHERE _nr_l.edgeguard_managed = true" in per_report
        assert "cited: " in per_report and "_nr_l.cited_ids" in per_report and "_nr_r.technique_ids" in per_report
        techniques = link_tlp.otx_node_reported_techniques("_p")
        # coalesce(cited_ids, [<technique id>]) per link, plus the technique_ids no link reaches
        assert "CASE WHEN size(_nt_x.cited) = 0 THEN [_nt_x.id] ELSE [_nt_c IN _nt_x.cited | toString(_nt_c)] END" in (
            techniques
        )
        assert "[_nt_i IN _nt_p.ids WHERE NOT toString(_nt_i) IN [_nt_k IN _nt_p.links | _nt_k.id]" in techniques
        # tactic and invalid ids never reach the list
        assert f'=~ "{link_tlp.TECHNIQUE_ID_PATTERN}"' in techniques
        assert re.fullmatch(link_tlp.TECHNIQUE_ID_PATTERN, "T1562.001")
        assert re.fullmatch(link_tlp.TECHNIQUE_ID_PATTERN, "T0800")
        for bad in ("TA0009", "T15", "t1059", "T1059.1", "T1059.0011", "S0154"):
            assert not re.fullmatch(link_tlp.TECHNIQUE_ID_PATTERN, bad), bad

    @pytest.mark.parametrize("label", LABELS)
    def test_every_edgeguard_node_with_otx_reports_or_lists(self, label):
        """Review findings 1, 3 and 4 (2026-11-30): step 1c writes every node it judges, whatever the state of the
        reports its OTX edge names; a kept stored list could name a pulse that is no longer open."""
        candidate = link_tlp.otx_node_list_candidate("n")
        assert candidate.startswith("((n.edgeguard_managed = true OR n.edgeguard_enriched = true) AND (")
        for part in (
            'WHERE _lc_s.source_id = "alienvault_otx"',
            "(n)<-[_lc_l:REPORTS_ACTOR|REPORTS_MALWARE]-(_lc_rp:ThreatReport) WHERE _lc_l.edgeguard_managed = true",
            "n.pulse_ids IS NOT NULL OR n.reported_techniques IS NOT NULL",
        ):
            assert part in candidate
        outer = br._node_list_outer(label)
        assert outer == f"MATCH (n:{label}) WHERE {link_tlp.OTX_NODE_LISTS_JUDGED} AND {candidate} RETURN n"
        count = br._node_list_count_query(label)
        assert f"MATCH (n:{label}) WHERE {candidate} " in count
        assert "n.name" not in count, "examples are uuids, never names"

    @pytest.mark.parametrize("label", LABELS)
    def test_no_list_is_judged_while_the_otx_feed_has_no_report_node(self, label):
        """Fix review, finding 2 (build spec 0.1, O-7, M5.1): while the OTX feed has no report node its refs keep their
        write level, and a recompute would read no report and set every list to none. Step 1c then writes no list
        (the outer selects no node; ``stale`` counts none) and 19c judges none (its counts leave them out); the nodes
        are counted as ``kept``, with up to 5 uuids."""
        judged = link_tlp.OTX_NODE_LISTS_JUDGED
        assert judged == "EXISTS { MATCH (:ThreatReport) }", "the rule of FEEDS_WITH_NODES_QUERY for the OTX feed"
        assert 'MATCH (n:ThreatReport) RETURN "alienvault_otx" AS feed' in link_tlp.FEEDS_WITH_NODES_QUERY
        assert br._node_list_outer(label).startswith(f"MATCH (n:{label}) WHERE {judged} AND ")
        count = br._node_list_count_query(label)
        assert f"{judged} AS _nl_judged " in count
        returned = count.partition(" RETURN ")[2]
        for part in (
            "sum(CASE WHEN _nl_judged THEN 0 ELSE 1 END) AS kept",
            "sum(CASE WHEN _nl_judged AND NOT _nl_same THEN 1 ELSE 0 END) AS stale",
            "sum(CASE WHEN _nl_judged AND NOT _nl_set_p THEN 1 ELSE 0 END) AS pulse_ids_differ",
            "sum(CASE WHEN _nl_judged AND NOT _nl_set_t THEN 1 ELSE 0 END) AS reported_techniques_differ",
            "sum(CASE WHEN _nl_judged AND NOT (_nl_set_p AND _nl_set_t) THEN 1 ELSE 0 END) AS differ",
            "collect(CASE WHEN _nl_judged AND NOT (_nl_set_p AND _nl_set_t) THEN n.uuid END)[..5] AS examples",
            "collect(CASE WHEN NOT _nl_judged THEN n.uuid END)[..5] AS kept_examples",
        ):
            assert part in returned, part
        assert "kept" in br._NODE_LIST_COUNT_KEYS, "a missing kept count writes nothing (fail closed)"

    def test_a_node_is_written_only_when_its_lists_change(self):
        inner = _squash(br._node_list_inner())
        assert inner.startswith("WITH $n AS n ")
        assert (
            "WITH n, _nl_pids, _nl_tids WHERE NOT _nl_same "
            "SET n.pulse_ids = _nl_pids, n.reported_techniques = _nl_tids, n.last_updated = datetime()"
        ) in inner
        assert inner.endswith("n.last_updated = datetime()")
        values = br._node_list_values("")
        assert "coalesce(n.pulse_ids = _nl_pids, n.pulse_ids IS NULL AND _nl_pids IS NULL)" in values
        assert (
            "coalesce(n.reported_techniques = _nl_tids, n.reported_techniques IS NULL AND _nl_tids IS NULL)" in values
        )
        for forbidden in ("ON CREATE", "REMOVE ", "MERGE "):
            assert forbidden not in inner

    def test_the_count_and_the_write_compute_the_same_lists(self):
        count = br._node_list_count_query("Malware")
        assert br._node_list_values("_nl_judged") in count
        assert br._node_list_values("") in br._node_list_inner()


# --------------------------------------------------------------------------- step 1c in the build


class _Client:
    """A client that answers step 1c's count with *counts* per label (or fails it) and every other statement with
    nothing to do; it records every statement and every ``_safe_run_batched`` step in order."""

    def __init__(self, counts: Optional[Dict[str, Any]] = None, fail: Tuple[str, ...] = ()) -> None:
        self.events: List[Tuple[str, str]] = []
        self.params: List[Tuple[str, Any]] = []
        self.counts = counts or {}
        self.fail = fail

    def connect(self):
        return True

    def close(self):
        pass

    def read_link_levels(self):
        return link_tlp.LinkLevels({"alienvault_otx:a1": "amber"}, {}, ())

    def run(self, query, *args, **kwargs):
        self.events.append(("run", query))
        params = args[0] if args else kwargs.get("parameters")
        self.params.append((query, params))
        for label in LABELS:
            if query == br._node_list_count_query(label):
                if label in self.fail:
                    answer = self.counts.get(label)
                    if isinstance(answer, Exception):
                        raise answer
                    return answer if answer is not None else []
                row = {"nodes": 0, "kept": 0, "stale": 0, "kept_examples": []}
                row.update(self.counts.get(label) or {})
                return [row]
        return [{"count": 0, "c": 0, "reports": [], "pulses": 0, "indicators": 0, "pairs": 0, "restricted": 0}]


class _StrictClient(_Client):
    """The client with strict reads: one node per label to compile; the batch of *failing_label* fails every time."""

    def __init__(self, failing_label: Optional[str] = None) -> None:
        super().__init__()
        self.failing_label = failing_label

    def run_strict(self, query, params=None):
        for label in node_view.NODE_LABELS:
            if query == node_view.outer_statement(label):
                return [{"id": f"{label}-1"}]
            if query == node_view.compile_statement(label):
                assert params["nv_ids"] == [f"{label}-1"]
                self.events.append(("nodes", label))
                if label == self.failing_label:
                    raise RuntimeError("down")
                return [{"nodes": 1, "written": 1, "restricted": 0}]
            if query == node_view.close_statement(label):
                self.events.append(("closed", label))
                return [{"closed": 1}]
        return []


def _run_build(monkeypatch, client: _Client, failing: Tuple[str, ...] = ()) -> Tuple[Any, List[Dict[str, Any]]]:
    sent: List[Dict[str, Any]] = []

    def batched(c, label, outer, inner, stats, key, batch_size=5000, skip_query=None, params=None):
        client.events.append(("step", label))
        sent.append({"label": label, "outer": outer, "inner": inner, "params": params, "batch": batch_size, "key": key})
        stats[key] = 0
        return label not in failing

    monkeypatch.setattr(br, "Neo4jClient", lambda: client)
    monkeypatch.setattr(br, "_safe_run_batched", batched)
    monkeypatch.setattr(br, "query_pause", lambda: None)
    return br.build_relationships(), sent


def _summary(caplog) -> str:
    (line,) = [r.getMessage() for r in caplog.records if r.getMessage().startswith("[BUILD_RELATIONSHIPS SUMMARY]")]
    return line


class TestTheStep:
    def test_it_runs_before_every_link_step(self, monkeypatch, caplog):
        # 2026-12-19 (S2c): step 2d is the link compiler's (``_compile_kinds_step``); this client
        # has no strict reads, so the build leaves it out and reads no pair table.
        client = _Client({"Malware": {"nodes": 4, "stale": 2}, "ThreatActor": {"nodes": 3, "stale": 1}})
        with caplog.at_level(logging.INFO):
            ok, sent = _run_build(monkeypatch, client)
        assert ok is True
        assert [s["label"] for s in sent] == [br._NODE_LIST_STEP[label] for label in LABELS], "no other batched step"
        events = client.events
        counts = [events.index(("run", br._node_list_count_query(label))) for label in LABELS]
        writes = [events.index(("step", br._NODE_LIST_STEP[label])) for label in LABELS]
        assert ("run", cta.REPORT_ACTORS_QUERY) not in events
        assert counts[0] < writes[0] < counts[1] < writes[1]
        assert caplog.text.index("[OTX-NODE-LISTS] Malware: ") < caplog.text.index("[LINK] 2d ")
        for label in LABELS:
            (step,) = [s for s in sent if s["label"] == br._NODE_LIST_STEP[label]]
            assert step["outer"] == br._node_list_outer(label) and step["inner"] == br._node_list_inner()
            assert step["batch"] == br.NODE_LIST_BATCH_SIZE == 500
            assert step["params"]["link_levels"] == {"alienvault_otx:a1": "amber"}
        # the count reads the same levels map
        count_params = [p for q, p in client.params if q == br._node_list_count_query("Malware")]
        assert count_params == [{"link_levels": {"alienvault_otx:a1": "amber"}}]
        summary = _summary(caplog)
        assert " node_lists=ok node_view=skipped revoked_ids=" in summary and " failures=0/22 " in summary
        assert "malware_node_lists" not in summary and "threatactor_node_lists" not in summary
        assert "[OTX-NODE-LISTS] Malware: 4 node(s) judged; 2 take new lists from the report links" in caplog.text

    def test_nothing_stale_sends_no_write(self, monkeypatch):
        client = _Client({"Malware": {"nodes": 9}, "ThreatActor": {"nodes": 2}})
        ok, sent = _run_build(monkeypatch, client)
        assert ok is True
        assert not [s for s in sent if s["label"] in br._NODE_LIST_STEP.values()]

    def test_without_an_otx_report_node_every_list_is_kept_and_a_warning_names_the_nodes(self, monkeypatch, caplog):
        """Fix review, finding 2 (O-7): while the OTX feed has no report node step 1c writes no list; a WARNING per
        label counts the kept nodes with up to 5 uuids (no INFO line claims a node was judged), and the run passes."""
        uuids = [f"u-{i}" for i in range(5)]
        counts = {
            "ThreatActor": {"nodes": 7, "kept": 7, "kept_examples": uuids},
            "Malware": {"nodes": 2, "kept": 2, "kept_examples": ["u-m1", "u-m2"]},
        }
        with caplog.at_level(logging.INFO):
            ok, sent = _run_build(monkeypatch, _Client(counts))
        assert ok is True and " node_lists=ok " in _summary(caplog)
        assert not [s for s in sent if s["label"] in br._NODE_LIST_STEP.values()], "no list written"
        warnings = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING and "[OTX-NODE-LISTS]" in
                    r.getMessage()]  # fmt: skip
        assert warnings == [
            "[OTX-NODE-LISTS] ThreatActor: 7 node(s) keep their lists: the OTX feed has no report node: "
            + ", ".join(uuids),
            "[OTX-NODE-LISTS] Malware: 2 node(s) keep their lists: the OTX feed has no report node: u-m1, u-m2",
        ]
        assert "node(s) judged" not in caplog.text

    @pytest.mark.parametrize("label", LABELS)
    @pytest.mark.parametrize(
        "answer",
        [None, RuntimeError("database unavailable: text that must not be logged"), [{"nodes": 1, "kept": 0}]],
        ids=["no row", "raises", "a count missing"],
    )
    def test_a_count_that_cannot_be_read_writes_nothing_and_fails_the_run(self, monkeypatch, caplog, answer, label):
        """Review finding 7: a count that cannot be read writes nothing for its own label only; the other label is
        still judged and written in the same run (deviation 6)."""
        other = next(x for x in LABELS if x != label)
        client = _Client({label: answer, other: {"nodes": 2, "stale": 2}}, fail=(label,))
        with caplog.at_level(logging.INFO):
            ok, sent = _run_build(monkeypatch, client)
        assert ok is False
        assert not [s for s in sent if s["label"] == br._NODE_LIST_STEP[label]]
        written = [s for s in sent if s["label"] == br._NODE_LIST_STEP[other]]
        assert len(written) == 1, f"the {other} lists are still written"
        assert written[0]["outer"] == br._node_list_outer(other) and written[0]["inner"] == br._node_list_inner()
        assert ("run", br._node_list_count_query(other)) in client.events
        errors = [r.getMessage() for r in caplog.records if r.levelno >= logging.ERROR]
        assert any(e.startswith(f"[OTX-NODE-LISTS] {label}: lists not judged (") for e in errors)
        assert f"[OTX-NODE-LISTS] {other}: 2 node(s) judged; 2 take new lists from the report links" in caplog.text
        assert "must not be logged" not in caplog.text
        summary = _summary(caplog)
        assert " node_lists=failed " in summary and " failures=0/22 " in summary, "every link step still ran"
        assert "[LINK] 2d " in caplog.text, "the build went on to its last step"

    def test_a_failed_write_fails_the_run(self, monkeypatch, caplog):
        client = _Client({"ThreatActor": {"nodes": 3, "stale": 3}})
        with caplog.at_level(logging.INFO):
            ok, _sent = _run_build(monkeypatch, client, failing=(br._NODE_LIST_STEP["ThreatActor"],))
        assert ok is False
        assert " node_lists=failed " in _summary(caplog)

    @pytest.mark.parametrize("fails", [False, True], ids=["ok", "failed"])
    def test_every_nodes_fields_are_compiled_before_the_link_kinds(self, monkeypatch, caplog, fails):
        """The build compiles the fields of the nodes of every label from their open records. A batch that fails twice
        closes its nodes; the link kinds still run, but the build is no success: those nodes show no values."""
        client = _StrictClient(failing_label="Tool" if fails else None)

        def compile_kind(_client, spec, params, **_kw):
            client.events.append(("kind", spec.label))
            return link_compiler.CompileResult(kind=spec.label, pass_name="build")

        monkeypatch.setattr(link_compiler, "compile_kind", compile_kind)
        with caplog.at_level(logging.INFO):
            ok, _sent = _run_build(monkeypatch, client)
        assert ok is not fails
        assert f" node_view={'failed' if fails else 'ok'} " in _summary(caplog) and " failures=0/22 " in caplog.text
        steps = [event for event in client.events if event[0] in ("nodes", "closed", "kind")]
        compiled = [("nodes", label) for label in node_view.NODE_LABELS]
        if fails:
            compiled[-1:] = [("nodes", "Tool")] * 2 + [("closed", "Tool")]
        assert node_view.NODE_LABELS[-1] == "Tool"
        assert steps == compiled + [("kind", link_tlp.kind_label(kind)) for kind in link_tlp.COMPILED_KINDS]


# --------------------------------------------------------------------------- L4-T2: REPORT_ACTORS_QUERY


class TestReportActorsQuery:
    def test_it_reads_the_report_layer_and_the_actors_edges_at_every_level(self):
        """(a) the report links; (b) review finding 5: the pulses on the actors' OTX ``SOURCED_FROM`` edges, where the
        sync records the pulses an actor came from, since step 1c writes ``pulse_ids`` from the open reports only."""
        q = _squash(cta.REPORT_ACTORS_QUERY)
        a, _sep, b = q.partition(" UNION ")
        assert a.startswith("CALL () { MATCH (rp:ThreatReport)-[ra:REPORTS_ACTOR]->(a:ThreatActor)")
        assert "ra.edgeguard_managed = true" in a
        assert 'toString(rp.record_ref) STARTS WITH "alienvault_otx:"' in a
        assert 'RETURN substring(rp.record_ref, size("alienvault_otx:")) AS pid, a.name AS name' in a
        # every level: no level filter on either set, and no parameter at all (the callers pass none)
        assert "tlp" not in q.replace(link_records.RECORD_TLPS, "") and "$" not in q
        assert b.startswith('MATCH (a:ThreatActor)-[sf:SOURCED_FROM]->(s:Source) WHERE s.source_id = "alienvault_otx" ')
        assert "UNWIND CASE WHEN sf.source_refs IS NULL THEN [] " in b
        assert 'WHERE ref STARTS WITH "alienvault_otx:" RETURN substring(ref, size("alienvault_otx:")) AS pid, ' in b
        assert "pulse_ids" not in q, "no node list: step 1c writes it from the open report links only"

    def test_the_row_keeps_every_name_and_says_which_actors_have_no_source_left(self):
        q = _squash(cta.REPORT_ACTORS_QUERY)
        assert (
            "WITH pid, collect(DISTINCT name) AS names, "
            "collect(CASE WHEN stated IS NOT NULL THEN {name: name, stated: stated} END) AS left "
            "WITH collect(CASE WHEN size(names) > 1 OR size(left) > 0 "
            "THEN {pid: pid, names: names, left: left} END) AS reports, "
            "count(pid) AS pulses CALL () { MATCH (a:ThreatActor) WHERE NOT "
        ) in q
        assert q.endswith("AS actors } RETURN reports, pulses, actors")

    def test_the_build_logs_counts_only(self, caplog):
        """2026-12-19 (S2c): the link compiler's K5 reads the several-actor pulses once per pass
        (``link_kinds.read_k5_params``) and logs counts only, never a pulse id or an actor name."""
        import link_kinds as lk

        class _Several:
            def run_strict(self, query, params=None):
                if query == cta.REPORT_ACTORS_QUERY:
                    return [
                        {"reports": [{"pid": "pid-amber-0d1e", "names": ["turla", "gamaredon group"]}], "pulses": 3}
                    ]
                if query == lk.INDICATOR_MARKED_RECORDS_QUERY:
                    return [{"pulses": [], "indicators": 0, "doubtful": ["pid-doubtful-0d1f"], "malformed": 1}]
                if query == lk.PAIR_TABLE_QUERY:
                    return [{"malware": None, "malformed": 0}]
                return []

        with caplog.at_level(logging.DEBUG):
            values = lk.read_k5_params(_Several())
        assert "ATTRIBUTED_TO: 1 pulse(s) name several actors (0 marked on 0 indicator(s)), 1 may" in caplog.text
        assert not any(x in caplog.text for x in ("pid-amber-0d1e", "gamaredon", "pid-doubtful-0d1f"))
        assert values["k5_several_refs"] == ["alienvault_otx:pid-amber-0d1e"]


# --------------------------------------------------------------------------- L4-T3: check 19c


def _vfb():
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "verify_fresh_baseline_l4u", TESTS.parent / "scripts" / "verify_fresh_baseline.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _row(judged: int = 4, **changes: Any) -> Dict[str, Any]:
    """A row of ``link_tlp.otx_node_lists_query`` for one label."""
    row: Dict[str, Any] = {"nodes": judged, "kept": 0, "stale": 0, "pulse_ids_differ": 0,
                           "reported_techniques_differ": 0, "differ": 0, "examples": [], "kept_examples": []}  # fmt: skip
    row.update(changes)
    return row


class TestCheck19c:
    @pytest.mark.parametrize("label", LABELS)
    def test_the_check_reads_the_statement_step_1c_counts_with(self, label):
        """19c and step 1c share one statement and one recompute (no second copy that could drift)."""
        vfb = _vfb()
        assert vfb.OTX_NODE_LIST_LABELS == br._NODE_LIST_LABELS == link_tlp.OTX_NODE_LIST_LABELS == LABELS
        query = link_tlp.otx_node_lists_query(label)
        assert br._node_list_count_query(label) == query
        assert link_tlp.otx_node_list_values("n", "_nl_judged") in query
        assert link_tlp.otx_node_list_values("n", "") in br._node_list_inner()
        assert br._node_list_values("") == link_tlp.otx_node_list_values("n", "")
        source = inspect.getsource(vfb._otx_node_list_checks)
        assert "link_tlp.otx_node_lists_query(label)" in source and "otx_technique_check_params(levels)" in source

    @pytest.mark.parametrize("label", LABELS)
    def test_the_statement_compares_ids_and_projects_counts_and_uuids_only(self, label):
        query = _squash(link_tlp.otx_node_lists_query(label))
        assert "'" not in query
        for prop in ("title", "description", "name", "cited_names"):
            assert f".{prop}" not in query, prop
        assert query.startswith(f"MATCH (n:{label}) WHERE {_squash(link_tlp.otx_node_list_candidate('n'))} ")
        for part in (
            # the ids as a set: order and repeats do not count, a plain string is one id, null and [] name none
            "coalesce(apoc.coll.sort(apoc.coll.toSet([_nl_sp IN CASE WHEN n.pulse_ids IS NULL THEN [] "
            'WHEN valueType(n.pulse_ids) STARTS WITH "LIST" THEN n.pulse_ids ELSE [n.pulse_ids] END | '
            "toString(_nl_sp)])) = coalesce(_nl_pids, []), false) AS _nl_set_p",
            "= coalesce(_nl_tids, []), false) AS _nl_set_t",
            # every node step 1c judges (review findings 1, 3, 4)
            "RETURN count(n) AS nodes, ",
            # the nodes whose lists step 1c keeps (no OTX report node) are judged by no count below
            "sum(CASE WHEN _nl_judged THEN 0 ELSE 1 END) AS kept",
            "sum(CASE WHEN _nl_judged AND NOT _nl_same THEN 1 ELSE 0 END) AS stale",
            "sum(CASE WHEN _nl_judged AND NOT _nl_set_p THEN 1 ELSE 0 END) AS pulse_ids_differ",
            "sum(CASE WHEN _nl_judged AND NOT _nl_set_t THEN 1 ELSE 0 END) AS reported_techniques_differ",
            "sum(CASE WHEN _nl_judged AND NOT (_nl_set_p AND _nl_set_t) THEN 1 ELSE 0 END) AS differ",
            "collect(CASE WHEN _nl_judged AND NOT (_nl_set_p AND _nl_set_t) THEN n.uuid END)[..5] AS examples",
            "collect(CASE WHEN NOT _nl_judged THEN n.uuid END)[..5] AS kept_examples",
        ):
            assert part in query, part
        assert "AS judged" not in query and "held" not in query

    def test_the_verdict(self):
        vfb = _vfb()
        (ok, detail), (kept_ok, kept) = vfb.otx_node_lists_verdicts({"ThreatActor": _row(2), "Malware": _row(3)})
        assert (ok, kept_ok) == (True, None) and detail["judged_nodes"] == 5 and detail["defects"] == 0
        assert set(detail["by_label"]) == set(LABELS)
        assert (kept["lists_kept"], kept["examples"]) == (0, []) and kept["note"].startswith("not exercised")
        (ok, detail), _kept = vfb.otx_node_lists_verdicts({"ThreatActor": _row(0), "Malware": _row(0)})
        assert ok is None and detail["note"].startswith("not exercised")
        for key in ("pulse_ids_differ", "reported_techniques_differ"):
            bad = _row(differ=1, stale=1, examples=["u-m"], **{key: 1})
            (ok, detail), _kept = vfb.otx_node_lists_verdicts({"ThreatActor": _row(), "Malware": bad})
            assert ok is False and detail[key] == 1 and detail["defects"] == 1 and detail["examples"] == ["u-m"], key
        # the same ids in another order (an alias merge's union): shown, no defect
        (ok, detail), _kept = vfb.otx_node_lists_verdicts({"ThreatActor": _row(stale=3), "Malware": _row(stale=1)})
        assert ok is True and detail["order_only"] == 4 and detail["defects"] == 0

    def test_kept_nodes_are_not_judged_and_the_warning_names_them(self):
        """Fix review, finding 2 (O-7): while the OTX feed has no report node step 1c keeps every node's lists, so 19c
        judges none of them (informational, as when nothing is judged) and the warning check warns with their count
        and up to 5 uuids. A missing ``kept`` count fails both."""
        vfb = _vfb()
        rows = {
            "ThreatActor": _row(1, kept=1, kept_examples=["u-a"]),
            "Malware": _row(2, kept=2, kept_examples=["u-m1", "u-m2"]),
        }
        (ok, detail), (kept_ok, kept) = vfb.otx_node_lists_verdicts(rows)
        assert ok is None and detail["judged_nodes"] == 0 and detail["defects"] == 0
        assert detail["note"] == "not exercised: the OTX feed has no report node, so step 1c keeps every node's lists"
        assert kept_ok is False and kept == {"lists_kept": 3, "examples": ["u-a", "u-m1", "u-m2"]}
        # the reports are back: nothing is kept, the warning is informational again
        (ok, detail), (kept_ok, kept) = vfb.otx_node_lists_verdicts({"ThreatActor": _row(1), "Malware": _row(2)})
        assert (ok, kept_ok) == (True, None) and detail["judged_nodes"] == 3 and kept["lists_kept"] == 0
        missing = _row()
        del missing["kept"]
        (ok, _detail), (kept_ok, _kept) = vfb.otx_node_lists_verdicts({"ThreatActor": _row(), "Malware": missing})
        assert ok is False and kept_ok is False

    @pytest.mark.parametrize(
        "rows",
        [
            {"ThreatActor": _row()},
            {"ThreatActor": _row(), "Malware": {}},
            {"ThreatActor": _row(), "Malware": _row(differ=None)},
            {"ThreatActor": _row(), "Malware": _row(judged="4")},
            {"ThreatActor": _row(), "Malware": _row(judged=True)},
        ],
        ids=["no label", "empty row", "no differ", "not a number", "a bool"],
    )
    def test_a_missing_count_fails(self, rows):
        vfb = _vfb()
        (ok, _detail), _kept = vfb.otx_node_lists_verdicts(rows)
        assert ok is False

    def test_at_most_five_examples_over_both_labels(self):
        vfb = _vfb()
        many = [f"u-{i}" for i in range(5)]
        rows = {label: _row(differ=5, stale=5, pulse_ids_differ=5, examples=list(many) + [None]) for label in LABELS}
        (ok, detail), _kept = vfb.otx_node_lists_verdicts(rows)
        assert ok is False and detail["defects"] == 10 and detail["examples"] == many
        rows = {label: _row(5, kept=5, kept_examples=list(many)) for label in LABELS}
        _main, (kept_ok, kept) = vfb.otx_node_lists_verdicts(rows)
        assert kept_ok is False and (kept["lists_kept"], kept["examples"]) == (10, many)

    def test_the_acceptance_script_wires_19c_beside_19a_and_19b(self, monkeypatch):
        vfb = _vfb()
        levels = link_tlp.LinkLevels({"alienvault_otx:a1": "amber"}, {}, ())
        sent: List[Tuple[str, Any]] = []

        def one(statement, params=None):
            sent.append((statement, params))
            return _row(differ=1, stale=1, pulse_ids_differ=1, examples=["u-x"])

        monkeypatch.setattr(vfb, "_one", one)
        rep = vfb.Report()
        vfb._otx_node_list_checks(rep, levels)
        assert [s for s, _p in sent] == [link_tlp.otx_node_lists_query(label) for label in LABELS]
        assert all(p["link_levels"] == {"alienvault_otx:a1": "amber"} for _s, p in sent)
        by_name = {c["check"]: c for c in rep.checks}
        assert set(by_name) == {"otx_node_report_lists", "otx_node_lists_kept"}
        assert by_name["otx_node_report_lists"]["mandatory"] is True and by_name["otx_node_report_lists"]["ok"] is False
        assert by_name["otx_node_lists_kept"]["mandatory"] is False
        assert by_name["otx_node_lists_kept"]["ok"] is None, "no list is kept, no warning"
        assert [c["check"] for c in rep.failed] == ["otx_node_report_lists"]
        assert [c["check"] for c in rep.warnings] == []
        # the link-level checks run it with the levels map they read once
        calls: List[str] = []
        monkeypatch.setattr(vfb.link_tlp, "load_link_levels", lambda run: levels)
        monkeypatch.setattr(vfb, "_post", lambda statement, params=None: [])
        monkeypatch.setattr(vfb, "link_level_verdicts", lambda lv, rows: {})
        monkeypatch.setattr(vfb, "_otx_technique_checks", lambda r, lv: calls.append("19ab"))
        monkeypatch.setattr(vfb, "_otx_node_list_checks", lambda r, lv: calls.append("19c" if lv is levels else "?"))
        vfb._link_level_checks(vfb.Report())
        assert calls == ["19ab", "19c"]


# --------------------------------------------------------------------------- one writer of the node lists


class TestOneWriter:
    # A write of either list: ``<x>.pulse_ids = ...`` whatever names the node, a Cypher variable (``n``) or an f-string
    # field (``{node_var}``, the style of ``link_tlp``'s fragments; review finding 6). The token before the dot is
    # read apart, so a comparison inside ``coalesce(`` (``coalesce({n}.pulse_ids = _nl_pids, ...)``) stays a read.
    WRITE = re.compile(r"\.(pulse_ids|reported_techniques)\s*=(?!=)")
    TOKEN = re.compile(r"[\w{}]*$")

    @classmethod
    def writes(cls, text: str) -> List[str]:
        """Every write of a node list in *text*, as ``<token>.<list> =``."""
        found = []
        for match in cls.WRITE.finditer(text):
            before = text[max(0, match.start() - 80) : match.start()]
            token = cls.TOKEN.search(before)
            name = token.group(0) if token else ""
            if before[: len(before) - len(name)].endswith("coalesce("):
                continue
            found.append(name + match.group(0))
        return found

    def test_the_scan_finds_a_writer_in_any_style(self):
        """Review finding 6: the scan also finds a writer built with an f-string, as ``link_tlp``'s fragments are."""
        samples = {
            'f"SET {node_var}.pulse_ids = coalesce({node_var}.pulse_ids, []) + $extra_pulses"': [
                "{node_var}.pulse_ids ="
            ],
            '"SET m.pulse_ids = coalesce(m.pulse_ids, []) + $extra_pulses"': ["m.pulse_ids ="],
            'f"SET {n}.reported_techniques=$t, {n}.last_updated = datetime()"': ["{n}.reported_techniques="],
            'f"WITH {keep}, coalesce({n}.pulse_ids = _nl_pids, {n}.pulse_ids IS NULL AND _nl_pids IS NULL) "': [],
            '"coalesce(n.reported_techniques = _nl_tids, false)"': [],
            '"WHERE n.pulse_ids IS NOT NULL"': [],
        }
        for text, expected in samples.items():
            assert self.writes(text) == expected, text
        assert self.writes(inspect.getsource(link_tlp.otx_node_list_values)) == [], "the fragment only reads"

    def test_only_step_1c_writes_the_node_lists(self):
        """Build spec L4-2: step 1c is the only writer of ``pulse_ids`` and ``reported_techniques``. A Cypher write
        ``x.pulse_ids = ...`` anywhere else in the code (``src/``, ``scripts/``, ``dags/``, ``plugins/``; a comparison
        inside ``coalesce(`` is a read) fails. The scripts and the DAGs send Cypher too (2026-12-01)."""
        writes = []
        for folder in ("src", "scripts", "dags", "plugins"):
            for path in sorted((TESTS.parent / folder).rglob("*.py")):
                rel = path.relative_to(TESTS.parent).as_posix()
                writes.extend((rel, found) for found in self.writes(path.read_text(encoding="utf-8")))
        assert writes == [
            ("src/build_relationships.py", "n.pulse_ids ="),
            ("src/build_relationships.py", "n.reported_techniques ="),
        ]
        inner = br._node_list_inner()
        assert "SET n.pulse_ids = _nl_pids, n.reported_techniques = _nl_tids" in inner
        assert inspect.getsource(br).count("SET n.pulse_ids = ") == 1


# --------------------------------------------------------------------------- the readers of the lists (L4-4)


def script_constant(path: Path, name: str) -> str:
    """The string constant *name* of the script *path*, read without running the script."""
    import ast

    for node in ast.parse(path.read_text(encoding="utf-8")).body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            return ast.literal_eval(node.value)
    raise AssertionError(f"{name} not found in {path}")


class TestTheReaders:
    SCRIPT = TESTS.parent / "scripts" / "build_canonical_threat_actors.py"

    def test_the_actor_export_counts_the_open_pulses_and_says_so(self):
        """Build spec L4-4: ``scripts/build_canonical_threat_actors.py`` counts an actor's open pulses: the export
        counts its ``pulse_ids`` (which step 1c writes from the open report links), not the refs on its OTX edge
        (which name a restricted pulse too). Its docstring and the comment on the statement say so. The behaviour on
        a graph is ``test_the_actor_export_counts_the_open_pulses_only`` (live)."""
        import ast

        text = self.SCRIPT.read_text(encoding="utf-8")
        doc = " ".join((ast.get_docstring(ast.parse(text)) or "").split())
        assert (
            "pulse count (the open OTX pulses whose report names the actor: its ``pulse_ids``, which "
            "``build_relationships`` step 1c sets from the report links)"
        ) in doc
        comment = " ".join(text[: text.index("_EXPORT_CYPHER = ")].split("\n\n")[-1].replace("#", " ").split())
        assert "an open record states only (2026-12-24): the reference made from the export is public" in comment
        assert (
            "``pulses`` counts the node's ``pulse_ids``: the open OTX pulses whose report names the actor "
            "(2026-11-30, build spec L4-4: ``build_relationships`` step 1c; a restricted pulse is not counted)"
        ) in comment
        export = " ".join(script_constant(self.SCRIPT, "_EXPORT_CYPHER").split())
        assert "COUNT { UNWIND coalesce(a.pulse_ids, []) AS p RETURN DISTINCT p } AS pulses" in export
        assert "source_refs" not in export, "the edge refs name restricted pulses too"
        # 2026-12-24 (S5): a white or clear link has no ``tlp``
        assert export.count("AND (r.tlp IS NULL OR r.tlp IN ['white', 'clear', 'green']) | m.name]") == 2


# --------------------------------------------------------------------------- the docs (build spec "L4 docs")


class TestTheDocs:
    """Each document of "L4 docs" (and the runbook, the cloud-sync guide and the review rules, which name the step's
    lines, its effect on a copy and its single writer) states the current rule, a ``_Last updated`` not older than
    2026-11-30 and one History bullet of 2026-11-30 on the topic, without a PR number. The old rule is gone from the
    current text."""

    L4_DOCS = {
        "docs/KNOWLEDGE_GRAPH.md": (
            ("`n.pulse_ids[]` on `Malware` / `ThreatActor` nodes: the ids of the open OTX pulses (white, clear or "
             "green) whose report names the node through its EdgeGuard report link",
             "never a tactic id or an invalid one",
             # 2026-12-19 (S2c, follow-up e): no link writer reads the node lists; the link compiler reads the records
             "`build_relationships` step 1c writes them from the report links; the sync no longer writes them, and no "
             "link writer reads them (the link compiler reads the OTX records)",
             "A pulse that is not open adds nothing: a node never names a restricted pulse or the techniques it states",
             "Check 19c (`otx_node_report_lists`)",
             "step 2d takes as naming several actors both the pulses whose report links name several actors and the "
             "pulses marked there",
             "A pulse's actors are those its OTX report links with an EdgeGuard `REPORTS_ACTOR`, at any level",
             "A pair without a pulse id is dropped only when every pulse both nodes' OTX records cite names several "
             "actors",
             "the open pulses whose reports name it are in `n.pulse_ids[]` (build step 1c, from the report links)",
             # review findings 3 and 4: every node's lists follow the report links
             "Step 1c writes every such node, also one whose OTX edge names a pulse without a report node",
             "So a pulse whose record was deleted in MISP, or that turned amber, leaves the lists in the next build",
             # review finding 5: step 2d reads a pulse's actors from their OTX edges too
             "and the pulses on the actor's OTX `SOURCED_FROM` edge",
             # review finding 2: the stated spelling, and a revoked id without a node under its successor's id
             "The node properties `attack_ids` and `uses_techniques` keep the ids as the source gave them",
             "a revoked id whose successor has no technique node shows there as the successor's id",
             # fix review, finding 2 (O-7): no list is written while the OTX feed has no report node
             "While the OTX feed has no report node, step 1c writes no list and every node keeps the lists it has"),
            "OTX node lists: `n.pulse_ids[]` and `n.reported_techniques[]`",
        ),
        "docs/COLLECTORS.md": (
            ("`rt` stays in MISP; the graph takes a pulse's techniques from its report record",
             "The node's `reported_techniques` and `pulse_ids` come from the report links too (build step 1c",
             "the open pulses whose reports name it are in `n.pulse_ids[]`"),
            "OTX node lists: a node's `pulse_ids[]`",
        ),
        "docs/RESILMESH_INTEROPERABILITY.md": (
            ("`reported_techniques[]` (OTX pulse-level: the technique ids stated by the open OTX reports that name the "
             "actor, sorted, without tactic ids",
             "`pulse_ids[]` (the ids of the open OTX pulses, white, clear or green, whose report names the actor; a "
             "pulse that is not open is never listed",
             "`reported_techniques[]` and `pulse_ids[]` (as on `ThreatActor`, for the reports that name the malware)"),
            "Node lists (§3.1, a contract change)",
        ),
        "docs/ARCHITECTURE.md": (
            ("The node's own `reported_techniques` and `pulse_ids` come from the report links as well (step 1c)",
             "open OTX reports that name them (step 1c),"),
            "OTX node lists: a node's `reported_techniques` and `pulse_ids`",
        ),
        "docs/BASELINE_LAUNCH_CHECKLIST.md": (
            ("| OTX node lists (`otx_node_report_lists`; `otx_node_lists_kept` is **informational**) |",
             "19c judges every node step 1c judges and writes",
             "While the OTX feed has no report node, step 1c keeps every node's lists",
             "`otx_node_lists_kept` warns with their count (`lists_kept`)",
             "those on the OTX `SOURCED_FROM` edges of two or more such actors",
             "It reads the statement step 1c counts with, so the check and the writer judge the same lists",
             "is shown as `order_only`, no defect",
             "The pulses are step 2d's (`REPORT_ACTORS_QUERY`): those whose OTX report links two or more actor nodes "
             "that are several actors (EdgeGuard `REPORTS_ACTOR`, at any level)"),
            "OTX node lists: new row for 19c",
        ),
        "docs/RUNBOOK.md": (
            ("## OTX node lists (build step 1c)",
             "INFO `[OTX-NODE-LISTS] <label>: <n> node(s) judged; <s> take new lists from the report links`",
             "and from the actors' OTX `SOURCED_FROM` edges (the pulses MISP stored each actor from)",
             "`[OTX-NODE-LISTS] <label>: lists not judged (<error type>): the stored lists stay`",
             "`[OTX-NODE-LISTS] <label>: <k> node(s) keep their lists: the OTX feed has no report node: <uuids>`",
             "While the OTX feed has no report node, the step writes no list",
             "`node_lists=ok|failed`"),
            "OTX node lists: new section",
        ),
        "docs/CLOUD_SYNC.md": (
            ("when `build_relationships` step 1c sets a node's `pulse_ids` or `reported_techniques` to none",),
            "Recipe 1, node deltas",
        ),
        ".cursor/BUGBOT.md": (
            ("### OTX node lists have one writer", "`link_tlp.otx_node_lists_query`",
             "keeps a node's stored lists while the OTX feed has a report node",
             "flag a step 1c that writes lists then"),
            "New rule \"OTX node lists have one writer\"",
        ),
    }  # fmt: skip
    STALE = (
        "the OTX pulse whose attribute created the entity in MISP",
        "the pulse that first named it",
        "`reported_techniques[]` (OTX pulse-level), `pulse_ids[]`,",
        "both the pulses whose actor nodes are several actors",
        "a known limit to be closed by a per-pulse MISP record",
        "Actor/Malware → Technique from OTX pulse ids",
        "The pulses are step 2d's: those recorded on two or more actor nodes",
        # 2026-12-19 (S2c, follow-up e): the bare-pair rule and step 2d read the OTX records, not the node lists
        "before step 2d reads `pulse_ids`",
        "both nodes' `pulse_ids[]` share",
        # the rules the review of 2026-11-30 replaced (findings 2 to 5)
        "Node properties keep the ids as the source gave them (`attack_ids`, `reported_techniques`, `uses_techniques`)",
        "keeps its stored lists",
        "held (lists kept)",
        "cannot recompute",
        "whose stored lists step 1c keeps",
        "uncovered",
        # 2026-12-23 (S3-11): no node is held apart
        "otx_node_covered",
        "otx_node_lists_on_held_nodes",
        "held (written too)",
    )

    @pytest.mark.parametrize("path", sorted(L4_DOCS))
    def test_every_l4_doc_states_the_rule_and_its_history(self, path):
        terms, topic = self.L4_DOCS[path]
        text = (TESTS.parent / path).read_text(encoding="utf-8")
        main, _sep, history = text.partition("\n## History")
        flat = " ".join(main.split())
        for term in terms:
            assert " ".join(term.split()) in flat, (path, term)
        for stale in self.STALE:
            assert stale not in flat, (path, stale)
        (updated,) = re.findall(r"_Last updated: (\d{4}-\d{2}-\d{2})_", main)
        assert updated >= "2026-11-30", (path, updated)
        bullets = [b for b in re.split(r"\n(?=- \d{4}-\d{2}-\d{2} — )", history) if b.startswith("- 2026-11-30 — ")]
        on_topic = [b for b in bullets if topic in b]
        assert len(on_topic) == 1, (path, topic, len(on_topic))
        assert not re.search(r"#\d{2,}", on_topic[0]), "no PR numbers"

    def test_the_build_comment_of_step_1c_states_its_rule(self):
        """Fix review, findings 1 and 3: the comment at step 1c's call in ``build_relationships()`` states the current
        rule (every node it judges; none while the OTX feed has no report node)."""
        source = inspect.getsource(br.build_relationships)
        start = source.index("# 1c. The OTX node lists")
        end = source.index("node_lists_status = _otx_node_lists_step(", start)
        comment = " ".join(line.strip().lstrip("#").strip() for line in source[start:end].splitlines())
        assert "of every Malware and ThreatActor node it judges, from the report links" in comment
        assert "none while the OTX feed has no report node" in comment
        assert "covered" not in comment and "held" not in comment

    def test_the_runbook_names_the_lines_the_step_logs(self):
        source = inspect.getsource(br._otx_node_lists_step)
        assert '"[OTX-NODE-LISTS] %s: %d node(s) judged; %d take new lists from the report links"' in source
        assert '"[OTX-NODE-LISTS] %s: lists not judged (%s): the stored lists stay"' in source
        assert '"[OTX-NODE-LISTS] %s: %d node(s) keep their lists: the OTX feed has no report node: %s"' in source
