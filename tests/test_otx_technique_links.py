"""The technique links of steps 5, 5b, 6 and 6b without a database (2026-11-30, build spec L2).

Steps 5 and 6 write the ATT&CK ``EMPLOYS_TECHNIQUE`` / ``IMPLEMENTS_TECHNIQUE`` links with the feed-link level model
(``link_tlp``): the ATT&CK assertion is kept apart by its level and ``mitre_explicit`` follows the open-view rule.
Steps 5b and 6b derive the ``otx_pulse`` links from the report links (a pair is stated when one OTX report names both
ends) and replace the link's OTX part with the stating reports at each build. The levels map is read once before
step 1; without it no link step runs.

Here: the statement contract (L2-T1), the order and the failed levels read (L2-T3). The behaviour on a real Neo4j
(L2-T4, L2-T10 to L2-T23) is in ``tests/test_otx_technique_links_neo4j.py``.
"""

from __future__ import annotations

import ast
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

os.environ.setdefault("NEO4J_PASSWORD", "test-pw-otx-technique")
os.environ.setdefault("MISP_API_KEY", "test-key-otx-technique")

import build_relationships as br  # noqa: E402
import link_tlp  # noqa: E402
import relationship_provenance as rp  # noqa: E402

LABELS = ("ThreatActor", "Malware")
REPORTED = {"ThreatActor": "ThreatActor → Technique (reported)", "Malware": "Malware → Technique (reported)"}
EXPLICIT = {
    "ThreatActor": "ThreatActor → Technique (ATT&CK explicit)",
    "Malware": "Malware → Technique (MITRE explicit)",
}
REL = {"ThreatActor": "EMPLOYS_TECHNIQUE", "Malware": "IMPLEMENTS_TECHNIQUE"}
REPORT_LINK = {"ThreatActor": "REPORTS_ACTOR", "Malware": "REPORTS_MALWARE"}


def _squash(text: str) -> str:
    return " ".join(text.split())


# --------------------------------------------------------------------------- a recording client


class _Client:
    """A client that answers every read with one row of zeros and records what the build sends, in order."""

    def __init__(self, levels: Optional[link_tlp.LinkLevels] = None, fail_levels: bool = False) -> None:
        self.events: List[Tuple[str, str]] = []
        self.levels = levels if levels is not None else link_tlp.LinkLevels({"alienvault_otx:a1": "amber"}, {}, ())
        self.fail_levels = fail_levels
        self.closed = False

    def connect(self):
        return True

    def close(self):
        self.closed = True

    def read_link_levels(self):
        self.events.append(("levels", ""))
        if self.fail_levels:
            raise RuntimeError("database unavailable: secret-ish text that must not be logged")
        return self.levels

    def run(self, query, *args, **kwargs):
        self.events.append(("run", query))
        return [{"count": 0, "c": 0, "reports": [], "pulses": [], "indicators": 0, "pairs": 0, "restricted": 0}]


def _run_build(monkeypatch, client: _Client) -> Tuple[Any, List[Dict[str, Any]]]:
    """Run ``build_relationships()`` with *client*; every statement it hands to ``_safe_run_batched`` is recorded (and
    put in the client's event list), none runs."""
    sent: List[Dict[str, Any]] = []

    def batched(c, label, outer, inner, stats, key, batch_size=5000, skip_query=None, params=None):
        client.events.append(("step", label))
        sent.append(
            {"label": label, "outer": outer, "inner": inner, "skip": skip_query, "params": params, "batch": batch_size}
        )
        stats[key] = 0
        return True

    monkeypatch.setattr(br, "Neo4jClient", lambda: client)
    monkeypatch.setattr(br, "_safe_run_batched", batched)
    monkeypatch.setattr(br, "query_pause", lambda: None)
    return br.build_relationships(), sent


@pytest.fixture
def sent(monkeypatch):
    ok, statements = _run_build(monkeypatch, _Client())
    assert ok is True
    return {s["label"]: s for s in statements}


# --------------------------------------------------------------------------- L2-T1: the statement contract


class TestTheStatementContract:
    """Steps 5, 5b, 6 and 6b as ``build_relationships`` sends them."""

    @pytest.mark.parametrize("label", LABELS)
    def test_double_quotes_only(self, sent, label):
        for step in (REPORTED[label], EXPLICIT[label]):
            for part in ("outer", "inner", "skip"):
                assert "'" not in (sent[step][part] or ""), (step, part)

    @pytest.mark.parametrize("label", LABELS)
    def test_the_pairs_come_from_edgeguard_report_links_of_otx_reports(self, sent, label):
        inner = _squash(sent[REPORTED[label]]["inner"])
        assert f"MATCH (n)<-[_rs:{REPORT_LINK[label]}]-(rp:ThreatReport)-[rt:REPORTS_TECHNIQUE]->(t) " in inner
        assert (
            '_rs.edgeguard_managed = true AND rt.edgeguard_managed = true AND rp.record_ref STARTS WITH "alienvault_otx:" '
            "AND t:Technique"
        ) in inner
        outer = sent[REPORTED[label]]["outer"]
        assert outer.startswith(f"MATCH (n:{label}) WHERE EXISTS {{ MATCH (n)<-[_or:{REPORT_LINK[label]}]-")
        assert '_or.edgeguard_managed = true AND _orp.record_ref STARTS WITH "alienvault_otx:"' in outer
        # The summary read of the log line reads the same pairs.
        summary = br._reported_technique_summary(label)
        assert summary.count("_rs.edgeguard_managed = true AND rt.edgeguard_managed = true") == 2
        assert f"MATCH (:{label})-[r:{REL[label]}]->(:Technique)" in summary

    @pytest.mark.parametrize("label", LABELS)
    def test_the_starts_are_pinned(self, sent, label):
        assert sent[EXPLICIT[label]]["outer"].startswith(f"MATCH ({'a' if label == 'ThreatActor' else 'm'}:{label})")
        assert f"MERGE (n)-[r:{REL[label]}]->(t)" in sent[REPORTED[label]]["inner"]
        var = "a" if label == "ThreatActor" else "m"
        assert f"MERGE ({var})-[r:{REL[label]}]->(t)" in sent[EXPLICIT[label]]["inner"]

    @pytest.mark.parametrize("label", LABELS)
    def test_the_derivation_reads_no_node_property_nor_the_revoked_map(self, sent, label):
        step = sent[REPORTED[label]]
        for part in ("outer", "inner", "skip"):
            text = step[part] or ""
            assert "reported_techniques" not in text and "$revoked" not in text, part
        assert "revoked" not in step["params"]
        assert "r.cited_ids = CASE WHEN tid = _cited" not in step["inner"]  # no ``_cited_set``

    @pytest.mark.parametrize("label", LABELS)
    def test_no_accumulating_or_replacing_provenance_form(self, sent, label):
        accumulating = rp.prov_set("r")
        # ``inherited_prov_set(replace=True)`` unites the source links' lists from ``[] + coalesce(<link>.<field>, [])``
        assert "[] + coalesce(_x.sources, [])" in rp.inherited_prov_set("r", ["_x"], replace=True)
        for step in (REPORTED[label], EXPLICIT[label]):
            inner = sent[step]["inner"]
            assert accumulating not in inner, step
            assert "apoc.coll.toSet(coalesce(r.sources, []) + _feeds)" not in inner, step
            assert "[] + coalesce(" not in inner, step
            # every list goes through the split
            assert rp.split_prov_set("r") in inner and rp.attribute_tlp_set("r") in inner, step
            assert "SET r.tlp = " in inner, step

    @pytest.mark.parametrize("label", LABELS)
    def test_label_and_confidence_only_through_the_open_view_rule(self, sent, label):
        for step in (REPORTED[label], EXPLICIT[label]):
            inner = sent[step]["inner"]
            assert "ON CREATE" not in inner, step
            assert re.findall(r"r\.match_type = (\S+)", inner) == ["CASE"], step
            assert re.findall(r"r\.confidence_score = (\S+)", inner) == ["CASE"], step
            assert re.findall(r"r\.created_at = (\S+)", inner) == ["CASE"], step
        assert (
            rp.open_view_set("r", '"otx_pulse"', "0.6", "create", times=("created_at",))
            in sent[REPORTED[label]]["inner"]
        )
        cited = "CASE WHEN tid = _cited THEN [] ELSE [toString(_cited)] END"
        assert (
            rp.open_view_set("r", '"mitre_explicit"', "0.95", "explicit", cited=cited, times=("created_at",))
            in sent[EXPLICIT[label]]["inner"]
        )

    @pytest.mark.parametrize("label", LABELS)
    def test_the_otx_part_is_replaced_and_the_attack_part_recomputed(self, sent, label):
        inner = sent[REPORTED[label]]["inner"]
        kind = br._TECHNIQUE_KINDS[label]
        stated = (
            '[_c IN _stated | {feed: "alienvault_otx", refs: [_c.ref], events: _c.events, kind: "R", level: "white"}]'
        )
        expected = rp.split_with(
            f"{stated} + CASE WHEN {br._has_feed_part('r', 'mitre_attck')} THEN {br._mitre_candidates('n')} ELSE [] END",
            "r",
            "n, t, _stated, _otx_ev",
            replace_feeds=["alienvault_otx"],
            drop_events="_otx_ev",
        )
        assert expected in inner
        assert br._otx_events("n", label) + " AS _otx_node_ev" in inner
        assert f"WITH n, t, _stated, _prov_cands, r, _otx_node_ev + {br._cited_report_events('r')} AS _otx_ev " in inner
        assert '_osrc.source_id IN ["alienvault_otx"]' in inner
        assert f"[(n)<-[_orl:{REPORT_LINK[label]}]-(_orp:ThreatReport) WHERE _orl.edgeguard_managed = true" in inner
        assert rp.prov_with("n", rp.MITRE_FEEDS) in inner
        assert rp.link_tlp_set("r", kind, "n", "t") in inner
        assert "_lt_rp:ThreatReport" in inner  # the report join of the level

    @pytest.mark.parametrize("label", LABELS)
    def test_each_row_writes_in_its_own_subquery(self, sent, label):
        assert "CALL (n, t, _stated, _otx_node_ev, _prov_cands) {" in sent[REPORTED[label]]["inner"]
        var = "a" if label == "ThreatActor" else "m"
        assert f"CALL ({var}, t, _cited, tid, _prov_cands) {{" in sent[EXPLICIT[label]]["inner"]

    @pytest.mark.parametrize("label", LABELS)
    def test_the_attack_steps_split_one_assertion_per_edge(self, sent, label):
        inner = sent[EXPLICIT[label]]["inner"]
        var = "a" if label == "ThreatActor" else "m"
        assert rp.prov_with(var, rp.MITRE_FEEDS) in inner
        assert rp.split_with(br._mitre_candidates(var), "r", f"{var}, t, _cited, tid") in inner
        assert f"level: {var}.tlp}}] ELSE _prov_cands END" in inner
        assert "coalesce($revoked[toString(_cited)], _cited) AS tid" in inner
        assert rp.link_tlp_set("r", br._TECHNIQUE_KINDS[label], var, "t") in inner
        assert "revoked" in sent[EXPLICIT[label]]["params"]

    @pytest.mark.parametrize("label", LABELS)
    def test_the_cited_ids_rule(self, sent, label):
        inner = sent[REPORTED[label]]["inner"]
        assert br._reported_cited_set("r") in inner
        assert br._only_otx("_oo") + " AS _only_otx" in inner
        assert (
            '[_c IN _stated WHERE coalesce($link_levels[_c.ref], "white") IN ["clear", "green", "white"]] AS _open_stated'
            in inner
        )
        assert "cited: CASE WHEN rt.cited_ids IS NULL THEN []" in inner

    @pytest.mark.parametrize("label", LABELS)
    def test_batch_size_and_the_skip_count(self, sent, label):
        step = sent[REPORTED[label]]
        assert step["batch"] == br.REPORTED_TECHNIQUE_BATCH_SIZE == 500
        assert "sum(coalesce(rp.unresolved_techniques, 0)) AS c" in step["skip"]
        assert '_sr.edgeguard_managed = true AND rp.record_ref STARTS WITH "alienvault_otx:"' in step["skip"]
        assert br._SKIP_REASONS[br._TECHNIQUE_STAT_PREFIX[label] + "_reported"] == br._REPORTED_SKIP_REASON

    def test_every_result_is_read_by_the_client(self):
        """The new reads go through ``client.run`` / ``client.read_link_levels`` (each returns read records) or
        ``_safe_run_batched``; no statement is sent on a session here."""
        tree = ast.parse(inspect.getsource(br))
        calls = {
            node.func.attr
            for node in ast.walk(tree)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
        }
        assert "session" not in calls and "begin_transaction" not in calls
        for fn in (br._read_link_levels, br._log_reported_techniques):
            src = inspect.getsource(fn)
            assert "session" not in src and ".run(" not in src.replace("client.run(", "")

    def test_the_inner_statements_survive_the_apoc_quoting(self):
        """The inner statements go inside ``'...'`` of ``apoc.periodic.iterate``: no single quote, no backslash."""
        for label in LABELS:
            for text in (br._reported_technique_inner(label), br._attack_technique_inner(label)):
                assert "'" not in text and "\\" not in text


# --------------------------------------------------------------------------- L2-1: every step reads the levels map


class TestEveryStepGetsTheLevelsMap:
    def test_every_step_gets_link_levels(self, monkeypatch):
        levels = link_tlp.LinkLevels({"alienvault_otx:a1": "amber"}, {"alienvault_otx": ["alienvault_otx:gone"]}, ())
        ok, statements = _run_build(monkeypatch, _Client(levels))
        assert ok is True
        assert len(statements) == 19
        for s in statements:
            assert s["params"] is not None, s["label"]
            assert s["params"]["link_levels"] == {"alienvault_otx:a1": "amber", "alienvault_otx:gone": "amber"}, s[
                "label"
            ]

    def test_the_other_params_stay(self, monkeypatch):
        ok, statements = _run_build(monkeypatch, _Client())
        by = {s["label"]: s["params"] for s in statements}
        assert "revoked" in by["Indicator → Technique (attack_ids)"]
        assert "revoked" in by["Tool → Technique (MITRE explicit)"]
        assert "software_id_suffix" in by["Indicator → Malware (same pulse)"]
        assert "family_targets" in by["Indicator → Malware (family match)"]
        assert "several_actor_reports" in by["Malware → ThreatActor (same pulse)"]


# --------------------------------------------------------------------------- L2-T3: order and a failed levels read


NUMBERED = [
    "1",
    "1b",
    "2",
    "2b",
    "2c",
    "2d",
    "3a",
    "3b",
    "5",
    "5b",
    "6",
    "6b",
    "7a",
    "7b",
    "7c",
    "7d",
    "8",
    "9",
    "9b",
    "10",
]


class TestTheOrder:
    def test_levels_first_then_5_5b_6_6b(self, monkeypatch):
        client = _Client()
        ok, _ = _run_build(monkeypatch, client)
        assert ok is True
        events = client.events
        assert events[0] == ("levels", "")
        assert sum(1 for e in events if e[0] == "levels") == 1
        steps = [e[1] for e in events if e[0] == "step"]
        assert steps[0] == "Technique → Tactic"
        i = steps.index(EXPLICIT["ThreatActor"])
        assert steps[i : i + 4] == [
            EXPLICIT["ThreatActor"],
            REPORTED["ThreatActor"],
            EXPLICIT["Malware"],
            REPORTED["Malware"],
        ]
        # After each upsert of 5b and 6b: its counts (the [OTX-TECHNIQUE-LINKS] line), before the next step.
        for label in LABELS:
            at = events.index(("step", REPORTED[label]))
            assert events[at + 1] == ("run", br._reported_technique_summary(label))

    def test_a_failed_levels_read_fails_before_step_1(self, monkeypatch, caplog):
        client = _Client(fail_levels=True)
        with caplog.at_level(logging.DEBUG):
            ok, statements = _run_build(monkeypatch, client)
        assert ok is False
        assert statements == []
        assert [e for e in client.events if e[0] != "levels"] == []  # no statement at all
        assert client.closed is True
        errors = [r for r in caplog.records if r.levelno >= logging.ERROR]
        assert [r.getMessage() for r in errors] == ["[LINK-TLP] levels not readable (RuntimeError): no link step runs"]
        assert "secret-ish" not in caplog.text

    def test_a_client_without_the_strict_read_fails_closed(self, monkeypatch):
        class _NoStrict(_Client):
            read_link_levels = None  # type: ignore[assignment]

        client = _NoStrict()
        ok, statements = _run_build(monkeypatch, client)
        assert ok is False and statements == []

    def test_the_numbered_log_lines(self, monkeypatch, caplog):
        with caplog.at_level(logging.INFO, logger=br.logger.name):
            ok, _ = _run_build(monkeypatch, _Client())
        assert ok is True
        numbers = re.findall(r"\[LINK\] (\w+)/20 ", caplog.text)
        assert numbers == NUMBERED
        assert "failures=0/20" in caplog.text

    def test_the_levels_log_line_holds_counts_only(self, monkeypatch, caplog):
        levels = link_tlp.LinkLevels(
            {"alienvault_otx:a1": "amber", "alienvault_otx:g1": "green"},
            {"alienvault_otx": ["alienvault_otx:x"]},
            ("cisa_ics",),
        )
        with caplog.at_level(logging.INFO, logger=br.logger.name):
            ok, _ = _run_build(monkeypatch, _Client(levels))
        assert ok is True
        assert (
            "[LINK-TLP] levels map: 2 report ref(s) above white; 1 ref(s) without a report node; "
            "feeds without report nodes: cisa_ics"
        ) in caplog.text


# --------------------------------------------------------------------------- L2-10: the log line


class TestTheOtxTechniqueLine:
    def test_the_line_and_a_failed_count(self, caplog):
        class _Counts:
            def __init__(self, rows):
                self.rows = rows

            def run(self, query, params=None):
                return self.rows

        stats = br._StepStats()
        stats.created["malware_implements_technique_reported"] = 7
        with caplog.at_level(logging.INFO, logger=br.logger.name):
            br._log_reported_techniques(_Counts([{"pairs": 12, "reports": 3, "restricted": 2}]), stats, "Malware", {})
            br._log_reported_techniques(_Counts([]), stats, "ThreatActor", {})
        assert (
            "[OTX-TECHNIQUE-LINKS] IMPLEMENTS_TECHNIQUE: 12 pairs from 3 reports; 7 created; 2 with restricted refs; "
            "0 removed; 0 stripped; 0 nodes held"
        ) in caplog.text
        assert "[OTX-TECHNIQUE-LINKS] EMPLOYS_TECHNIQUE: counts not readable (RuntimeError)" in caplog.text
