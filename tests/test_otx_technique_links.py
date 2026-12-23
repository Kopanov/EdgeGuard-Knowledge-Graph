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
# The removal count of steps 5b and 6b with nothing to remove.
ZERO_REMOVAL = dict.fromkeys(br._REMOVAL_COUNT_KEYS, 0)
# 2026-11-30 (build spec L4-1): step 1c's counts (nothing to recompute)
ZERO_NODE_LISTS = dict.fromkeys(br._NODE_LIST_COUNT_KEYS, 0)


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
        # (and the removal count of steps 5b and 6b: nothing to remove)
        return [
            {
                "count": 0,
                "c": 0,
                "reports": [],
                "pulses": [],
                "indicators": 0,
                "pairs": 0,
                "restricted": 0,
                **ZERO_REMOVAL,
                **ZERO_NODE_LISTS,
            }
        ]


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
            "_rs.edgeguard_managed = true AND rt.edgeguard_managed = true AND toString(rp.record_ref) STARTS WITH "
            '"alienvault_otx:" AND t:Technique'
        ) in inner
        outer = sent[REPORTED[label]]["outer"]
        assert outer.startswith(f"MATCH (n:{label}) WHERE EXISTS {{ MATCH (n)<-[_or:{REPORT_LINK[label]}]-")
        assert '_or.edgeguard_managed = true AND toString(_orp.record_ref) STARTS WITH "alienvault_otx:"' in outer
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
            restricted_events_follow_entries=True,
        )
        assert expected in inner
        assert br._otx_events("n", label) + " AS _otx_node_ev" in inner
        # A pair a partner's link of the kind joins (no marker) gets no row: the partner's link is never matched.
        partner = f"EXISTS {{ MATCH (n)-[_pl:{kind[0]}]->(t) WHERE coalesce(_pl.edgeguard_managed, false) <> true }}"
        assert br._partner_link(label) == partner
        assert f"AS _stated WHERE NOT {partner} CALL (n, t, _stated, _otx_node_ev, _prov_cands) {{" in inner
        assert inner.index(partner) < inner.index(f"MERGE (n)-[r:{kind[0]}]->(t)")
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
        for fn in (
            br._read_link_levels,
            br._log_reported_techniques,
            br._removal_count_row,
            br._remove_unstated_technique_links,
            br._reported_technique_step,
        ):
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
        # 13; steps 1, 1b, 2d, 9, 9b and 10 are the link compiler's, which passes the map itself
        assert len(statements) == 13
        for s in statements:
            assert s["params"] is not None, s["label"]
            assert s["params"]["link_levels"] == {"alienvault_otx:a1": "amber", "alienvault_otx:gone": "amber"}, s[
                "label"
            ]

    def test_the_other_params_stay(self, monkeypatch):
        ok, statements = _run_build(monkeypatch, _Client())
        by = {s["label"]: s["params"] for s in statements}
        assert "revoked" in by["Indicator → Technique (attack_ids)"]
        assert "Tool → Technique (MITRE explicit)" not in by, "the link compiler's (``link_kinds.read_k16_params``)"
        # 2026-12-19 (S2c): the family and pair parameters of steps 9, 9b and 2d are the link compiler's K5 and K6
        # per-run values (``link_kinds.read_k5_params``, ``read_k6_params``)
        assert not {"Indicator → Malware (same pulse)", "Indicator → Malware (family match)"} & set(by)
        assert "Malware → ThreatActor (same pulse)" not in by


# --------------------------------------------------------------------------- L2-T3: order and a failed levels read


NUMBERED = [
    "1",  # 1 and 1b: one line, compiled in step 2d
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
    "9",  # 2026-12-19 (S2c): one line for 9 and 9b, both compiled in step 2d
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
        assert steps[0].startswith("Malware") or steps[0].startswith("ThreatActor"), steps[0]
        i = steps.index(EXPLICIT["ThreatActor"])
        assert steps[i : i + 4] == [
            EXPLICIT["ThreatActor"],
            REPORTED["ThreatActor"],
            EXPLICIT["Malware"],
            REPORTED["Malware"],
        ]
        # After each upsert of 5b and 6b: the removal count (nothing to remove here, so no B1 or B2), then the counts
        # of the [OTX-TECHNIQUE-LINKS] line, before the next step.
        for label in LABELS:
            at = events.index(("step", REPORTED[label]))
            assert events[at + 1] == ("run", br._removal_count(label))
            assert events[at + 2] == ("run", br._reported_technique_summary(label))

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


# --------------------------------------------------------------------------- L2-5: the removal statements (L2-T1)


def _removal_statements(label: str) -> Dict[str, str]:
    return {
        "count": br._removal_count(label),
        "b1": br._removal_outer(label, "b1"),
        "b2": br._removal_outer(label, "b2"),
        "strip": br._strip_inner(label),
        "delete": br._REMOVAL_DELETE_INNER,
    }


class TestTheRemovalStatements:
    """The count, B1 and B2 of steps 5b and 6b (build spec L2-5, L2-T1)."""

    @pytest.mark.parametrize("label", LABELS)
    def test_double_quotes_only_and_no_backslash(self, label):
        for name, text in _removal_statements(label).items():
            assert "'" not in text and "\\" not in text, name

    @pytest.mark.parametrize("label", LABELS)
    def test_the_candidates_are_unstated_edgeguard_links_with_an_otx_part(self, label):
        # The techniques the OTX reports state for the node, read once per node from the node (no per-link EXISTS).
        stated = (
            f"apoc.coll.toSet([(n)<-[_ur_rs:{REPORT_LINK[label]}]-(_ur_rp:ThreatReport)-[_ur_rt:REPORTS_TECHNIQUE]->"
            "(_ur_t:Technique) WHERE _ur_rs.edgeguard_managed = true AND _ur_rt.edgeguard_managed = true AND "
            'toString(_ur_rp.record_ref) STARTS WITH "alienvault_otx:" | elementId(_ur_t)])'
        )
        assert br._stated_techniques(label) == stated
        for name in ("count", "b1", "b2"):
            text = _removal_statements(label)[name]
            assert text.startswith(
                f"MATCH (n:{label})-[r:{REL[label]}]->(t:Technique) WHERE r.edgeguard_managed = true "
            )
            assert link_tlp.otx_part("r") in text, name
            assert f"WITH n, collect([r, t]) AS _links WITH n, _links, {stated} AS _sts " in text, name
            assert "EXISTS" not in text.split("AS _sts")[0], name
        assert (
            "[_l IN _links WHERE NOT elementId(_l[1]) IN _sts | _l[0]] AS _cands" in _removal_statements(label)["count"]
        )
        for name in ("b1", "b2"):
            assert (
                "UNWIND _links AS _l WITH n, _sts, _l[0] AS r, _l[1] AS t WHERE NOT elementId(t) IN _sts AND "
                in (_removal_statements(label)[name])
            )

    @pytest.mark.parametrize("label", LABELS)
    def test_only_covered_nodes_lose_links(self, label):
        covered = link_tlp.otx_node_covered("n")
        statements = _removal_statements(label)
        for name in ("b1", "b2"):
            assert f"WITH n, collect(r) AS _rl WHERE {covered} UNWIND _rl AS r RETURN r" in statements[name], name
        assert f"CASE WHEN size(_cands) = 0 THEN true ELSE {covered} END AS _covered" in statements["count"]
        assert "collect(CASE WHEN NOT _covered THEN n.uuid END)[..5] AS held_examples" in statements["count"]

    @pytest.mark.parametrize("label", LABELS)
    def test_b1_needs_otx_only_the_label_and_no_claim_or_attribute_level(self, label):
        b1 = _removal_statements(label)["b1"]
        assert 'coalesce(r.match_type, "") = "otx_pulse" AND r.claim_tlps IS NULL AND r.attribute_tlp IS NULL' in b1
        assert br._stored_otx_only("r") in b1
        # No OTX row without a ref (an entry keyed by the feed alone) either.
        assert br._otx_report_entries_only("r") in b1
        assert 'STARTS WITH "alienvault_otx:")' in br._otx_report_entries_only("r")
        assert br._removal_b2("r") == f"NOT ({br._removal_b1('r')}) AND NOT ({br._removal_left('r')})"
        assert br._removal_b2("r") in _removal_statements(label)["b2"]
        assert _removal_statements(label)["delete"] == "WITH $r AS r DELETE r"
        count = _removal_statements(label)["count"]
        for part in (br._removal_b1("_c"), br._removal_b2("_c"), br._removal_left("_c")):
            assert part in count

    def test_left_alone_another_label_or_a_strip_that_changes_nothing(self):
        left = br._removal_left("r")
        changes = br._strip_changes("r")
        assert left.startswith(f"NOT ({br._removal_b1('r')}) AND (NOT {changes} ")
        assert f'OR ({br._stored_otx_only("r")} AND coalesce(r.match_type, "") <> "otx_pulse"))' in left
        # The strip changes something: an OTX ref, an OTX restricted entry, or the feed in sources that L1's bare-feed
        # rule does not keep (an open OTX row without a ref, every other source curated).
        assert "any(_sc_x IN " in changes and 'WHERE toString(_sc_x) STARTS WITH "alienvault_otx:")' in changes
        assert 'STARTS WITH "alienvault_otx:")' in changes.split("OR any(_sc_e IN ")[1]
        assert "r.attribute_tlp IS NOT NULL" in changes
        assert f'_sc_s = "alienvault_otx" OR _sc_s IN {br._CURATED_LIST}' in changes

    def test_the_otx_part_is_the_specs(self):
        part = link_tlp.otx_part("r")
        assert part.startswith('("alienvault_otx" IN ')
        assert 'WHERE toString(_op_x) STARTS WITH "alienvault_otx:")' in part
        # An entry keyed by the feed alone is no OTX part.
        assert 'STARTS WITH "alienvault_otx:"))' in part.split("_op_e IN ")[1]

    def test_otx_only_reads_every_list_and_the_claims(self):
        only = br._stored_otx_only("r")
        assert only.startswith("(r.claim_tlps IS NULL ")
        assert 'WHERE _so_s = "alienvault_otx"' in only
        assert 'WHERE toString(_so_x) STARTS WITH "alienvault_otx:"' in only
        assert '= "alienvault_otx"))' in only and "r.restricted_refs" in only

    @pytest.mark.parametrize("label", LABELS)
    def test_the_strip_uses_the_upserts_pieces_with_no_stating_report(self, label):
        strip = _removal_statements(label)["strip"]
        kind = br._TECHNIQUE_KINDS[label]
        assert strip.startswith("WITH $r AS r WITH r, startNode(r) AS n, endNode(r) AS t ")
        assert rp.prov_with("n", rp.MITRE_FEEDS, carry="r, t") in strip
        expected = rp.split_with(
            f"CASE WHEN {br._has_feed_part('r', 'mitre_attck')} THEN {br._mitre_candidates('n')} ELSE [] END",
            "r",
            "n, t, _otx_ev",
            replace_feeds=["alienvault_otx"],
            drop_events="_otx_ev",
            restricted_events_follow_entries=True,
        )
        assert expected in strip
        assert f"{br._otx_events('n', label)} + {br._cited_report_events('r')} AS _otx_ev" in strip
        assert rp.split_prov_set("r") in strip and rp.attribute_tlp_set("r") in strip
        assert "SET " + rp.link_tlp_set("r", kind, "n", "t") in strip
        assert rp.prov_set("r") not in strip and "[] + coalesce(" not in strip
        assert "reported_techniques" not in strip and "$revoked" not in strip and "ON CREATE" not in strip
        assert "r.cited_ids" not in strip and "r.created_at" not in strip
        relabel = '(_old_match_type = "otx_pulse" AND _rl_label IS NOT NULL)'
        assert f"r.match_type = CASE WHEN {relabel} THEN _rl_label ELSE _old_match_type END" in strip
        assert f"r.confidence_score = CASE WHEN {relabel} THEN CASE _rl_label " in strip

    def test_the_relabel_names_what_remains(self):
        from source_registry import curated_label_for

        text = br._relabel_label("_ev", "_pkg")
        assert text.startswith('CASE WHEN "mitre_attck" IN _ev THEN "mitre_explicit" ')
        for source in link_tlp.CURATED_SOURCES:
            assert f'WHEN "{source}" THEN "{curated_label_for(source)}"' in text
        # A curated claim takes the label of its package's event, else its own source's.
        assert "THEN coalesce(_pkg, CASE head(apoc.coll.sort([_rl_x IN _ev WHERE _rl_x IN " in text
        assert 'WHEN any(_rl_y IN _ev WHERE _rl_y <> "alienvault_otx") THEN "misp_attribute_tag" ELSE null END' in text
        strip = br._strip_inner("Malware")
        assert (
            'CASE _rl_label WHEN "misp_attribute_tag" THEN 0.3 WHEN "mitre_explicit" THEN 0.95 ELSE 0.85 END' in strip
        )
        # The evidence: the open feeds when an open assertion remains, else the feeds of the restricted entries and
        # the claims.
        assert "CASE WHEN size(_n_sources) > 0 THEN _n_sources ELSE [_rl_e IN _n_entries | " in strip
        assert "[_rl_c IN coalesce(_n_claims, []) | " in strip
        # The package label: the label of a package event the link holds ($package_labels).
        assert (
            "head(apoc.coll.sort([_rl_v IN [_rl_w IN _n_events + coalesce(_n_revents, []) | toString(_rl_w)] "
            "WHERE $package_labels[_rl_v] IS NOT NULL | $package_labels[_rl_v]])) AS _rl_pkg "
        ) in strip
        assert br._relabel_label("_rl_ev", "_rl_pkg") + " AS _rl_label " in strip

    def test_the_package_labels(self):
        from source_registry import curated_label_for

        query = br._package_labels_query()
        assert "'" not in query and "\\" not in query
        assert br._PACKAGE_LABELS == tuple(sorted({curated_label_for(s) for s in link_tlp.CURATED_SOURCES}))
        for label in LABELS:
            assert f"MATCH (:{label})-[r:{REL[label]}]->(:Technique) WHERE r.edgeguard_managed = true " in query
        assert query.count(" UNION ALL ") == 1 and query.endswith("RETURN event, label, count(*) AS links")
        # links that curated claims alone assert: every source, ref and restricted entry a curated one
        assert f"WHERE _pl_s IN {br._CURATED_LIST})" in query
        assert "_pl_x IN " in query and "_pl_e IN " in query

        class _Rows:
            def __init__(self, rows):
                self.rows = rows

            def run(self, query, params=None):
                if isinstance(self.rows, Exception):
                    raise self.rows
                return self.rows

        rows = [
            {"event": "381", "label": "coreideas_curated", "links": 72},
            {"event": "381", "label": "curated_other", "links": 3},
            {"event": "380", "label": "curated_other", "links": 2},
            {"event": "380", "label": "coreideas_curated", "links": 2},  # a tie: the first in sorted order
            {"event": "382", "label": "otx_pulse", "links": 9},  # not a package label
            {"event": None, "label": "coreideas_curated", "links": 1},
        ]
        assert br._package_labels(_Rows(rows), "EMPLOYS_TECHNIQUE", {}) == {
            "380": "coreideas_curated",
            "381": "coreideas_curated",
        }
        assert br._package_labels(_Rows([]), "EMPLOYS_TECHNIQUE", {}) == {}
        assert br._package_labels(_Rows(RuntimeError("down")), "EMPLOYS_TECHNIQUE", {}) == {}

    def test_the_coverage_fragment(self):
        covered = link_tlp.otx_node_covered("n")
        assert "'" not in covered
        assert '[(n)-[_cv_sf:SOURCED_FROM]->(_cv_s:Source) WHERE _cv_s.source_id = "alienvault_otx" |' in covered
        assert "[(n)<-[_cv_r:REPORTS_ACTOR|REPORTS_MALWARE]-(_cv_rp:ThreatReport) " in covered
        assert "_cv_r.edgeguard_managed = true AND _cv_rp.links_pending = false | _cv_rp.record_ref]" in covered
        assert 'NOT toString(_cv_x) STARTS WITH "alienvault_otx:" OR toString(_cv_x) IN _cv_c' in covered
        # The OTX refs the node's technique links cite need a report node whose links are written (a record deleted
        # in MISP that only a link cites holds the node too).
        assert (
            "[(n)-[_cv_lk:EMPLOYS_TECHNIQUE|IMPLEMENTS_TECHNIQUE]->(:Technique) WHERE _cv_lk.edgeguard_managed = true |"
            in covered
        )
        assert (
            "AND all(_cv_y IN apoc.coll.toSet(reduce(_cv_b = [], _cv_m IN " in covered
            and 'WHERE NOT toString(_cv_y) STARTS WITH "alienvault_otx:" OR toString(_cv_y) IN _cv_c '
            "OR EXISTS { MATCH (_cv_q:ThreatReport {record_ref: toString(_cv_y)}) WHERE _cv_q.links_pending = false })"
            in covered
        )
        assert link_tlp.OTX_REF_PREFIX == br._OTX_PREFIX == "alienvault_otx:"
        assert br._TECHNIQUE_KINDS is link_tlp.OTX_TECHNIQUE_KINDS

    def test_the_removals_are_no_link_steps(self):
        for prefix in br._TECHNIQUE_STAT_PREFIX.values():
            for key in ("otx_removed", "otx_stripped", "removal_held_nodes", "removal_refused"):
                assert f"{prefix}_{key}" in br._NOT_LINK_STEPS


# --------------------------------------------------------------------------- L2-T2: the guards


class _Counts:
    """A client for the removal alone: the count statement answers *counts* (None: no row), anything else one row."""

    def __init__(self, counts: Optional[Dict[str, Any]] = None) -> None:
        self.counts = counts
        self.queries: List[str] = []

    def run(self, query, params=None):
        self.queries.append(query)
        if query in (br._removal_count(label) for label in LABELS):
            if self.counts is None:
                return []
            return [{**ZERO_REMOVAL, "held_examples": [], **self.counts}]
        return [{"pairs": 0, "reports": 0, "restricted": 0}]


def _removal(monkeypatch, counts, share: Optional[str] = None, fail: Tuple[str, ...] = (), label: str = "Malware"):
    """Run the removal of step 6b (*label* Malware) with *counts*; ``_safe_run_batched`` is recorded and fails for
    the labels in *fail*. Returns (ok, the labels sent, stats, client)."""
    if share is None:
        monkeypatch.delenv("EDGEGUARD_OTX_TECHNIQUE_REMOVAL_MAX_SHARE", raising=False)
    else:
        monkeypatch.setenv("EDGEGUARD_OTX_TECHNIQUE_REMOVAL_MAX_SHARE", share)
    sent: List[str] = []

    def batched(c, step, outer, inner, stats, key, batch_size=5000, skip_query=None, params=None):
        sent.append(step)
        stats[key] = (counts or {}).get("b1" if key.endswith("_removed") else "b2", 0)
        return step not in fail

    monkeypatch.setattr(br, "_safe_run_batched", batched)
    client = _Counts(counts)
    stats = br._StepStats()
    ok = br._remove_unstated_technique_links(client, stats, label, {"link_levels": {}})
    return ok, sent, stats, client


def _refused_total(rel_type: str) -> float:
    from prometheus_client import REGISTRY

    return REGISTRY.get_sample_value("edgeguard_otx_technique_link_removal_refused_total", {"rel_type": rel_type}) or 0


class TestTheGuards:
    B1, B2 = br._REMOVAL_LABELS["Malware"]

    def test_a_share_of_zero_sends_no_removal_and_is_no_failure(self, monkeypatch, caplog):
        with caplog.at_level(logging.INFO, logger=br.logger.name):
            ok, sent, stats, client = _removal(monkeypatch, {"otx_links": 10, "b1": 2, "b2": 1}, share="0")
        assert ok is True and sent == []
        assert client.queries == [br._removal_count("Malware")], "the count is read; no removal statement"
        assert (
            "[OTX-TECHNIQUE-LINKS] IMPLEMENTS_TECHNIQUE: removal is off (EDGEGUARD_OTX_TECHNIQUE_REMOVAL_MAX_SHARE=0); "
            "3 link(s) without a stating report stay"
        ) in caplog.text
        assert (
            stats["malware_implements_technique_otx_removed"],
            stats["malware_implements_technique_otx_stripped"],
        ) == (
            0,
            0,
        )
        assert stats["malware_implements_technique_removal_refused"] == 0

    def test_a_share_of_one_always_removes(self, monkeypatch):
        ok, sent, stats, _ = _removal(monkeypatch, {"otx_links": 10, "b1": 9, "b2": 1}, share="1")
        assert ok is True and sent == [self.B1, self.B2]
        assert stats["malware_implements_technique_otx_removed"] == 9
        assert stats["malware_implements_technique_otx_stripped"] == 1

    def test_over_the_share_nothing_is_sent_the_step_fails_and_the_metric_counts(self, monkeypatch, caplog):
        before = _refused_total("IMPLEMENTS_TECHNIQUE")
        with caplog.at_level(logging.INFO, logger=br.logger.name):
            ok, sent, stats, _ = _removal(monkeypatch, {"otx_links": 10, "b1": 1, "b2": 0})  # default 0.05
        assert ok is False and sent == []
        errors = [r.getMessage() for r in caplog.records if r.levelno >= logging.ERROR]
        assert errors == [
            "[OTX-TECHNIQUE-LINKS] IMPLEMENTS_TECHNIQUE: 1 of 10 links lost every report statement (above 0.05); "
            "removal skipped"
        ]
        assert _refused_total("IMPLEMENTS_TECHNIQUE") == before + 1
        assert stats["malware_implements_technique_removal_refused"] == 1
        assert stats["malware_implements_technique_otx_removed"] == 0

    def test_at_the_share_it_removes(self, monkeypatch):
        ok, sent, _, _ = _removal(monkeypatch, {"otx_links": 20, "b1": 1, "b2": 0})  # 1 = 0.05 x 20: not above
        assert ok is True and sent == [self.B1]
        ok, sent, _, _ = _removal(monkeypatch, {"otx_links": 20, "b1": 0, "b2": 2})
        assert ok is False and sent == []

    def test_nothing_to_remove_sends_nothing(self, monkeypatch):
        ok, sent, _, _ = _removal(monkeypatch, {"otx_links": 0})
        assert ok is True and sent == []

    @pytest.mark.parametrize("counts, error", [(None, "RuntimeError"), ({"b1": None}, "ValueError")])
    def test_a_count_that_cannot_be_read_removes_nothing_and_fails(self, monkeypatch, caplog, counts, error):
        ok, sent, _, _ = _removal(monkeypatch, counts, share="1")
        assert ok is False and sent == []
        assert f"[OTX-TECHNIQUE-LINKS] IMPLEMENTS_TECHNIQUE: removal not judged ({error}): no link is removed" in (
            caplog.text
        )

    def test_a_failed_b1_sends_no_b2(self, monkeypatch):
        ok, sent, _, _ = _removal(monkeypatch, {"otx_links": 10, "b1": 1, "b2": 1}, share="1", fail=(self.B1,))
        assert ok is False and sent == [self.B1]
        ok, sent, _, _ = _removal(monkeypatch, {"otx_links": 10, "b1": 1, "b2": 1}, share="1", fail=(self.B2,))
        assert ok is False and sent == [self.B1, self.B2]

    def test_held_nodes_and_links_left_alone_are_counted_and_named_by_uuid(self, monkeypatch, caplog):
        counts = {"otx_links": 10, "held_nodes": 2, "held_links": 3, "held_examples": ["u-1", "u-2"], "left_alone": 1}
        with caplog.at_level(logging.INFO, logger=br.logger.name):
            ok, sent, stats, _ = _removal(monkeypatch, counts, share="1", label="ThreatActor")
        assert ok is True and sent == []
        assert stats["employs_technique_removal_held_nodes"] == 2
        assert "[OTX-TECHNIQUE-LINKS] EMPLOYS_TECHNIQUE: 2 node(s) held" in caplog.text
        assert "their 3 link(s) without a stating report stay; e.g. u-1, u-2" in caplog.text
        assert "[OTX-TECHNIQUE-LINKS] EMPLOYS_TECHNIQUE: 1 link(s) whose OTX part no report states are left alone" in (
            caplog.text
        )

    def test_a_failed_upsert_removes_nothing(self, monkeypatch, caplog):
        def batched(c, step, outer, inner, stats, key, batch_size=5000, skip_query=None, params=None):
            sent.append(step)
            return False

        sent: List[str] = []
        monkeypatch.setattr(br, "_safe_run_batched", batched)
        monkeypatch.setenv("EDGEGUARD_OTX_TECHNIQUE_REMOVAL_MAX_SHARE", "1")
        client = _Counts({"otx_links": 10, "b1": 5})
        stats = br._StepStats()
        with caplog.at_level(logging.INFO, logger=br.logger.name):
            ok = br._reported_technique_step(client, stats, "Malware", "o", "i", "s", {"link_levels": {}})
        assert ok is False and sent == [REPORTED["Malware"]]
        assert br._removal_count("Malware") not in client.queries
        assert "[OTX-TECHNIQUE-LINKS] IMPLEMENTS_TECHNIQUE: the upsert failed; no link is removed in this run" in (
            caplog.text
        )
        assert "[OTX-TECHNIQUE-LINKS] IMPLEMENTS_TECHNIQUE: 0 pairs from 0 reports" in caplog.text

    @pytest.mark.parametrize("value, share", [("0.2", 0.2), ("0", 0.0), ("1", 1.0), ("abc", 0.05), ("1.5", 0.05),
                                              ("-0.1", 0.05), ("nan", 0.05), ("", 0.05)])  # fmt: skip
    def test_the_setting(self, monkeypatch, value, share):
        from config import otx_technique_removal_max_share

        monkeypatch.setenv("EDGEGUARD_OTX_TECHNIQUE_REMOVAL_MAX_SHARE", value)
        assert otx_technique_removal_max_share() == share

    def test_a_refused_removal_fails_the_build(self, monkeypatch, caplog):
        class _Refusing(_Client):
            def run(self, query, *args, **kwargs):
                if query == br._removal_count("Malware"):
                    self.events.append(("run", query))
                    return [{**ZERO_REMOVAL, "otx_links": 10, "b1": 3, "held_examples": []}]
                return super().run(query, *args, **kwargs)

        monkeypatch.delenv("EDGEGUARD_OTX_TECHNIQUE_REMOVAL_MAX_SHARE", raising=False)
        with caplog.at_level(logging.INFO, logger=br.logger.name):
            ok, statements = _run_build(monkeypatch, _Refusing())
        assert ok is False
        assert "failures=1/20" in caplog.text
        assert "malware_implements_technique_removal_refused=1/-" in caplog.text
        assert all(s["label"] not in br._REMOVAL_LABELS["Malware"] for s in statements)


class TestTheOrderWithRemovals:
    def test_upsert_count_b1_b2_then_the_line(self, monkeypatch):
        class _Removing(_Client):
            def run(self, query, *args, **kwargs):
                if query in (br._removal_count(label) for label in LABELS):
                    self.events.append(("run", query))
                    return [{**ZERO_REMOVAL, "otx_links": 10, "b1": 1, "b2": 1, "held_examples": []}]
                return super().run(query, *args, **kwargs)

        monkeypatch.setenv("EDGEGUARD_OTX_TECHNIQUE_REMOVAL_MAX_SHARE", "1")
        client = _Removing()
        ok, sent = _run_build(monkeypatch, client)
        assert ok is True
        for label in LABELS:
            at = client.events.index(("step", REPORTED[label]))
            b1, b2 = br._REMOVAL_LABELS[label]
            assert client.events[at + 1 : at + 6] == [
                ("run", br._removal_count(label)),
                ("step", b1),
                ("run", br._package_labels_query()),
                ("step", b2),
                ("run", br._reported_technique_summary(label)),
            ]
        by = {s["label"]: s for s in sent}
        for label in LABELS:
            b1, b2 = br._REMOVAL_LABELS[label]
            assert (by[b1]["outer"], by[b1]["inner"]) == (br._removal_outer(label, "b1"), br._REMOVAL_DELETE_INNER)
            assert (by[b2]["outer"], by[b2]["inner"]) == (br._removal_outer(label, "b2"), br._strip_inner(label))
            assert by[b2]["batch"] == br.REPORTED_TECHNIQUE_BATCH_SIZE
            assert by[b1]["params"]["link_levels"] == by[b2]["params"]["link_levels"] == {"alienvault_otx:a1": "amber"}
            # the strip gets the package labels (none here: the fake answers rows without an event)
            assert by[b2]["params"]["package_labels"] == {} and "package_labels" not in by[b1]["params"]
        # The 5b / 6b steps stay one numbered step each.
        steps = [e[1] for e in client.events if e[0] == "step"]
        assert steps.index(EXPLICIT["Malware"]) == steps.index(br._REMOVAL_LABELS["ThreatActor"][1]) + 1


# --------------------------------------------------------------------------- L2-T5: the verdicts of 19a, 19b and 18c


def _vfb():
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "verify_fresh_baseline_l2u", TESTS.parent / "scripts" / "verify_fresh_baseline.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _complete_row(pairs: int = 5, **changes: Any) -> Dict[str, Any]:
    row = {"report_nodes": 3, "pairs": pairs, "pairs_without_link": 0, "links_missing_a_stating_record": 0,
           "examples": []}  # fmt: skip
    row.update(changes)
    return row


def _supported_row(judged: int = 5, **changes: Any) -> Dict[str, Any]:
    row = {"judged": judged, "defects": 0, "unsupported": 0, "cites_a_non_stating_record": 0, "sources_disagree": 0,
           "examples": [], "held_links": 0, "held_defects": 0, "held_examples": []}  # fmt: skip
    row.update(changes)
    return row


class TestTheOtxTechniqueVerdicts:
    def test_19a(self):
        vfb = _vfb()
        ok, detail = vfb.otx_technique_complete_verdict({"ThreatActor": _complete_row(2), "Malware": _complete_row(3)})
        assert ok is True and detail["pairs"] == 5 and detail["defects"] == 0
        assert set(detail["by_type"]) == {"EMPLOYS_TECHNIQUE", "IMPLEMENTS_TECHNIQUE"}
        ok, detail = vfb.otx_technique_complete_verdict({"ThreatActor": _complete_row(0), "Malware": _complete_row(0)})
        assert ok is None and detail["note"].startswith("not exercised")
        for key in ("pairs_without_link", "links_missing_a_stating_record"):
            bad = _complete_row(examples=["u-m -> T1566"], **{key: 1})
            ok, detail = vfb.otx_technique_complete_verdict({"ThreatActor": _complete_row(), "Malware": bad})
            assert ok is False and detail["defects"] == 1 and detail["examples"] == ["u-m -> T1566"], key
        # a missing count, or a missing label, fails
        ok, _ = vfb.otx_technique_complete_verdict({"ThreatActor": _complete_row(), "Malware": {"pairs": 3}})
        assert ok is False
        ok, _ = vfb.otx_technique_complete_verdict({"ThreatActor": _complete_row()})
        assert ok is False

    def test_19b_and_the_held_warning(self):
        vfb = _vfb()
        (ok, detail), (held_ok, held) = vfb.otx_technique_supported_verdicts(
            {"ThreatActor": _supported_row(1), "Malware": _supported_row(4)}
        )
        assert (ok, held_ok) == (True, None) and detail["judged_links"] == 5
        assert held["note"].startswith("not exercised")
        (ok, _), _held = vfb.otx_technique_supported_verdicts(
            {"ThreatActor": _supported_row(0), "Malware": _supported_row(0)}
        )
        assert ok is None
        for key in ("unsupported", "cites_a_non_stating_record", "sources_disagree"):
            bad = _supported_row(defects=1, examples=["u-a -> T1059"], **{key: 1})
            (ok, detail), _held = vfb.otx_technique_supported_verdicts(
                {"ThreatActor": bad, "Malware": _supported_row()}
            )
            assert ok is False and detail[key] == 1 and detail["examples"] == ["u-a -> T1059"], key
        # a held node: its links are a warning, never a failure of 19b
        held_row = _supported_row(held_links=2, held_defects=1, held_examples=["u-m -> T1566"])
        (ok, _), (held_ok, held) = vfb.otx_technique_supported_verdicts(
            {"ThreatActor": _supported_row(), "Malware": held_row}
        )
        assert ok is True and held_ok is False
        assert (held["links_on_held_nodes"], held["would_fail"], held["examples"]) == (2, 1, ["u-m -> T1566"])
        (_m, _d), (held_ok, _h) = vfb.otx_technique_supported_verdicts(
            {"ThreatActor": _supported_row(), "Malware": _supported_row(held_links=2)}
        )
        assert held_ok is True
        # missing counts fail both
        (ok, _), (held_ok, _h) = vfb.otx_technique_supported_verdicts({"ThreatActor": _supported_row(), "Malware": {}})
        assert ok is False and held_ok is False

    def test_18c_for_the_two_kinds(self):
        vfb = _vfb()
        g, w = "alienvault_otx:" + "g" * 24, "alienvault_otx:" + "w" * 24
        levels = link_tlp.LinkLevels({g: "green"}, {}, ())

        def row(**changes):
            base = {"judged": True, "source_refs": [], "restricted_refs": None, "claim_tlps": None,
                    "attribute_tlp": None, "tlp": None, "joined": [], "ex": "u-x -> T1"}  # fmt: skip
            base.update(changes)
            return base

        good = {
            "ThreatActor": [row(source_refs=[g], joined=[g], tlp="green")],
            "Malware": [
                row(source_refs=[g, w], joined=[g, w]),  # a white report also states it: no level
                row(restricted_refs=["amber|coreideas:c"], claim_tlps=["amber|coreideas:c"], tlp="amber"),
                row(attribute_tlp="green", source_refs=["mitre_attck:S1"], tlp="green"),
            ],
        }
        ok, detail = vfb.feed_link_levels_verdict(levels, good)
        assert ok is True and detail["judged_links"] == 4 and detail["defects"] == 0
        ok, detail = vfb.feed_link_levels_verdict(levels, {"ThreatActor": [], "Malware": []})
        assert ok is None and detail["note"].startswith("not exercised")
        # the 6 green-only actor links of today's graph: green expected, none stored
        ok, detail = vfb.feed_link_levels_verdict(
            levels, {"ThreatActor": [row(source_refs=[g], joined=[g])], "Malware": []}
        )
        assert ok is False and detail["mismatched"] == 1
        assert detail["by_type"]["EMPLOYS_TECHNIQUE"]["mismatches_by_level"] == {"stored none, expected green": 1}
        # a mixed curated link kept amber by an open galaxy claim: none expected
        mixed = row(source_refs=["misp_galaxy:x"], restricted_refs=["amber|coreideas:c"],
                    claim_tlps=["amber|coreideas:c", "white|misp_galaxy:x"], tlp="amber")  # fmt: skip
        ok, detail = vfb.feed_link_levels_verdict(levels, {"ThreatActor": [mixed], "Malware": []})
        assert ok is False and detail["by_type"]["EMPLOYS_TECHNIQUE"]["mismatches_by_level"] == {
            "stored amber, expected none": 1
        }
        # a link outside the judged set that carries a tlp
        ok, detail = vfb.feed_link_levels_verdict(
            levels, {"ThreatActor": [], "Malware": [row(judged=False, tlp="amber")]}
        )
        assert ok is False and detail["tlp_without_cause"] == 1
        # unjoined: a cited map ref and no stating report fails closed to the most restrictive cited level
        unjoined = row(source_refs=[g, w], joined=[], tlp="green")
        ok, detail = vfb.feed_link_levels_verdict(levels, {"ThreatActor": [unjoined], "Malware": []})
        assert ok is True and detail["unjoined"] == 1
        # a missing label fails
        ok, _ = vfb.feed_link_levels_verdict(levels, {"ThreatActor": []})
        assert ok is False
        # an unknown stored level never matches
        ok, _ = vfb.feed_link_levels_verdict(
            levels, {"ThreatActor": [row(source_refs=[g], joined=[g], tlp="tlp:green")], "Malware": []}
        )
        assert ok is False

    @pytest.mark.parametrize("stored", ["white", "WHITE", "clear", "green"])
    def test_18c_fails_any_stored_tlp_outside_the_judged_set(self, stored):
        """18c: a link outside the judged set fails when it carries a ``tlp`` at all. A stored ``white`` or ``clear``
        counts too: the model stores none for white, so such a value is left from an older writer (the 341 curated
        links of today's graph, deviation 20)."""
        vfb = _vfb()
        row = {"judged": False, "source_refs": ["mitre_attck:S1"], "restricted_refs": None, "claim_tlps": None,
               "attribute_tlp": None, "tlp": stored, "joined": [], "ex": "u-m -> T1566"}  # fmt: skip
        ok, detail = vfb.feed_link_levels_verdict(
            link_tlp.LinkLevels({}, {}, ()), {"ThreatActor": [], "Malware": [row]}
        )
        assert ok is False and detail["tlp_without_cause"] == 1 and detail["mismatched"] == 0
        assert detail["by_type"]["IMPLEMENTS_TECHNIQUE"]["tlp_without_cause"] == 1
        assert detail["examples"] == ["u-m -> T1566"]

    def test_at_most_five_examples_per_check(self):
        """Build spec 0.9: at most 5 examples per check, over both start labels together (each label's statement
        gives up to 5), and per source in 17o's clause."""
        import report_graph_checks as rgc

        vfb = _vfb()
        many = [f"u-{i} -> T1566" for i in range(5)]
        rows = {label: _complete_row(pairs_without_link=5, examples=list(many)) for label in LABELS}
        ok, detail = vfb.otx_technique_complete_verdict(rows)
        assert ok is False and detail["defects"] == 10 and detail["examples"] == many
        rows = {
            label: _supported_row(
                defects=5, unsupported=5, examples=list(many), held_links=5, held_defects=5, held_examples=list(many)
            )
            for label in LABELS
        }
        (ok, detail), (held_ok, held) = vfb.otx_technique_supported_verdicts(rows)
        assert (ok, held_ok) == (False, False) and detail["examples"] == many and held["examples"] == many
        outside = [{"judged": False, "tlp": "amber", "ex": f"u-{i} -> T1566"} for i in range(4)]
        ok, detail = vfb.feed_link_levels_verdict(
            link_tlp.LinkLevels({}, {}, ()), {"ThreatActor": outside, "Malware": outside}
        )
        assert ok is False and detail["tlp_without_cause"] == 8 and len(detail["examples"]) == 5
        newer = [{"event_id": "362", "uuid": f"u-{i}"} for i in range(7)]
        ok, detail = rgc.report_event_timestamps_verdict({"alienvault_otx": 7}, {"alienvault_otx": newer}, {})
        assert ok is False and detail["alienvault_otx"]["rows_newer_than_event"] == 7
        assert detail["alienvault_otx"]["examples"] == newer[:5]

    def test_the_statements_project_no_text(self):
        for label in LABELS:
            for text in (
                link_tlp.otx_technique_complete_query(label),
                link_tlp.otx_technique_supported_query(label),
                link_tlp.feed_link_level_rows_query(label),
            ):
                assert "'" not in text
                for prop in ("title", "description", "name", "cited_names"):
                    assert f".{prop}" not in text, prop
                assert f"MATCH (n:{label})" in text
        complete = link_tlp.otx_technique_complete_query("Malware")
        # a pair a partner's link joins is left to the partner: counted apart, not as a pair without its link
        assert (
            "CASE WHEN r IS NULL THEN EXISTS { MATCH (n)-[_cp:IMPLEMENTS_TECHNIQUE]->(t) "
            "WHERE coalesce(_cp.edgeguard_managed, false) <> true } ELSE false END AS partner"
        ) in complete
        assert "r IS NULL AND NOT partner AS no_link" in complete
        assert "sum(CASE WHEN partner THEN 1 ELSE 0 END) AS pairs_with_partner_link" in complete
        supported = link_tlp.otx_technique_supported_query("Malware")
        assert link_tlp.otx_node_covered("n") in supported
        assert 'OR r.match_type = "otx_pulse")' in supported
        rows = link_tlp.feed_link_level_rows_query("ThreatActor")
        assert "WHERE judged OR r.tlp IS NOT NULL" in rows
        assert "MATCH (n:ThreatActor)-[r:EMPLOYS_TECHNIQUE]->(t:Technique) WHERE r.edgeguard_managed = true" in rows

    def test_the_checks_run_with_the_link_level_checks(self, monkeypatch):
        vfb = _vfb()
        rep = vfb.Report()
        calls: List[str] = []

        def one(statement, params=None):
            calls.append(statement)
            if "pairs_without_link" in statement:
                return _complete_row()
            return _supported_row()

        monkeypatch.setattr(vfb, "_one", one)
        monkeypatch.setattr(vfb, "_post", lambda statement, params=None, timeout=180: calls.append(statement) or [])
        vfb._otx_technique_checks(rep, link_tlp.LinkLevels({}, {}, ()))
        by = {c["check"]: c for c in rep.checks}
        assert [c["check"] for c in rep.checks] == [
            "otx_technique_links_complete",
            "otx_technique_links_supported",
            "otx_technique_links_on_held_nodes",
            "feed_link_levels_follow_records",
        ]
        assert by["otx_technique_links_on_held_nodes"]["mandatory"] is False
        assert by["otx_technique_links_complete"]["mandatory"] is True
        assert len(calls) == 6


# --------------------------------------------------------------------------- the L2 docs and the review rule


def _main_text(path: str) -> str:
    """The current-state text of a document: everything before its History section."""
    return (TESTS.parent / path).read_text(encoding="utf-8").split("\n## History", 1)[0]


class TestTheDocsAndTheReviewRule:
    def test_the_review_rule_names_the_guards(self):
        text = _main_text(".cursor/BUGBOT.md")
        heading = "### Derived links removed only with both guards"
        assert heading in text
        rule = text.split(heading, 1)[1].split("\n### ", 1)[0]
        for term in (
            "EDGEGUARD_OTX_TECHNIQUE_REMOVAL_MAX_SHARE",
            "after a failed upsert batch",
            "link_tlp.otx_node_covered",
            "`(:ThreatActor)` / `(:Malware)`",
            "edgeguard_managed = true",
            "`claim_tlps`",
            "`reported_techniques` or `pulse_ids`",
        ):
            assert term in rule, term

    def test_the_runbook_names_the_lines_the_guard_and_the_metric(self):
        section = (
            _main_text("docs/RUNBOOK.md").split("## OTX technique links (the report pairs)", 1)[1].split("\n## ", 1)[0]
        )
        for term in (
            "[OTX-TECHNIQUE-LINKS] <type>: <pairs> pairs from <reports> reports; <created> created; <restricted> with "
            "restricted refs; <removed> removed; <stripped> stripped; <held> nodes held",
            "links lost every report statement (above <share>); removal skipped",
            "removal not judged (<error type>): no link is removed",
            "the upsert failed; no link is removed in this run",
            "node(s) held",
            "[LINK-TLP] levels not readable (<error type>): no link step runs",
            "EDGEGUARD_OTX_TECHNIQUE_REMOVAL_MAX_SHARE",
            "To allow one larger removal",
            "edgeguard_otx_technique_link_removal_refused_total",
        ):
            assert term in section, term
        # The log lines the code writes are the ones the runbook names.
        source = inspect.getsource(br)
        for line in (
            "[OTX-TECHNIQUE-LINKS] %s: %d of %d links lost every report statement (above %s); removal skipped",
            "[OTX-TECHNIQUE-LINKS] %s: removal not judged (%s): no link is removed",
            "[OTX-TECHNIQUE-LINKS] %s: the upsert failed; no link is removed in this run",
        ):
            assert line in source, line

    def test_the_setting_and_the_metric_are_documented(self):
        config = _main_text("docs/CONFIGURATION.md")
        assert "| `EDGEGUARD_OTX_TECHNIQUE_REMOVAL_MAX_SHARE` | `0.05` |" in config
        assert "# EDGEGUARD_OTX_TECHNIQUE_REMOVAL_MAX_SHARE=0.05" in (TESTS.parent / ".env.example").read_text()
        setup = _main_text("docs/PROMETHEUS_SETUP.md")
        assert "| `edgeguard_otx_technique_link_removal_refused_total` | Counter | `rel_type` |" in setup
        from config import OTX_TECHNIQUE_REMOVAL_MAX_SHARE_DEFAULT

        assert OTX_TECHNIQUE_REMOVAL_MAX_SHARE_DEFAULT == 0.05

    def test_the_checklist_names_the_checks(self):
        checklist = _main_text("docs/BASELINE_LAUNCH_CHECKLIST.md")
        for name in (
            "otx_technique_links_complete",
            "otx_technique_links_supported",
            "otx_technique_links_on_held_nodes",
            "feed_link_levels_follow_records",
            "report_event_timestamps",
        ):
            assert name in checklist, name
        runbook = _main_text("docs/RUNBOOK.md")
        assert "a technique pair an OTX report states through its report links has no" in runbook  # INV-4, § 7d

    def test_the_graph_docs_state_where_the_links_come_from(self):
        graph = " ".join(_main_text("docs/KNOWLEDGE_GRAPH.md").split())
        assert "**OTX technique links.**" in graph
        assert "from OTX pulse `attack_ids` → `reported_techniques`" not in graph
        for path in ("docs/ARCHITECTURE.md", "docs/TECHNICAL_SPEC.md", "docs/RESILMESH_INTEROPERABILITY.md",
                     "docs/AIRFLOW_DAG_DESIGN.md", "docs/DATA_QUALITY.md"):  # fmt: skip
            text = " ".join(_main_text(path).split())
            assert "→ `reported_techniques` (`otx_pulse`" not in text, path
            assert "Q5b/Q6b from `reported_techniques`" not in text, path
            assert "report links" in text, path
        assert "An edited report moves its event." in _main_text("docs/MISP_SOURCES.md")
        assert "an OTX technique link no report" in " ".join(_main_text("docs/CLOUD_SYNC.md").split())

    # The documents of build spec "L2 docs" (and the metric's): a term of each line the spec names in the current
    # text, a ``_Last updated`` not older than 2026-11-30, and one History bullet of 2026-11-30 on the topic. No date
    # is pinned to the top of a History: a later change adds a newer bullet above, and another change of the same day
    # adds its own bullet (the order and ``_Last updated`` are the convention test's, ``test_docs_last_updated.py``).
    L2_DOCS = {
        "docs/KNOWLEDGE_GRAPH.md": (
            ("**OTX technique links.**", "an amber pulse alone gives an amber link with empty open lists",
             "Steps 5b and 6b translate nothing themselves: they read the report links, whose `REPORTS_TECHNIQUE` "
             "already ends at the successor", "the never-sum rule above holds unchanged"),
            "OTX technique links: steps 5b and 6b",
        ),
        "docs/RESILMESH_INTEROPERABILITY.md": (
            ("so an amber link has empty `sources`, `source_refs` and `misp_event_ids` and carries `r.tlp`",
             "`otx_pulse` (0.6, when one OTX report states the actor and the technique through its report links"),
            "OTX technique links (`otx_pulse`",
        ),
        "docs/ARCHITECTURE.md": (
            ("steps 5b and 6b link an actor or a malware to a technique when one OTX report states both through its "
             "report links",),
            "OTX technique links: steps 5b and 6b derive",
        ),
        "docs/TECHNICAL_SPEC.md": (
            ("Q5, Q5b, Q6 and Q6b write `restricted_refs`, `restricted_event_ids`, `attribute_tlp` and `tlp`",),
            "Relationship schema: the `otx_pulse`",
        ),
        "docs/DATA_QUALITY.md": (
            ("step 6b, `otx_pulse`, 0.6; a link no report states any more loses its OTX part",),
            "The family of an OTX technique link",
        ),
        "docs/AIRFLOW_DAG_DESIGN.md": (
            ("one OTX report that states the actor and the technique through its report links (`REPORTS_ACTOR` and "
             "`REPORTS_TECHNIQUE`, Q5b)",),
            "`EMPLOYS_TECHNIQUE` (Q5b): from the report links",
        ),
        "docs/COLLECTORS.md": (
            ("`rt` stays in MISP; the graph takes a pulse's techniques from its report record",),
            "OTX: `rt` stays in MISP",
        ),
        "docs/NEO4J_SAMPLE_QUERIES.md": (
            ("their `source_refs` are the OTX reports that state the pair",
             "WHERE r.match_type = 'otx_pulse' AND (r.tlp IS NULL OR r.tlp IN ['white', 'clear', 'green'])"),
            "filter on `r.tlp` for open links",
        ),
        "docs/MISP_SOURCES.md": (("**An edited report moves its event.**",), "editing a report moves its event's"),
        "docs/RUNBOOK.md": (("## OTX technique links (the report pairs)",), "OTX technique links: new section"),
        "docs/CONFIGURATION.md": (
            ("| `EDGEGUARD_OTX_TECHNIQUE_REMOVAL_MAX_SHARE` | `0.05` |",),
            "`EDGEGUARD_OTX_TECHNIQUE_REMOVAL_MAX_SHARE` (0.05",
        ),
        "docs/BASELINE_LAUNCH_CHECKLIST.md": (
            ("link of a pair an OTX report states through its report links",
             "OTX technique links (`otx_technique_links_complete`, `otx_technique_links_supported`, "
             "`otx_technique_links_on_held_nodes`, `feed_link_levels_follow_records`)"),
            "OTX technique links: new row for 19a",
        ),
        "docs/CLOUD_SYNC.md": (
            ("an OTX technique link no report states any more (steps 5b and 6b)",),
            "a link `build_relationships` removes (an OTX technique link",
        ),
        "docs/PROMETHEUS_SETUP.md": (
            ("| `edgeguard_otx_technique_link_removal_refused_total` | Counter | `rel_type` |",),
            "the counter `edgeguard_otx_technique_link_removal_refused_total",
        ),
    }  # fmt: skip

    @pytest.mark.parametrize("path", sorted(L2_DOCS))
    def test_every_l2_doc_states_the_rule_and_its_history(self, path):
        terms, topic = self.L2_DOCS[path]
        text = (TESTS.parent / path).read_text(encoding="utf-8")
        main, _sep, history = text.partition("\n## History")
        flat = " ".join(main.split())
        for term in terms:
            assert term in flat, (path, term)
        (updated,) = re.findall(r"_Last updated: (\d{4}-\d{2}-\d{2})_", main)
        assert updated >= "2026-11-30", (path, updated)
        bullets = [b for b in re.split(r"\n(?=- \d{4}-\d{2}-\d{2} — )", history) if b.startswith("- 2026-11-30 — ")]
        on_topic = [b for b in bullets if topic in b]
        assert len(on_topic) == 1, (path, topic, len(on_topic))
        assert not re.search(r"#\d{2,}", on_topic[0]), "no PR numbers"
