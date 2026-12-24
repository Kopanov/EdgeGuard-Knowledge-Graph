"""The technique links of an actor or a malware without a database (2026-11-30, build spec L2; 2026-12-23, S3-2).

``EMPLOYS_TECHNIQUE`` from a ThreatActor and ``IMPLEMENTS_TECHNIQUE`` from a Malware are the link compiler's
(``link_kinds.K13_SPEC``, ``K15_SPEC``), so ``build_relationships`` sends no statement of its own for them: steps 5, 5b,
6 and 6b only log. The levels map is read once before step 1; without it no link step runs.

Here: the order and the failed levels read (L2-T3), the verdicts of checks 19a, 19b and 18c, the documents. The
generators are in ``tests/test_link_kinds_attack.py``; the behaviour on a real Neo4j is in
``tests/test_otx_technique_links_neo4j.py`` and ``tests/test_otx_technique_removal_neo4j.py``.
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

os.environ.setdefault("NEO4J_PASSWORD", "test-pw-otx-technique")
os.environ.setdefault("MISP_API_KEY", "test-key-otx-technique")

import build_relationships as br  # noqa: E402
import link_tlp  # noqa: E402

LABELS = ("ThreatActor", "Malware")
REL = {"ThreatActor": "EMPLOYS_TECHNIQUE", "Malware": "IMPLEMENTS_TECHNIQUE"}
REPORT_LINK = {"ThreatActor": "REPORTS_ACTOR", "Malware": "REPORTS_MALWARE"}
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
        return [
            {
                "count": 0,
                "c": 0,
                "reports": [],
                "pulses": [],
                "indicators": 0,
                "pairs": 0,
                "restricted": 0,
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


# --------------------------------------------------------------------------- the levels map in every step


class TestEveryStepGetsTheLevelsMap:
    def test_every_step_gets_link_levels(self, monkeypatch):
        levels = link_tlp.LinkLevels({"alienvault_otx:a1": "amber"}, {"alienvault_otx": ["alienvault_otx:gone"]}, ())
        ok, statements = _run_build(monkeypatch, _Client(levels))
        assert ok is True
        # 4; steps 1, 1b, 2b-3b, 5, 5b, 6, 6b, 8, 9, 9b and 10 are the link compiler's, which passes the map itself
        assert len(statements) == 4
        for s in statements:
            assert s["params"] is not None, s["label"]
            assert s["params"]["link_levels"] == {"alienvault_otx:a1": "amber", "alienvault_otx:gone": "amber"}, s[
                "label"
            ]

    def test_the_other_params_stay(self, monkeypatch):
        ok, statements = _run_build(monkeypatch, _Client())
        by = {s["label"]: s["params"] for s in statements}
        # 2026-12-23: every technique link is the link compiler's, which reads the revoked-id map itself where a list names
        # the techniques (``read_params`` of K13, K15 and K16)
        assert not [label for label in by if "Technique" in label]
        assert not [label for label, p in by.items() if "revoked" in p]
        # 2026-12-19 (S2c): the family and pair parameters of steps 9, 9b and 2d are the link compiler's K5 and K6
        # per-run values (``link_kinds.read_k5_params``, ``read_k6_params``)
        assert not {"Indicator → Malware (same pulse)", "Indicator → Malware (family match)"} & set(by)
        assert "Malware → ThreatActor (same pulse)" not in by


# --------------------------------------------------------------------------- L2-T3: order and a failed levels read


NUMBERED = [
    "1",  # 1 and 1b: one line, compiled in step 2d
    "2",
    "2b",  # 2b and 2c: one line, compiled in step 2d
    "2d",
    "3a",  # 2026-12-23: one line for 3a and 3b, compiled in step 2d
    "5",  # 2026-12-23: one line for 5, 5b, 6 and 6b, compiled in step 2d
    "7a",
    "7b",
    "7c",
    "7d",
    "8",
    "9",  # 2026-12-19 (S2c): one line for 9 and 9b, both compiled in step 2d
    "10",
]


class TestTheOrder:
    def test_levels_first_and_no_statement_for_the_technique_links(self, monkeypatch):
        client = _Client()
        ok, statements = _run_build(monkeypatch, client)
        assert ok is True
        events = client.events
        assert events[0] == ("levels", "")
        assert sum(1 for e in events if e[0] == "levels") == 1
        steps = [e[1] for e in events if e[0] == "step"]
        assert steps[0].startswith("Indicator"), steps[0]  # step 7a, the first the build still sends itself
        for s in statements:
            assert "EMPLOYS_TECHNIQUE" not in s["inner"] and "IMPLEMENTS_TECHNIQUE" not in s["inner"], s["label"]
        source = inspect.getsource(br)
        for gone in ("[OTX-TECHNIQUE-LINKS]", "_removal_outer", "_reported_technique_summary", "otx_node_covered"):
            assert gone not in source, gone

    def test_both_kinds_are_compiled(self):
        for label in LABELS:
            kind = (REL[label], label, "Technique")
            assert kind in link_tlp.COMPILED_KINDS
            assert link_tlp.STATING_JOIN[kind][0] == REPORT_LINK[label]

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
        numbers = re.findall(r"\[LINK\] (\w+)/20\b", caplog.text)
        assert numbers == NUMBERED
        assert "failures=0/20" in caplog.text
        assert "[LINK] 5/20, 5b/20, 6/20 and 6b/20" in caplog.text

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
           "examples": []}  # fmt: skip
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

    def test_19b(self):
        vfb = _vfb()
        ok, detail = vfb.otx_technique_supported_verdict(
            {"ThreatActor": _supported_row(1), "Malware": _supported_row(4)}
        )
        assert ok is True and detail["judged_links"] == 5 and "note" not in detail
        ok, detail = vfb.otx_technique_supported_verdict(
            {"ThreatActor": _supported_row(0), "Malware": _supported_row(0)}
        )
        assert ok is None and detail["note"].startswith("not exercised")
        for key in ("unsupported", "cites_a_non_stating_record", "sources_disagree"):
            bad = _supported_row(defects=1, examples=["u-a -> T1059"], **{key: 1})
            ok, detail = vfb.otx_technique_supported_verdict({"ThreatActor": bad, "Malware": _supported_row()})
            assert ok is False and detail[key] == 1 and detail["examples"] == ["u-a -> T1059"], key
        # a missing count, or a missing label, fails
        ok, _ = vfb.otx_technique_supported_verdict({"ThreatActor": _supported_row(), "Malware": {}})
        assert ok is False
        ok, _ = vfb.otx_technique_supported_verdict({"ThreatActor": _supported_row()})
        assert ok is False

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
        rows = {label: _supported_row(defects=5, unsupported=5, examples=list(many)) for label in LABELS}
        ok, detail = vfb.otx_technique_supported_verdict(rows)
        assert ok is False and detail["defects"] == 10 and detail["examples"] == many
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
        assert "held" not in supported, "every link with an OTX part is judged"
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
            "feed_link_levels_follow_records",
        ]
        assert all(c["mandatory"] is True for c in by.values())
        assert len(calls) == 6


# --------------------------------------------------------------------------- the L2 docs and the review rule


def _main_text(path: str) -> str:
    """The current-state text of a document: everything before its History section."""
    return (TESTS.parent / path).read_text(encoding="utf-8").split("\n## History", 1)[0]


class TestTheDocsAndTheReviewRule:
    def test_the_review_rule_is_the_link_compilers(self):
        text = _main_text(".cursor/BUGBOT.md")
        assert "### Derived links removed only with both guards" not in text
        rule = text.split("### The link compiler is the only writer of its kinds", 1)[1].split("\n### ", 1)[0]
        for term in (
            "outside the link compiler and the merges that close, delete and recompile it",
            "a generator that reads a link another step or the compiler wrote",
            "`edgeguard_managed: true` in its pattern",
            "`read_params` raises",
        ):
            assert term in rule, term

    def test_the_runbook_section_points_at_the_compilers_lines(self):
        section = (
            _main_text("docs/RUNBOOK.md").split("## OTX technique links (the report pairs)", 1)[1].split("\n## ", 1)[0]
        )
        for term in (
            "`EMPLOYS_TECHNIQUE:ThreatActor->Technique` and `IMPLEMENTS_TECHNIQUE:Malware->Technique`",
            "[LINK-TLP] levels not readable (<error type>): no link step runs",
            "`[LINK-COMPILE-REFUSED]`",
            "EDGEGUARD_LINK_REMOVAL_MAX_SHARE",
            "whatever the state of the node's other pulses",
            "`pairs_with_partner_link`",
        ):
            assert term in section, term

    def test_the_former_names_of_the_setting_and_the_metric(self):
        config = _main_text("docs/CONFIGURATION.md")
        assert "| `EDGEGUARD_OTX_TECHNIQUE_REMOVAL_MAX_SHARE` | empty | Former name of" in config
        assert "| `EDGEGUARD_LINK_REMOVAL_MAX_SHARE` | `0.05` |" in config
        example = (TESTS.parent / ".env.example").read_text(encoding="utf-8")
        assert "# EDGEGUARD_LINK_REMOVAL_MAX_SHARE=0.05" in example
        assert "# EDGEGUARD_OTX_TECHNIQUE_REMOVAL_MAX_SHARE=" not in example
        setup = _main_text("docs/PROMETHEUS_SETUP.md")
        assert (
            "| `edgeguard_otx_technique_link_removal_refused_total` | Counter | `rel_type` | Former name of "
            "`edgeguard_link_removal_refused_total`"
        ) in setup

    def test_no_document_states_the_old_steps(self):
        """The main texts describe the compiler: no own line, guard or held node of the former steps 5b and 6b."""
        root = TESTS.parent
        paths = [root / "README.md", root / ".cursor" / "BUGBOT.md", *sorted((root / "docs").glob("*.md"))]
        gone = ("[OTX-TECHNIQUE-LINKS]", "steps 5b and 6b", "step 5b", "step 6b", "Q5b", "Q6b", "otx_node_covered",
                "otx_technique_links_on_held_nodes", "otx_node_lists_on_held_nodes", "held node", "Held node")  # fmt: skip
        found = [
            (path.name, term)
            for path in paths
            for term in gone
            if term in path.read_text(encoding="utf-8").split("\n## History", 1)[0]
        ]
        assert found == []

    def test_the_checklist_names_the_checks(self):
        checklist = _main_text("docs/BASELINE_LAUNCH_CHECKLIST.md")
        for name in (
            "otx_technique_links_complete",
            "otx_technique_links_supported",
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
             "The report join of the link compiler translates nothing itself: it reads the report links, whose "
             "`REPORTS_TECHNIQUE` already ends at the successor", "the never-sum rule above holds unchanged"),
            "OTX technique links: steps 5b and 6b",
        ),
        "docs/RESILMESH_INTEROPERABILITY.md": (
            ("so an amber link has empty `sources`, `source_refs` and `misp_event_ids` and carries `r.tlp`",
             "`otx_pulse` (0.6, when one OTX report states the actor and the technique through its report links"),
            "OTX technique links (`otx_pulse`",
        ),
        "docs/ARCHITECTURE.md": (
            ("the link compiler links an actor or a malware to a technique when one OTX report states both through "
             "its report links",),
            "OTX technique links: steps 5b and 6b derive",
        ),
        "docs/TECHNICAL_SPEC.md": (
            ("From a ThreatActor written by the link compiler, with `restricted_refs`, `restricted_event_ids`, "
             "`attribute_tlp`, `claim_tlps` and `tlp`",),
            "Relationship schema: the `otx_pulse`",
        ),
        "docs/DATA_QUALITY.md": (
            ("of one report, `otx_pulse`, 0.6; a link nothing states any more is deleted",),
            "The family of an OTX technique link",
        ),
        "docs/AIRFLOW_DAG_DESIGN.md": (
            ("one OTX report that states the actor and the technique through its report links (`REPORTS_ACTOR` and "
             "`REPORTS_TECHNIQUE`); the link compiler",),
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
            ("| `EDGEGUARD_OTX_TECHNIQUE_REMOVAL_MAX_SHARE` | empty | Former name of",),
            "`EDGEGUARD_OTX_TECHNIQUE_REMOVAL_MAX_SHARE` (0.05",
        ),
        "docs/BASELINE_LAUNCH_CHECKLIST.md": (
            ("link of a pair an OTX report states through its report links",
             "OTX technique links (`otx_technique_links_complete`, `otx_technique_links_supported`, "
             "`feed_link_levels_follow_records`)"),
            "OTX technique links: new row for 19a",
        ),
        "docs/CLOUD_SYNC.md": (
            ("an OTX technique link no report states any more",),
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
