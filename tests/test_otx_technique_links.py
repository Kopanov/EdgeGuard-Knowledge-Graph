"""The technique links of an actor or a malware without a database (2026-11-30, build spec L2; 2026-12-23, S3-2).

``EMPLOYS_TECHNIQUE`` from a ThreatActor and ``IMPLEMENTS_TECHNIQUE`` from a Malware are the link compiler's
(``link_kinds.K13_SPEC``, ``K15_SPEC``), so ``build_relationships`` sends no statement of its own for them: steps 5, 5b,
6 and 6b only log. The levels map is read once before step 1; without it no link step runs.

Here: the order and the failed levels read (L2-T3), the verdicts of checks 19a, 19b and 18c, the names in the documents.
The generators are in ``tests/test_link_kinds_attack.py``; the behaviour on a real Neo4j is in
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
import config  # noqa: E402
import link_tlp  # noqa: E402
import metrics_server  # noqa: E402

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


class TestTheLevelsMapReachesTheCompiler:
    def test_step_2d_gets_the_levels_and_no_other_step_sends_a_statement(self, monkeypatch):
        """2026-12-23: the links of every step are the link compiler's; it reads the revoked-id map, the families and the
        pair table itself (``LinkKind.read_params``)."""
        levels = link_tlp.LinkLevels({"alienvault_otx:a1": "amber"}, {"alienvault_otx": ["alienvault_otx:gone"]}, ())
        seen: List[Any] = []
        monkeypatch.setattr(br, "_compile_kinds_step", lambda client, given, stats: seen.append(given) or 0)
        ok, statements = _run_build(monkeypatch, _Client(levels))
        assert ok is True and statements == []
        assert seen == [levels]


# --------------------------------------------------------------------------- L2-T3: order and a failed levels read


class TestTheOrder:
    def test_levels_first_and_no_statement_for_the_technique_links(self, monkeypatch):
        client = _Client()
        ok, statements = _run_build(monkeypatch, client)
        assert ok is True
        events = client.events
        assert events[0] == ("levels", "")
        assert sum(1 for e in events if e[0] == "levels") == 1
        assert statements == []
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
        caplog.set_level(
            logging.INFO, logger="neo4j_error_text"
        )  # at DEBUG this module prints the texts, as documented
        with caplog.at_level(logging.DEBUG):
            ok, statements = _run_build(monkeypatch, client)
        assert ok is False
        assert statements == []
        assert [e for e in client.events if e[0] != "levels"] == []  # no statement at all
        assert client.closed is True
        errors = [r for r in caplog.records if r.levelno >= logging.ERROR]
        place = r"RuntimeError at build_relationships\.py:\d+"
        (line,) = [r.getMessage() for r in errors]
        assert re.fullmatch(rf"\[LINK-TLP\] levels not readable \({place}\): no link step runs", line)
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
        # This client has no strict reads, so step 2d says that it compiles nothing; there is no other step line.
        assert re.findall(r"\[LINK\] (\w+) ", caplog.text) == ["2d"]
        assert "failures=0/22" in caplog.text

    def test_every_compiled_kind_has_its_line(self, monkeypatch, caplog):
        import link_compiler as lc

        client = _Client()
        client.run_strict = lambda *a, **k: []
        monkeypatch.setattr(lc, "compile_kind", lambda c, spec, *a, **k: lc.CompileResult(spec.label, k["pass_name"]))
        with caplog.at_level(logging.INFO, logger=br.logger.name):
            ok, _ = _run_build(monkeypatch, client)
        assert ok is True
        lines = [r.getMessage() for r in caplog.records if r.getMessage().startswith("[LINK] ")]
        total = len(link_tlp.COMPILED_KINDS)
        assert lines == [
            f"[LINK] 2d {link_tlp.kind_label(kind)} (link compiler, {n} of {total})..."
            for n, kind in enumerate(link_tlp.COMPILED_KINDS, start=1)
        ]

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


def _run_the_checks(monkeypatch) -> Tuple[List[Dict[str, Any]], List[str]]:
    """The checks of the acceptance script on these links, on a graph without a defect, and the statements it sent."""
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
    return rep.checks, calls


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
        # a green record that cites a white report raises the link: shown, left to 18e. Without a report it is a defect,
        # and an amber level is none a record of an open ref gives
        raised = [row(judged=False, source_refs=[w], tlp="green"),
                  row(source_refs=[w], restricted_refs=["amber|coreideas:c"], claim_tlps=["amber|coreideas:c"], tlp="green")]  # fmt: skip
        ok, detail = vfb.feed_link_levels_verdict(levels, {"ThreatActor": raised, "Malware": raised[:1]})
        assert (ok, detail["defects"], detail["raised_to_green"]) == (True, 0, 3)
        for wrong in (row(judged=False, source_refs=["mitre_attck:S1"], tlp="green"),
                      row(judged=False, source_refs=[w], tlp="amber")):  # fmt: skip
            ok, detail = vfb.feed_link_levels_verdict(levels, {"ThreatActor": [wrong], "Malware": []})
            assert (ok, detail["tlp_without_cause"], detail["raised_to_green"]) == (False, 1, 0)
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
        checks, calls = _run_the_checks(monkeypatch)
        assert [c["check"] for c in checks] == [
            "otx_technique_links_complete",
            "otx_technique_links_supported",
            "feed_link_levels_follow_records",
        ]
        assert all(c["mandatory"] is True for c in checks)
        assert len(calls) == 6


# --------------------------------------------------------------------------- the names in the documents


def _main_text(path: str) -> str:
    """The current-state text of a document: everything before its History section."""
    return (TESTS.parent / path).read_text(encoding="utf-8").split("\n## History", 1)[0]


class TestTheDocsNameWhatTheCodeHas:
    """An operator looks up the line, the check, the setting or the metric he sees: a document with another name than
    the code's sends him nowhere."""

    def test_the_runbook_names_the_line_of_a_failed_levels_read(self, monkeypatch, caplog):
        with caplog.at_level(logging.ERROR):
            _run_build(monkeypatch, _Client(fail_levels=True))
        (line,) = [r.getMessage() for r in caplog.records if r.levelno >= logging.ERROR]
        line = re.sub(r"RuntimeError at \w+\.py:\d+", "<error type>", line)
        assert f"`{line}`" in _main_text("docs/RUNBOOK.md")

    @pytest.mark.parametrize("path", ["docs/RUNBOOK.md", "docs/BASELINE_LAUNCH_CHECKLIST.md"])
    def test_the_checks_are_named(self, path, monkeypatch):
        checks, _statements = _run_the_checks(monkeypatch)
        text = _main_text(path)
        assert checks and [c["check"] for c in checks if f"`{c['check']}`" not in text] == []

    def test_the_former_names_of_the_setting_and_the_metric_are_there_while_the_code_has_them(self):
        former, new = config.LINK_REMOVAL_MAX_SHARE_ALIAS_ENV, config.LINK_REMOVAL_MAX_SHARE_ENV
        assert f"| `{former}` | empty | Former name of `{new}`" in _main_text("docs/CONFIGURATION.md")
        counter = metrics_server.OTX_TECHNIQUE_LINK_REMOVAL_REFUSED
        name, (label,) = f"{counter._name}_total", counter._labelnames
        assert f"| `{name}` | Counter | `{label}` | Former name of `" in _main_text("docs/PROMETHEUS_SETUP.md")
