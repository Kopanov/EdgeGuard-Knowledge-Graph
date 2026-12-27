"""The link compiler's framework without a graph (2026-12-19, build spec slice S2a: S2-2, the framework clauses of
S2-T1, the plan decisions of 0.6.1, the failure semantics of 0.8 for one kind, the lines of 0.6.4).

These tests use the synthetic kind of ``link_compiler_synthetic`` (registered only here) and a fake client that
answers the compiler's statements. The real kinds ``link_kinds`` registers (2026-12-19, S2b) are tested in
``test_link_kinds.py``. The live behaviour is in ``test_link_compiler_neo4j.py``.
"""

from __future__ import annotations

import itertools
import logging
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import link_compiler_history as hist  # noqa: E402
import link_compiler_synthetic as syn  # noqa: E402

import link_compiler as lc  # noqa: E402
import link_records  # noqa: E402
import link_tlp  # noqa: E402

LABEL = "INDICATES:LcStart->LcEnd"
SRC = (TESTS.parent / "src" / "link_compiler.py").read_text(encoding="utf-8")
WRITE_CLAUSES = re.compile(r"\b(MERGE|SET|DELETE|CREATE|REMOVE|DETACH)\b")


@pytest.fixture(autouse=True)
def _defaults(monkeypatch):
    for name in (
        "EDGEGUARD_LINK_REMOVAL_MAX_SHARE",
        "EDGEGUARD_OTX_TECHNIQUE_REMOVAL_MAX_SHARE",
        "EDGEGUARD_LINK_REMOVAL_MIN_LINKS",
    ):
        monkeypatch.delenv(name, raising=False)


REAL_KINDS = [
    ("ATTRIBUTED_TO", "Malware", "ThreatActor"),
    ("INDICATES", "Indicator", "Malware"),
    ("INDICATES", "Indicator", "CVE"),
    ("IN_TACTIC", "Technique", "Tactic"),
    ("SUBTECHNIQUE_OF", "Technique", "Technique"),
    ("IMPLEMENTS_TECHNIQUE", "Tool", "Technique"),
    ("EMPLOYS_TECHNIQUE", "ThreatActor", "Technique"),
    ("IMPLEMENTS_TECHNIQUE", "Malware", "Technique"),
    ("USES_TECHNIQUE", "Indicator", "Technique"),
    ("USES_MALWARE", "ThreatActor", "Malware"),
    ("USES_TOOL", "ThreatActor", "Tool"),
    ("EXPLOITS", "ThreatActor", "CVE"),
    ("EXPLOITS", "Malware", "CVE"),
    ("EXPLOITS", "Indicator", "Vulnerability"),
    ("EXPLOITS", "Indicator", "CVE"),
    ("TARGETS", "Indicator", "Sector"),
    ("TARGETS", "ThreatActor", "Sector"),
    ("TARGETS", "Malware", "Sector"),
    ("AFFECTS", "CVE", "Sector"),
    ("AFFECTS", "Vulnerability", "Sector"),
    ("REFERS_TO", "Vulnerability", "CVE"),
    ("REFERS_TO", "CVE", "Vulnerability"),
]


def test_the_registry_holds_the_real_kinds():
    """The framework imports ``link_kinds``, which registers the kinds (2026-12-19, S2b); S2a registered none."""
    assert [k.kind for k in lc.registered_kinds()] == REAL_KINDS


# --------------------------------------------------------------------------- #
# The registry (S2-2.1)
# --------------------------------------------------------------------------- #


def _kind(**changes: Any) -> lc.LinkKind:
    spec = syn.synthetic_kind()
    gens = changes.pop("generators", spec.generators)
    return lc.LinkKind(
        rel_type=changes.pop("rel_type", spec.rel_type),
        start=changes.pop("start", spec.start),
        end=changes.pop("end", spec.end),
        generators=gens,
        batch_size=changes.pop("batch_size", spec.batch_size),
    )


def _gen(**changes: Any) -> lc.Generator:
    g = syn.generator("t9", "lc_in")
    return lc.Generator(
        gid=changes.get("gid", g.gid),
        body=changes.get("body", g.body),
        starts=changes.get("starts", g.starts),
        reads=changes.get("reads", g.reads),
        report_feeds=changes.get("report_feeds", g.report_feeds),
        report_join=changes.get("report_join", g.report_join),
    )


def test_register_and_unregister():
    spec = syn.synthetic_kind()
    try:
        assert lc.register(spec) is spec
        assert lc.get_kind(syn.KIND) is spec
        assert [k.kind for k in lc.registered_kinds()] == REAL_KINDS + [syn.KIND]
        with pytest.raises(ValueError, match="registered already"):
            lc.register(spec)
    finally:
        lc.unregister(syn.KIND)
    assert [k.kind for k in lc.registered_kinds()] == REAL_KINDS
    with pytest.raises(KeyError):
        lc.get_kind(syn.KIND)


@pytest.mark.parametrize(
    "spec, match",
    [
        (lambda: _kind(rel_type="LINKS_TO"), "not a feed link type"),
        (lambda: _kind(rel_type="RUNS"), "not a feed link type"),
        (lambda: _kind(start="Lc Start"), "plain identifier"),
        (lambda: _kind(generators=()), "no generator"),
        (lambda: _kind(batch_size=0), "batch size"),
        (lambda: _kind(generators=(_gen(), _gen())), "used twice"),
        (lambda: _kind(generators=(_gen(reads=()),)), "no reader declaration"),
        (lambda: _kind(generators=(_gen(reads=(lc.Reads("LcStart", " "),)),)), "needs a label"),
        (lambda: _kind(generators=(_gen(reads=(lc.Reads("LcStart", "x", "(a)-->(b)"),)),)), "from \\(t\\) to \\(n\\)"),
        (lambda: _kind(generators=(_gen(report_feeds=("threatfox",)),)), "not report feeds"),
        (lambda: _kind(generators=(_gen(body=syn._body("t9", "lc_in").replace('"t9"', "'t9'")),)), "double quotes"),
        (lambda: _kind(generators=(_gen(body="MATCH (n)-[:ATTRIBUTED_TO]->(e) RETURN e, {} AS a"),)), "ATTRIBUTED_TO"),
        (lambda: _kind(generators=(_gen(body="MATCH (n)<-[:RUNS]-(e) RETURN e, {} AS a"),)), "RUNS"),
        (
            lambda: _kind(generators=(_gen(body="UNWIND n.pulse_malware_families AS e RETURN e, {} AS a"),)),
            "pulse_malware_families",
        ),
        (lambda: _kind(generators=(_gen(body="WITH n AS _lc_x MATCH (e) RETURN e, {} AS a"),)), "reserved prefix"),
        (lambda: _kind(generators=(_gen(body="MATCH (e) RETURN e"),)), "AS a"),
        (lambda: _kind(generators=(_gen(starts="MATCH (n:LcStart) RETURN n.uuid"),)), "RETURN n"),
        (lambda: _kind(generators=(_gen(gid="T 1"),)), "generator id"),
        # a reader path may reach the start nodes through the kind's own links only (with the marker)
        (lambda: _kind(generators=(_gen(reads=(lc.Reads("LcEnd", "x", "(t)<-[:INDICATES]-(n)"),)),)), "INDICATES"),
        (
            lambda: _kind(
                generators=(
                    _gen(reads=(lc.Reads("LcEnd", "x", "(t)<-[:ATTRIBUTED_TO {edgeguard_managed: true}]-(n)"),)),
                )
            ),
            "ATTRIBUTED_TO",
        ),
        (
            lambda: _kind(
                generators=(_gen(body="MATCH (n)-[:INDICATES {edgeguard_managed: true}]->(e) RETURN e, {} AS a"),)
            ),
            "INDICATES",
        ),
    ],
)
def test_the_registry_refuses_a_kind_that_breaks_a_contract(spec, match):
    with pytest.raises(ValueError, match=match):
        lc.register(spec())
    assert [k.kind for k in lc.registered_kinds()] == REAL_KINDS


def test_a_reader_path_may_reach_the_start_nodes_through_the_kinds_own_links():
    """0.5.10 (g2d of K5: "the start nodes of own ATTRIBUTED_TO links that end at it"): the settle's lookup of a
    touched end node goes through the kind's own links, marker included; the body and starts never name the type."""
    for path in (
        "(t)<-[:INDICATES {edgeguard_managed: true}]-(n)",
        "(t)<-[rel:INDICATES {edgeguard_managed : true}]-(n:LcStart)",
    ):
        lc.validate(_kind(generators=(_gen(reads=(lc.Reads("LcEnd", "records", path),)),)))


def test_a_name_inside_a_longer_word_is_no_link_type():
    """``REPORTS_INDICATOR`` holds no feed link type as a word (the report layer is an input)."""
    body = "MATCH (n)<-[:REPORTS_INDICATOR]-(r)-[:REPORTS_MALWARE]->(e) RETURN e, {} AS a"
    lc.validate(_kind(generators=(_gen(body=body),)))


def test_batch_size_report_feeds_and_keys():
    spec = syn.synthetic_kind()
    assert spec.batch == lc.REPORT_JOIN_BATCH_SIZE == 500, "a kind with a report join"
    assert _kind(generators=(syn.generator("t1", "lc_in"),)).batch == lc.PLAIN_BATCH_SIZE == 5000
    assert _kind(batch_size=7).batch == 7
    assert spec.has_r and spec.report_feeds == ("alienvault_otx",)
    assert not _kind(generators=(syn.generator("t1", "lc_in"),)).has_r
    assert spec.label == LABEL == link_tlp.kind_label(syn.KIND)
    assert spec.stat_key == "compile_indicates_lcstart_lcend"
    assert not spec.sector and _kind(end="Sector").sector


# --------------------------------------------------------------------------- #
# Statement contracts (S2-T1, framework clauses)
# --------------------------------------------------------------------------- #


def _statements(spec: lc.LinkKind) -> Dict[str, str]:
    return {
        "compile": lc.compile_statement(spec),
        "close": lc.close_statement(spec),
        "plan": lc.plan_statement(spec),
        "debug": lc.debug_statement(spec),
        "outer": lc.outer_statement(spec),
        "own": lc.own_count_statement(spec),
    }


def _sector_kind() -> lc.LinkKind:
    body = (
        "UNWIND coalesce(n.lc_zones, []) AS _z "
        'RETURN _z AS e, {g: "z1", kind: "F", feed: "misp", key: "misp", level: "white"} AS a'
    )
    gen = lc.Generator(
        gid="z1",
        body=body,
        starts="MATCH (n:LcStart) WHERE n.lc_zones IS NOT NULL RETURN n",
        reads=(lc.Reads("LcStart", "lc_zones"),),
    )
    return lc.LinkKind("TARGETS", "LcStart", "Sector", (gen,))


@pytest.mark.parametrize("make", [syn.synthetic_kind, _sector_kind])
def test_double_quotes_only_and_one_line(make):
    for name, text in _statements(make()).items():
        assert "'" not in text and "\\" not in text, name
        assert "\n" not in text, f"{name}: one statement text, no per_row subquery"
    assert "per_row" not in SRC


def test_one_set_site_writes_the_links():
    text = lc.compile_statement(syn.synthetic_kind())
    assert re.findall(r"\bSET\b", text) == ["SET"], "one SET site per kind"
    assert "SET _lc_r += _lc_w" in text


def test_the_marker_is_in_every_link_merge():
    for make in (syn.synthetic_kind, _sector_kind):
        spec = make()
        text = lc.compile_statement(spec)
        merges = re.findall(r"MERGE \(n\)-\[[^\]]*\]->\(e\)", text)
        assert merges == [f"MERGE (n)-[_lc_r:{spec.rel_type} {{edgeguard_managed: true}}]->(e)"]


def test_the_sector_end_is_merged_first_and_global_is_never_linked():
    spec = _sector_kind()
    text = lc.compile_statement(spec)
    assert text.index("MERGE (e:Sector {name: _lc_z})") < text.index("MERGE (n)-[_lc_r:TARGETS")
    assert '"global"' not in text and '"energy"' in text
    assert len(re.findall(r"\bSET _lc_r\b", text)) == 1 and "SET _lc_r += _lc_w" in text
    sets = re.findall(r"\bSET (\w+)", text)
    assert set(sets) == {"e", "_lc_r"}, "besides the link, only the sector node is written"
    for name in ("plan", "debug"):
        assert "OPTIONAL MATCH (e:Sector {name: _lc_z})" in _statements(spec)[name]


@pytest.mark.parametrize("make", [syn.synthetic_kind, _sector_kind])
def test_the_reads_write_nothing(make):
    for name, text in _statements(make()).items():
        if name not in ("compile", "close"):
            assert not WRITE_CLAUSES.search(text), name


def test_only_the_framework_names_the_link_type():
    """The type appears in the own-link MERGE, the stale links' MATCH, the partner guard and (2026-12-19, S2c, follow-up
    a) the test for a second own link of a pair only (0.5.1)."""
    text = lc.compile_statement(syn.synthetic_kind())
    assert len(re.findall(r"\bINDICATES\b", text)) == 6
    for pattern in (
        "MERGE (n)-[_lc_r:INDICATES {edgeguard_managed: true}]->(e)",
        "MATCH (n)-[_lc_r:INDICATES {edgeguard_managed: true}]->(_lc_e:LcEnd)",
        "MATCH (n)-[_lc_q:INDICATES]->(e)",  # the partner guard of a stated pair
        "MATCH (n)-[_lc_q:INDICATES]->(_lc_e)",  # a stale own link yields when a partner link joins its pair
        "MATCH (n)-[_lc_dup:INDICATES {edgeguard_managed: true}]->(e)",  # the written link is the first own link
        "MATCH (n)-[_lc_dup:INDICATES {edgeguard_managed: true}]->(_lc_e)",  # a second own link is stale
    ):
        assert text.count(pattern) == 1, pattern
    assert "coalesce(_lc_q.edgeguard_managed, false) <> true" in text


def test_no_stored_link_field_is_read_outside_the_change_test_the_times_and_the_closed_form():
    """S2-T1: ``r.sources``, ``r.attribute_tlp``, ``r.restricted_refs``, ``r.claim_tlps`` are read only by the change
    test, the time rule, the closed form and the input-health test of a lost link."""
    text = lc.compile_statement(syn.synthetic_kind())
    for fragment in (lc._same("_lc_r", "_v"), lc._times("_lc_r", "_v"), lc._closed("_lc_r"), lc._cites("_lc_r")):
        assert fragment in text
        text = text.replace(fragment, "")
    assert not re.search(r"\b_lc_r\.(sources|attribute_tlp|restricted_refs|claim_tlps)\b", text)
    assert not re.search(r"\b_lc_q\.(?!edgeguard_managed\b)\w+", text), "the partner link is only tested"


def test_the_change_test_compares_value_and_type_of_every_derived_field():
    same = lc._same("r", "v")
    for f in link_tlp.DERIVED_FIELDS:
        assert (
            f"coalesce(valueType(r.{f}) = valueType(v.{f}) AND r.{f} = v.{f}, r.{f} IS NULL AND v.{f} IS NULL)" in same
        )


def test_the_statement_of_a_kind_includes_every_registered_generator():
    """S2-2.4: every generator's body in the compile, plan and debug statements, its starts in the outer rows."""
    spec = _kind(generators=(syn.generator("t1", "lc_in"), syn.generator("t2", "lc_in2"), syn.generator("t3", "lc_x")))
    st = _statements(spec)
    for g in spec.generators:
        for name in ("compile", "plan", "debug"):
            assert g.body in st[name], (g.gid, name)
        assert g.starts in st["outer"], g.gid
    assert st["compile"].count(" UNION ALL ") == len(spec.generators) - 1 + 1, "the generators, then the stale branch"


def test_the_close_is_a_statement_of_its_own_without_generator_text():
    """Follow-up (d) of S2b (2026-12-19, S2c): a failed batch is closed by ``close_statement``, which holds no
    generator body and reads no per-run value; no statement has a mode parameter any more."""
    spec = _kind(generators=(syn.generator("t1", "lc_in"), syn.generator("t2", "lc_in2")))
    st = _statements(spec)
    for g in spec.generators:
        assert g.body not in st["close"], g.gid
    assert set(re.findall(r"\$([A-Za-z_][A-Za-z0-9_]*)", st["close"])) == {"lc_ids"}
    assert all("$lc_mode" not in text for text in st.values())
    assert st["close"].count("SET _lc_r += _lc_w") == 1
    assert "DELETE" not in st["close"] and "MERGE" not in st["close"], "a close never deletes or creates a link"
    assert lc._closed("_lc_r") in st["close"]


def test_the_closed_form_is_written_only_on_change():
    """Follow-up (c) of S2b: the closed-form map is null when the stored link holds every closed-form field already
    (value and type), so a link kept closed pass after pass keeps its ``updated_at``."""
    closed = lc._closed("r")
    assert "CASE WHEN " + lc._same("r", "_lc_m", link_tlp.CLOSED_FORM_FIELDS) + " THEN null ELSE" in closed
    for f in link_tlp.CLOSED_FORM_FIELDS:
        assert f"valueType(r.{f}) = valueType(_lc_m.{f})" in closed, f
    assert "updated_at: datetime()" in closed


def test_the_batch_binds_start_nodes_by_element_id():
    for name, text in _statements(syn.synthetic_kind()).items():
        if name in ("compile", "plan", "debug"):
            assert text.startswith("UNWIND $lc_ids AS _lc_id MATCH (n:LcStart) WHERE elementId(n) = _lc_id ")
        assert "record_ref" not in text


# --------------------------------------------------------------------------- #
# The plan decision (0.6.1.5)
# --------------------------------------------------------------------------- #


def test_gc_p_refused_with_the_floor_at_zero():
    d = lc.decide_stale(100, 10, 0, {}, {}, 0.05, 0)
    assert d.refused and d.refused_share and d.close_lost and not d.close_yielded and not d.hold


def test_the_floor_keeps_a_small_kind_from_refusing():
    d = lc.decide_stale(145, 8, 0, {}, {}, 0.05, 50)
    assert not d.refused and not d.close_lost
    assert lc.decide_stale(145, 51, 0, {}, {}, 0.05, 50).refused
    assert not lc.decide_stale(145, 50, 0, {}, {}, 0.05, 50).refused, "refuse only above the larger bound"


@pytest.mark.parametrize("share", [0.29, 0.35, 0.57, 0.58, 0.7, 0.82, 0.94, 0.05])
def test_the_bound_is_exact_at_the_boundary(share):
    """``lost > share x own`` in exact arithmetic: 0.29 x 100 is 29 (the float product is 28.999999999999996)."""
    own = 100
    at = round(share * own)
    assert not lc.decide_stale(own, at, at, {}, {}, share, 0).refused
    assert not lc.decide_stale(own, at, at, {}, {}, share, 0).yield_warning
    assert lc.decide_stale(own, at + 1, at + 1, {}, {}, share, 0).refused
    assert lc.decide_stale(own, at + 1, at + 1, {}, {}, share, 0).yield_warning
    assert not lc.decide_stale(1500, 435, 0, {}, {}, 0.29, 50).refused


def test_yields_are_not_counted_and_warn_above_the_share():
    d = lc.decide_stale(1000, 0, 60, {}, {}, 0.05, 50)
    assert not d.refused and not d.close_yielded and d.yield_warning
    assert not lc.decide_stale(1000, 0, 50, {}, {}, 0.05, 50).yield_warning


def test_share_one_never_refuses_and_share_zero_holds():
    assert not lc.decide_stale(10, 10, 0, {}, {}, 1.0, 0).refused
    d = lc.decide_stale(10, 10, 3, {}, {}, 0.0, 0)
    assert d.hold and d.close_lost and d.close_yielded and not d.refused


def test_input_health_refuses_only_for_a_feed_a_lost_link_cites():
    d = lc.decide_stale(
        100,
        3,
        0,
        {"alienvault_otx": 2, "cisa_ics": 0},
        {"alienvault_otx": "report_phase_failed", "cisa_ics": "no_report_nodes"},
        0.05,
        50,
    )
    assert d.refused and not d.refused_share and not d.close_lost
    assert d.refused_feeds == ("alienvault_otx",) and d.close_prefixes == ("alienvault_otx:",)
    assert d.warned_feeds == ("cisa_ics",)
    assert not lc.decide_stale(100, 3, 0, {}, {"cisa_ics": "no_report_nodes"}, 0.05, 50).refused


# --------------------------------------------------------------------------- #
# compile_kind with a fake client (0.6, 0.8)
# --------------------------------------------------------------------------- #

_ZERO = dict.fromkeys(lc._BATCH_COUNTS, 0)


class FakeClient:
    """Answers the compiler's statements: the outer rows, the own count, the plan per batch and the compile per
    batch. ``lost`` and ``yielded``: a list holds the count of each plan batch, a number that of the first one;
    ``cites`` likewise, a count per report feed. ``fail``: a callable (mode, batch, attempt) -> exception or None."""

    def __init__(
        self, ids: List[str], own: int = 0, lost: Any = 0, yielded: Any = 0, cites: Optional[List[Any]] = None
    ):
        self.ids, self.own = ids, own
        self.lost = lost if isinstance(lost, list) else [lost]
        self.yielded = yielded if isinstance(yielded, list) else [yielded]
        cites = cites if cites is not None else [0]
        self.cites: List[List[int]] = cites if isinstance(cites[0], list) else [cites]
        self.planned: List[tuple] = []
        self.calls: List[tuple] = []
        self.fail: Any = lambda mode, batch, attempt: None
        self.attempts: Dict[tuple, int] = {}
        self.phase_reads = 0
        self.phase: Dict[str, bool] = {"alienvault_otx": False, "cisa_ics": False}
        self.has_refs = False
        self.malformed = 0  # the entries each batch count answers (2026-12-20)

    def run_strict(self, query: str, params: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        params = params or {}
        spec = lc.get_kind(syn.KIND)
        if query == lc.outer_statement(spec):
            self.calls.append(("outer", None))
            return [{"id": i} for i in self.ids]
        if query == lc.own_count_statement(spec):
            self.calls.append(("own", None))
            return [{"own": self.own}]
        if query == lc.BATCH_MALFORMED_STATEMENT:
            # 2026-12-19 (S2c): the batches count the entries they skipped (2026-12-20: one pass of them, the plan's).
            assert {k: params[k] for k in link_records.ENTRY_PARAMS} == link_records.ENTRY_PARAMS
            self.calls.append(("count", tuple(params["lc_ids"])))
            return [{"malformed": self.malformed}]
        batch = tuple(params["lc_ids"])
        if query == lc.plan_statement(spec):
            self.calls.append(("plan", batch))
            if batch not in self.planned:
                self.planned.append(batch)
            nth = self.planned.index(batch)
            return [
                {
                    "nodes": len(batch),
                    "pairs": 0,
                    "partner": 0,
                    "lost": self.lost[nth] if nth < len(self.lost) else 0,
                    "yielded": self.yielded[nth] if nth < len(self.yielded) else 0,
                    "cites": self.cites[nth] if nth < len(self.cites) else [0] * len(self.cites[0]),
                }
            ]
        if query == lc.close_statement(spec):
            mode = "close"
            assert set(params) == {"lc_ids"}, "the close reads no per-run value"
        else:
            assert query == lc.compile_statement(spec), "one statement text for every batch"
            mode = "compile"
        key = (mode, batch)
        self.attempts[key] = self.attempts.get(key, 0) + 1
        self.calls.append((mode, batch, dict(params)))
        exc = self.fail(mode, batch, self.attempts[key])
        if exc is not None:
            raise exc
        return [{**_ZERO, "nodes": len(batch), "written": len(batch), "closed": len(batch) if mode == "close" else 0}]

    def read_report_phase_failed(self) -> Dict[str, bool]:
        self.phase_reads += 1
        return dict(self.phase)

    def report_feed_has_refs(self, feed: str) -> bool:
        return self.has_refs


@pytest.fixture
def kind():
    spec = lc.register(syn.synthetic_kind(batch_size=3))
    yield spec
    lc.unregister(spec)


LEVELS = link_tlp.LinkLevels({}, {}, ())


def _compile(client, visit=None, **kw):
    return lc.compile_kind(client, syn.KIND, {"link_levels": LEVELS}, visit, **kw)


def _no_place(record: logging.LogRecord) -> str:
    """The line without what ``error_for_log`` adds to the class: the place in the code, or the server's code."""
    return re.sub(r" at \w+\.py:\d+| \[Neo\.[\w.]+\]", "", record.getMessage())


def _lines(caplog, tag: str) -> List[logging.LogRecord]:
    return [r for r in caplog.records if r.getMessage().startswith(f"[{tag}]")]


def test_a_clean_pass_sends_one_statement_text_per_batch(kind, caplog):
    client = FakeClient([f"id{i}" for i in range(7)])
    with caplog.at_level(logging.INFO, logger="link_compiler"):
        result = _compile(client)
    assert result.ok and result.failed == []
    compiles = [c for c in client.calls if c[0] == "compile"]
    assert [list(c[1]) for c in compiles] == [["id0", "id1", "id2"], ["id3", "id4", "id5"], ["id6"]]
    p = compiles[0][2]
    assert p["link_levels"] == {} and p["stating_join"] is False
    assert p["lc_close_lost"] is False and p["lc_close_yielded"] is False and p["lc_close_prefixes"] == []
    assert result.stats["nodes"] == 7 and result.stats["written"] == 7 and result.stats["batches"] == 3
    (line,) = _lines(caplog, "LINK-COMPILE")
    assert re.fullmatch(
        rf"\[LINK-COMPILE\] {re.escape(LABEL)} build: 7 nodes; 0 pairs; 7 written; 0 unchanged; 0 deleted; 0 closed; "
        r"0 left to a partner; 0 yielded to a partner; 0 with restricted refs; 0 unjoined; \d+\.\d s \(plan \d+\.\d s\)",
        line.getMessage(),
    )
    assert client.phase_reads == 1, "the build reads the stored report phase result"


@pytest.mark.parametrize("retried", [False, True])
def test_the_plan_pass_counts_the_skipped_entries_once_and_the_compile_not(kind, caplog, retried):
    """2026-12-20 (S2c follow-up): the entries a pass's batches skip on their start nodes are counted by one pass of
    batches, the plan's (the compile batches read the same nodes), and noted once per pass: one WARNING with their
    sum and without the refs clause of the levels map (a kind's read forces no ref), and the metric once. A plan batch
    whose row is refused after its count (a malformed count of the plan) is retried and counts once."""
    import metrics_server

    def counted() -> float:
        sample = metrics_server.REGISTRY.get_sample_value
        return sample("edgeguard_link_entries_malformed_total", {"read": syn.KIND[0], "kind": LABEL}) or 0.0

    client = FakeClient([f"id{i}" for i in range(7)])
    client.malformed = 2
    real = client.run_strict
    failed: List[tuple] = []

    def run_strict(query, params=None):
        rows = real(query, params)
        if retried and query == lc.plan_statement(kind) and not failed:
            failed.append(tuple(params["lc_ids"]))
            return [dict(rows[0], lost="x")]
        return rows

    client.run_strict = run_strict  # type: ignore[method-assign]
    before = counted()
    with caplog.at_level(logging.INFO):
        result = _compile(client)
    assert result.ok and result.stats["batches_retried"] == (1 if retried else 0)
    batches = [("id0", "id1", "id2"), ("id3", "id4", "id5"), ("id6",)]
    counts = [c[1] for c in client.calls if c[0] == "count"]
    assert counts == ([batches[0]] if retried else []) + batches, "one count per plan batch attempt, none per compile"
    lines = [r.getMessage() for r in caplog.records if "[LINK-ENTRIES-MALFORMED]" in r.getMessage()]
    assert lines == [f"[LINK-ENTRIES-MALFORMED] {LABEL}: 6 record or fact entries skipped (not of the entry form)"], (
        lines
    )
    assert counted() - before == 6


def test_a_settle_compiles_its_visit_set_and_takes_the_runs_phase_result(kind, caplog):
    client = FakeClient(["x"])
    with caplog.at_level(logging.INFO, logger="link_compiler"):
        result = _compile(client, visit=["b", "a", "a", ""], report_phase_failed={"alienvault_otx": False})
    assert result.pass_name == "settle" and result.stats["nodes"] == 2
    assert ("outer", None) not in client.calls
    assert [c[1] for c in client.calls if c[0] == "compile"] == [("a", "b")]
    assert client.phase_reads == 0
    assert " settle: 2 nodes;" in _lines(caplog, "LINK-COMPILE")[0].getMessage()


def test_a_batch_that_fails_once_is_retried(kind, caplog):
    client = FakeClient([f"id{i}" for i in range(4)])
    client.fail = lambda mode, batch, attempt: (
        RuntimeError("boom secret") if batch[0] == "id0" and attempt == 1 else None
    )
    with caplog.at_level(logging.INFO, logger="link_compiler"):
        result = _compile(client)
    assert result.ok and result.stats["batches_retried"] == 1 and result.stats["batches_failed"] == 0
    (line,) = _lines(caplog, "LINK-COMPILE-RETRY")
    assert line.levelno == logging.WARNING
    assert _no_place(line) == f"[LINK-COMPILE-RETRY] {LABEL} build: 3 nodes, RuntimeError; retrying the batch once"
    assert "secret" not in caplog.text


def test_a_batch_that_fails_twice_closes_its_nodes_and_the_next_batches_run(kind, caplog):
    client = FakeClient([f"id{i}" for i in range(7)])
    client.fail = lambda mode, batch, attempt: ValueError("x") if mode == "compile" and batch[0] == "id3" else None
    with caplog.at_level(logging.INFO, logger="link_compiler"):
        result = _compile(client)
    assert not result.ok and result.failed == ["batch"]
    closes = [c for c in client.calls if c[0] == "close"]
    assert [c[1] for c in closes] == [("id3", "id4", "id5")]
    assert closes[0][2] == {"lc_ids": ["id3", "id4", "id5"]}
    assert [c[1] for c in client.calls if c[0] == "compile"][-1] == ("id6",), "the next batch still runs"
    assert result.stats["closed"] == 3 and result.stats["batches_failed"] == 1
    (line,) = _lines(caplog, "LINK-COMPILE-FAILED")
    assert line.levelno == logging.ERROR
    assert _no_place(line) == f"[LINK-COMPILE-FAILED] {LABEL} stage=batch 3 nodes: ValueError"


def test_a_close_that_fails_is_stage_close(kind, caplog):
    client = FakeClient([f"id{i}" for i in range(2)])
    client.fail = lambda mode, batch, attempt: TimeoutError("t")
    with caplog.at_level(logging.INFO, logger="link_compiler"):
        result = _compile(client)
    assert not result.ok and result.failed == ["batch", "close"]
    msgs = [_no_place(r) for r in _lines(caplog, "LINK-COMPILE-FAILED")]
    assert msgs == [
        f"[LINK-COMPILE-FAILED] {LABEL} stage=batch 2 nodes: TimeoutError",
        f"[LINK-COMPILE-FAILED] {LABEL} stage=close 2 nodes: TimeoutError",
    ]


def test_a_failed_plan_compiles_nothing_in_the_build(kind, caplog):
    client = FakeClient(["a", "b"])
    real = client.run_strict

    def run_strict(query, params=None):
        if query == lc.own_count_statement(kind):
            raise ConnectionError("down")
        return real(query, params)

    client.run_strict = run_strict  # type: ignore[method-assign]
    with caplog.at_level(logging.INFO, logger="link_compiler"):
        result = _compile(client)
    assert not result.ok and result.failed == ["plan"]
    assert not [c for c in client.calls if c[0] in ("compile", "close")]
    assert [_no_place(r) for r in _lines(caplog, "LINK-COMPILE-FAILED")] == [
        f"[LINK-COMPILE-FAILED] {LABEL} stage=plan 2 nodes: ConnectionError"
    ]
    assert len(_lines(caplog, "LINK-COMPILE")) == 1, "the pass line is still written"


def test_a_failed_plan_in_the_settle_closes_the_visit_set(kind):
    client = FakeClient(["a"])
    real = client.run_strict

    def run_strict(query, params=None):
        if query == lc.own_count_statement(kind):
            raise ConnectionError("down")
        return real(query, params)

    client.run_strict = run_strict  # type: ignore[method-assign]
    result = _compile(client, visit=["v2", "v1"], report_phase_failed={})
    assert not result.ok and result.failed == ["plan"]
    closes = [c for c in client.calls if c[0] == "close"]
    assert [c[1] for c in closes] == [("v1", "v2")] and result.stats["closed"] == 2


@pytest.mark.parametrize("pass_name", ["build", "settle"])
def test_a_plan_batch_that_fails_twice_fails_the_plan(kind, caplog, pass_name):
    """A generator that raises fails the plan's read of its batch: the batch is retried once, then the plan pass
    fails (0.8, stage=plan). Its lost links are unknown, so no batch compiles on a partial count (the share guard
    could let a deletion through): the build compiles nothing, the settle closes its visit set."""
    client = FakeClient([f"id{i}" for i in range(7)])
    real = client.run_strict

    def run_strict(query, params=None):
        if query == lc.plan_statement(kind) and params["lc_ids"][0] == "id3":
            client.calls.append(("plan-failed", tuple(params["lc_ids"])))
            raise RuntimeError("generator raised")
        return real(query, params)

    client.run_strict = run_strict  # type: ignore[method-assign]
    visit = [f"id{i}" for i in range(7)] if pass_name == "settle" else None
    with caplog.at_level(logging.INFO, logger="link_compiler"):
        result = _compile(client, visit, report_phase_failed={} if visit else None)
    assert not result.ok and result.failed == ["plan"]
    assert [c[1] for c in client.calls if c[0] == "plan-failed"] == [("id3", "id4", "id5")] * 2
    assert [c[1] for c in client.calls if c[0] == "plan"] == [("id0", "id1", "id2")], "the plan stops at the failure"
    assert [c[1] for c in client.calls if c[0] == "compile"] == []
    closes = [c[1] for c in client.calls if c[0] == "close"]
    assert closes == ([("id0", "id1", "id2"), ("id3", "id4", "id5"), ("id6",)] if visit else [])
    assert result.stats["batches_retried"] == 1 and result.stats["batches_failed"] == 0
    assert result.stats["closed"] == (7 if visit else 0) and result.stats["deleted"] == 0
    assert [(r.levelno, _no_place(r)) for r in _lines(caplog, "LINK-COMPILE-FAILED")] == [
        (logging.ERROR, f"[LINK-COMPILE-FAILED] {LABEL} stage=plan 7 nodes: RuntimeError")
    ]
    assert len(_lines(caplog, "LINK-COMPILE-RETRY")) == 1


def test_the_levels_map_and_the_stating_join_flag_reach_every_statement(kind, monkeypatch):
    """``$link_levels`` is ``LinkLevels.as_param()`` (report nodes above white, and every missing ref at amber) in the
    plan and compile statements; ``$stating_join`` follows ``link_tlp.STATING_JOIN`` for the kind. The close reads
    neither (2026-12-19, S2c: a statement of its own, ``close_statement``)."""
    levels = link_tlp.LinkLevels({"alienvault_otx:p1": "red"}, {"alienvault_otx": ["alienvault_otx:p9"]}, ("cisa_ics",))
    want = {"alienvault_otx:p1": "red", "alienvault_otx:p9": "amber"}
    assert levels.as_param() == want
    seen: List[Dict[str, Any]] = []
    client = FakeClient(["a", "b", "c", "d"])
    real = client.run_strict

    def run_strict(query, params=None):
        if params and "lc_ids" in params and query != lc.BATCH_MALFORMED_STATEMENT:
            seen.append(dict(params))
        return real(query, params)

    client.run_strict = run_strict  # type: ignore[method-assign]
    client.fail = lambda mode, batch, attempt: RuntimeError("x") if mode == "compile" and batch[0] == "d" else None
    monkeypatch.setitem(link_tlp.STATING_JOIN, syn.KIND, ("REPORTS_INDICATOR", "REPORTS_MALWARE"))
    lc.compile_kind(client, syn.KIND, {"link_levels": levels})
    closes = [p for p in seen if set(p) == {"lc_ids"}]
    assert closes == [{"lc_ids": ["d"]}]
    others = [p for p in seen if set(p) != {"lc_ids"}]
    assert {"lc_close_lost" in p for p in others} == {True, False}, "plan and compile statements"
    for p in others:
        assert p["link_levels"] == want and p["stating_join"] is True
        assert p["link_unforced"] == {}, "no ref is forced (2026-12-19, S2c)"


def test_no_levels_map_is_a_plan_failure(kind):
    client = FakeClient(["a"])
    result = lc.compile_kind(client, syn.KIND, {}, ["a"], report_phase_failed={})
    assert result.failed == ["plan"]
    closes = [c for c in client.calls if c[0] == "close"]
    assert closes and closes[0][2] == {"lc_ids": ["a"]}, "the close still runs without the map"


def test_the_close_passes_every_parameter_the_statement_names(kind):
    """The close statement names ``$lc_ids`` only: a per-run value that could not be read is not needed."""
    client = FakeClient(["a"])
    client.fail = lambda mode, batch, attempt: RuntimeError("x") if mode == "compile" else None
    _compile(client, visit=["a"], report_phase_failed={})
    (close,) = [c for c in client.calls if c[0] == "close"]
    names = set(re.findall(r"\$([A-Za-z_][A-Za-z0-9_]*)", lc.close_statement(kind)))
    assert names == set(close[2]) == {"lc_ids"}


def test_a_refusal_closes_the_lost_links_fails_and_counts(kind, caplog, monkeypatch):
    import metrics_server

    seen: List[tuple] = []
    monkeypatch.setattr(metrics_server, "record_link_removal_refused", lambda k: seen.append(("new", k)))
    monkeypatch.setattr(metrics_server, "record_otx_technique_link_removal_refused", lambda t: seen.append(("old", t)))
    monkeypatch.setenv("EDGEGUARD_LINK_REMOVAL_MIN_LINKS", "0")
    client = FakeClient(["a"], own=100, lost=10)
    with caplog.at_level(logging.INFO, logger="link_compiler"):
        result = _compile(client)
    assert not result.ok and result.failed == ["refused"] and result.stats["refused"] == 1
    assert seen == [("new", LABEL)], "the old metric is for the OTX technique kinds only"
    (c,) = [c for c in client.calls if c[0] == "compile"]
    assert c[2]["lc_close_lost"] is True and c[2]["lc_close_yielded"] is False
    (line,) = _lines(caplog, "LINK-COMPILE-REFUSED")
    assert line.levelno == logging.ERROR
    assert line.getMessage() == (
        f"[LINK-COMPILE-REFUSED] {LABEL}: 10 of 100 links lost every record (above max(0.05 × own, 0)): "
        "closed, not deleted"
    )


@pytest.mark.parametrize("lost", [[20, 20, 20], [40, 20, 0]], ids=["in every batch", "none in the last batch"])
def test_the_removal_guard_judges_the_lost_links_of_every_batch_together(kind, lost):
    """No batch alone passes the bound of 50 links, their sum does: judged by one batch, a mass loss of inputs would
    delete the links instead of closing them."""
    client = FakeClient([f"id{i}" for i in range(7)], own=1000, lost=lost)
    result = _compile(client)
    assert not result.ok and result.failed == ["refused"] and result.stats["lost"] == 60
    compiles = [c[2] for c in client.calls if c[0] == "compile"]
    assert [p["lc_close_lost"] for p in compiles] == [True, True, True], "closed in every batch, deleted in none"


@pytest.mark.parametrize("cites", [[[2], [0], [0]], [[0], [2], [0]], [[0], [0], [2]]], ids=["first", "second", "last"])
def test_a_lost_link_of_any_batch_that_cites_an_unhealthy_feed_closes_that_feeds_links(kind, cites):
    """The report phase of the feed failed: its links are closed whichever batch names it, not deleted."""
    client = FakeClient([f"id{i}" for i in range(7)], own=1000, lost=[2, 2, 2], cites=cites)
    client.phase = {"alienvault_otx": True, "cisa_ics": False}
    result = _compile(client)
    assert not result.ok and result.failed == ["refused"]
    compiles = [c[2] for c in client.calls if c[0] == "compile"]
    assert [p["lc_close_prefixes"] for p in compiles] == [["alienvault_otx:"]] * 3
    assert not any(p["lc_close_lost"] for p in compiles), "the other links are below the bound"


def test_the_links_yielded_to_a_partner_are_counted_over_every_batch(kind, caplog):
    client = FakeClient([f"id{i}" for i in range(7)], own=1000, yielded=[25, 25, 10])
    with caplog.at_level(logging.INFO, logger="link_compiler"):
        assert _compile(client).ok
    (line,) = _lines(caplog, "LINK-COMPILE-YIELD")
    assert "60 of 1000 links" in line.getMessage()


def test_the_old_refusal_metric_counts_the_otx_technique_kinds(monkeypatch):
    import metrics_server

    seen: List[tuple] = []
    monkeypatch.setattr(metrics_server, "record_link_removal_refused", lambda k: seen.append(("new", k)))
    monkeypatch.setattr(metrics_server, "record_otx_technique_link_removal_refused", lambda t: seen.append(("old", t)))
    monkeypatch.setenv("EDGEGUARD_LINK_REMOVAL_MIN_LINKS", "0")
    spec = lc.LinkKind("EMPLOYS_TECHNIQUE", "ThreatActor", "Technique", (syn.generator("t1", "lc_in"),), batch_size=3)

    class Client(FakeClient):
        def run_strict(self, query, params=None):
            if query == lc.outer_statement(spec):
                return [{"id": "a"}]
            if query == lc.own_count_statement(spec):
                return [{"own": 100}]
            if query == lc.plan_statement(spec):
                return [{"lost": 10, "yielded": 0, "cites": []}]
            return [dict(_ZERO)]

    result = lc.compile_kind(Client(["a"]), spec, {"link_levels": LEVELS})
    assert not result.ok
    assert seen == [("new", "EMPLOYS_TECHNIQUE:ThreatActor->Technique"), ("old", "EMPLOYS_TECHNIQUE")]


def test_input_health_lines_and_prefixes(kind, caplog):
    client = FakeClient(["a"], own=100, lost=3, cites=[2])
    client.phase = {"alienvault_otx": True, "cisa_ics": False}
    with caplog.at_level(logging.INFO, logger="link_compiler"):
        result = _compile(client)
    assert not result.ok and result.failed == ["refused"]
    (c,) = [c for c in client.calls if c[0] == "compile"]
    assert c[2]["lc_close_prefixes"] == ["alienvault_otx:"] and c[2]["lc_close_lost"] is False
    (line,) = _lines(caplog, "LINK-COMPILE-INPUT")
    assert line.levelno == logging.ERROR
    assert line.getMessage() == (
        f"[LINK-COMPILE-INPUT] {LABEL}: alienvault_otx report_phase_failed: 2 stale link(s) closed, not deleted"
    )


def test_a_feed_with_refs_and_no_report_node_warns_when_no_lost_link_cites_it(kind, caplog):
    client = FakeClient(["a"], own=100, lost=3, cites=[0])
    client.has_refs = True
    levels = link_tlp.LinkLevels({}, {}, ("alienvault_otx", "cisa_ics"))
    with caplog.at_level(logging.INFO, logger="link_compiler"):
        result = lc.compile_kind(client, syn.KIND, {"link_levels": levels})
    assert result.ok
    (line,) = _lines(caplog, "LINK-COMPILE-INPUT")
    assert line.levelno == logging.WARNING
    assert line.getMessage() == (
        f"[LINK-COMPILE-INPUT] {LABEL}: alienvault_otx no_report_nodes: 0 stale link(s) closed, not deleted"
    )
    client.has_refs = False
    caplog.clear()
    with caplog.at_level(logging.INFO, logger="link_compiler"):
        assert lc.compile_kind(client, syn.KIND, {"link_levels": levels}).ok
    assert not _lines(caplog, "LINK-COMPILE-INPUT"), "a feed with no refs is healthy"


def test_the_yield_and_hold_lines(kind, caplog, monkeypatch):
    client = FakeClient(["a"], own=1000, yielded=60)
    with caplog.at_level(logging.INFO, logger="link_compiler"):
        assert _compile(client).ok
    (line,) = _lines(caplog, "LINK-COMPILE-YIELD")
    assert line.levelno == logging.WARNING
    assert line.getMessage() == f"[LINK-COMPILE-YIELD] {LABEL}: 60 of 1000 links yielded to partner links"
    monkeypatch.setenv("EDGEGUARD_LINK_REMOVAL_MAX_SHARE", "0")
    caplog.clear()
    client = FakeClient(["a"], own=100, lost=10, yielded=2)
    with caplog.at_level(logging.INFO, logger="link_compiler"):
        result = _compile(client)
    assert result.ok, "share 0 is a hold, not a failure"
    (c,) = [c for c in client.calls if c[0] == "compile"]
    assert c[2]["lc_close_lost"] is True and c[2]["lc_close_yielded"] is True
    (line,) = _lines(caplog, "LINK-COMPILE-HOLD")
    assert line.levelno == logging.WARNING
    assert line.getMessage() == (
        f"[LINK-COMPILE-HOLD] {LABEL}: EDGEGUARD_LINK_REMOVAL_MAX_SHARE=0: 12 stale link(s) closed, not deleted"
    )


def test_the_seconds_gauge_is_set_per_kind_and_pass(kind, monkeypatch):
    import metrics_server

    seen: List[tuple] = []
    monkeypatch.setattr(metrics_server, "record_link_compile_seconds", lambda k, p, s: seen.append((k, p, s)))
    _compile(FakeClient(["a"]))
    _compile(FakeClient(["a"]), visit=["a"], report_phase_failed={})
    assert [(k, p) for k, p, _s in seen] == [(LABEL, "build"), (LABEL, "settle")]
    assert all(s >= 0 for _k, _p, s in seen)


def test_record_step_stats(kind):
    class Stats(dict):
        def __init__(self):
            super().__init__()
            self.created, self.partial = {}, set()

    stats = Stats()
    result = lc.CompileResult(kind=LABEL, pass_name="build")
    result.stats.update(nodes=5, created=2)
    lc.record_step_stats(stats, kind, result)
    assert stats == {kind.stat_key: 5} and stats.created == {kind.stat_key: 2} and stats.partial == set()
    result.ok = False
    lc.record_step_stats(stats, kind, result)
    assert stats.partial == {kind.stat_key}
    plain: Dict[str, int] = {}
    lc.record_step_stats(plain, kind, result)
    assert plain == {kind.stat_key: 5}


def test_an_unknown_pass_name_is_refused(kind):
    with pytest.raises(ValueError):
        _compile(FakeClient(["a"]), pass_name="nightly")


# --------------------------------------------------------------------------- #
# The closed form, Python model (0.6.3)
# --------------------------------------------------------------------------- #


def test_the_closed_form_moves_every_value_to_the_restricted_side():
    stored = {
        "sources": ["threatfox", "misp", "alienvault_otx"],
        "source_refs": ["threatfox:1", "alienvault_otx:p1"],
        "misp_event_ids": ["52", "7"],
        "restricted_refs": ["red|alienvault_otx:p1", "green|cisa_ics:a1", "amber+strict|nvd", "nopipe"],
        "restricted_event_ids": ["501", "52"],
        "claim_tlps": ["white|coreideas:c1", "red|coreideas:c2"],
        "attribute_tlp": "white",
        "tlp": None,
        "match_type": "otx_pulse",
    }
    assert link_tlp.closed_form(stored) == {
        "sources": [],
        "source_refs": [],
        "misp_event_ids": [],
        "restricted_refs": [
            "amber+strict|nvd",
            "amber|misp",
            "amber|nopipe",
            "amber|threatfox:1",
            "green|cisa_ics:a1",
            "red|alienvault_otx:p1",
        ],
        "restricted_event_ids": ["501", "52", "7"],
        "claim_tlps": ["amber|coreideas:c1", "red|coreideas:c2"],
        "attribute_tlp": None,
        "tlp": "amber",
    }
    assert set(link_tlp.closed_form(stored)) == set(link_tlp.CLOSED_FORM_FIELDS)


def test_the_closed_form_of_an_empty_link_and_of_a_red_one():
    assert link_tlp.closed_form({}) == {
        "sources": [],
        "source_refs": [],
        "misp_event_ids": [],
        "restricted_refs": None,
        "restricted_event_ids": None,
        "claim_tlps": None,
        "attribute_tlp": None,
        "tlp": "amber",
    }
    out = link_tlp.closed_form({"tlp": "RED", "sources": "misp", "misp_event_ids": 7})
    assert out["tlp"] == "red" and out["restricted_refs"] == ["amber|misp"] and out["restricted_event_ids"] == ["7"]


def test_the_closed_form_is_idempotent_on_its_fields():
    stored = {"sources": ["misp"], "source_refs": ["threatfox:9"], "misp_event_ids": ["3"], "tlp": "green"}
    once = link_tlp.closed_form(stored)
    assert link_tlp.closed_form(once) == once


def _workflow(name: str) -> Dict[str, Any]:
    import yaml

    data = yaml.safe_load((TESTS.parent / ".github" / "workflows" / name).read_text())
    data["on"] = data.pop(True, data.get("on"))  # YAML 1.1 reads the key "on" as true
    return data


def test_the_history_tests_name_every_compiled_kind():
    """2026-12-22: ``link_compiler_history.NAMES`` holds the compiled kinds, in build order, each with its row of the
    table of shared inputs. A kind the compiler takes fails here until it has a name: then the fuzz draws it (its inputs
    are the kind's own), the nightly job's pin asks for its shard, and this test asks for the model test and for the
    real-kinds tests whether they hold it or why not (``OUTSIDE``)."""
    assert tuple(hist.NAMES.values()) == link_tlp.COMPILED_KINDS
    assert set(hist.SHARED_INPUTS) == set(hist.NAMES)
    for name in hist.NAMES:
        kinds = hist.scenario_kinds(name)
        assert hist.NAMES[name] in kinds and name not in hist.SHARED_INPUTS[name]
        assert [k for k in link_tlp.COMPILED_KINDS if k in kinds] == list(kinds), "build order"
    for where, held in (("model", hist.MODEL_KINDS), ("real kinds", hist.REAL_KINDS)):
        outside = hist.OUTSIDE[where]
        assert sorted([*held, *outside]) == sorted(hist.NAMES), f"{where}: each kind is held or named with a reason"
        assert all(reason.strip() for reason in outside.values()), where


def test_a_shard_names_its_scenario_sets_and_a_wrong_name_raises(monkeypatch):
    names = ("K5", "K6", "mixed")
    monkeypatch.delenv("EG_SETS", raising=False)
    assert hist.selected("EG_SETS", names) == names
    monkeypatch.setenv("EG_SETS", "mixed, K5")
    assert hist.selected("EG_SETS", names) == ("K5", "mixed")
    monkeypatch.setenv("EG_SETS", "K5,K99")
    with pytest.raises(ValueError, match="K99"):
        hist.selected("EG_SETS", names)


def _links(kind: Any, **props: Any) -> Dict[Any, Any]:
    return {kind: {("s1", "e1"): {"source_refs": ["alienvault_otx:1"], "tlp": "clear", **props}}}


def test_a_history_judgement_never_skips_a_kind_a_snapshot_lacks():
    """2026-12-22: the judging helpers take the kinds they judge and read each of them from every snapshot; a snapshot of
    other kinds is an error, not "no link"."""
    k6, k7 = hist.named("K6", "K7")
    empty = {k6: {}, k7: {}}
    amber = _links(k6, tlp="amber", source_refs=[])
    open_link = {**empty, **_links(k6)}
    fresh = {**empty, **amber}
    nodes: Dict[Any, Any] = {k6: {"s1"}, k7: set()}
    away: Dict[Any, Any] = {k6: set(), k7: set()}
    assert hist.snap1(empty, open_link, fresh, (k6, k7)) and hist.snap2(open_link, fresh, (k6, k7))
    assert hist.settled(open_link, fresh, nodes, (k6, k7)) and hist.snap3(open_link, fresh, away, (k6, k7))
    assert hist.differing(open_link, fresh)
    only7 = {k7: {}}
    for judged in (
        lambda: hist.snap1(only7, open_link, fresh, (k6, k7)),
        lambda: hist.snap1(empty, open_link, only7, (k6, k7)),
        lambda: hist.snap2(only7, fresh, (k6, k7)),
        lambda: hist.snap2(open_link, fresh, (k6, k7), {k7: set()}),
        lambda: hist.settled(open_link, only7, nodes, (k6, k7)),
        lambda: hist.settled(open_link, fresh, {k7: set()}, (k6, k7)),
        lambda: hist.snap3(open_link, fresh, {k7: set()}, (k6, k7)),
    ):
        with pytest.raises(KeyError):
            judged()
    with pytest.raises(AssertionError):
        hist.differing(open_link, only7)


def _pytest_call(script: str, shard: str) -> str:
    """The arguments the step's *script* gives ``pytest`` in the shard *shard*."""
    out = subprocess.run(
        ["bash", "-eo", "pipefail", "-c", 'pytest() { echo "$@"; }\n' + script],
        env={"PATH": os.environ["PATH"], "EDGEGUARD_LINK_FUZZ_SETS": shard},
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    return out.stdout.strip()


def test_s2_13_the_fuzz_job_runs_200_per_kind_nightly_and_by_hand_never_on_a_pull_request():
    """S2-13 (2026-12-19, S2c): a nightly and manual job runs the fuzz at 200 scenarios per compiled kind and the model
    test at 600 (2026-12-21); it is never triggered by a push or a pull request, and CI's integration step keeps the small
    default (no scenario count set). 2026-12-22: one shard per compiled kind, one for the scenarios of every kind in one
    graph and the fuzz file's other tests, one for the model test, each with its own Neo4j; no shard stops another."""
    fuzz = _workflow("link-compiler-fuzz.yml")
    assert set(fuzz["on"]) == {"schedule", "workflow_dispatch"}
    (job,) = fuzz["jobs"].values()
    shards = job["strategy"]["matrix"]["shard"]
    assert shards == ["model", "mixed", *hist.NAMES], "adding a kind = adding its name"
    assert job["strategy"]["matrix"].keys() == {"shard"} and job["strategy"]["fail-fast"] is False
    assert "neo4j" in job["services"] and job["timeout-minutes"] > 0
    step = next(s for s in job["steps"] if "pytest" in str(s.get("run", "")))
    assert step["env"]["EDGEGUARD_LINK_FUZZ_SCENARIOS"] == "200"
    assert step["env"]["EDGEGUARD_LINK_MODEL_SCENARIOS"] == "600"
    assert step["env"]["EDGEGUARD_IT_NEO4J_REQUIRED"] == "1"
    assert step["env"]["EDGEGUARD_LINK_MIXED_SCENARIOS"] == "40"
    assert step["env"]["EDGEGUARD_LINK_FUZZ_SETS"] == "${{ matrix.shard }}"
    model, whole = "tests/test_link_compiler_model_neo4j.py -q -rs", "tests/test_link_compiler_fuzz_neo4j.py -q -rs"
    expected = {"model": model, "mixed": whole, **{name: f"{whole} -k s2_t6" for name in hist.NAMES}}
    assert {shard: _pytest_call(step["run"], shard) for shard in shards} == expected
    upload = next(s for s in job["steps"] if "upload-artifact" in str(s.get("uses", "")))
    assert "${{ matrix.shard }}" in upload["with"]["name"], "one artifact per shard (a name is taken once per run)"
    assert upload["with"]["path"] == step["env"]["EDGEGUARD_LINK_FUZZ_REPORT"]
    ci = _workflow("ci.yml")
    assert "pull_request" in ci["on"]
    for job in ci["jobs"].values():
        for s in job.get("steps", []):
            env = s.get("env") or {}
            assert not [name for name in env if name.startswith("EDGEGUARD_LINK_")], "the defaults, every kind"
    assert 0 < ci["jobs"]["neo4j-integration"]["timeout-minutes"] <= 120


def test_every_live_test_runs_in_exactly_one_part_of_the_ci_job():
    """The integration job runs its tests in parts, each with its own ``-k``: whatever a test is called, one part
    selects it, and one only."""
    from _pytest.mark.expression import Expression

    job = _workflow("ci.yml")["jobs"]["neo4j-integration"]
    assert job["strategy"]["fail-fast"] is False
    parts = job["strategy"]["matrix"]["include"]
    (step,) = [s for s in job["steps"] if "pytest" in str(s.get("run", ""))]
    assert step["env"]["PYTEST_ADDOPTS"] == '-k "${{ matrix.select }}"'
    assert " -k" not in step["run"]
    names = sorted({w for p in parts for w in p["select"].split()} - {"and", "or", "not"})
    for named in itertools.product((True, False), repeat=len(names)):
        has = dict(zip(names, named, strict=True))
        chosen = [p["part"] for p in parts if Expression.compile(p["select"]).evaluate(has.__getitem__)]
        assert len(chosen) == 1, (has, chosen)


def test_every_live_test_file_runs_in_ci():
    """A live file skips without a database, so one that the integration job does not name never runs."""
    runs = " ".join(str(s.get("run", "")) for s in _workflow("ci.yml")["jobs"]["neo4j-integration"]["steps"]).split()
    live = {f"tests/{path.name}" for path in Path(__file__).parent.glob("test_*_neo4j.py")}
    live.add("tests/test_cypher_query_catalog.py")  # the one live file with another name
    assert len(live) > 50 and live - set(runs) == set()
