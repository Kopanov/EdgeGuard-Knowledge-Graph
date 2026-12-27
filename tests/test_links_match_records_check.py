"""Check 18e ``links_match_their_records`` without a graph (2026-12-19, build spec S2-10, slice S2b).

The links of the compiled kinds (K5, K6, K7) are judged against what their records state: the link compiler's debug
entry compared with the stored links (``link_compiler.check_kind``, ``check_statement``). Here: the verdict of the
acceptance script for every defect class, a missing count (fail closed), a failed read, batches that lose an own link,
"not exercised", the runtime note, a compiler that cannot be loaded, and that the script still imports without
secrets (the compiler is loaded when the check runs). The live runs are in ``test_links_match_records_neo4j.py``.
"""

from __future__ import annotations

import builtins
import importlib.util
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest

ROOT = Path(__file__).resolve().parent.parent
for _p in (ROOT / "src", ROOT / "tests"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import link_compiler as lc  # noqa: E402
import link_tlp  # noqa: E402

DEFECTS = ("differs", "missing", "stale", "beside_partner")


@pytest.fixture(scope="module")
def vfb():
    spec = importlib.util.spec_from_file_location("vfb_links_match", ROOT / "scripts" / "verify_fresh_baseline.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def row(label: str = "INDICATES:Indicator->Malware", **kw: Any) -> Dict[str, Any]:
    out: Dict[str, Any] = {"kind": label, "nodes": 4, "pairs": 5, "own": 5, "own_links": 5, "seconds": 0.4}
    out.update({d: 0 for d in DEFECTS})
    out.update({f"{d}_examples": [] for d in DEFECTS})
    out["differs_fields"] = {}
    out.update(kw)
    return out


def judge(vfb, *rows: Optional[Dict[str, Any]]):
    return vfb.links_match_records_verdict({(r or {}).get("kind", f"k{i}"): r for i, r in enumerate(rows)})


def test_the_defect_classes_are_one_list(vfb):
    """2026-12-22: the compiler and the acceptance script read ``link_tlp.LINK_CHECK_DEFECTS``; neither keeps a copy."""
    assert link_tlp.LINK_CHECK_DEFECTS == DEFECTS
    assert lc.LINK_CHECK_DEFECTS is link_tlp.LINK_CHECK_DEFECTS
    for path in ("src/link_compiler.py", "scripts/verify_fresh_baseline.py"):
        assert '("differs", ' not in (ROOT / path).read_text(encoding="utf-8"), path


def test_a_graph_that_equals_its_records_passes(vfb):
    ok, detail = judge(vfb, row(), row("INDICATES:Indicator->CVE"))
    assert ok is True and detail["differs"] == 0 and detail["missing"] == 0
    assert detail["kinds"]["INDICATES:Indicator->Malware"]["defects"] == 0


@pytest.mark.parametrize("defect", DEFECTS)
def test_every_defect_class_fails(vfb, defect):
    """S2-10: no warn-only class; examples are ``<start uuid> -> <end uuid>``, at most 5."""
    examples = [f"i{n} -> m{n}" for n in range(7)]
    extra: Dict[str, Any] = {defect: 7, f"{defect}_examples": examples}
    if defect == "differs":
        extra["differs_fields"] = {"tlp": 7, "confidence_score": 1}
    ok, detail = judge(vfb, row(**extra), row("INDICATES:Indicator->CVE"))
    assert ok is False and detail[defect] == 7
    kind = detail["kinds"]["INDICATES:Indicator->Malware"]
    assert kind["defects"] == 7 and kind["examples"] == {defect: examples[:5]}
    if defect == "differs":
        assert kind["differs_fields"] == {"tlp": 7, "confidence_score": 1}


@pytest.mark.parametrize("key", ["nodes", "own", "own_links", *DEFECTS])
@pytest.mark.parametrize("value", [None, "3", True, -0.5])
def test_a_missing_count_fails_closed(vfb, key, value):
    ok, detail = judge(vfb, row(**{key: value}))
    assert ok is False
    assert detail["kinds"]["INDICATES:Indicator->Malware"]["note"] == "a count is missing"


def test_a_missing_count_on_a_kind_without_input_still_fails(vfb):
    ok, _detail = judge(vfb, row(nodes=0, own=0, own_links=0, stale=None))
    assert ok is False


def test_a_failed_read_fails(vfb):
    ok, detail = vfb.links_match_records_verdict({"INDICATES:Indicator->Malware": None, "K": row("K")})
    assert ok is False and detail["differs"] is None
    assert detail["kinds"]["INDICATES:Indicator->Malware"]["note"] == "the read failed"


def test_batches_that_saw_fewer_own_links_than_counted_fail(vfb):
    ok, detail = judge(vfb, row(own=6, own_links=5))
    assert (
        ok is False and "the batches saw 5 own link(s) of 6" in detail["kinds"]["INDICATES:Indicator->Malware"]["note"]
    )


def test_a_kind_without_input_or_own_link_is_not_exercised(vfb):
    empty = row(nodes=0, pairs=0, own=0, own_links=0)
    ok, detail = judge(vfb, empty)
    assert ok is None
    assert detail["kinds"]["INDICATES:Indicator->Malware"]["note"].startswith("not exercised")
    ok, _detail = judge(vfb, empty, row("INDICATES:Indicator->CVE"))
    assert ok is True, "one exercised kind passes the check"
    ok, _detail = judge(vfb, empty, row("INDICATES:Indicator->CVE", stale=1))
    assert ok is False


def test_a_finding_that_waits_for_the_next_build_fails_with_what_to_do(vfb):
    """2026-12-24: a finding has no time, so the check cannot tell a waiting one from a defect: it stays strict."""
    ok, detail = judge(
        vfb, row("REFERS_TO:Vulnerability->CVE", missing=1), row(missing=1), row("EXPLOITS:Indicator->CVE")
    )
    assert ok is False
    kinds = detail["kinds"]
    assert kinds["REFERS_TO:Vulnerability->CVE"]["note"] == vfb.FINDINGS_WAIT_NOTE
    assert "build_relationships" in vfb.FINDINGS_WAIT_NOTE
    assert "note" not in kinds["INDICATES:Indicator->Malware"], "no finding at an end"
    assert (
        "note"
        not in judge(vfb, row("REFERS_TO:Vulnerability->CVE", differs=1))[1]["kinds"]["REFERS_TO:Vulnerability->CVE"]
    ), "a wrong value is no waiting finding"
    assert vfb._FINDING_KINDS == {
        "EXPLOITS:Indicator->Vulnerability",
        "AFFECTS:Vulnerability->Sector",
        "REFERS_TO:Vulnerability->CVE",
        "REFERS_TO:CVE->Vulnerability",
    }


def test_no_kind_fails(vfb):
    ok, detail = vfb.links_match_records_verdict({})
    assert ok is False and detail["note"] == "no compiled kind was judged"


def test_the_runtime_budget_is_reported_not_failed(vfb):
    ok, detail = judge(vfb, row(seconds=400.0), row("INDICATES:Indicator->CVE", seconds=300.0))
    assert ok is True and detail["seconds"] == 700.0 and "runtime_note" in detail


def test_the_statement_timeout_and_the_budget_are_two_settings(vfb, monkeypatch):
    """2026-12-22: the time one statement may take and the runtime budget over all kinds, each used in its own place;
    both 600 s. A statement never waits shorter than ``--query-timeout`` (180 s without the option)."""
    assert (vfb.LINKS_MATCH_STATEMENT_TIMEOUT_SECONDS, vfb.LINKS_MATCH_BUDGET_SECONDS) == (600, 600)
    timeouts: List[int] = []
    monkeypatch.setattr(vfb, "_post", lambda statement, params=None, timeout=180: timeouts.append(timeout) or [])
    monkeypatch.setattr(vfb, "LINKS_MATCH_STATEMENT_TIMEOUT_SECONDS", 700)
    monkeypatch.setattr(vfb, "LINKS_MATCH_BUDGET_SECONDS", 1000)
    vfb._HttpLinkClient().run_strict("RETURN 1")
    assert timeouts == [700]
    _ok, detail = judge(vfb, row(seconds=999.0))
    assert "runtime_note" not in detail
    _ok, detail = judge(vfb, row(seconds=1001.0))
    assert "of 1000 s" in detail["runtime_note"]


class _Client:
    """The compiler's client over canned rows: one kind with one batch."""

    def __init__(self, batch_row: Dict[str, Any], own: int) -> None:
        self.batch_row, self.own = batch_row, own
        self.sent: List[str] = []

    def run_strict(self, query: str, params: Any = None) -> List[Dict[str, Any]]:
        self.sent.append(query)
        if query.startswith("CALL () {"):
            return [{"id": "4:x:1"}, {"id": "4:x:2"}]
        if "RETURN count(_lc_r) AS own" in query:
            return [{"own": self.own}]
        if "AS differs_examples" in query:
            assert params["lc_ids"] == ["4:x:1", "4:x:2"]
            return [self.batch_row]
        return []


def test_check_kind_sums_the_batches_and_reads_nothing_it_writes():
    spec = lc.get_kind(("INDICATES", "Indicator", "CVE"))
    batch = {"nodes": 2, "pairs": 3, "own_links": 3, **{d: 0 for d in DEFECTS}, "differs": 1}
    batch.update({f"{d}_examples": [] for d in DEFECTS}, differs_examples=["i1 -> c1"], differs_fields=[["tlp"]])
    client = _Client(batch, own=3)
    out = lc.check_kind(client, spec, {"link_levels": link_tlp.LinkLevels({}, {}, ())})
    assert out["kind"] == spec.label and out["nodes"] == 2 and out["own"] == 3 and out["own_links"] == 3
    assert out["differs"] == 1 and out["differs_examples"] == ["i1 -> c1"] and out["differs_fields"] == {"tlp": 1}
    for text in client.sent:
        assert "MERGE" not in text and "DELETE" not in text and " SET " not in text


def test_check_kind_marks_a_missing_batch_count():
    spec = lc.get_kind(("INDICATES", "Indicator", "CVE"))
    client = _Client({"nodes": 2, "pairs": 3}, own=3)
    out = lc.check_kind(client, spec, {"link_levels": link_tlp.LinkLevels({}, {}, ())})
    assert out["own_links"] is None and all(out[d] is None for d in DEFECTS)


def test_the_check_fails_closed_when_the_compiler_cannot_be_loaded(vfb, monkeypatch):
    real = builtins.__import__

    def refuse(name, *args, **kwargs):
        if name == "link_compiler":
            raise RuntimeError("Required environment variable MISP_API_KEY is not set.")
        return real(name, *args, **kwargs)

    monkeypatch.delitem(sys.modules, "link_compiler", raising=False)
    monkeypatch.setattr(builtins, "__import__", refuse)
    rep = vfb.Report()
    vfb._links_match_records_check(rep, link_tlp.LinkLevels({}, {}, ()))
    monkeypatch.setattr(builtins, "__import__", real)
    check = rep.checks[-1]
    assert check["check"] == "links_match_their_records" and check["ok"] is False and check["mandatory"] is True
    assert check["detail"]["note"].startswith("the link compiler could not be loaded (RuntimeError)")
    assert "MISP_API_KEY" not in check["detail"]["note"], "the exception's type, never its text"


def test_a_kind_whose_read_raises_fails_by_type(vfb, monkeypatch):
    def boom(statement, params=None, timeout=180):
        raise ConnectionError("refused: secret host")

    monkeypatch.setattr(vfb, "_post", boom)
    rep = vfb.Report()
    vfb._links_match_records_check(rep, link_tlp.LinkLevels({}, {}, ()))
    check = rep.checks[-1]
    assert check["ok"] is False
    assert set(check["detail"]["read_errors"].values()) == {"ConnectionError"}
    assert set(check["detail"]["read_errors"]) == {k.label for k in lc.registered_kinds()}
    assert "secret" not in repr(check["detail"])
