"""Check 18f ``link_inputs_well_formed`` (2026-12-11, build spec S1-10, S1-T12).

The record inputs of the links, ``SOURCED_FROM.record_tlps`` and ``SOURCED_FROM.link_facts`` (build spec 0.2.2,
0.2.3), are judged entry by entry with ``link_records``' rules. The statements are ``link_tlp``'s, the verdict is the
acceptance script's. Here: a pass, each defect, "not exercised" (no writer stores the lists before slice S1b), a missing
count, pages that lose an edge, the counts that are not defects, the paging of the read, and that the script still
imports without secrets. The statements' shapes are pinned; their live run belongs to the writers' slice (S1b).
"""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List

import pytest

ROOT = Path(__file__).resolve().parent.parent
for _p in (ROOT / "src", ROOT / "tests"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import link_records as lr  # noqa: E402
import link_tlp  # noqa: E402

U1 = "5f1e3b2c-0d4a-4c8e-9b1a-2f3c4d5e6f70"
U2 = "5f1e3b2c-0d4a-4c8e-9b1a-2f3c4d5e6f71"
MARKER = "zz-fact-marker-0e7b"


@pytest.fixture(scope="module")
def vfb():
    spec = importlib.util.spec_from_file_location("vfb_link_inputs", ROOT / "scripts" / "verify_fresh_baseline.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def rec(a: str = U1, **extra) -> str:
    return lr.encode({"a": a, "e": "52", "l": "white", "r": [], **extra})


def fact(a: str = U1, **extra) -> str:
    base = {"a": a, "t": "INDICATES", "to": "Malware", "k": MARKER, "q": "F", "f": "misp", "r": [], "l": "white"}
    return lr.encode({**base, "e": "52", **extra})


def node(uuid: str, *edges: Dict[str, Any]) -> Dict[str, Any]:
    return {"node": f"4:db:{uuid}", "ex": uuid, "edges": list(edges)}


def item(**lists) -> Dict[str, Any]:
    return {"place": "item", "record_tlps": None, "link_facts": None, **lists}


def count_of(rows: List[Dict[str, Any]]) -> Dict[str, int]:
    edges = [e for r in rows for e in r["edges"]]
    return {
        "edges": len(edges),
        "nodes": len(rows),
        "edges_with_record_tlps": sum(e.get("record_tlps") is not None for e in edges),
        "edges_with_link_facts": sum(e.get("link_facts") is not None for e in edges),
    }


def verdict(vfb, rows):
    return vfb.link_inputs_verdict(count_of(rows), rows)


GOOD = [
    node("u-i", item(record_tlps=sorted([rec(U1), rec(U2, l="amber", r=["alienvault_otx:p1"])]), link_facts=[fact()])),
    node("u-i2", item(record_tlps=[rec("52/1")]), {"place": "curated", "link_facts": [fact(U2, q="C")]}),
]


def test_a_well_formed_graph_passes(vfb):
    ok, detail = verdict(vfb, GOOD)
    assert ok is True and detail["defects"] == 0 and detail["judged_edges"] == 3 and detail["edges_read"] == 3
    assert detail["edges_with_record_tlps"] == 2 and detail["edges_with_link_facts"] == 2


DEFECTS = {
    "not_a_list": [node("u", item(record_tlps=rec()))],
    "empty_list": [node("u", item(link_facts=[]))],
    "unsorted": [node("u", item(record_tlps=[rec(U2), rec(U1)]))],
    "duplicate_entries": [node("u", item(link_facts=[fact(), fact()]))],
    "oversized": [node("u", item(record_tlps=sorted(rec(f"1/{i}") for i in range(lr.MAX_LIST_ENTRIES + 1))))],
    "unparsable": [node("u", item(record_tlps=["{not json"]))],
    "first_key_not_a": [node("u", item(record_tlps=['{"e":"52","a":"' + U1 + '","l":"white","r":[]}']))],
    "bad_record_key": [node("u", item(record_tlps=[rec("5F1E3B2C-0D4A-4C8E-9B1A-2F3C4D5E6F70")]))],
    "missing_keys": [node("u", item(link_facts=[lr.encode({"a": U1, "t": "INDICATES"})]))],
    "not_canonical": [node("u", item(record_tlps=['{"a": "' + U1 + '", "e": "52", "l": "white", "r": []}']))],
    "bad_x": [node("u", item(record_tlps=[rec(x="true")]))],
    # 2026-12-19 (S1b, the owner's default D2)
    "unknown_keys": [node("u", item(record_tlps=[rec(note=MARKER)]))],
    "wrong_type": [node("u", item(link_facts=[fact(c="0.5")]))],
    "unsorted_inner_list": [node("u", item(record_tlps=[rec(z=["healthcare", "energy"])]))],
    "duplicate_inner_list": [node("u", item(link_facts=[fact(r=["misp:1", "misp:1"])]))],
    "empty_optional_list": [node("u", item(record_tlps=[rec(pf=[])]))],
    "duplicate_records": [node("u", item(record_tlps=sorted([rec(), rec(l="amber")])))],
    "duplicate_facts": [node("u", item(link_facts=sorted([fact(), fact(l="amber")])))],
    "record_on_two_item_edges": [node("u", item(record_tlps=[rec()]), item(record_tlps=[rec(l="amber")]))],
    "entries_on_report_edge": [node("u", {"place": "report", "record_tlps": [rec()], "link_facts": None})],
    "records_on_curated_edge": [node("u", {"place": "curated", "record_tlps": [rec()], "link_facts": [fact()]})],
    # 2026-12-19 (S2c): alone only for a number of more than 18 integer digits (APOC fails on it; every other entry
    # the form leaves out has another defect too)
    "not_entry_form": [node("u", item(link_facts=[fact(c=10**18)]))],
}


def test_every_defect_has_a_case(vfb):
    assert set(DEFECTS) == set(vfb.LINK_INPUT_DEFECTS)


@pytest.mark.parametrize("defect", sorted(DEFECTS))
def test_each_defect_fails(vfb, defect):
    ok, detail = verdict(vfb, GOOD + DEFECTS[defect])
    assert ok is False and detail[defect] >= 1 and detail["defects"] >= 1, detail
    assert detail["examples"] == ["u"]
    assert MARKER not in json.dumps(detail), "no entry text in the output"


def test_not_exercised_without_lists(vfb):
    ok, detail = vfb.link_inputs_verdict({"edges": 0, "nodes": 0}, [])
    assert ok is None and detail["note"].startswith("not exercised")


@pytest.mark.parametrize("count", [{}, None, {"edges": "3"}, {"edges": True}])
def test_a_missing_count_fails(vfb, count):
    assert vfb.link_inputs_verdict(count, GOOD)[0] is False


def test_pages_that_lose_an_edge_fail(vfb):
    ok, detail = vfb.link_inputs_verdict(dict(count_of(GOOD), edges=4), GOOD)
    assert ok is False and detail["defects"] is None and "pages read 3" in detail["note"]


def test_counted_not_defects(vfb):
    many = sorted(rec(f"1/{i}") for i in range(lr.LARGE_LIST_ENTRIES + 1))
    rows = [
        node("u-a", item(record_tlps=sorted([rec(U1, l="purple"), rec(U2, l="amber", x=True)]))),
        node("u-b", item(record_tlps=many)),
    ]
    ok, detail = verdict(vfb, rows)
    assert ok is True and detail["defects"] == 0
    assert (detail["unknown_levels"], detail["closed_entries"], detail["link_inputs_large"]) == (1, 1, 1)


def test_one_record_on_two_edges_counts_item_edges_only(vfb):
    # a record entry on an item edge and a fact of the same attribute on the curated edge: no defect
    rows = [node("u", item(record_tlps=[rec()]), {"place": "curated", "record_tlps": None, "link_facts": [fact()]})]
    assert verdict(vfb, rows)[0] is True


# --------------------------------------------------------------------------- the statements and the read
def test_the_statements():
    count, page = link_tlp.LINK_INPUTS_COUNT_QUERY, link_tlp.LINK_INPUTS_PAGE_QUERY
    for statement in (count, page):
        assert "sf.record_tlps IS NOT NULL OR sf.link_facts IS NOT NULL" in statement
        assert "'" not in statement
    assert "elementId(n) > $after" in page and "LIMIT $page" in page and "ORDER BY node" in page
    assert "n:ThreatReport" in page and "n:VulnerabilityAdvisory" in page and "s.source_id IN $curated" in page
    params = link_tlp.link_inputs_params()
    assert params["after"] == "" and params["page"] == link_tlp.LINK_INPUTS_PAGE_SIZE
    assert params["curated"] == ["coreideas", "misp_galaxy"]
    # what leaves the database: node ids, uuids, places and the lists; no other property
    returned = page.rsplit("RETURN", 1)[1]
    assert returned.strip() == 'node, coalesce(n.uuid, "?") AS ex, edges ORDER BY node'


def test_the_read_pages_through_every_node(vfb, monkeypatch):
    rows = [node(f"u-{i:03d}", item(record_tlps=[rec(f"{i}/1")])) for i in range(7)]
    calls: List[Dict[str, Any]] = []

    def fake_post(statement, params=None, timeout=180):
        if statement == link_tlp.LINK_INPUTS_COUNT_QUERY:
            return [count_of(rows)]
        assert statement == link_tlp.LINK_INPUTS_PAGE_QUERY
        calls.append(dict(params))
        after = [r for r in rows if r["node"] > params["after"]]
        return after[: params["page"]]

    monkeypatch.setattr(vfb, "_post", fake_post)
    monkeypatch.setattr(link_tlp, "LINK_INPUTS_PAGE_SIZE", 3)
    monkeypatch.setattr(link_tlp, "link_inputs_params", lambda after="": {"after": after, "page": 3, "curated": []})
    rep = vfb.Report()
    vfb._link_input_checks(rep)
    check = rep.checks[-1]
    assert check["check"] == "link_inputs_well_formed" and check["ok"] is True, check
    assert check["detail"]["edges_read"] == 7 and [c["after"] for c in calls] == ["", rows[2]["node"], rows[5]["node"]]


def test_no_page_is_read_when_no_edge_carries_a_list(vfb, monkeypatch):
    def fake_post(statement, params=None, timeout=180):
        assert statement == link_tlp.LINK_INPUTS_COUNT_QUERY, "a page was read"
        return [{"edges": 0, "nodes": 0, "edges_with_record_tlps": 0, "edges_with_link_facts": 0}]

    monkeypatch.setattr(vfb, "_post", fake_post)
    rep = vfb.Report()
    vfb._link_input_checks(rep)
    assert rep.checks[-1]["ok"] is None and rep.checks[-1]["mandatory"] is True


def test_the_script_imports_without_secrets():
    """S1-T12: ``python -I -c "import verify_fresh_baseline"`` with no MISP or Neo4j setting succeeds; the record
    rules it now imports are standard library only."""
    code = (
        "import sys; sys.dont_write_bytecode = True; sys.path.insert(0, sys.argv[1]); import verify_fresh_baseline; "
        "print(sorted(m for m in ('config', 'neo4j', 'requests') if m in sys.modules), "
        "'link_records' in sys.modules)"
    )
    env = {k: v for k, v in os.environ.items() if not k.startswith(("MISP_", "NEO4J_", "EDGEGUARD_"))}
    done = subprocess.run(
        [sys.executable, "-I", "-c", code, str(ROOT / "scripts")], capture_output=True, text=True, env=env, timeout=60
    )
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == "[] True"


# ---- 18f's warning, the events of the entries (2026-12-24)


def test_the_entries_are_counted_per_event(vfb):
    by_event: Dict[str, int] = {}
    rows = [node("u-i", item(record_tlps=[rec(U1)], link_facts=[fact(), fact(k="other", e="77")]))]
    ok, _ = vfb.link_inputs_verdict(count_of(rows), rows, by_event)
    assert ok is not None and by_event == {"52": 2, "77": 1}


def test_an_entry_of_an_event_misp_no_longer_lists_is_a_warning(vfb):
    ok, detail = vfb.entries_of_gone_events_verdict({"52": 2, "77": 1}, frozenset({"52", "90"}))
    assert (ok, detail["gone_events"], detail["entries_of_gone_events"], detail["examples"]) == (False, 1, 1, ["77"])
    assert vfb.entries_of_gone_events_verdict({"52": 2}, frozenset({"52"}))[0] is True


def test_the_event_check_is_not_run_without_misp_and_not_exercised_without_entries(vfb):
    assert vfb.entries_of_gone_events_verdict({"52": 2}, None)[0] is None
    assert vfb.entries_of_gone_events_verdict({}, frozenset({"52"}))[0] is None


def test_an_empty_event_listing_is_a_listing(vfb):
    """An empty MISP is no "not run": every entry's event is gone."""
    assert vfb.entries_of_gone_events_verdict({"52": 2}, frozenset())[0] is False


# ---- 20, how completely the last sync read MISP (2026-12-24)


@pytest.mark.parametrize(
    "reads, ok",
    [
        (None, None),
        ({"read": 0, "incomplete": 0}, None),
        ({"read": 148, "incomplete": 0}, True),
        ({"read": 200, "incomplete": 2}, True),
        ({"read": 200, "incomplete": 3}, False),
        ({"read": "200", "incomplete": 3}, False),
        ({"read": 200}, False),
    ],
)
def test_incomplete_reads_above_one_percent_are_a_warning(vfb, reads, ok):
    assert vfb.event_reads_verdict(reads)[0] is ok


def test_the_event_reads_come_from_the_state_file(vfb, tmp_path):
    path = tmp_path / "state.json"
    path.write_text(json.dumps({"last_sync": "2026-12-24T03:00:00+00:00", "event_reads": {"read": 9, "incomplete": 1}}))
    assert vfb.load_sync_event_reads(str(path)) == {"read": 9, "incomplete": 1}
    path.write_text(json.dumps({"last_sync": "2026-12-24T03:00:00+00:00"}))
    assert vfb.load_sync_event_reads(str(path)) is None
    assert vfb.load_sync_event_reads(str(tmp_path / "missing.json")) is None
