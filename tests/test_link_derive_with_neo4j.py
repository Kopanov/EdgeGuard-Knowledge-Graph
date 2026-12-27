"""The derive in Cypher on a real Neo4j (2026-12-19, build spec slice S2a: S2-1, S2-T2, the derive mutants of S2-T7).

``relationship_provenance.derive_with`` is the Cypher form of ``link_tlp.derive`` (build spec 0.4). Here:

* S2-T2, the differential: on 5,000 seeded random assertion sets the Cypher gives every field of the Python derive,
  nulls and value types included (a confidence as a float, an empty list as ``[]`` and no list as null), and the same
  ``unjoined``. The sets mix the level spellings the derive reads (case, spaces, a ``tlp:`` prefix, unknown words,
  null, a number), event and cited ids as text and as numbers, text beyond the Basic Multilingual Plane (Neo4j orders
  text by UTF-16 code unit, ``link_tlp.text_order``), and kinds with and without a report join;
* the golden corpus ``tests/fixtures/link_derive_golden.json`` at derive level;
* the input domain: where the derive raises, the Cypher fails too;
* the derive mutants of S2-T7: least and most swapped, a non-open ref kept in ``source_refs``. Each must make the
  differential report a difference (an assertion, not an error).

Same guards as ``tests/test_actor_alias_merge_neo4j.py``: runs only with ``EDGEGUARD_IT_NEO4J_URI``; it writes no node.
"""

from __future__ import annotations

import json
import random
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import neo4j
import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from test_actor_alias_merge_neo4j import URI, open_test_database  # noqa: E402  (same guards)

import link_tlp  # noqa: E402
import relationship_provenance as rp  # noqa: E402

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

SEED = 20261219
N_SETS = 5000
GOLDEN = TESTS / "fixtures" / "link_derive_golden.json"

# Small pools, so keys repeat within a set. An R key is a report ref and an F key is none (0.5.3); a C key may be
# either. Text beyond the Basic Multilingual Plane (U+1F600) sorts before U+FF01 in Neo4j and after it in code points.
ASTRAL, HIGH_BMP = "\U0001f600", "\uff01"
R_KEYS = [
    "alienvault_otx:p1",
    "alienvault_otx:p2",
    f"alienvault_otx:{ASTRAL}",
    f"alienvault_otx:{HIGH_BMP}",
    "cisa_ics:a1",
    "cisa_ics:é2",
]
F_KEYS = ["threatfox:1", "threatfox:2", "mitre_attck:X1", "misp", "nvd", "alienvault_otx", f"f{ASTRAL}", f"f{HIGH_BMP}"]
C_KEYS = ["coreideas:c1", "coreideas", "alienvault_otx:p1", f"misp_galaxy:{ASTRAL}"]
FEEDS = ["misp", "threatfox", "alienvault_otx", "cisa_ics", "coreideas", f"feed{ASTRAL}", f"feed{HIGH_BMP}"]
RAW_LEVELS: List[Any] = list(link_tlp.TLP_LEVELS) * 3 + [
    None,
    "AMBER",
    " Green ",
    "\tred\n",
    "tlp:red",
    "TLP: white",
    "tlp:Clear",
    "tlp:",
    "bogus",
    "",
    3,
    True,
]
EVENTS: List[Any] = [
    "52",
    "80",
    "0362",
    "362",
    "1.5",
    "-3",
    "e1",
    "501",
    506,
    70,
    "21",
    None,
    f"x{ASTRAL}",
    "x" + HIGH_BMP,
    "1e19",  # scientific notation is text (Cypher's toInteger reads it, and raised above 64 bits before S2a's fix)
    "9e18",
    "1E400",
]
LABELS: List[Optional[str]] = list(link_tlp.PRECEDENCE) + [
    "aa_other",
    "zz_other",
    "",
    f"{ASTRAL}l",
    f"{HIGH_BMP}l",
    None,
]
# 1 and 1.0 are one confidence (a float on both sides); -1.0 is left out: it ties with "no confidence" (-1 in the
# order of 0.4.5), and the Python derive then keeps whichever comes first.
CONFS: List[Any] = [None, 0, 0.0, 0.5, 0.6, 0.6, 0.8, 0.85, 0.95, 1.0, 1, 2, -0.5]
CITED: List[Any] = ["T1001", "T1002", 1003, f"T{ASTRAL}", f"T{HIGH_BMP}"]
KINDS: List[Tuple[str, str, str]] = sorted(link_tlp.STATING_JOIN) + [
    ("TARGETS", "Indicator", "Sector"),
    ("EXPLOITS", "Indicator", "CVE"),
    ("USES_MALWARE", "ThreatActor", "Malware"),
]


def _assertion(rng: random.Random) -> Dict[str, Any]:
    kind = rng.choices(["R", "F", "C"], weights=[4, 4, 2])[0]
    key = rng.choice({"R": R_KEYS, "F": F_KEYS, "C": C_KEYS}[kind])
    out: Dict[str, Any] = {
        "g": rng.choice(["report_join", "g9", "g9b", "facts", "g2d"]),
        "kind": kind,
        "feed": key.split(":", 1)[0] if rng.random() < 0.7 else rng.choice(FEEDS),
        "key": key,
        "level": rng.choice(RAW_LEVELS),
        "events": rng.sample(EVENTS, rng.randint(0, 4)),
        "label": rng.choice(LABELS),
        "conf": rng.choice(CONFS),
        "cited": rng.sample(CITED, rng.randint(0, 3)),
        "stated": rng.choice([True, False, None]) if kind == "R" else rng.choice([False, None, True]),
        "rec": f"rec-{rng.randint(0, 9)}",
        "ref": rng.choice([True, False, None]),
    }
    for field in ("events", "cited", "stated", "label", "conf"):
        if rng.random() < 0.05:
            out.pop(field)  # a missing field reads as null
    return out


def random_cases(seed: int = SEED, n: int = N_SETS) -> List[Tuple[Tuple[str, str, str], List[Dict[str, Any]]]]:
    rng = random.Random(seed)
    out = []
    for _ in range(n):
        assertions = [_assertion(rng) for _ in range(rng.randint(1, 9))]
        if rng.random() < 0.15:
            assertions.append(dict(assertions[0]))  # a repeat
        out.append((rng.choice(KINDS), assertions))
    return out


@pytest.fixture(scope="module")
def driver():
    yield from open_test_database()


def _cypher(statement: str, driver, cases: List[Tuple[Tuple[str, str, str], List[Dict[str, Any]]]]) -> Dict[int, Any]:
    """``{index: (fields, unjoined)}`` of the Cypher derive, one statement per ``$stating_join`` value."""
    out: Dict[int, Any] = {}
    by_flag: Dict[bool, List[Dict[str, Any]]] = {True: [], False: []}
    for i, (kind, assertions) in enumerate(cases):
        by_flag[kind in link_tlp.STATING_JOIN].append({"i": i, "a": assertions})
    with driver.session() as session:
        for flag, rows in by_flag.items():
            for start in range(0, len(rows), 1000):
                for record in session.run(statement, rows=rows[start : start + 1000], stating_join=flag):
                    out[record["i"]] = (dict(record["_v"]), record["_unjoined"])
    return out


def _statement() -> str:
    return "UNWIND $rows AS row WITH row.i AS i, row.a AS _as " + rp.derive_with("_as") + " RETURN i, _v, _unjoined"


def _differences(expected: Dict[str, Any], got: Dict[str, Any], unjoined: Any) -> List[str]:
    out = []
    assert set(got) == set(link_tlp.DERIVED_FIELDS), "the map holds the derived fields, no other key"
    for field in link_tlp.DERIVED_FIELDS:
        a, b = expected[field], got[field]
        if a != b or type(a) is not type(b):
            out.append(field)
        elif isinstance(a, list) and any(type(x) is not type(y) for x, y in zip(a, b, strict=True)):
            out.append(field)
    if unjoined is not expected["unjoined"]:
        out.append("unjoined")
    return out


def differential(driver, cases) -> Dict[str, int]:
    """Per field, the number of sets whose Cypher value differs from the Python derive's."""
    expected = {i: link_tlp.derive(assertions, kind) for i, (kind, assertions) in enumerate(cases)}
    got = _cypher(_statement(), driver, cases)
    assert sorted(got) == sorted(expected), "one row per set"
    counts: Dict[str, int] = {}
    for i, exp in expected.items():
        for field in _differences(exp, *got[i]):
            counts[field] = counts.get(field, 0) + 1
    return counts


# --------------------------------------------------------------------------- S2-T2
def test_the_random_sets_cover_what_they_must():
    cases = random_cases()
    assert len(cases) == N_SETS
    results = [link_tlp.derive(a, k) for k, a in cases]
    assert sum(r["unjoined"] for r in results) > 50
    assert sum(r["tlp"] is None for r in results) > 500 and sum(r["tlp"] == "clear" for r in results) == 0
    assert sum(r["restricted_refs"] is None for r in results) > 200
    assert sum(r["restricted_event_ids"] is None and r["restricted_refs"] is not None for r in results) > 20
    assert sum(r["claim_tlps"] is not None for r in results) > 500
    assert sum(r["attribute_tlp"] == "clear" for r in results) > 20, "least of white and clear in the total order"
    assert sum(r["confidence_score"] is None for r in results) > 50
    assert sum(r["cited_ids"] is None for r in results) > 50
    # Sets where Neo4j's text order (UTF-16 code units) and Python's code-point order give another list.
    lists = ("sources", "source_refs", "restricted_refs", "claim_tlps", "cited_ids")
    assert sum(any(r[f] and r[f] != sorted(r[f]) for f in lists) for r in results) > 100


def test_s2_t2_derive_with_equals_derive_on_5000_random_sets(driver):
    assert differential(driver, random_cases()) == {}


def test_s2_t2_the_golden_corpus_at_derive_level(driver):
    cases = [c for c in json.loads(GOLDEN.read_text(encoding="utf-8"))["cases"] if c["expected"] is not None]
    assert len(cases) > 80
    got = _cypher(_statement(), driver, [(tuple(c["kind"]), c["assertions"]) for c in cases])
    failures = []
    for i, case in enumerate(cases):
        fields, unjoined = got[i]
        for field, value in case["expected"].items():
            actual = unjoined if field == "unjoined" else fields[field]
            if actual != value or type(actual) is not type(value):
                failures.append(f"{case['id']}: {field}")
            elif isinstance(value, list) and any(type(x) is not type(y) for x, y in zip(value, actual, strict=True)):
                failures.append(f"{case['id']}: {field} (item type)")
    assert failures == []


def _many_events(rng: random.Random) -> List[Any]:
    """More ids than the cap: numeric (as text and as numbers, with leading zeros), text, astral text, scientific
    notation."""
    pool: List[Any] = [str(rng.randint(1, 10 ** rng.randint(1, 18))) for _ in range(120)]
    pool += [rng.randint(1, 99999) for _ in range(40)]
    pool += ["0" + str(rng.randint(1, 999)) for _ in range(20)]
    pool += [f"x{rng.randint(0, 99)}{rng.choice([ASTRAL, HIGH_BMP, ''])}" for _ in range(60)]
    pool += ["1e19", "9e18", "1E400", "1e5", "1.5", "-3"]
    rng.shuffle(pool)
    return pool


def test_s2_t2_event_lists_above_the_cap_are_cut_alike(driver):
    """S2-T2 at the event cap (``MAX_EVENT_IDS_PER_EDGE``): sets whose open and restricted events exceed 200 ids, so
    the cut and its order (numeric from the highest down, then text in Neo4j's order) are compared, not only the
    sort."""
    rng = random.Random(SEED + 1)
    cases = []
    for i in range(40):
        events = _many_events(rng)
        half = len(events) // 2
        assertions = [
            {"kind": "F", "feed": "threatfox", "key": "threatfox:1", "level": "white", "events": events[:half]},
            {"kind": "F", "feed": "misp", "key": "misp", "level": rng.choice(["white", "amber"]), "events": events},
            {
                "kind": "R",
                "feed": "alienvault_otx",
                "key": "alienvault_otx:p1",
                "level": "red",
                "events": events[half:],
            },
        ]
        cases.append((KINDS[i % len(KINDS)], assertions))
    results = [link_tlp.derive(a, k) for k, a in cases]
    assert sum(len(r["misp_event_ids"] or []) == rp.MAX_EVENT_IDS_PER_EDGE for r in results) > 10
    assert sum(len(r["restricted_event_ids"] or []) == rp.MAX_EVENT_IDS_PER_EDGE for r in results) > 10
    assert differential(driver, cases) == {}


@pytest.mark.parametrize(
    "assertions",
    [
        [],
        [{"kind": "R", "feed": "misp", "key": "misp", "level": "white"}],  # an R key that is no report ref
        [{"kind": "F", "feed": "alienvault_otx", "key": "alienvault_otx:p1", "level": "white"}],  # F on a report ref
        [{"kind": "X", "feed": "misp", "key": "misp", "level": "white"}],
        [{"kind": "F", "feed": 3, "key": "misp", "level": "white"}],
        [{"kind": "F", "feed": "misp", "key": "misp", "level": "white", "stated": "false"}],
        [{"kind": "F", "feed": "misp", "key": "misp", "level": "white", "events": "52"}],
        [{"kind": "F", "feed": "misp", "key": "misp", "level": "white", "conf": "0.5"}],
        [{"kind": "F", "feed": "misp", "key": "misp", "level": "white", "conf": True}],
        [{"kind": "F", "feed": "misp", "key": "misp", "level": "white", "label": 7}],
    ],
)
def test_the_cypher_fails_where_the_derive_raises(driver, assertions):
    with pytest.raises(ValueError):
        link_tlp.derive(assertions, ("INDICATES", "Indicator", "Malware"))
    with driver.session() as session, pytest.raises(neo4j.exceptions.ClientError) as caught:
        session.run(_statement(), rows=[{"i": 0, "a": assertions}], stating_join=True).consume()
    assert "derive_with: an assertion list that is empty, malformed or outside the input domain" in caught.value.message


def test_a_valid_c_assertion_on_a_report_ref_is_accepted(driver):
    assertions = [{"kind": "C", "feed": "coreideas", "key": "alienvault_otx:p1", "level": "amber"}]
    got = _cypher(_statement(), driver, [(("INDICATES", "Indicator", "Malware"), assertions)])
    assert got[0][0]["claim_tlps"] == ["amber|alienvault_otx:p1"]


# --------------------------------------------------------------------------- S2-T7: the derive mutants
def _swap_least_and_most(monkeypatch):
    least, most = rp._dw_least, rp._dw_strictest
    monkeypatch.setattr(rp, "_dw_least", most)
    monkeypatch.setattr(rp, "_dw_strictest", least)


def _keep_non_open_refs(monkeypatch):
    monkeypatch.setattr(
        rp,
        "_dw_source_refs",
        lambda keys: f'apoc.coll.sort([_dw_y IN {keys} WHERE _dw_y.key CONTAINS ":" | _dw_y.key])',
    )


@pytest.mark.parametrize("mutate", [_swap_least_and_most, _keep_non_open_refs], ids=["least_most_swapped", "ref_kept"])
def test_s2_t7_each_derive_mutant_makes_the_differential_differ(driver, monkeypatch, mutate):
    cases = random_cases(n=500)
    assert differential(driver, cases) == {}, "the mutant runner starts from an equal derive"
    mutate(monkeypatch)
    counts = differential(driver, cases)
    assert counts, "the mutant was not caught"
    if mutate is _keep_non_open_refs:
        assert set(counts) == {"source_refs"}
