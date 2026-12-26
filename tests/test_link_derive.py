"""The link derive without a database (2026-12-11, build spec slice S1: S1-1, S1-T1, S1-T2, S1-T3, S1-T14, 0.4.4.4).

``link_tlp.derive`` turns the assertions of one pair into the link's public fields (build spec 0.4). Here:

* S1-T1, its properties on 10,000 seeded random assertion sets: order-free, idempotent, monotone and safe as 0.4.9
  words them, the key and list rules of 0.4.2 and 0.4.3 against an independent reading in this file, the ``ref`` value
  never read, and the event cap of 0.4.6;
* the two tests of 0.4.4.4 that tie ``link_tlp.expected_level`` (check 18c) to the derive;
* S1-T2, the golden corpus ``tests/fixtures/link_derive_golden.json`` (golden_cases.md 3.1-3.5, appendix G);
* S1-T3, the label rule: ``PRECEDENCE`` frozen, GC-Q8 as Q8 words it;
* S1-T14, the derive-level model test: random record histories written incrementally (records replaced per attribute,
  re-tags, copies, feed moves) give the same entries, so the same derive input, as a fresh write of the final records;
* the mutant runner: each named derive mutant (and two input-rule mutants) must make these tests fail.
"""

from __future__ import annotations
import __future__

import inspect
import json
import random
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import link_records as lr  # noqa: E402
import link_tlp  # noqa: E402
import report_records  # noqa: E402

Derive = Callable[..., Dict[str, Any]]
SEED = 20261211
N_SETS = 10_000
GOLDEN = TESTS / "fixtures" / "link_derive_golden.json"

RANK = report_records.TLP_RANK
LEVELS = report_records.TLP_LEVELS
OPEN = report_records.PUBLIC_TLP
RESTRICTED = [lvl for lvl in LEVELS if lvl not in OPEN]

# The random sets respect 0.5.3: an R assertion's key is a report-feed ref, a report-feed ref is never F; a curated
# claim (C) is keyed by its ref or its curated source. Small pools, so keys repeat.
R_KEYS = ["alienvault_otx:p1", "alienvault_otx:p2", "alienvault_otx:p3", "cisa_ics:a1", "cisa_ics:a2"]
F_KEYS = ["threatfox:1", "threatfox:2", "mitre_attck:X1", "misp", "nvd", "alienvault_otx", "threatfox"]
C_KEYS = ["coreideas:c1", "coreideas:c2", "coreideas", "misp_galaxy:g1"]
RAW_LEVELS: List[Any] = list(LEVELS) * 3 + [None, "AMBER", " Green ", "tlp:red", "tlp:white", "TLP:Clear", "bogus", ""]
EVENTS = ["52", "80", "0362", "362", "1.5", "-3", "e1", "501", "506", "70", "21", "31"]
LABELS: List[Optional[str]] = list(link_tlp.PRECEDENCE) + ["aa_other", "zz_other", None]
# 1 and 1.0 (0 and 0.0) are one confidence: the stored type must not depend on which came first.
CONFS: List[Optional[float]] = [None, 0, 0.0, 0.5, 0.6, 0.6, 0.8, 0.85, 0.95, 1.0, 1]
KINDS: List[Tuple[str, str, str]] = sorted(link_tlp.STATING_JOIN) + [
    ("TARGETS", "Indicator", "Sector"),
    ("EXPLOITS", "Indicator", "CVE"),
    ("REFERS_TO", "Vulnerability", "CVE"),
    ("USES_MALWARE", "ThreatActor", "Malware"),
]
K_IM = ("INDICATES", "Indicator", "Malware")


# --------------------------------------------------------------------------- random sets
def _assertion(rng: random.Random, kind: Optional[str] = None, level: Any = "random") -> Dict[str, Any]:
    kind = kind or rng.choices(["R", "F", "C"], weights=[4, 4, 2])[0]
    key = rng.choice({"R": R_KEYS, "F": F_KEYS, "C": C_KEYS}[kind])
    return {
        "g": rng.choice(["report_join", "g8", "g9", "facts", "curated", "g2d"]),
        "kind": kind,
        "feed": key.split(":", 1)[0],
        "key": key,
        "level": rng.choice(RAW_LEVELS) if level == "random" else level,
        "events": rng.sample(EVENTS, rng.randint(0, 3)),
        "label": rng.choice(LABELS),
        "conf": rng.choice(CONFS),
        "cited": rng.sample(["T1001", "T1002", "T1003"], rng.randint(0, 2)),
        "stated": kind == "R" and rng.random() < 0.5,
        "rec": f"rec-{rng.randint(0, 9)}",
        "ref": rng.choice([True, False, None]),
    }


def random_sets(seed: int = SEED, n: int = N_SETS):
    rng = random.Random(seed)
    for _ in range(n):
        yield rng.choice(KINDS), [_assertion(rng) for _ in range(rng.randint(1, 8))], rng


# --------------------------------------------------------------------------- an independent reading of 0.4.2-0.4.5
_ORDER = {lvl: (RANK[lvl], LEVELS.index(lvl)) for lvl in LEVELS}


def _lvl(x: Any) -> str:
    return link_tlp.level_of(x)


def _lo(levels) -> Optional[str]:
    ls = sorted(levels, key=_ORDER.__getitem__)
    return ls[0] if ls else None


def _hi(levels) -> Optional[str]:
    ls = sorted(levels, key=_ORDER.__getitem__)
    return ls[-1] if ls else None


def _stored_order(ids) -> List[str]:
    text = {str(i) for i in ids}
    nums = {str(int(i)) for i in text if i.isascii() and i.isdigit()}
    return sorted(nums, key=int, reverse=True) + sorted(i for i in text if not (i.isascii() and i.isdigit()))


def _distinct(assertions) -> List[Dict[str, Any]]:
    seen, out = set(), []
    for a in assertions:
        m = link_tlp.Assertion.of(a)._replace(g="", rec="", ref=None)
        if m not in seen:
            seen.add(m)
            out.append(m)
    return out


def key_levels(assertions) -> Dict[str, str]:
    by_key: Dict[str, List[str]] = {}
    for a in _distinct(assertions):
        by_key.setdefault(a.key, []).append(_lvl(a.level))
    out = {}
    for key, levels in by_key.items():
        opened = [lvl for lvl in levels if lvl in OPEN]
        out[key] = _hi(levels) if ":" in key or not opened else _lo(opened)
    return out


def reading(assertions, kind) -> Dict[str, Any]:
    """0.4.2-0.4.5 read independently of ``link_tlp.derive`` (for the property checks)."""
    items = _distinct(assertions)
    kl = key_levels(items)
    open_keys = {k for k, lvl in kl.items() if lvl in OPEN}
    counted = [a for a in items if a.key in open_keys and _lvl(a.level) in OPEN]
    restricted = sorted(f"{kl[k]}|{k}" for k in kl if k not in open_keys)
    out: Dict[str, Any] = {
        "sources": sorted({a.feed for a in counted}),
        "source_refs": sorted(k for k in open_keys if ":" in k),
        "restricted_refs": restricted or None,
        "misp_event_ids": _stored_order(e for a in counted for e in a.events),
        "claim_tlps": sorted(f"{kl[a.key]}|{a.key}" for a in {x for x in items if x.kind == "C"}) or None,
        "attribute_tlp": _lo(kl[k] for k in open_keys if any(a.kind == "F" and a.key == k for a in items)),
    }
    out["claim_tlps"] = sorted(set(out["claim_tlps"])) if out["claim_tlps"] else None
    rev = _stored_order(e for a in items if a.key not in open_keys for e in a.events)
    out["restricted_event_ids"] = (rev or None) if restricted else None
    pool = counted or items
    best = sorted(
        pool,
        key=lambda a: (
            -(a.conf if a.conf is not None else -1.0),
            link_tlp.PRECEDENCE.index(a.label) if a.label in link_tlp.PRECEDENCE else len(link_tlp.PRECEDENCE),
            a.label is None,
            a.label or "",
        ),
    )[0]
    out["match_type"], out["confidence_score"] = best.label, best.conf
    out["cited_ids"] = sorted({c for a in pool for c in a.cited}) or None
    # 0.4.4.2: unjoined on a stating kind whose R keys include one above white and none of them is stated
    r_keys = {a.key for a in items if a.kind == "R"}
    out["unjoined"] = (
        kind in link_tlp.STATING_JOIN
        and any(RANK[kl[k]] > RANK["white"] for k in r_keys)
        and not any(a.kind == "R" and a.stated for a in items)
    )
    out["_counted"] = counted
    out["_key_levels"] = kl
    return out


def _r_keys(assertions) -> List[str]:
    return sorted({a.key for a in _distinct(assertions) if a.kind == "R"})


def _stated_keys(assertions) -> List[str]:
    return sorted({a.key for a in _distinct(assertions) if a.kind == "R" and a.stated})


def _open_rank(tlp: Optional[str]) -> int:
    return RANK[tlp] if tlp else RANK["white"]


# --------------------------------------------------------------------------- the property checks (S1-T1)
def property_failures(derive: Derive, n: int = N_SETS, seed: int = SEED) -> Dict[str, int]:
    """The S1-T1 properties over *n* seeded random sets; the number of sets that break each."""
    fails: Dict[str, int] = {}

    def fail(name: str) -> None:
        fails[name] = fails.get(name, 0) + 1

    for kind, assertions, rng in random_sets(seed, n):
        out = derive(assertions, kind)
        # order-free: permutations, repeats and other g / rec / ref values give the same fields
        shuffled = [dict(a, g="x", rec="y", ref=not a["ref"]) for a in assertions + rng.sample(assertions, 1)]
        rng.shuffle(shuffled)
        again = derive(shuffled, kind)
        if again != out or type(again["confidence_score"]) is not type(out["confidence_score"]):
            fail("order_free")
        if out["confidence_score"] is not None and type(out["confidence_score"]) is not float:
            fail("confidence_score_float")
        # idempotent
        if derive(assertions, kind) != out:
            fail("idempotent")
        # two assertions of one key with different ref values: the derive reads the key
        twin = dict(assertions[0], ref=not assertions[0]["ref"], rec="twin")
        if derive(assertions + [twin], kind) != out:
            fail("ref_not_read")
        # keys and lists (0.4.2, 0.4.3) and the label rule (0.4.5)
        ref = reading(assertions, kind)
        for field in link_tlp.DERIVED_FIELDS + ("unjoined",):
            if field != "tlp" and out[field] != ref[field]:
                fail(f"field:{field}")
        # safe (0.4.9)
        kl = ref["_key_levels"]
        if any(kl[k] not in OPEN for k in out["source_refs"]):
            fail("safe:source_refs_open_only")
        cited_open = {e for a in ref["_counted"] for e in _stored_order(a.events)}
        if not set(out["misp_event_ids"]) <= cited_open:
            fail("safe:events_cited_open")
        entries = [link_tlp.parse_entry(e) for e in out["restricted_refs"] or []]
        if any(p is None or p[0] in OPEN for p in entries) or out["restricted_refs"] == []:
            fail("safe:18a_entries")
        keys = [p[1] for p in entries if p]
        if len(keys) != len(set(keys)) or set(keys) & set(out["source_refs"]):
            fail("safe:18a_keys")
        if out["restricted_event_ids"] is not None and (
            out["restricted_refs"] is None or not 0 < len(out["restricted_event_ids"]) <= 200
        ):
            fail("safe:18a_events")
        for name in ("misp_event_ids", "restricted_event_ids"):
            if (out[name] or []) != _stored_order(out[name] or []):
                fail(f"safe:{name}_order")
        claims = [link_tlp.parse_entry(c) for c in out["claim_tlps"] or []]
        for p in claims:
            if p is None:
                fail("safe:18b_claims")
                continue
            level, key = p
            placed = (
                (key in out["source_refs"] or (":" not in key and key in out["sources"]))
                if level in OPEN
                else (f"{level}|{key}" in (out["restricted_refs"] or []))
            )
            if not placed:
                fail("safe:18b_claims")
        # monotone (0.4.9): one assertion made stricter, or a non-open assertion added
        stricter = [dict(a) for a in assertions]
        i = rng.randrange(len(stricter))
        current = _lvl(stricter[i]["level"])
        higher = [lvl for lvl in LEVELS if _ORDER[lvl] > _ORDER[current]]
        variants = [assertions + [_assertion(rng, level=rng.choice(RESTRICTED))]]
        if higher:
            stricter[i]["level"] = rng.choice(higher)
            variants.append(stricter)
        for after_set in variants:
            after = derive(after_set, kind)
            for field in ("sources", "source_refs", "misp_event_ids"):
                if not set(after[field]) <= set(out[field]):
                    fail(f"monotone:{field}")
            if _open_rank(out["tlp"]) <= RANK["green"]:
                if _open_rank(after["tlp"]) < _open_rank(out["tlp"]):
                    fail("monotone:open_tlp")
            elif after["tlp"] is None or after["tlp"] in OPEN:
                fail("monotone:closed_tlp")
    return fails


def coverage(n: int = N_SETS, seed: int = SEED) -> Dict[str, int]:
    """How often the random sets reach each branch of the derive (so the properties do not pass vacuously)."""
    seen: Dict[str, int] = {}
    for kind, assertions, _rng in random_sets(seed, n):
        out = link_tlp.derive(assertions, kind)
        flags = {
            "stating_kind": kind in link_tlp.STATING_JOIN,
            "joined": kind in link_tlp.STATING_JOIN and not out["unjoined"] and bool(_stated_keys(assertions)),
            "unjoined": out["unjoined"],
            "open_link": out["tlp"] is None,
            "green_link": out["tlp"] == "green",
            "closed_link": out["tlp"] not in (None, "green"),
            "restricted": out["restricted_refs"] is not None,
            "claims": out["claim_tlps"] is not None,
            "mixed_open_and_restricted": bool(out["source_refs"]) and out["restricted_refs"] is not None,
            "label_from_restricted_pool": not reading(assertions, kind)["_counted"],
        }
        for name, flag in flags.items():
            seen[name] = seen.get(name, 0) + int(bool(flag))
    return seen


def test_s1_t1_properties_on_seeded_random_sets():
    assert property_failures(link_tlp.derive) == {}


def test_s1_t1_the_random_sets_reach_every_branch():
    seen = coverage()
    assert all(count >= 200 for count in seen.values()), seen


def test_the_event_cap():
    cap = link_tlp.cap_event_ids
    assert cap(["0362", "362", "1.5", "-3"]) == ["362", "-3", "1.5"]
    assert cap(["9", "10", "e1", "100", None, 52]) == ["100", "52", "10", "9", "e1"]
    assert cap(str(i) for i in range(500)) == [str(i) for i in range(499, 299, -1)]
    assert cap(["x", "a"], 1) == ["a"]
    assert link_tlp.MAX_RESTRICTED_EVENT_IDS == 200


def test_the_input_rules():
    kind = ("INDICATES", "Indicator", "Malware")
    with pytest.raises(ValueError):
        link_tlp.derive([], kind)
    with pytest.raises(ValueError):
        link_tlp.derive([{"kind": "X", "feed": "misp", "key": "misp", "level": "white"}], kind)
    # the total order: white before clear, whatever the input order; an unknown level is amber
    assert link_tlp.least_total(["clear", "white"]) == link_tlp.least_total(["white", "clear"]) == "white"
    assert link_tlp.strictest_total(["clear", "white"]) == "clear"
    assert link_tlp.least_total(["bogus", None]) == "amber" and link_tlp.least_total([]) is None
    out = link_tlp.derive([{"kind": "F", "feed": "misp", "key": "misp", "level": None, "events": ["5"]}], kind)
    assert out["restricted_refs"] == ["amber|misp"] and out["tlp"] == "amber"


@pytest.mark.parametrize(
    "outside",
    [
        {"kind": "R", "feed": "threatfox", "key": "threatfox:42", "level": "white", "stated": True},
        {"kind": "R", "feed": "alienvault_otx", "key": "alienvault_otx", "level": "white", "stated": True},
        {"kind": "R", "feed": "misp", "key": "misp", "level": "white"},
        {"kind": "F", "feed": "alienvault_otx", "key": "alienvault_otx:p9", "level": "white"},
        {"kind": "F", "feed": "cisa_ics", "key": "cisa_ics:ICSA-26-001-01", "level": "amber"},
    ],
    ids=["R on another feed's ref", "R on a feed key", "R on misp", "F on an OTX ref", "F on a CISA ICS ref"],
)
def test_the_derive_refuses_an_input_outside_the_domain(outside):
    # 2026-12-19 (S1b, the owner's default D4): an R assertion's key is a report-feed ref, and a report-feed ref is
    # never F (0.5.3); outside that domain the monotone property fails, so the derive raises, alone or with valid
    # assertions beside it, and names no key in its message.
    valid = {"kind": "F", "feed": "misp", "key": "misp", "level": "white", "events": ["5"]}
    for assertions in ([outside], [valid, outside]):
        with pytest.raises(ValueError, match="outside the input domain") as raised:
            link_tlp.derive(assertions, K_IM)
        assert outside["key"] not in str(raised.value)


def test_the_derive_takes_every_input_inside_the_domain():
    # the other direction of D4: R on each report feed's ref, F on a feed key and on another feed's ref, C on a claim
    # key and on a report ref (D4 names R and F only)
    inside = [
        {"kind": "R", "feed": "alienvault_otx", "key": "alienvault_otx:p1", "level": "white", "stated": True},
        {"kind": "R", "feed": "cisa_ics", "key": "cisa_ics:ICSA-26-001-01", "level": "amber"},
        {"kind": "F", "feed": "misp", "key": "misp", "level": "green"},
        {"kind": "F", "feed": "threatfox", "key": "threatfox:42", "level": "white"},
        {"kind": "C", "feed": "coreideas", "key": "coreideas:c1", "level": "white"},
    ]
    assert link_tlp.is_report_ref("alienvault_otx:p1") and link_tlp.is_report_ref("cisa_ics:x")
    assert not link_tlp.is_report_ref("alienvault_otx") and not link_tlp.is_report_ref("threatfox:42")
    for n in range(1, len(inside) + 1):
        out = link_tlp.derive(inside[:n], K_IM)
        assert out["unjoined"] in (True, False)


@pytest.mark.parametrize(
    "level, read_as",
    [("tlp:white", "white"), ("TLP:RED", "red"), (" tlp:Clear ", "clear"), ("tlp:bogus", "amber"), ("bogus", "amber")],
)
def test_a_tlp_prefixed_level_reads_as_level_of_reads_it(level, read_as):
    # The derive reads a level with ``link_tlp.level_of`` (build spec S1-1), which ignores case and a ``tlp:`` prefix;
    # 0.4.1's text says trimmed and lower case only. Pinned as built, an open owner question (2026-12-11). Check 18f
    # counts an unknown level the same way (tests/test_link_records.py).
    out = link_tlp.derive([{"kind": "F", "feed": "misp", "key": "misp", "level": level, "events": ["5"]}], K_IM)
    if read_as in OPEN:
        assert (out["sources"], out["attribute_tlp"], out["restricted_refs"]) == (["misp"], read_as, None)
    else:
        assert (out["sources"], out["restricted_refs"], out["tlp"]) == ([], [f"{read_as}|misp"], read_as)


@pytest.mark.parametrize(
    "field, value",
    [
        ("stated", "false"),
        ("stated", 1),
        ("kind", None),
        ("feed", None),
        ("key", None),
        ("key", 5),
        ("events", "362"),
        ("cited", "T1001"),
        ("label", 5),
        ("conf", "0.5"),
        ("conf", True),
    ],
)
def test_a_malformed_assertion_fails_closed(field, value):
    # 2026-12-11: no field is coerced (a text "false" for stated read as true and opened an unjoined link; a text of
    # events was read per character; a missing key became the feed key "None")
    base = {"kind": "R", "feed": "alienvault_otx", "key": "alienvault_otx:p1", "level": "amber", "stated": False}
    with pytest.raises(ValueError):
        link_tlp.derive([dict(base, **{field: value})], K_IM)


def test_a_null_stated_is_not_stated():
    base = {"kind": "R", "feed": "alienvault_otx", "key": "alienvault_otx:p1", "level": "amber"}
    out = link_tlp.derive([dict(base, stated=None)], K_IM)
    assert out == link_tlp.derive([dict(base, stated=False)], K_IM) and out["unjoined"] is True


def test_a_confidence_is_a_float_whatever_the_input_order():
    def a(conf):
        return {"kind": "F", "feed": "misp", "key": "misp", "level": "white", "label": "x", "conf": conf}

    for confs in ([1, 1.0], [1.0, 1], [0, 0.0], [0.0, 0]):
        got = link_tlp.derive([a(c) for c in confs], K_IM)["confidence_score"]
        assert got == confs[0] and type(got) is float


def test_the_event_cap_reads_1_to_18_digits_as_a_number():
    # 2026-12-19 (S1b, D5): an id is numeric only with 1 to 18 ASCII digits (as the Cypher of
    # ``relationship_provenance.capped_event_ids``, whose ``toInteger`` raises above 64 bits); a longer one is text
    cap = link_tlp.cap_event_ids
    long_id = "9" * 5000
    assert cap([long_id, "7", "0" * 4400 + "8"]) == ["7", "0" * 4400 + "8", long_id]
    assert cap(["999999999999999999999", "7", "00", "0"]) == ["7", "0", "999999999999999999999"]
    assert cap(["999999999999999999", "1000000000000000000"]) == ["999999999999999999", "1000000000000000000"]
    assert cap(["١٢"]) == ["١٢"], "a non-ASCII digit is not numeric"


# --------------------------------------------------------------------------- 0.4.4.4: expected_level and the derive
def _levels_from_assertions(assertions) -> Dict[str, str]:
    kl = key_levels(assertions)
    return {k: kl[k] for k in _r_keys(assertions) if RANK[kl[k]] > RANK["white"]}


def test_expected_level_equals_the_derive_with_a_map_from_the_assertions():
    """0.4.4.4 (1): with a levels map built from the assertions (each R key at its key level when above white) and
    ``joined`` the R keys with a stated assertion, ``expected_level`` over the derived lists is the derive's ``tlp``."""
    mismatches, judged_joins = [], 0
    for kind, assertions, _rng in random_sets():
        out = link_tlp.derive(assertions, kind)
        levels = _levels_from_assertions(assertions)
        joined = _stated_keys(assertions) if kind in link_tlp.STATING_JOIN else None
        judged_joins += int(joined is not None and link_tlp.r_join_applies(out, levels))
        if link_tlp.expected_level(out, levels, joined) != out["tlp"]:
            mismatches.append((kind, assertions))
    assert mismatches == []
    assert judged_joins >= 1000


def test_the_derive_is_never_more_open_than_expected_level_with_a_lower_map():
    """0.4.4.4 (2): with any map at or below the R key levels the derive's ``tlp`` is never more open than
    ``expected_level``'s, and it is stricter in one case only: a green record raised a white report, which the link's
    lists do not say (18c counts it as ``raised_to_green`` and leaves it to 18e)."""
    rng = random.Random(SEED + 7)
    more_open, stricter = 0, set()
    for kind, assertions, _r in random_sets():
        out = link_tlp.derive(assertions, kind)
        kl = key_levels(assertions)
        lower: Dict[str, str] = {}
        for key in _r_keys(assertions):
            choices = [lvl for lvl in LEVELS if RANK[lvl] <= RANK[kl[key]] and RANK[lvl] > RANK["white"]]
            if choices and rng.random() < 0.7:
                lower[key] = rng.choice(choices)
        joined = _stated_keys(assertions) if kind in link_tlp.STATING_JOIN else None
        expected = link_tlp.expected_level(out, lower, joined)
        if _open_rank(out["tlp"]) < _open_rank(expected):
            more_open += 1
        if _open_rank(out["tlp"]) > _open_rank(expected):
            stricter.add((out["tlp"], expected))
    assert more_open == 0
    assert stricter == {("green", None)}


def test_the_join_condition_is_the_derives():
    """O-D27: the join decides when a cited report level is above white, also for a restricted ref the map does not
    hold (it read the join only for a ref in the map)."""
    row = {"restricted_refs": ["amber|alienvault_otx:x", "red|alienvault_otx:y"]}
    assert link_tlp.r_join_applies(row, {}) is True
    assert link_tlp.expected_level(row, {}, joined=[]) == "red", "unjoined: the most restrictive"
    assert link_tlp.expected_level(row, {}, joined=None) == "amber", "no stating kind: the least"
    assert link_tlp.r_join_applies({"source_refs": ["alienvault_otx:w"]}, {}) is False
    assert link_tlp.r_join_applies({"source_refs": ["alienvault_otx:g"]}, {"alienvault_otx:g": "green"}) is True
    assert link_tlp.r_join_applies({"restricted_refs": ["amber|misp"]}, {}) is False


def test_the_18c_rows_statement_joins_under_the_derives_condition():
    """The Cypher half of O-D27: 18c's rows statement reads ``joined`` when an open report ref's map level, or a
    restricted report entry's own level, is above white (``r_join_applies``), not when a cited ref is in the map. The
    live half is ``tests/test_otx_technique_removal_neo4j.py`` (a restricted ref the map does not hold)."""
    white = link_tlp._WHITE_LEVELS
    for label in link_tlp.OTX_TECHNIQUE_KINDS:
        query = link_tlp.feed_link_level_rows_query(label)
        case = query[query.index("CASE WHEN judged AND ") : query.index(" AS joined")]
        condition = case[: case.index(" THEN [_fj IN ")]
        assert "IS NOT NULL" not in condition, "the old join condition (a cited ref of the map)"
        assert condition.startswith("CASE WHEN judged AND (any(_fy IN ") and " OR any(_fg IN " in condition
        assert f'AND NOT coalesce($link_levels[_fy], "white") IN {white}' in condition, "an open ref at its map level"
        assert "AND NOT toLower(trim(split(toString(_fg), " in condition, "a restricted entry at its own level"
        assert condition.endswith(f")[0])) IN {white}))")


# --------------------------------------------------------------------------- S1-T2: the golden corpus
def golden_cases() -> List[Dict[str, Any]]:
    return json.loads(GOLDEN.read_text(encoding="utf-8"))["cases"]


def golden_failures(derive: Derive) -> List[str]:
    out = []
    for case in golden_cases():
        if case.get("live_only"):
            continue  # judged on Neo4j only (``test_the_live_only_cases_are_the_two_id_twins``)
        if case["expected"] is None:
            if case["assertions"]:
                out.append(f"{case['id']}: a no-link case with assertions")
            continue
        got = derive(case["assertions"], tuple(case["kind"]))
        for field, value in case["expected"].items():
            if got[field] != value:
                out.append(f"{case['id']}: {field}")
    return out


def test_s1_t2_the_golden_corpus():
    assert golden_failures(link_tlp.derive) == []


def test_the_live_only_cases_are_the_two_id_twins():
    """2026-12-21: GC-ID-TWIN says which of three nodes with one value a record names, so it has nothing for the derive
    to judge: no assertion and no expected value. The compile-level tests on Neo4j judge both kinds, each beside a pair
    of the same world that is linked (``test_link_kinds_neo4j``, ``test_link_kind_k6_neo4j``)."""
    live = [c for c in golden_cases() if "live_only" in c]
    assert {c["id"] for c in live} == {"GC-ID-TWIN (K6)", "GC-ID-TWIN (K7)"}
    assert [(c["live_only"], c["assertions"], c["expected"]) for c in live] == [(True, [], None)] * 2


def test_s1_t2_the_corpus_covers_the_golden_cases():
    doc = json.loads(GOLDEN.read_text(encoding="utf-8"))
    cases = doc["cases"]
    named = {c["case"] for c in cases}
    # every derive-level case of golden_cases.md 3.1-3.4 and the new G case; the rest is listed with its reason
    for required in (
        "GC-S1-2", "GC-S1-8", "GC-S2-1", "GC-S2-4", "GC-R1", "GC-R2", "GC-R4", "GC-R5", "GC-R6", "GC-F2", "GC-F4",
        "GC-F5", "GC-G1", "GC-G2", "GC-H1", "GC-H3", "GC-H4", "GC-H5", "GC-H6", "GC-I1", "GC-I2", "GC-I3", "GC-I4",
        "GC-I5", "GC-I6", "GC-J1", "GC-OB-labels", "GC-OB-retag", "GC-OB-cited8", "GC-Q6", "GC-Q8", "GC-R4C",
        "GC-HELD", "GC-DEL-REPORT", "GC-DEL-SYNCROW", "GC-DEL-ATTR", "GC-MOVED", "GC-T6", "GC-SAME-EVENT",
        "GC-RJ-RAISE",
    ):  # fmt: skip
        assert required in named, required
    assert {"GC-R3", "GC-F1", "GC-EV-TAG"} <= {k.split(" ")[0].rstrip(",") for k in doc["not_derive_level"]}
    # 2026-12-19 (S2c, the owner's accepted follow-up i): GC-EV6004 (re-based) is a derive case, GC-ID-TWIN a live one.
    assert "GC-EV6004" not in {k.split(" ")[0].rstrip(",") for k in doc["not_derive_level"]}
    assert {"GC-EV6004", "GC-ID-TWIN"} <= named
    # 2026-12-19 (S2c, owner decision): a tag fact citing a several-actor pulse states no K5 link.
    assert "GC-K5-SEVERAL-TAG" in named
    for case in cases:
        assert case["golden_section"] in ("3.1", "3.2", "3.3", "3.4", "G")
        assert tuple(case["kind"])[0] in link_tlp.FEED_LINK_TYPES
        for a in case["assertions"]:
            # 0.5.3: an R assertion's key is a report-feed ref; a report-feed ref is never F
            assert a["kind"] != "R" or link_tlp.is_report_ref(a["key"]), case["id"]
            assert a["kind"] != "F" or not link_tlp.is_report_ref(a["key"]), case["id"]
        if case["expected"] is not None:
            assert set(link_tlp.DERIVED_FIELDS) | {"unjoined"} <= set(case["expected"]), case["id"]
    # the frozen values of appendix G are named where they apply
    g_rows = {c["g_row"] for c in cases if c["g_row"]}
    for row in (
        "GC-J1 (W amber, with the bare pair)",
        "GC-T6 2d-9212",
        "GC-T6 2d-9108-pairs-edge",
        "GC-RJ-RAISE",
        "GC-ID-TWIN",
        "GC-EV6004 (re-based in S2, label malware_family 0.8)",
    ):
        assert row in g_rows
    # 2026-12-19 (S1b, the owner's default D8): GC-OB-cited8's per-ref events are appendix G's row GC-OB-cited8
    (cited8,) = [c for c in cases if c["id"] == "GC-OB-cited8"]
    assert cited8["g_row"] == "GC-OB-cited8" and "GAP-10" in cited8["decisions"]
    assert (cited8["expected"]["misp_event_ids"], cited8["expected"]["restricted_event_ids"]) == (["501"], ["506"])


# --------------------------------------------------------------------------- S1-T3: the label rule
def test_s1_t3_precedence_is_frozen():
    assert link_tlp.PRECEDENCE == (
        "kill_chain_phase",
        "mitre_explicit",
        "advisory_sector",
        "malware_family",
        "otx_pulse",
        "otx_industries",
        "otx_attack_ids",
        "cve_tag",
        "misp_attribute_tag",
        "zone_classification",
    )


def test_s1_t3_gc_q8_as_q8_words_it():
    cases = [c for c in golden_cases() if c["case"] == "GC-Q8"]
    assert len(cases) == 6
    for case in cases:
        got = link_tlp.derive(case["assertions"], tuple(case["kind"]))
        assert (got["match_type"], got["confidence_score"]) == (
            case["expected"]["match_type"],
            case["expected"]["confidence_score"],
        ), case["id"]


def test_s1_t3_ties_and_unknown_labels():
    kind = ("INDICATES", "Indicator", "Malware")

    def a(key, label, conf, level="white"):
        return {"kind": "F", "feed": key, "key": key, "level": level, "label": label, "conf": conf}

    # one confidence: PRECEDENCE, then an unknown label by name, a missing label last
    assert link_tlp.derive([a("x", "zz", 0.6), a("y", "otx_pulse", 0.6)], kind)["match_type"] == "otx_pulse"
    assert link_tlp.derive([a("x", "zz", 0.6), a("y", "bb", 0.6)], kind)["match_type"] == "bb"
    assert link_tlp.derive([a("x", None, 0.6), a("y", "zz", 0.6)], kind)["match_type"] == "zz"
    # a missing confidence ranks below any confidence; the label and its confidence come from one assertion
    out = link_tlp.derive([a("x", "kill_chain_phase", None), a("y", "zz", 0.1)], kind)
    assert (out["match_type"], out["confidence_score"]) == ("zz", 0.1)
    # the pool is the counted-open assertions; with none, every assertion
    out = link_tlp.derive([a("x", "kill_chain_phase", 1.0, "amber"), a("y", "zz", 0.1)], kind)
    assert (out["match_type"], out["confidence_score"]) == ("zz", 0.1)
    out = link_tlp.derive([a("x", "kill_chain_phase", 1.0, "amber"), a("y", "zz", 0.1, "red")], kind)
    assert (out["match_type"], out["confidence_score"]) == ("kill_chain_phase", 1.0)


# --------------------------------------------------------------------------- S1-T14: the derive-level model test
FEEDS = ["misp", "threatfox", "alienvault_otx", "cisa_ics"]
RECORD_KEYS = [
    "5f1e3b2c-0d4a-4c8e-9b1a-2f3c4d5e6f70",
    "5f1e3b2c-0d4a-4c8e-9b1a-2f3c4d5e6f71",
    "0aa1e3b2-0d4a-4c8e-9b1a-2f3c4d5e6f70",
    "52/1",
    "52/10",
    "52/11",
    "53/1",
]
REFS = {
    "misp": [[]],
    "threatfox": [["threatfox:1"], ["threatfox:2"], []],
    "alienvault_otx": [["alienvault_otx:p1"], ["alienvault_otx:p1", "alienvault_otx:p2"], []],
    "cisa_ics": [["cisa_ics:a1"]],
}
Store = Dict[str, List[str]]


def write_row(store: Store, feed: str, records: Sequence[Dict[str, Any]], prefix=lr.record_prefix) -> None:
    """The write rule of 0.2.2 in Python: strip the row's record prefixes from every item edge of the node, add the
    row's entries to the feed's edge, keep each list sorted, an empty list removed (null)."""
    prefixes = [prefix(r["a"]) for r in records]
    for name in list(store):
        store[name] = [x for x in store[name] if not any(x.startswith(p) for p in prefixes)]
    store[feed] = sorted(store.get(feed, []) + [lr.encode(r) for r in records])
    for name in [n for n, entries in store.items() if not entries]:
        del store[name]


def assertions_from_store(store: Store) -> List[Dict[str, Any]]:
    """The F and R assertions a broad generator reads from the entries (0.5.3: a report-feed ref is R per ref; a
    record without a ref is F keyed by its feed)."""
    out = []
    for feed, entries in store.items():
        for text in entries:
            rec = lr.decode(text)
            assert rec is not None
            refs = rec["r"]
            for key in refs or [feed]:
                kind = "R" if link_tlp.is_report_ref(key) else "F"
                out.append({"kind": kind, "feed": feed, "key": key, "level": rec["l"], "events": [rec["e"]]})
    return out


def _history(rng: random.Random):
    """A random history: per attribute its final record and feed, and the rows written on the way."""
    state: Dict[str, Tuple[str, Dict[str, Any]]] = {}
    rows: List[Tuple[str, List[Dict[str, Any]]]] = []

    def fresh_record(a: str, feed: str, event: Optional[str] = None) -> Dict[str, Any]:
        rec = {
            "a": a,
            "e": event or rng.choice(["52", "53", "80"]),
            "l": rng.choice(LEVELS),
            "r": rng.choice(REFS[feed]),
        }
        if rng.random() < 0.3:
            rec["z"] = sorted(rng.sample(["energy", "finance", "healthcare"], rng.randint(1, 2)))
        return rec

    for _ in range(rng.randint(1, 12)):
        op = rng.random()
        if op < 0.25 and state:  # a re-tag: the attribute read again at another level
            a = rng.choice(sorted(state))
            feed, rec = state[a]
            rec = dict(rec, l=rng.choice(LEVELS))
            state[a] = (feed, rec)
            rows.append((feed, [rec]))
        elif op < 0.4 and state:  # a feed move (a source: tag edit)
            a = rng.choice(sorted(state))
            feed = rng.choice(FEEDS)
            rec = fresh_record(a, feed, state[a][1]["e"])
            state[a] = (feed, rec)
            rows.append((feed, [rec]))
        elif op < 0.6:  # copies: two attributes of one value in one event, one row (the kept item and the copy)
            a, b = rng.sample(RECORD_KEYS, 2)
            feed = rng.choice(FEEDS)
            event = rng.choice(["52", "53"])
            recs = [fresh_record(a, feed, event), fresh_record(b, feed, event)]
            state[a], state[b] = (feed, recs[0]), (feed, recs[1])
            rows.append((feed, recs))
        else:  # a new or re-read attribute
            a = rng.choice(RECORD_KEYS)
            feed = rng.choice(FEEDS) if a not in state or rng.random() < 0.2 else state[a][0]
            rec = fresh_record(a, feed)
            state[a] = (feed, rec)
            rows.append((feed, [rec]))
    return state, rows


def model_failures(derive: Derive = link_tlp.derive, prefix=lr.record_prefix, n: int = 3000) -> Dict[str, int]:
    """S1-T14: the incremental store of each history equals the fresh write of its final records (each attribute
    once, in random order), and so does the derive of each kind over it."""
    rng = random.Random(SEED + 14)
    fails: Dict[str, int] = {}
    moves = 0
    for _ in range(n):
        state, rows = _history(rng)
        incremental: Store = {}
        for feed, recs in rows:
            write_row(incremental, feed, recs, prefix)
        fresh: Store = {}
        finals = list(state.items())
        rng.shuffle(finals)
        for _a, (feed, rec) in finals:
            write_row(fresh, feed, [rec], prefix)
        moves += int(len({feed for feed, _recs in rows}) > 1)
        if incremental != fresh:
            fails["store"] = fails.get("store", 0) + 1
            continue
        if any(len({lr.decode(x)["a"] for x in entries}) != len(entries) for entries in fresh.values()):
            fails["one_entry_per_record"] = fails.get("one_entry_per_record", 0) + 1
        a_inc, a_fresh = assertions_from_store(incremental), assertions_from_store(fresh)
        rng.shuffle(a_fresh)
        if a_inc:
            for kind in (("INDICATES", "Indicator", "Malware"), ("TARGETS", "Indicator", "Sector")):
                if derive(a_inc, kind) != derive(a_fresh, kind):
                    fails["derive"] = fails.get("derive", 0) + 1
    assert moves > 100, "the histories moved no record between feeds"
    return fails


def test_s1_t14_incremental_histories_give_the_fresh_input():
    assert model_failures() == {}


# --------------------------------------------------------------------------- the mutant runner
_FLAGS = __future__.annotations.compiler_flag
# The derive mutants S1-T14 names: (name, [(function, text, replacement)]).
DERIVE_MUTANTS: List[Tuple[str, List[Tuple[str, str, str]]]] = [
    (
        "least and most swapped",
        [
            ("least_total", "return min(found, key=_order)", "return max(found, key=_order)"),
            ("strictest_total", "return max(found, key=_order)", "return min(found, key=_order)"),
        ],
    ),
    (
        "a non-open ref kept in source_refs",
        [
            (
                "derive",
                "sorted((key for key in open_keys if is_ref_key(key)), key=text_order)",
                "sorted((key for key in key_level if is_ref_key(key)), key=text_order)",
            )
        ],
    ),
    (
        "a key without a ref closed by one non-open record",
        [
            (
                "derive",
                "(least_total(open_levels) if open_levels else strictest_total(levels))",
                "strictest_total(levels)",
            )
        ],
    ),
    (
        "the label pool not limited to open assertions",
        [("derive", "pool = counted or list(items)", "pool = list(items)")],
    ),
    ("the event cap order reversed", [("cap_event_ids", "reverse=True", "reverse=False")]),
    (
        "the join boundary at white included",
        [
            (
                "derive",
                'TLP_RANK[lvl] > TLP_RANK["white"] for lvl in r_levels.values()',
                'TLP_RANK[lvl] >= TLP_RANK["white"] for lvl in r_levels.values()',
            )
        ],
    ),
    ("unjoined never counted", [("derive", "unjoined = True", "unjoined = False")]),
]
_DERIVE_PARTS = ("least_total", "strictest_total", "cap_event_ids", "derive")


def mutant_derive(changes: Sequence[Tuple[str, str, str]]) -> Derive:
    """``link_tlp.derive`` with *changes* applied to the source of its parts, built in a copy of the module's
    namespace (the module itself is not touched). A change that no longer matches the source fails the test."""
    namespace = dict(vars(link_tlp))
    for name in _DERIVE_PARTS:
        source = inspect.getsource(getattr(link_tlp, name))
        for func, text, replacement in changes:
            if func == name:
                assert text in source, f"mutant text not found in {name}: {text!r}"
                source = source.replace(text, replacement)
        exec(compile(source, f"<mutant {name}>", "exec", flags=_FLAGS, dont_inherit=True), namespace)
    return namespace["derive"]


def test_the_unmutated_copy_passes():
    copy = mutant_derive([])
    assert golden_failures(copy) == [] and property_failures(copy, n=1000) == {}


@pytest.mark.parametrize("name, changes", DERIVE_MUTANTS, ids=[m[0] for m in DERIVE_MUTANTS])
def test_each_derive_mutant_fails_the_golden_corpus_and_the_properties(name, changes):
    mutant = mutant_derive(changes)
    assert golden_failures(mutant), f"{name}: the golden corpus did not fail"
    assert property_failures(mutant, n=2000), f"{name}: the properties did not fail"


@pytest.mark.parametrize(
    "name, prefix",
    [
        ("a prefix without its closing quote and comma", lambda a: lr.encode({"a": a})[:-2]),
        ("the strip limited to the written edge", None),
    ],
)
def test_each_input_mutant_fails_the_model_test(name, prefix, monkeypatch):
    if prefix is None:

        def written_edge_only(store, feed, records, prefix=lr.record_prefix):
            prefixes = [prefix(r["a"]) for r in records]
            kept = [x for x in store.get(feed, []) if not any(x.startswith(p) for p in prefixes)]
            store[feed] = sorted(kept + [lr.encode(r) for r in records])

        monkeypatch.setitem(globals(), "write_row", written_edge_only)
        assert model_failures(n=1500), name
    else:
        assert model_failures(prefix=prefix, n=1500), name
