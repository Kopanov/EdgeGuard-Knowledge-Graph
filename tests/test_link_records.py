"""The record entries' encoding and prefix rule without a database (2026-12-11, build spec S1-T4, 0.2.2-0.2.4).

``link_records.encode`` is the one text form of a ``record_tlps`` or ``link_facts`` entry; ``record_prefix(a)`` starts
every entry of record ``a`` and no entry of another record; nothing else builds an entry or a prefix with
``json.dumps``. ``tests/test_link_records_neo4j.py`` pins that Neo4j's ``apoc.coll.sort`` gives Python's order on the
same entries. The entry rules check 18f judges with are pinned here too.
"""

from __future__ import annotations

import ast
import itertools
import json
import random
import re
import sys
from pathlib import Path
from typing import List

import pytest

TESTS = Path(__file__).resolve().parent
ROOT = TESTS.parent
for _p in (ROOT / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import link_records as lr  # noqa: E402

SEED = 20261211
UUID = "5f1e3b2c-0d4a-4c8e-9b1a-2f3c4d5e6f70"
UUID2 = "5f1e3b2c-0d4a-4c8e-9b1a-2f3c4d5e6f71"
# Characters that a naive separator format would break on, control and non-ASCII characters included.
_HARD = ["|", ":", '"', "\\", "\x00", "\x1f", "\n", "\t", "é", "Ж", "中", " ", "😀", "{", "}", ",", "[", "]", " "]


def _random_text(rng: random.Random, n: int = 12) -> str:
    pool = _HARD + list("abcxyz0129-_./")
    return "".join(rng.choice(pool) for _ in range(rng.randint(0, n)))


def _record(a: str, **extra) -> dict:
    return {"a": a, "e": "362", "l": "white", "r": ["alienvault_otx:6759e5dfca3e1d4cf399f586"], **extra}


_OPTIONAL_VALUES = {
    "z": ["energy", "finance"],
    "sz": ["energy"],
    "sr": ["energy|alienvault_otx:6759e5dfca3e1d4cf399f586"],
    "mf": "emotet",
    "pf": ["emotet", "qakbot"],
    "pp": ["emotet::ta505", "emotet::ta505::6759e5dfca3e1d4cf399f586"],
    "sa": ["6759e5dfca3e1d4cf399f586"],
    "fs": "2025-06-01T08:00:00Z",
    "ls": "2025-07-01T00:00:00Z",
    "x": True,
}
TAG_FACT = {
    "a": UUID,
    "t": "INDICATES",
    "to": "Malware",
    "k": "emotet",
    "q": "F",
    "f": "misp",
    "r": [],
    "l": "amber",
    "e": "52",
    "m": "misp_attribute_tag",
    "c": 0.5,
}
CURATED_FACT = {
    "a": UUID,
    "t": "EMPLOYS_TECHNIQUE",
    "to": "Technique",
    "k": "T1566",
    "q": "C",
    "f": "coreideas",
    "r": ["coreideas:c1"],
    "l": "white",
    "e": "31",
    "m": "coreideas_curated",
    "c": 0.85,
    "ci": ["T1566"],
}


def _entry_kinds(a: str):
    """Every entry kind of 0.2.2 and 0.2.3 for record *a*: a record with no optional key, with each one, with all of
    them; a tag fact and a curated fact."""
    yield _record(a)
    for key, value in _OPTIONAL_VALUES.items():
        yield _record(a, **{key: value})
    yield _record(a, **_OPTIONAL_VALUES)
    yield dict(TAG_FACT, a=a)
    yield dict(CURATED_FACT, a=a)


class TestEncoding:
    def test_the_encoding_is_compact_sorted_ascii(self):
        text = lr.encode({"r": [], "l": "white", "e": "362", "a": UUID})
        assert text == '{"a":"' + UUID + '","e":"362","l":"white","r":[]}'
        assert lr.encode({"a": 'é|:"\\'}) == '{"a":"\\u00e9|:\\"\\\\"}'

    def test_round_trip_of_random_strings(self):
        rng = random.Random(SEED)
        for _ in range(2000):
            obj = {
                "a": _random_text(rng),
                "e": _random_text(rng),
                "l": rng.choice(["white", "amber", _random_text(rng)]),
                "r": sorted({_random_text(rng) for _ in range(rng.randint(0, 3))}),
                _random_text(rng, 4) or "k": _random_text(rng),
            }
            text = lr.encode(obj)
            assert text.isascii()
            assert json.loads(text) == obj
            assert lr.encode(json.loads(text)) == text
            assert lr.decode(text) == obj

    def test_the_prefix_starts_every_entry_of_its_record_and_no_other(self):
        rng = random.Random(SEED + 1)
        keys = [UUID, UUID2, "362/1", "362/10", "362/1x", "3621/0", "", "a", "a1", "a|b", 'a"', "a\\", "é"]
        keys += [_random_text(rng) for _ in range(200)]
        keys = sorted(set(keys))
        for a in keys:
            prefix = lr.record_prefix(a)
            assert prefix.endswith('",') and prefix.startswith('{"a":"')
            for entry in _entry_kinds(a):
                assert lr.encode(entry).startswith(prefix), (a, entry)
        for a, b in itertools.permutations(keys, 2):
            prefix = lr.record_prefix(a)
            for entry in _entry_kinds(b):
                assert not lr.encode(entry).startswith(prefix), (a, b)

    def test_prefix_uniqueness_of_a_key_and_the_key_with_a_digit(self):
        for a in (UUID, "362/1", "x"):
            for digit in "0123456789":
                longer = lr.encode(_record(a + digit))
                assert not longer.startswith(lr.record_prefix(a))
                assert lr.encode(_record(a)).startswith(lr.record_prefix(a))
        assert lr.fact_prefix is lr.record_prefix

    def test_ascii_entries_sort_by_code_point(self):
        # Neo4j compares strings by code point; ASCII text makes that Python's ``sorted`` (the live half is in
        # tests/test_link_records_neo4j.py).
        rng = random.Random(SEED + 2)
        entries = [lr.encode(_record(_random_text(rng), l=rng.choice(["white", "amber"]))) for _ in range(300)]
        assert sorted(entries) == sorted(entries, key=lambda s: [ord(c) for c in s])


# --------------------------------------------------------------------------- the one encoder (static)
_CODE_DIRS = ("src", "scripts", "dags", "plugins", "tests")
_ENTRY_NAMES = ("record_tlps", "link_facts", "rec_prefixes", "fact_prefixes")
# The json modules a file may bind under any name (``import json as js``, ``import simplejson``).
_JSON_MODULES = ("json", "simplejson", "ujson", "orjson")
# The calls in the shape of the encoder (sorted keys and compact separators) outside it, by file and function, each
# reviewed: digests and canonical blobs, none of them an entry or a prefix (2026-12-11). A new call of this shape
# needs a reviewed change here: it is the natural shape of a copy of the encoder.
ENCODER_SHAPED_ALLOWED = {
    "src/collectors/misp_writer.py:nvd_meta_digest",
    "src/country_codes.py:_parse",
    "src/ics_sectors.py:_table_version",
    "src/report_links.py:_digest",
    "src/report_nodes.py:_sha12",
    "src/report_records.py:_canonical_json",
    "tests/test_stix_report_export.py:_report_json",
}


def _dumps_names(tree: ast.AST):
    """The names a file binds to a json module and to a ``dumps`` function, under any alias."""
    modules, functions = set(), set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0] in _JSON_MODULES:
                    modules.add(alias.asname or alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and (node.module or "").split(".")[0] in _JSON_MODULES:
            for alias in node.names:
                if alias.name == "dumps":
                    functions.add(alias.asname or "dumps")
    return modules, functions


def _is_json_dumps(call: ast.Call, modules, functions) -> bool:
    func = call.func
    if isinstance(func, ast.Attribute) and func.attr == "dumps":
        return isinstance(func.value, ast.Name) and func.value.id in modules
    return isinstance(func, ast.Name) and func.id in functions


def _with_key_a(node: ast.AST) -> bool:
    """A dict literal with the key ``a``, or a ``dict(...)`` call with an ``a=`` keyword."""
    if isinstance(node, ast.Dict):
        return any(isinstance(k, ast.Constant) and k.value == "a" for k in node.keys)
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "dict"
        and any(kw.arg == "a" for kw in node.keywords)
    )


def _encoder_shaped(call: ast.Call) -> bool:
    """A call with ``sort_keys=True`` and the compact separators ``(",", ":")``: the encoder's own arguments."""
    kws = {kw.arg: kw.value for kw in call.keywords if kw.arg}
    sort = kws.get("sort_keys")
    seps = kws.get("separators")
    return (
        isinstance(sort, ast.Constant)
        and sort.value is True
        and isinstance(seps, ast.Tuple)
        and [getattr(e, "value", None) for e in seps.elts] == [",", ":"]
    )


def _scan():
    """``json.dumps`` calls (any alias) outside ``link_records.encode``: (offenders, encoder-shaped sites).

    An offender builds an entry or a prefix: its first argument is a dict literal with the key ``a`` or a
    ``dict(a=...)`` call, or (outside ``tests/``, whose assertions name the lists everywhere) it sits inside a function
    (or module body) that names an entry list or a prefix list. An encoder-shaped site (``_encoder_shaped``) is
    reported by file and function, for the allow-list."""
    found, shaped = [], set()
    for folder in _CODE_DIRS:
        for path in sorted((ROOT / folder).rglob("*.py")):
            rel = path.relative_to(ROOT).as_posix()
            if rel == "tests/test_link_records.py":
                continue  # this file: its malformed entries are raw text, and it holds the rule's own fixtures
            source = path.read_text(encoding="utf-8")
            tree = ast.parse(source)
            modules, functions = _dumps_names(tree)
            if not modules and not functions:
                continue
            scopes = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))] + [tree]
            for scope in scopes:
                name = getattr(scope, "name", "<module>")
                if rel == "src/link_records.py" and name == "encode":
                    continue
                if isinstance(scope, ast.Module):
                    body_nodes = [n for n in scope.body if not isinstance(n, (ast.FunctionDef, ast.ClassDef))]
                    text = "\n".join(ast.get_source_segment(source, n) or "" for n in body_nodes)
                    calls = [c for n in body_nodes for c in ast.walk(n) if isinstance(c, ast.Call)]
                else:
                    text = ast.get_source_segment(source, scope) or ""
                    calls = [c for c in ast.walk(scope) if isinstance(c, ast.Call)]
                names_lists = folder != "tests" and any(entry_name in text for entry_name in _ENTRY_NAMES)
                for call in calls:
                    if not _is_json_dumps(call, modules, functions):
                        continue
                    if names_lists or (call.args and _with_key_a(call.args[0])):
                        found.append(f"{rel}:{call.lineno}")
                    if _encoder_shaped(call):
                        shaped.add(f"{rel}:{name}")
    return sorted(set(found)), shaped


def _offenders():
    return _scan()[0]


def test_no_json_dumps_but_encode_builds_an_entry_or_a_prefix():
    offenders, shaped = _scan()
    assert offenders == []
    assert shaped == ENCODER_SHAPED_ALLOWED, "a new call in the encoder's shape: use link_records.encode, or review it"
    source = (ROOT / "src" / "link_records.py").read_text(encoding="utf-8")
    assert source.count("json.dumps(") == 1, "link_records holds one json.dumps: the encoder's"


def _fake_root(tmp_path, monkeypatch, bad: str):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "bad.py").write_text(bad, encoding="utf-8")
    (tmp_path / "src" / "link_records.py").write_text("import json\n\ndef encode(o):\n    return json.dumps(o)\n")
    monkeypatch.setattr(sys.modules[__name__], "ROOT", tmp_path)


def test_the_static_rule_finds_a_copy_of_the_encoder(tmp_path, monkeypatch):
    # The rule can fail: a module that builds a prefix by hand is found.
    _fake_root(
        tmp_path,
        monkeypatch,
        "import json\n\ndef prefixes(a):\n    rec_prefixes = [json.dumps({'a': a})[:-1] + ',']\n    return rec_prefixes\n",
    )
    assert _offenders() == ["src/bad.py:4"]


@pytest.mark.parametrize(
    "bad, offenders, shaped",
    [
        # an aliased module
        ("import json as js\n\ndef one(u, e):\n    return js.dumps({'a': u, 'e': e, 'l': 'white', 'r': []})\n",
         ["src/bad.py:4"], set()),
        # an aliased function
        ("from json import dumps as d\n\ndef two(u, e):\n    return d({'a': u, 'e': e})\n", ["src/bad.py:4"], set()),
        # a dict(...) call
        ("import json\n\ndef three(u, e):\n    return json.dumps(dict(a=u, e=e))\n", ["src/bad.py:4"], set()),
        # a verbatim copy of the encoder's call in a helper that names no list: found by its shape
        ("import json\n\ndef entries_of(records):\n"
         "    return sorted(json.dumps(r, sort_keys=True, separators=(',', ':')) for r in records)\n",
         [], {"src/bad.py:entries_of"}),
    ],
    ids=["aliased module", "aliased function", "dict call", "encoder copy"],
)  # fmt: skip
def test_the_static_rule_finds_each_bypass(tmp_path, monkeypatch, bad, offenders, shaped):
    _fake_root(tmp_path, monkeypatch, bad)
    found, found_shaped = _scan()
    assert found == offenders
    assert found_shaped == shaped
    assert found or found_shaped != ENCODER_SHAPED_ALLOWED


# --------------------------------------------------------------------------- the entry rules of check 18f
class TestEntryRules:
    def test_a_well_formed_entry_of_each_kind(self):
        for entry in _entry_kinds(UUID):
            name = lr.LINK_FACTS if "t" in entry else lr.RECORD_TLPS
            defects, obj = lr.entry_defects(lr.encode(entry), name)
            assert defects == set() and obj == entry
        assert lr.entry_defects(lr.encode(_record("362/7")), lr.RECORD_TLPS)[0] == set()

    @pytest.mark.parametrize(
        "text, defect",
        [
            ("not json", "unparsable"),
            ('["a"]', "unparsable"),
            ('{"a":"x","a":"y"}', "unparsable"),
            ('{"e":"1","a":"' + UUID + '","l":"white","r":[]}', "first_key_not_a"),
            (lr.encode(_record("5F1E3B2C-0D4A-4C8E-9B1A-2F3C4D5E6F70")), "bad_record_key"),
            (lr.encode(_record("not-a-key")), "bad_record_key"),
            (lr.encode({"a": UUID, "e": "1", "l": "white"}), "missing_keys"),
            (lr.encode(dict(_record(UUID), l=None)), "missing_keys"),
            ('{"a": "' + UUID + '", "e": "1", "l": "white", "r": []}', "not_canonical"),
            (lr.encode(_record(UUID, x=1)), "bad_x"),
            (lr.encode(_record(UUID, x=False)), "bad_x"),
            (lr.encode(_record(UUID, mf="m" * lr.MAX_ENTRY_BYTES)), "oversized"),
            # 2026-12-11: a key with a trailing newline is no record key (``$`` of ``re.match`` would accept it)
            (lr.encode(_record(UUID + "\n")), "bad_record_key"),
            (lr.encode(_record("362/7\n")), "bad_record_key"),
            # NaN and Infinity are not JSON (RFC 8259): the compiler's parser would not read them
            ('{"a":"' + UUID + '","e":"1","l":"white","r":[],"z":[NaN]}', "unparsable"),
            ('{"a":"' + UUID + '","c":Infinity,"e":"1","l":"white","r":[]}', "unparsable"),
            ('{"a":"' + UUID + '","c":-Infinity,"e":"1","l":"white","r":[]}', "unparsable"),
            # nesting deeper than the parser's recursion limit (an oversized entry is still parsed for its other
            # defects): a defect, not a RecursionError that stops check 18f
            ('{"a":"' + UUID + '","e":"1","l":"white","r":[],"z":' + "[" * 30000 + "]" * 30000 + "}", "unparsable"),
        ],
    )
    def test_each_entry_defect(self, text, defect):
        assert defect in lr.entry_defects(text, lr.RECORD_TLPS)[0]

    @pytest.mark.parametrize(
        "entry, name, defect",
        [
            # 2026-12-19 (S1b, the owner's default D2): keys, value types, inner lists, empty optional lists
            (dict(_record(UUID), note="x"), lr.RECORD_TLPS, "unknown_keys"),
            (dict(TAG_FACT, x=True), lr.LINK_FACTS, "unknown_keys"),
            (dict(_record(UUID), e=362), lr.RECORD_TLPS, "wrong_type"),
            (dict(_record(UUID), r="misp:1"), lr.RECORD_TLPS, "wrong_type"),
            (dict(_record(UUID), z=["energy", 3]), lr.RECORD_TLPS, "wrong_type"),
            (dict(_record(UUID), mf=["m"]), lr.RECORD_TLPS, "wrong_type"),
            (dict(_record(UUID), fs=None), lr.RECORD_TLPS, "wrong_type"),
            (dict(TAG_FACT, c=True), lr.LINK_FACTS, "wrong_type"),
            (dict(TAG_FACT, c="0.5"), lr.LINK_FACTS, "wrong_type"),
            (dict(TAG_FACT, k=7), lr.LINK_FACTS, "wrong_type"),
            (dict(_record(UUID), r=["b", "a"]), lr.RECORD_TLPS, "unsorted_inner_list"),
            (dict(CURATED_FACT, ci=["T2", "T1"]), lr.LINK_FACTS, "unsorted_inner_list"),
            (dict(_record(UUID), sa=["p1", "p1"]), lr.RECORD_TLPS, "duplicate_inner_list"),
            (dict(TAG_FACT, r=["misp:1", "misp:1"]), lr.LINK_FACTS, "duplicate_inner_list"),
            (dict(_record(UUID), z=[]), lr.RECORD_TLPS, "empty_optional_list"),
            (dict(CURATED_FACT, ci=[]), lr.LINK_FACTS, "empty_optional_list"),
        ],
    )
    def test_each_key_and_value_defect(self, entry, name, defect):
        assert lr.entry_defects(lr.encode(entry), name)[0] == {defect}

    def test_the_required_refs_may_be_empty_and_the_writers_pass(self):
        assert lr.entry_defects(lr.encode(dict(_record(UUID), r=[])), lr.RECORD_TLPS)[0] == set()
        record = {"a": UUID, "e": "1", "l": "AMBER", "r": ["b", "a", "a"], "z": [], "pf": ["y", "x"], "mf": ""}
        assert lr.entry_defects(lr.record_entry(record), lr.RECORD_TLPS)[0] == set()
        fact = dict(TAG_FACT, r=["b", "a", "a"], ci=["T2", "T1", "T1"], m="", c=True)
        assert lr.entry_defects(lr.fact_entry(fact), lr.LINK_FACTS)[0] == set()

    def test_an_entry_the_encoder_cannot_rewrite_is_a_defect_not_a_crash(self, monkeypatch):
        # json.loads and json.dumps have separate nesting limits; if the encoder fails on an entry the parser read,
        # check 18f counts it as not canonical instead of stopping (whatever the limits of the running Python).
        text = lr.encode(_record(UUID))

        def too_deep(obj):
            raise RecursionError("maximum recursion depth exceeded while encoding a JSON object")

        monkeypatch.setattr(lr, "encode", too_deep)
        defects, obj = lr.entry_defects(text, lr.RECORD_TLPS)
        assert defects == {"not_canonical"} and obj is not None

    def test_record_keys_match_whole(self):
        assert lr.is_record_key(UUID) and lr.is_record_key("362/7")
        for bad in (UUID + "\n", "\n" + UUID, UUID.upper(), "362/7\n", " 362/7", "362/", None, 362):
            assert not lr.is_record_key(bad), repr(bad)
        # two entries of one attribute, one keyed with a trailing newline, are not two records
        pair = sorted([lr.encode(_record(UUID)), lr.encode(_record(UUID + "\n", l="amber"))])
        assert lr.list_defects(pair, lr.RECORD_TLPS)["defects"] == {"bad_record_key": 1}

    def test_a_lone_surrogate_is_judged_not_raised(self):
        # one malformed string must not abort the verdict of every edge
        # 2026-12-19 (S2c): and not of the entry form, the one rule of a corrupt entry in every reader
        assert lr.list_defects(["\ud800"], lr.RECORD_TLPS)["defects"] == {"unparsable": 1, "not_entry_form": 1}
        assert lr.entry_defects("\ud800" * (lr.MAX_ENTRY_BYTES // 3 + 1), lr.RECORD_TLPS)[0] == {
            "oversized",
            "unparsable",
            "not_entry_form",
        }

    def test_a_fact_lacking_a_required_key(self):
        fact = dict(TAG_FACT)
        del fact["q"]
        assert lr.entry_defects(lr.encode(fact), lr.LINK_FACTS)[0] == {"missing_keys"}
        # a fact's keys are not a record's: a record entry in link_facts lacks t, to, k, q, f
        assert lr.entry_defects(lr.encode(_record(UUID)), lr.LINK_FACTS)[0] == {"missing_keys"}

    def test_list_rules(self):
        one, two = lr.encode(_record(UUID)), lr.encode(_record(UUID2))
        assert lr.list_defects(None, lr.RECORD_TLPS)["defects"] == {}
        assert lr.list_defects([one, two], lr.RECORD_TLPS)["defects"] == {}
        assert lr.list_defects([one, two], lr.RECORD_TLPS)["record_keys"] == [UUID, UUID2]
        assert lr.list_defects([], lr.RECORD_TLPS)["defects"] == {"empty_list": 1}
        assert lr.list_defects(one, lr.RECORD_TLPS)["defects"] == {"not_a_list": 1}
        assert lr.list_defects([1], lr.RECORD_TLPS)["defects"] == {"not_a_list": 1}
        assert lr.list_defects([two, one], lr.RECORD_TLPS)["defects"] == {"unsorted": 1}
        assert lr.list_defects([one, one], lr.RECORD_TLPS)["defects"] == {
            "duplicate_entries": 1,
            "duplicate_records": 1,
        }
        amber = lr.encode(_record(UUID, l="amber"))
        assert lr.list_defects(sorted([one, amber]), lr.RECORD_TLPS)["defects"] == {"duplicate_records": 1}
        tag, retag = lr.encode(TAG_FACT), lr.encode(dict(TAG_FACT, l="white"))
        assert lr.list_defects(sorted([tag, retag]), lr.LINK_FACTS)["defects"] == {"duplicate_facts": 1}
        # two curated claims of one attribute differ by their source or refs: not one fact
        claim2 = lr.encode(dict(CURATED_FACT, r=["coreideas:c2"]))
        assert lr.list_defects(sorted([lr.encode(CURATED_FACT), claim2]), lr.LINK_FACTS)["defects"] == {}

    def test_counted_not_defects(self):
        odd = lr.encode(_record(UUID, l="purple"))
        closed = lr.encode(_record(UUID2, l="amber", x=True))
        out = lr.list_defects(sorted([odd, closed]), lr.RECORD_TLPS)
        assert out["defects"] == {} and out["unknown_levels"] == 1 and out["closed_entries"] == 1

    # 2026-12-20 (owner decision): an x that is present and not the boolean false reads as closed (a JSON null too);
    # an absent x and "x":false do not. Check 18f still reports every x that is not true (bad_x).
    @pytest.mark.parametrize(
        "x, closed",
        [(True, True), ("true", True), (1, True), (0, True), ("false", True), ([], True), (None, True), (False, False)],
        ids=["true", "text true", "1", "0", "text false", "list", "null", "false"],
    )
    def test_an_x_present_and_not_false_reads_closed(self, x, closed):
        text = lr.encode(_record(UUID, x=x))
        assert lr.has_entry_form(text)
        obj = lr.decode(text)
        assert obj is not None and lr.is_closed_entry(obj) is closed
        out = lr.list_defects([text], lr.RECORD_TLPS)
        assert out["closed_entries"] == (1 if closed else 0)
        assert ("bad_x" in out["defects"]) is (x is not True)

    def test_an_absent_x_does_not_read_closed(self):
        obj = lr.decode(lr.encode(_record(UUID)))
        assert obj is not None and lr.is_closed_entry(obj) is False
        assert lr.list_defects([lr.encode(_record(UUID))], lr.RECORD_TLPS)["closed_entries"] == 0

    def test_the_cypher_rule_reads_the_key_and_any_value_but_false(self):
        # the Cypher form of is_closed_entry: the key's presence (a null value included) and no false; the live
        # tests run it (test_link_compiler_fuzz_neo4j, a record's x)
        assert lr.cypher_entry_closed("m") == '("x" IN keys(m) AND NOT coalesce(m.x = false, false))'

    @pytest.mark.parametrize(
        "level, unknown",
        [("white", 0), ("tlp:white", 0), ("TLP:RED", 0), (" Green ", 0), ("tlp:bogus", 1), ("purple", 1), ("", 1)],
    )
    def test_an_unknown_level_is_one_the_derive_reads_as_amber(self, level, unknown):
        # 18f counts a level as unknown exactly when link_tlp.level_of (the derive's reading) gives it amber for want
        # of a known level: both modules read one stored value one way (2026-12-11)
        import link_tlp

        out = lr.list_defects([lr.encode(_record(UUID, l=level))], lr.RECORD_TLPS)
        assert out["unknown_levels"] == unknown
        known = level.strip().lower().removeprefix("tlp:").strip() in link_tlp.TLP_LEVELS
        assert unknown == (0 if known else 1)
        if unknown:
            assert link_tlp.level_of(level) == "amber"

    def test_a_number_read_as_infinity_is_a_defect_not_an_error(self):
        # 2026-12-19 (S2c): ``1e400`` parses (as infinity) but ``encode`` refuses it: not canonical, and 18f goes on
        text = lr.encode(_record(UUID))[:-1] + ',"zz":1e400}'
        defects, obj = lr.entry_defects(text, lr.RECORD_TLPS)
        assert obj is not None and "not_canonical" in defects and "unparsable" not in defects
        assert lr.list_defects([text], lr.RECORD_TLPS)["defects"].get("not_canonical") == 1

    def test_size_bounds(self):
        many = sorted(lr.encode(_record(f"1/{i}")) for i in range(lr.LARGE_LIST_ENTRIES + 1))
        out = lr.list_defects(many, lr.RECORD_TLPS)
        assert out["large"] is True and out["defects"] == {}
        many = sorted(lr.encode(_record(f"1/{i}")) for i in range(lr.MAX_LIST_ENTRIES + 1))
        assert lr.list_defects(many, lr.RECORD_TLPS)["defects"] == {"oversized": 1}
        wide = sorted(lr.encode(_record(f"1/{i}", mf="m" * 8000)) for i in range(140))
        assert lr.list_defects(wide, lr.RECORD_TLPS)["defects"] == {"oversized": 1}

    def test_a_record_on_two_item_edges(self):
        assert lr.records_on_several_edges([[UUID, UUID2], [UUID2], []]) == 1
        assert lr.records_on_several_edges([[UUID], [UUID2]]) == 0


# 2026-12-19 (S2c): a list is matched once (``ENTRY_LIST_FORM`` over its entries joined, each followed by
# ``ENTRY_SEPARATOR``, and one separator per entry); the verdict per entry is ``has_entry_form``'s.
_LIST_PIECES = [
    lr.encode({"a": "9/1", "e": "5", "l": "white", "r": []}),
    lr.encode({"a": "9/2", "e": "5", "l": "amber", "r": ["alienvault_otx:p"], "sa": ["p"]}),
    '{"zz":{"q":1},"a":"9/3","e":"5","l":"white","r":[]}',
    '{"a":"9/4","e":"5","l":"white","r":[]}{"a":"9/5"}',
    '{"zz":1234567890123456789012,"a":"9/6"}',
    "{not json",
    "",
    "{}",
    '{"a":"9/7"}\x1e{"a":"9/8"}',
    '{"a":"9/9"}\x1e',
    "\x1e",
    ' {"a" : [1, 2.5e3, true, null] } ',
    '{"a":"9/10","e":"5","l":"red","l":"white","r":[]}',
    '{"a":"9/11","e":"x:\\":y","r":["p:q"],"sa":["p"],"sa":[]}',
    '{"a":"9/12","e":"x:\\":y","r":["p:q"]}',
    '{"a":"9/13","c":0.' + "1" * 33 + "}",
    '{"a":"9/14","c":1e291}',
    '{"a":"9/15","c":1.5e290}',
    # 2026-12-20 (S2c follow-up, owner decision): entries of 50,000, 50,001 and about 84,000 characters, all of the form
    '{"k":"' + "v" * 49_992 + '"}',
    '{"k":"' + "v" * 49_993 + '"}',
    lr.encode({"a": "9/17", "e": "5", "l": "white", "pf": [f"family-{i:05d}" for i in range(4000)], "r": []}),
    '{"' + "k" * lr.MAX_ENTRY_NAME_CHARS + '":1}',
    '{"' + "\U0001f600" * lr.MAX_ENTRY_NAME_CHARS + '":1}',
    '{"' + "\U0001f600" * (lr.MAX_ENTRY_NAME_CHARS + 1) + '":1}',
    # 2026-12-20 (S2c follow-up): the separator before an empty object: only the count of the separators leaves it out
    lr.encode({"a": "9/16", "e": "5", "l": "white", "r": []}) + "\x1e{}",
]


def _list_verdict(entries: List[str]) -> List[str]:
    """The Cypher of ``cypher_entries_of_form`` in Python: one match of the joined list, then its members (colons
    outside text tokens) against the keys of its parsed entries (a repeated key reads once, as APOC reads it)."""
    joined = "".join(x + lr.ENTRY_SEPARATOR for x in entries)
    if re.fullmatch(lr.ENTRY_LIST_FORM, joined) and len(joined.split(lr.ENTRY_SEPARATOR)) == len(entries) + 1:
        members = re.sub(lr.ENTRY_TEXT, "", joined).count(":")
        if members == sum(len(json.loads(x)) for x in entries):
            return list(entries)
    return [x for x in entries if lr.has_entry_form(x)]


def test_one_match_per_list_gives_each_entry_s_verdict():
    rng = random.Random(20261219)
    lists = [[], *([p] for p in _LIST_PIECES)]
    lists += [[rng.choice(_LIST_PIECES) for _ in range(rng.randint(1, 6))] for _ in range(2000)]
    lists += [[_LIST_PIECES[0], _LIST_PIECES[-1], _LIST_PIECES[1]], [_LIST_PIECES[-1], _LIST_PIECES[1]]]
    for entries in lists:
        assert _list_verdict(entries) == [x for x in entries if lr.has_entry_form(x)], entries
    assert lr.ENTRY_SEPARATOR not in "".join(p for p in _LIST_PIECES if lr.has_entry_form(p))
    assert set(lr.ENTRY_PARAMS) == {"entry_re", "entry_list_re", "entry_sep", "entry_text_re"}
    text = lr.cypher_entries_of_form("sf.record_tlps", "_t")
    assert "'" not in text and "=~ $entry_list_re" in text and "=~ $entry_re" in text
    assert "apoc.text.replace(" in text and "$entry_text_re" in text, "a repeated key is counted, per list and entry"
    one = lr.cypher_entry_of_form("x", "_o")
    assert "'" not in one and one.startswith("CASE WHEN toString(x) =~ $entry_re THEN ") and "$entry_text_re" in one


@pytest.mark.parametrize(
    "text, form",
    [
        ('{"a":"9/1","l":"red","l":"white"}', False),
        ('{"a":"9/1","sa":["p"],"sa":[]}', False),
        ('{"a":"9/1"}\x1e{}', False),
        ('{"a":"9/1","b":{"a":1}}', False),
        ('{"a":"9/1","c":0.' + "1" * 32 + "}", True),
        ('{"a":"9/1","c":0.' + "1" * 33 + "}", False),
        ('{"a":"9/1","c":0.' + "1" * 1100 + "}", False),
        ('{"a":"9/1","c":1e290}', True),
        ('{"a":"9/1","c":9.99E+290}', True),
        ('{"a":"9/1","c":1e291}', False),
        ('{"a":"9/1","c":1e400}', False),
        ('{"a":"9/1","c":1e' + "1" * 1100 + "}", False),
        ('{"a":"9/1","c":1e-999}', True),
        ('{"a":"9/1","c":1e-1000}', False),
        ('{"a":"9/1","c":1e05}', True),
        ('{"' + "k" * 25_000 + '":1}', True),
        ('{"' + "k" * 25_001 + '":1}', False),
        ('{"' + "\U0001f600" * 25_000 + '":1}', True),
        ('{"' + "\U0001f600" * 25_001 + '":1}', False),
        ('{"' + "\\u0041" * 8_000 + '":1}', True),
        ('{"' + "k" * 60_000 + '":1}', False),
    ],
)
def test_the_entry_form_leaves_out_what_apoc_reads_otherwise_or_not_at_all(text, form):
    """2026-12-19 (S2c): a repeated key (APOC reads its last value, ``decode`` refuses it) and a number past the
    parser's 1,000 characters or past a finite value are not of the entry form, so every reader skips them as corrupt;
    18f's ``not_entry_form`` agrees. 2026-12-20 (S2c follow-up): nor is a key of more than ``MAX_ENTRY_NAME_CHARS``
    characters or escapes: the parser's limit on a key is 50,000 UTF-16 units, and 25,001 emoji are 50,002 of them in
    an entry of about 25,000 characters."""
    assert lr.has_entry_form(text) is form
    assert ("not_entry_form" in lr.entry_defects(text, lr.LINK_FACTS)[0]) is not form
    if form:
        assert all(abs(v) < float("inf") for v in json.loads(text).values() if isinstance(v, float))


_FAMILIES = [f"family-ascii-{i:05d}" for i in range(4000)]
# 2026-12-20 (S2c follow-up, owner decision): long entries, built when a test runs (by name, not as test ids).
_LONG_ENTRIES = {
    "50,000 characters": lambda: '{"k":"' + "v" * 49_992 + '"}',
    "50,001 characters": lambda: '{"k":"' + "v" * 49_993 + '"}',
    "a record of 4,000 families": lambda: lr.encode({"a": "9/1", "e": "5", "l": "white", "pf": _FAMILIES, "r": []}),
    "200,000 list items": lambda: '{"k":[' + ",".join(['"ab"'] * 200_000) + "]}",
    "100,000 members": lambda: "{" + ",".join(f'"k{i:06d}":{i}' for i in range(100_000)) + "}",
    "a text of the limit": lambda: '{"k":"' + "v" * lr.MAX_ENTRY_TEXT_CHARS + '"}',
    "a text past the limit": lambda: '{"k":"' + "v" * (lr.MAX_ENTRY_TEXT_CHARS + 1) + '"}',
    "emoji of the limit": lambda: '{"k":"' + "\U0001f600" * lr.MAX_ENTRY_TEXT_CHARS + '"}',
    "a list item of emoji past it": lambda: '{"k":["x","' + "\U0001f600" * (lr.MAX_ENTRY_TEXT_CHARS + 1) + '"]}',
    "escapes and characters past it": lambda: '{"k":"' + "\\u0041" * 10 + "v" * (lr.MAX_ENTRY_TEXT_CHARS - 9) + '"}',
}


@pytest.mark.parametrize(
    "name, form",
    [
        ("50,000 characters", True),
        ("50,001 characters", True),
        ("a record of 4,000 families", True),
        ("200,000 list items", True),
        ("100,000 members", True),
        ("a text of the limit", True),
        ("a text past the limit", False),
        ("emoji of the limit", True),
        ("a list item of emoji past it", False),
        ("escapes and characters past it", False),
    ],
)
def test_an_entry_s_length_alone_never_leaves_it_out_of_the_form(name, form):
    """2026-12-20 (S2c follow-up, owner decision): an entry's length alone never leaves it out of the entry form
    (before, one of more than 50,000 characters was not of it, so an entry the sync wrote for an OTX record whose
    pulses name thousands of families was corrupt to every reader), but a text of more than ``MAX_ENTRY_TEXT_CHARS``
    characters or escapes does, as the parser's own limit (20,000,000 UTF-16 units, an emoji two of them, an escape
    one). Check 18f still counts a long entry as ``oversized``."""
    text = _LONG_ENTRIES[name]()
    assert lr.has_entry_form(text) is form
    defects = lr.entry_defects(text, lr.LINK_FACTS)[0]
    assert ("not_entry_form" in defects) is not form and "oversized" in defects


def test_a_record_entry_of_4000_families_is_oversized_and_nothing_else():
    """2026-12-20 (S2c follow-up, owner decision): the entry ``encode`` writes for a white OTX record whose pulse
    names 4,000 families (about 84,000 characters) is of the entry form; check 18f names it ``oversized`` only."""
    text = lr.encode({"a": "9/1", "e": "5", "l": "white", "pf": _FAMILIES, "r": ["alienvault_otx:p"]})
    assert len(text) > 80_000 and lr.has_entry_form(text)
    assert lr.entry_defects(text, lr.RECORD_TLPS)[0] == {"oversized"}


def test_encode_writes_entries_of_the_entry_form():
    """The floats Python writes (``repr``: up to 17 significant digits, exponents to 3 digits) stay of the form up to
    the exponent bound."""
    for c in (0.1, 1e-05, 0.00012345678901234567, 1.2345678901234567e16, 1e-300, 1.7976931348623157e290, 10**18 - 1):
        text = lr.encode({"a": "9/1", "c": c, "e": "5", "f": "x", "k": "y", "l": "white", "q": "F", "r": []})
        assert lr.has_entry_form(text), c
