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
import sys
from pathlib import Path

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
_CODE_DIRS = ("src", "scripts", "dags", "plugins")
_ENTRY_NAMES = ("record_tlps", "link_facts", "rec_prefixes", "fact_prefixes")


def _is_json_dumps(call: ast.Call) -> bool:
    func = call.func
    if isinstance(func, ast.Attribute) and func.attr == "dumps":
        return isinstance(func.value, ast.Name) and func.value.id in ("json", "_json")
    return isinstance(func, ast.Name) and func.id == "dumps"


def _dict_with_key_a(node: ast.AST) -> bool:
    return isinstance(node, ast.Dict) and any(isinstance(k, ast.Constant) and k.value == "a" for k in node.keys)


def _offenders():
    """``json.dumps`` calls that build an entry or a prefix outside ``link_records.encode``: a call on a dict literal
    with the key ``a``, or any call inside a function (or module body) that names an entry list or a prefix list."""
    found = []
    for folder in _CODE_DIRS:
        for path in sorted((ROOT / folder).rglob("*.py")):
            source = path.read_text(encoding="utf-8")
            tree = ast.parse(source)
            scopes = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))] + [tree]
            for scope in scopes:
                if path.name == "link_records.py" and getattr(scope, "name", "") == "encode":
                    continue
                if isinstance(scope, ast.Module):
                    body_nodes = [n for n in scope.body if not isinstance(n, (ast.FunctionDef, ast.ClassDef))]
                    text = "\n".join(ast.get_source_segment(source, n) or "" for n in body_nodes)
                    calls = [c for n in body_nodes for c in ast.walk(n) if isinstance(c, ast.Call)]
                else:
                    text = ast.get_source_segment(source, scope) or ""
                    calls = [c for c in ast.walk(scope) if isinstance(c, ast.Call)]
                names_lists = any(name in text for name in _ENTRY_NAMES)
                for call in calls:
                    if not _is_json_dumps(call):
                        continue
                    if names_lists or (call.args and _dict_with_key_a(call.args[0])):
                        found.append(f"{path.relative_to(ROOT)}:{call.lineno}")
    return sorted(set(found))


def test_no_json_dumps_but_encode_builds_an_entry_or_a_prefix():
    assert _offenders() == []
    source = (ROOT / "src" / "link_records.py").read_text(encoding="utf-8")
    assert source.count("json.dumps(") == 1, "link_records holds one json.dumps: the encoder's"


def test_the_static_rule_finds_a_copy_of_the_encoder(tmp_path, monkeypatch):
    # The rule can fail: a module that builds a prefix by hand is found.
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "bad.py").write_text(
        "import json\n\ndef prefixes(a):\n    rec_prefixes = [json.dumps({'a': a})[:-1] + ',']\n    return rec_prefixes\n",
        encoding="utf-8",
    )
    (tmp_path / "src" / "link_records.py").write_text("import json\n\ndef encode(o):\n    return json.dumps(o)\n")
    monkeypatch.setattr(sys.modules[__name__], "ROOT", tmp_path)
    assert _offenders() == ["src/bad.py:4"]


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
        ],
    )
    def test_each_entry_defect(self, text, defect):
        assert defect in lr.entry_defects(text, lr.RECORD_TLPS)[0]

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
