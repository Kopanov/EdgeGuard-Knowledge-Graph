"""The Cypher derive's statement contract, without a database (2026-12-19, build spec slice S2a: S2-1, 0.4).

``relationship_provenance.derive_with`` must read only the assertion list it is given and ``$stating_join``, use
double quotes only (its text may run inside a single-quoted ``apoc.periodic.iterate`` statement), take its event lists
from ``capped_event_ids`` (0.4.6) and fail where the Python derive raises. The Python derive sorts text in Neo4j's
order (UTF-16 code units, ``link_tlp.text_order``), so both forms give one list for any text. The differential against
``link_tlp.derive`` runs on a real Neo4j (``tests/test_link_derive_with_neo4j.py``).
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import link_tlp  # noqa: E402
import relationship_provenance as rp  # noqa: E402

ASTRAL, HIGH_BMP = "\U0001f600", "\uff01"
K_IM = ("INDICATES", "Indicator", "Malware")


def test_it_reads_the_list_and_the_flag_only():
    text = rp.derive_with("_as")
    assert text.startswith("CALL (_as) { WITH _as WHERE apoc.util.validatePredicate(") and text.endswith(" }")
    assert set(re.findall(r"\$[A-Za-z_]+", text)) == {"$stating_join"}
    for token in ("MATCH", "MERGE", "SET ", "DELETE", "-[", "]-", "elementId", "$link_levels", "datetime("):
        assert token not in text, token
    assert text.count(" AS _v, ") == 1 and text.endswith("AS _v, _dw_u AS _unjoined }")


def test_double_quotes_only():
    text = rp.derive_with("assertions")
    assert "'" not in text and "\\" not in text


def test_the_event_lists_take_the_cap_rule(monkeypatch):
    calls = []

    def cap(ids, max_events=rp.MAX_EVENT_IDS_PER_EDGE):
        calls.append(max_events)
        return f"capped({ids})"

    monkeypatch.setattr(rp, "capped_event_ids", cap)
    text = rp.derive_with("_as")
    assert calls == [rp.MAX_EVENT_IDS_PER_EDGE] * 2
    assert "misp_event_ids: capped(reduce(_dw_acc = [], _dw_x IN _dw_c | _dw_acc + _dw_x.ev))" in text
    assert (
        "ELSE [_dw_re IN [capped(reduce(_dw_acc = [], _dw_x IN [_dw_z IN _dw_a WHERE NOT _dw_z.key IN _dw_ok]" in text
    )


def test_every_derived_field_is_in_the_map():
    text = rp.derive_with("_as")
    body = text.split("RETURN {", 1)[1]
    for field in link_tlp.DERIVED_FIELDS:
        assert f"{field}: " in body, field


@pytest.mark.parametrize("name", ["", "1a", "a b", "a-b", "_dw_x", "_dw_", "é", "a.b"])
def test_the_list_variable_is_a_plain_name(name):
    with pytest.raises(ValueError):
        rp.derive_with(name)


def test_the_levels_are_in_the_total_order():
    # derive_with reads a level as its position in TLP_LEVELS: that must be the order of 0.4.1 (rank, then position).
    order = sorted(link_tlp.TLP_LEVELS, key=lambda lvl: (link_tlp.TLP_RANK[lvl], link_tlp.TLP_LEVELS.index(lvl)))
    assert list(link_tlp.TLP_LEVELS) == order
    assert rp._DW_OPEN == "[0, 1, 2]" and rp._DW_UNKNOWN == link_tlp.TLP_LEVELS.index("amber")


# --------------------------------------------------------------------------- the Python side's text order
def test_text_order_is_neo4js():
    assert sorted([HIGH_BMP, ASTRAL, "a", "é"], key=link_tlp.text_order) == ["a", "é", ASTRAL, HIGH_BMP]
    assert sorted([HIGH_BMP, ASTRAL]) == [HIGH_BMP, ASTRAL], "code-point order differs"
    assert link_tlp.text_order("\ud800") == b"\xd8\x00", "a lone surrogate does not raise"


def test_the_derive_sorts_in_neo4js_order():
    a = {"kind": "F", "level": "amber", "events": [f"x{HIGH_BMP}", f"x{ASTRAL}"]}
    out = link_tlp.derive(
        [
            dict(a, feed="f", key=f"f{HIGH_BMP}"),
            dict(a, feed="f", key=f"f{ASTRAL}"),
            {"kind": "F", "feed": f"g{HIGH_BMP}", "key": "g", "level": "white", "cited": [HIGH_BMP, ASTRAL]},
            {"kind": "F", "feed": f"g{ASTRAL}", "key": "g", "level": "white"},
            {"kind": "C", "feed": "c", "key": f"c{HIGH_BMP}", "level": "white"},
            {"kind": "C", "feed": "c", "key": f"c{ASTRAL}", "level": "white"},
        ],
        K_IM,
    )
    assert out["restricted_refs"] == [f"amber|f{ASTRAL}", f"amber|f{HIGH_BMP}"]
    assert out["restricted_event_ids"] == [f"x{ASTRAL}", f"x{HIGH_BMP}"]
    assert out["sources"] == ["c", f"g{ASTRAL}", f"g{HIGH_BMP}"]
    assert out["claim_tlps"] == [f"white|c{ASTRAL}", f"white|c{HIGH_BMP}"]
    assert out["cited_ids"] == [ASTRAL, HIGH_BMP]


def test_the_label_tie_break_is_neo4js_order():
    base = {"kind": "F", "feed": "f", "key": "f", "level": "white", "conf": 0.5}
    out = link_tlp.derive([dict(base, label=f"l{HIGH_BMP}"), dict(base, label=f"l{ASTRAL}")], K_IM)
    assert out["match_type"] == f"l{ASTRAL}"
