"""The compiled kinds K5 and K7 without a graph (2026-12-19, build spec slice S2b): the statement contracts of S2-T1
for their generators, S2-16 (start nodes by identity), the reader declarations of 0.5.10, the per-run reads of 0.5.5
and the S2-T7 mutant "a generator reads a feed link". The live behaviour is in ``test_link_kinds_neo4j.py``.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Any, Dict, List

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import canonical_threat_actors as cta  # noqa: E402
import link_compiler as lc  # noqa: E402
import link_kinds as lk  # noqa: E402
import link_tlp  # noqa: E402

KINDS = [lk.K5, lk.K7]
# The relationship types a generator may traverse: the item edges and the report layer (inputs, never feed links).
INPUT_TYPES = {"SOURCED_FROM", "REPORTS_MALWARE", "REPORTS_ACTOR", "REPORTS_INDICATOR", "REPORTS_CVE"}
_REL = re.compile(r"-\[\s*(\w*)\s*(?::\s*([A-Za-z_|]+))?[^\]]*\]-")
FEED_LINK_FIELDS = ("sources", "source_refs", "attribute_tlp", "restricted_refs", "claim_tlps", "restricted_event_ids")


def statements(spec: lc.LinkKind) -> Dict[str, str]:
    return {
        "compile": lc.compile_statement(spec),
        "plan": lc.plan_statement(spec),
        "debug": lc.debug_statement(spec),
        "outer": lc.outer_statement(spec),
        "own": lc.own_count_statement(spec),
    }


def feed_link_reads(spec: lc.LinkKind) -> List[str]:
    """What the generators of *spec* read of a link that is not an input: every relationship pattern of a body or
    a start query must name a type of ``INPUT_TYPES``; a field of ``FEED_LINK_FIELDS`` may be read only off an item
    edge (``SOURCED_FROM``, the pre-S1 lists of 0.2.4)."""
    problems = []
    for g in spec.generators:
        for text in (g.body, g.starts):
            item_vars = set()
            for var, types in _REL.findall(text):
                if not types or not set(types.split("|")) <= INPUT_TYPES:
                    problems.append(f"{g.gid}: -[{var}:{types}]-")
                elif types == "SOURCED_FROM" and var:
                    item_vars.add(var)
            wrapped = set(re.findall(r"\{sf: (\w+)\}", text))  # an item edge carried in a map (``_records``)
            for var, sf, fld in re.findall(r"\b(\w+)(\.sf)?\.(" + "|".join(FEED_LINK_FIELDS) + r")\b", text):
                if not (var in item_vars or (sf and wrapped <= item_vars)):
                    problems.append(f"{g.gid}: {var}{sf}.{fld}")
    return problems


def test_s2b_registers_k5_and_k7_with_their_generators():
    assert [k.kind for k in lc.registered_kinds()] == KINDS
    assert [g.gid for g in lc.get_kind(lk.K5).generators] == ["report_join", "g2d", "facts"]
    assert [g.gid for g in lc.get_kind(lk.K7).generators] == ["report_join"]
    assert lc.get_kind(lk.K5).batch == lc.get_kind(lk.K7).batch == lc.REPORT_JOIN_BATCH_SIZE
    assert lc.get_kind(lk.K5).params == ("k5_pairs", "k5_several_refs")
    assert lc.get_kind(lk.K7).params == () and lc.get_kind(lk.K7).read_params is None
    assert all(k in link_tlp.STATING_JOIN for k in KINDS)


@pytest.mark.parametrize("kind", KINDS, ids=["K5", "K7"])
def test_s2_t1_statement_contracts(kind):
    spec = lc.get_kind(kind)
    lc.validate(spec)  # quotes, reserved prefixes, no feed link type, no node list, RETURN e, a; reader declarations
    for name, text in statements(spec).items():
        assert "'" not in text and "\\" not in text and "\n" not in text, name
        assert "Indicator {value:" not in text and "i.value =" not in text, (name, "S2-16")
        assert "per_row" not in text, name
        for retired in ("pulse_malware_families", "pulse_malware_actor_pairs", "several_actor_pulses"):
            assert retired not in text, (name, retired)
    for g in spec.generators:
        assert g.reads, g.gid
        assert not re.search(r"\bn\.value\b|\{value:", g.body + g.starts), g.gid
        assert "record_ref:" not in g.body and "record_ref =" not in g.body, "no record_ref lookup per row"
    assert feed_link_reads(spec) == []


def test_s2_t7_a_generator_reading_a_feed_link_is_caught():
    """The mutant: g2d reads the ``sources`` of the pair's link (any type, so no feed link type is named and
    ``validate`` lets it through); the contract check fails."""
    spec = lc.get_kind(lk.K5)
    g = spec.generators[1]
    body = g.body.replace(
        "MATCH (e:ThreatActor) WHERE elementId(e) = _k5p_row.a ",
        "MATCH (n)-[_k5m]->(e:ThreatActor) WHERE elementId(e) = _k5p_row.a AND _k5m.sources IS NOT NULL ",
    )
    assert body != g.body
    mutant = lc.LinkKind(
        spec.rel_type,
        spec.start,
        spec.end,
        (spec.generators[0], lc.Generator(g.gid, body, g.starts, g.reads, g.report_feeds), spec.generators[2]),
        params=spec.params,
        read_params=spec.read_params,
    )
    lc.validate(mutant)
    with pytest.raises(AssertionError):
        assert feed_link_reads(mutant) == []


def test_the_report_joins_expand_from_the_start_node_through_the_report_layer():
    k5 = lc.get_kind(lk.K5).generators[0]
    k7 = lc.get_kind(lk.K7).generators[0]
    assert k5.report_join and k7.report_join
    for g, kind, k in ((k5, lk.K5, "_k5j_"), (k7, lk.K7, "_k7j_")):
        a, b = link_tlp.STATING_JOIN[kind]
        assert g.body.startswith(f"MATCH (n)<-[{k}a:{a}]-({k}rp:ThreatReport)-[{k}b:{b}]->(e:{kind[2]}) ")
        assert 'STARTS WITH "alienvault_otx:"' in g.body
    assert "WHERE NOT _k5j_ref IN $k5_several_refs" in k5.body, "the several-actor set (0.5.5)"
    assert "several" not in k7.body
    assert '"otx_pulse"' in k5.body and "0.6" in k5.body and "stated: true" in k5.body


def test_the_reader_declarations_of_0_5_10():
    def decl(kind: Any, gid: str) -> Dict[str, lc.Reads]:
        g = next(x for x in lc.get_kind(kind).generators if x.gid == gid)
        return {r.label: r for r in g.reads}

    rj = decl(lk.K5, "report_join")
    assert rj["ThreatReport"].path == "(t)-[:REPORTS_MALWARE]->(n)" and rj["Malware"].path == ""
    assert rj["ThreatActor"].path == "(t)<-[:REPORTS_ACTOR]-(:ThreatReport)-[:REPORTS_MALWARE]->(n)"
    assert rj["Indicator"].lookup, "a several-actor change reaches the pids' REPORTS_MALWARE ends"
    g2d = decl(lk.K5, "g2d")
    assert g2d["Indicator"].lookup and g2d["Malware"].path == ""
    assert g2d["ThreatActor"].created and g2d["ThreatActor"].lookup
    assert g2d["ThreatActor"].path == "(t)<-[:ATTRIBUTED_TO {edgeguard_managed: true}]-(n)"
    facts = decl(lk.K5, "facts")
    assert facts["Malware"].path == "" and facts["ThreatActor"].created and facts["ThreatActor"].lookup
    k7 = decl(lk.K7, "report_join")
    assert k7["ThreatReport"].path == "(t)-[:REPORTS_INDICATOR]->(n)" and k7["Indicator"].path == ""
    assert k7["CVE"].path == "(t)<-[:REPORTS_CVE]-(:ThreatReport)-[:REPORTS_INDICATOR]->(n)"


def test_the_facts_generator_matches_the_tag_row_s_end():
    body = lc.get_kind(lk.K5).generators[2].body
    assert "WHERE _k5f_f.t = $link_type AND _k5f_f.to = " in body
    assert "MATCH (e:ThreatActor) WHERE e.name = _k5f_f.k OR _k5f_f.k IN coalesce(e.aliases, [])" in body
    assert lc.get_kind(lk.K5).generators[2].report_feeds == link_tlp.REPORT_FEEDS


def test_the_marks_query_reads_the_records_not_the_node_list():
    q = cta.INDICATOR_MARKED_RECORDS_QUERY
    assert "sf.record_tlps" in q and "rec.sa" in q and "several_actor_pulses" not in q
    assert "'" not in q and "\\" not in q
    assert "several_actor_pulses" in cta.INDICATOR_MARKED_REPORTS_QUERY, "today's writers keep theirs until S2c"


class _Client:
    """Answers the per-run reads of K5 from canned rows."""

    def __init__(self, fail: str = "") -> None:
        self.fail = fail
        self.sent: List[str] = []

    def run_strict(self, query: str, params: Any = None) -> List[Dict[str, Any]]:
        self.sent.append(query)
        if self.fail and self.fail in query:
            raise RuntimeError("read failed")
        if query == cta.REPORT_ACTORS_QUERY:
            return [{"reports": [{"pid": "p1", "names": ["one", "two"]}], "pulses": 3}]
        if query == cta.INDICATOR_MARKED_RECORDS_QUERY:
            return [{"pulses": ["p2"], "indicators": 1}]
        if query == lk.PAIR_TABLE_QUERY:
            assert params["several"] == ["p1", "p2"]
            row = {"malware": "m", "actor": "a", "pid": None, "rec": "9/1", "e": "72", "l": "white", "r": []}
            return [{**row, "x": False, "has_report": False, "report_events": []}]
        return []


def test_read_k5_params_reads_once_and_maps_the_pair_table(monkeypatch):
    monkeypatch.setattr(lk, "_actor_reference", lambda: None)
    client = _Client()
    out = lk.read_k5_params(client)
    assert out["k5_several_refs"] == ["alienvault_otx:p1", "alienvault_otx:p2"]
    assert list(out["k5_pairs"]) == ["m"] and out["k5_pairs"]["m"][0]["a"] == "a"
    assert len(client.sent) == 4 and lk.PAIR_TABLE_QUERY in client.sent


@pytest.mark.parametrize("which", ["REPORTS_ACTOR", "rec.sa", "merged_from", "rec.pp"])
def test_a_failed_per_run_read_raises(monkeypatch, which):
    """0.5.5, 0.8: a failed read is a plan failure, the folded-families read included (step 2d took an empty map)."""
    monkeypatch.setattr(lk, "_actor_reference", lambda: None)
    with pytest.raises(RuntimeError):
        lk.read_k5_params(_Client(fail=which))


def test_the_compile_fills_the_per_run_values_and_a_failed_read_fails_the_plan(monkeypatch):
    calls: List[int] = []

    def reader(_client: Any) -> Dict[str, Any]:
        calls.append(1)
        return {"k5_pairs": {}, "k5_several_refs": []}

    spec = lc.get_kind(lk.K5)
    spec2 = lc.LinkKind(spec.rel_type, spec.start, spec.end, spec.generators, params=spec.params, read_params=reader)
    out = lc._with_kind_params(object(), spec2, {"link_levels": {}})
    assert out["k5_pairs"] == {} and calls == [1]
    given = lc._with_kind_params(object(), spec2, {"link_levels": {}, "k5_pairs": {"x": []}, "k5_several_refs": []})
    assert given["k5_pairs"] == {"x": []} and calls == [1], "values the caller passed are not read again"
    with pytest.raises(ValueError, match="gave no"):
        empty = lc.LinkKind(
            spec.rel_type, spec.start, spec.end, spec.generators, params=spec.params, read_params=lambda c: {}
        )
        lc._with_kind_params(object(), empty, {})


def test_a_kind_needs_its_reader_for_its_parameters():
    spec = lc.get_kind(lk.K5)
    with pytest.raises(ValueError, match="reader"):
        lc.validate(lc.LinkKind(spec.rel_type, spec.start, spec.end, spec.generators, params=spec.params))
    with pytest.raises(ValueError, match="parameter name"):
        lc.validate(
            lc.LinkKind(spec.rel_type, spec.start, spec.end, spec.generators, params=("a b",), read_params=dict)
        )


def test_the_compile_passes_the_type_and_the_feeds_without_report_nodes():
    levels = link_tlp.LinkLevels({"alienvault_otx:p": "amber"}, {}, ("alienvault_otx",))
    out = lc._cypher_params(lc.get_kind(lk.K5), {"link_levels": levels})
    assert out["link_type"] == "ATTRIBUTED_TO" and out["link_bare_feeds"] == ["alienvault_otx"]
    assert out["stating_join"] is True and out["link_levels"] == {"alienvault_otx:p": "amber"}
    assert lc._cypher_params(lc.get_kind(lk.K7), {"link_levels": {}})["link_bare_feeds"] == []
