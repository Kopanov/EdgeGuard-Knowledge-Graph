"""The compiled kinds K5, K6 and K7 without a graph (2026-12-19, build spec slice S2b): the statement contracts of
S2-T1 for their generators, S2-16 (start nodes by identity), the reader declarations of 0.5.10, the per-run reads of
0.5.5 and S2-4 and the S2-T7 mutant "a generator reads a feed link". The live behaviour is in
``test_link_kinds_neo4j.py`` and ``test_link_kind_k6_neo4j.py``.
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
import link_records  # noqa: E402
import link_tlp  # noqa: E402

KINDS = [lk.K5, lk.K6, lk.K7]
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


# Neo4j keeps the plan of a statement only while its text is short enough: 65,000 characters were kept, 65,535 were
# parsed and planned again at every call (measured 2026-12-25 on 2026.10.1), about a second per batch.
MAX_STATEMENT_CHARS = 62_000


def test_every_statement_of_a_kind_is_short_enough_for_neo4j_to_keep_its_plan():
    sizes = {
        (link_tlp.kind_label(kind), name): len(text)
        for kind in link_tlp.COMPILED_KINDS
        for name, text in {
            **statements(lc.get_kind(kind)),
            "check": lc.check_statement(lc.get_kind(kind)),
            "close": lc.close_statement(lc.get_kind(kind)),
        }.items()
    }
    assert len(sizes) == 7 * len(link_tlp.COMPILED_KINDS)
    assert {key: size for key, size in sizes.items() if size > MAX_STATEMENT_CHARS} == {}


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
            wrapped = set(re.findall(r"\{sf: (\w+)[,}]", text))  # an item edge carried in a map (``_records``)
            for var, sf, fld in re.findall(r"\b(\w+)(\.sf)?\.(" + "|".join(FEED_LINK_FIELDS) + r")\b", text):
                if not (var in item_vars or (sf and wrapped <= item_vars)):
                    problems.append(f"{g.gid}: {var}{sf}.{fld}")
    return problems


def test_s2b_registers_k5_k6_and_k7_with_their_generators():
    assert [k.kind for k in lc.registered_kinds()][:3] == KINDS, "in the build's kind order (0.10)"
    assert [g.gid for g in lc.get_kind(lk.K5).generators] == ["report_join", "g2d", "facts"]
    assert [g.gid for g in lc.get_kind(lk.K6).generators] == [
        "report_join",
        "cited_report",
        "g9",
        "g9b",
        "facts",
    ]
    assert [g.gid for g in lc.get_kind(lk.K7).generators] == ["report_join", "cited_report"]
    assert {lc.get_kind(k).batch for k in KINDS} == {lc.REPORT_JOIN_BATCH_SIZE}
    assert lc.get_kind(lk.K5).params == ("k5_pairs", "k5_several_refs", "k5_doubtful_refs")
    assert lc.get_kind(lk.K6).params == lk.K6_PARAMS and lc.get_kind(lk.K6).read_params is lk.read_k6_params
    assert (
        lc.get_kind(lk.K7).params == (lk.CITED_REPORTS_PARAM,) and lc.get_kind(lk.K7).read_params is lk.read_k7_params
    )
    assert all(k in link_tlp.STATING_JOIN for k in KINDS)


@pytest.mark.parametrize("kind", KINDS, ids=["K5", "K6", "K7"])
def test_s2_t1_statement_contracts(kind):
    spec = lc.get_kind(kind)
    lc.validate(spec)  # quotes, reserved prefixes, no feed link type, no node list, RETURN e, a; reader declarations
    for name, text in {**statements(spec), "check": lc.check_statement(spec)}.items():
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
    k6 = lc.get_kind(lk.K6).generators[0]
    k7 = lc.get_kind(lk.K7).generators[0]
    assert k5.report_join and k6.report_join and k7.report_join
    for g, kind, k in ((k5, lk.K5, "_k5j_"), (k6, lk.K6, "j6"), (k7, lk.K7, "_k7j_")):
        a, b = link_tlp.STATING_JOIN[kind]
        assert g.body.startswith(f"MATCH (n)<-[{k}a:{a}]-({k}rp:ThreatReport)-[{k}b:{b}]->(e:{kind[2]}) ")
        assert 'STARTS WITH "alienvault_otx:"' in g.body
    assert "WHERE NOT _k5j_ref IN $k5_several_refs" in k5.body, "the several-actor set (0.5.5)"
    assert "several" not in k7.body and "several" not in k6.body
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
    k6 = decl(lk.K6, "report_join")
    assert k6["ThreatReport"].path == "(t)-[:REPORTS_INDICATOR]->(n)" and k6["Indicator"].path == ""
    assert k6["Malware"].path == "(t)<-[:REPORTS_MALWARE]-(:ThreatReport)-[:REPORTS_INDICATOR]->(n)"
    for gid in ("g9", "g9b", "facts"):
        g = decl(lk.K6, gid)
        assert g["Indicator"].path == "" and not g["Indicator"].lookup, gid
        assert g["Malware"].created and "element ids of the indicators" in g["Malware"].lookup, (gid, "S2-16.2")
    assert decl(lk.K6, "g9")["ThreatReport"].path == "(t)-[:REPORTS_INDICATOR]->(n)", "the lazy join (0.5.6)"
    g9b = decl(lk.K6, "g9b")["ThreatReport"]
    assert g9b.path == "" and "node the run created or deleted" in g9b.lookup, "whether the ref has a report node"
    k7 = decl(lk.K7, "report_join")
    assert k7["ThreatReport"].path == "(t)-[:REPORTS_INDICATOR]->(n)" and k7["Indicator"].path == ""
    assert k7["CVE"].path == "(t)<-[:REPORTS_CVE]-(:ThreatReport)-[:REPORTS_INDICATOR]->(n)"
    cited = decl(lk.K7, "cited_report")
    assert cited["ThreatReport"].path == "(t)-[:REPORTS_INDICATOR]->(n)" and cited["ThreatReport"].lookup
    assert cited["Indicator"].path == "" and cited["CVE"].path == "(t)<-[:INDICATES {edgeguard_managed: true}]-(n)"


def test_cited_report_reads_the_reports_of_the_per_run_value_and_leaves_a_joined_pair_to_the_join():
    """2026-12-22 (owner decision): the reports come by element id from ``$cited_reports``; a record of the
    indicator's OTX edge states the pair (never the red record of a skipped entry alone); a pair the report join's
    pattern joins is left out; the level is the join's formula over the records of both ends."""
    joined, cited = lc.get_kind(lk.K7).generators
    body = cited.body
    assert body.startswith("WITH n, coalesce($cited_reports[elementId(n)], []) AS _k7c_rows WHERE size(_k7c_rows) > 0 ")
    assert body.index("AS _k7c_all ") < body.index("UNWIND _k7c_rows AS _k7c_row MATCH (_k7c_rp:ThreatReport) "), (
        "the start node's records are read once, before the row per report"
    )
    assert "[_k7c_c IN _k7c_all WHERE _k7c_ref IN _k7c_c.r] AS _k7c_ns" in body, "the parsed refs decide"
    assert 'WHERE any(_k7c_c IN _k7c_ns WHERE _k7c_c.f = "alienvault_otx" AND (_k7c_c.a IS NOT NULL OR NOT' in body
    pattern = link_tlp.stated_pair_match(
        lk.K7, "n", "e", report="_k7c_jr", start_link="_k7c_ja", end_link="_k7c_jb", ref_prefix=link_tlp.OTX_REF_PREFIX
    )
    assert f"WHERE _k7c_l.edgeguard_managed = true AND NOT EXISTS {{ MATCH {pattern} }} " in body
    assert "stated: false" in body and "stated: true" in joined.body and "stated: true" not in body
    for g, p in ((joined, "_k7j_"), (cited, "_k7c_")):
        assert lk._report_ord(p + "ref", p) in g.body, g.gid
        assert lk._carried_level(p + "ref", p + "m", p + "cs", p) in g.body, g.gid
    assert cited.report_feeds == joined.report_feeds == ("alienvault_otx",)
    assert _parses_of_kept_entries(body) == 2, "one parse for the start node, one for the end node"
    assert "_k7c_ey CONTAINS _k7c_ref" in body, "of the end node only the entries whose text holds the ref"


def test_k5_s_facts_drop_the_refs_of_several_actor_pulses_and_k6_s_do_not():
    """2026-12-19 (S2c, owner decision): a pulse naming several actors gives no K5 attribution from any source, a
    hand-added tag fact included: the K5 facts generator drops a ref in ``$k5_several_refs`` (as the report join and
    the pair table do); K6's facts keep every ref."""
    k5 = lc.get_kind(lk.K5).generators[2]
    assert k5.gid == "facts"
    assert "AS _k5f_k WITH * WHERE _k5f_k IS NULL OR NOT _k5f_k IN $k5_several_refs WITH n, e, " in k5.body
    assert "$k5_several_refs" in lc.get_kind(lk.K5).generators[0].body, "the report join's filter"
    k6 = lc.get_kind(lk.K6).generators[-1]
    assert k6.gid == "facts" and "several" not in k6.body
    reads = {r.label: r for r in k5.reads}
    assert "several-actor" in reads["Indicator"].what and reads["Indicator"].lookup


def test_the_facts_generator_matches_the_tag_row_s_end():
    body = lc.get_kind(lk.K5).generators[2].body
    assert "WHERE _k5f_f.t = $link_type AND _k5f_f.to = " in body
    assert "MATCH (e:ThreatActor) WHERE e.name = _k5f_f.k OR _k5f_f.k IN coalesce(e.aliases, [])" in body
    assert lc.get_kind(lk.K5).generators[2].report_feeds == link_tlp.REPORT_FEEDS
    k6 = lc.get_kind(lk.K6).generators[-1]
    assert 'WHERE f6f.t = $link_type AND f6f.to = "Malware" ' in k6.body, "t = INDICATES, to = Malware"
    assert "MATCH (e:Malware) WHERE e.name = f6f.k OR f6f.k IN coalesce(e.aliases, [])" in k6.body, "q_ind_mal"
    assert k6.report_feeds == link_tlp.REPORT_FEEDS


def test_g9_and_g9b_read_the_record_s_family_lists_never_the_node_s():
    """S2-4.2, S2-4.3, O-D10: g9 reads each record's ``mf`` through ``$family_targets``; g9b each OTX record's ``pf``
    with that record's refs; neither reads the node's family fields, and step 9's "every feed" fallback is gone."""
    _rj, _cited, g9, g9b, _f = lc.get_kind(lk.K6).generators
    assert "UNWIND coalesce($family_targets[g6rec.mf], []) AS g6name" in g9.body
    assert "MATCH (e:Malware {name: g6name})" in g9.body
    assert 'WHERE b6ns.source_id = "alienvault_otx"' in g9b.body and "b6rec.pf" in g9b.body
    assert "$software_id_suffix" in g9b.body and "$folded_families" in g9b.body and "$placeholders" in g9b.body
    for g in (g9, g9b):
        assert "malware_family" not in g.body.replace('"malware_family"', ""), "no node family field"
        assert "family_feeds" not in g.body and "n.source" not in g.body
    assert "events: CASE WHEN g6isr AND $k6_report_events[g6ref] IS NOT NULL THEN" in g9.body, "0.5.4"
    assert "THEN false" not in g9.body and "ELSE false END" in g9.body, "stated by the lazy join (0.5.6)"
    assert "WHERE NOT (b6isr AND $k6_report_events[b6ref] IS NOT NULL) UNWIND" in g9b.body, (
        "2026-12-23: a report that has a node says itself which malware it names"
    )
    assert "events: b6rec.es," in g9b.body and "stated: false" in g9b.body, "the ref has no report node"
    assert "WHERE NOT (g6isr" not in g9.body, "a feed's own family label is no report's"
    assert '"malware_family", conf: 0.8' in g9.body and '"otx_pulse", conf: 0.6' in g9b.body


def test_the_marks_query_reads_the_records_not_the_node_list():
    q = cta.INDICATOR_MARKED_RECORDS_QUERY
    assert "sf.record_tlps" in q and "fromJsonMap(t).sa" in q and "several_actor_pulses" not in q
    assert "'" not in q and "\\" not in q
    assert "several_actor_pulses" in cta.INDICATOR_MARKED_REPORTS_QUERY, "today's writers keep theirs until S2c"


@pytest.mark.parametrize("gid", ["report_join", "g2d", "facts"])
def test_every_k5_generator_says_which_of_its_assertions_are_doubtful(gid):
    """2026-12-21 (owner decision): a pulse that may name several actors makes its assertion doubtful, in all three
    generators; K6 and K7 know no such pulse."""
    body = next(g.body for g in lc.get_kind(lk.K5).generators if g.gid == gid)
    doubt = {"report_join": "_k5j_ref IN $k5_doubtful_refs", "facts": "_k5f_k IN $k5_doubtful_refs"}
    assert body.count(f", doubtful: {doubt.get(gid, '_k5p_row.doubtful')}}}") == (2 if gid == "g2d" else 1)
    assert not any("doubtful" in g.body for k in (lk.K6, lk.K7) for g in lc.get_kind(k).generators)


@pytest.mark.parametrize("sector", [False, True], ids=["a node", "a sector"])
def test_a_doubtful_assertion_reads_red_and_states_no_pair_alone(sector):
    """2026-12-21 (owner decision): one rule for every kind, before a ``Sector`` end is merged, in the statement that
    the compile, the plan, the debug entry and check 18e share."""
    end = "Sector" if sector else "ThreatActor"
    gen = lc.Generator("g", "MATCH (e) RETURN e, {} AS a", "MATCH (n) RETURN n", (lc.Reads("Malware", "x"),))
    for write in (False, True):
        text = lc._pair_rows(lc.LinkKind("TARGETS", "Malware", end, (gen,)), write=write)
        read = text.index('collect(CASE WHEN a.doubtful THEN a {.*, level: "red"} ELSE a END) AS _lc_as ')
        alone = text.index("WHERE any(_lc_a IN _lc_as WHERE NOT coalesce(_lc_a.doubtful, false)) ")
        assert read < alone and (not (sector and write) or alone < text.index("MERGE (e:Sector"))


def test_the_marks_read_gives_a_corrupt_edge_s_pulses_as_doubtful():
    """2026-12-19 (S2c, owner decision): the marks read parses the record entries of the entry form only and gives the
    OTX pulses of every Indicator OTX edge holding an entry of another form, in either list (whether or not APOC could
    parse it), in a column of their own (2026-12-21: they are no marks). One statement for both readers (K5 and check
    13b); no plain read without the filter."""
    q = cta.INDICATOR_MARKED_RECORDS_QUERY
    assert not hasattr(cta, "INDICATOR_MARKED_RECORDS_TOLERANT_QUERY")
    assert link_records.cypher_entries_of_form("sf.record_tlps", "_ck", link_records.RECORD_TLPS) in q
    facts = link_records.cypher_skipped_entries("sf", "_ce", (link_records.LINK_FACTS,))
    skipped = f"{link_records.cypher_skipped_of('sf.record_tlps', 'kept')} + {facts} AS bad "
    assert skipped in q, "record_tlps and link_facts"
    assert "CASE WHEN bad > 0 THEN [ref IN " in q and "sf.source_refs" in q
    assert "'" not in q and "\\" not in q
    assert q.count("SOURCED_FROM") == 1, "one scan of the edges (2026-12-21)"
    assert q.endswith("RETURN pulses, indicators, doubtful, malformed")


class _Client:
    """Answers the per-run reads of K5 from canned rows; the marks and the pair table skipped *malformed* entries."""

    def __init__(self, fail: str = "", malformed: int = 0) -> None:
        self.fail, self.malformed = fail, malformed
        self.sent: List[str] = []

    def run_strict(self, query: str, params: Any = None) -> List[Dict[str, Any]]:
        self.sent.append(query)
        if self.fail and self.fail in query:
            raise RuntimeError("read failed")
        if query == cta.REPORT_ACTORS_QUERY:
            return [{"reports": [{"pid": "p1", "names": ["one", "two"]}], "pulses": 3}]
        if query == cta.INDICATOR_MARKED_RECORDS_QUERY:
            assert {k: params[k] for k in link_records.ENTRY_PARAMS} == link_records.ENTRY_PARAMS
            marks = {"pulses": ["p2"], "indicators": 1, "doubtful": ["p3", "p2", "p1"]}
            return [{**marks, "malformed": self.malformed}]
        if query == lk.PAIR_TABLE_QUERY:
            assert params["several"] == ["p1", "p2"] and params["entry_sep"] == link_records.ENTRY_SEPARATOR
            assert params["doubtful"] == ["p3"], "a pulse a readable record or the graph marks is no doubtful one"
            row = {"malware": "m", "actor": "a", "pid": None, "rec": "9/1", "e": "72", "l": "white", "r": []}
            return [{**row, "x": False, "has_report": False, "report_events": [], "malformed": self.malformed}]
        return []


def test_read_k5_params_reads_once_and_maps_the_pair_table(monkeypatch):
    monkeypatch.setattr(lk, "_actor_reference", lambda: None)
    client = _Client()
    out = lk.read_k5_params(client)
    assert out["k5_several_refs"] == ["alienvault_otx:p1", "alienvault_otx:p2"]
    assert out["k5_doubtful_refs"] == ["alienvault_otx:p3"]
    assert list(out["k5_pairs"]) == ["m"] and out["k5_pairs"]["m"][0]["a"] == "a"
    assert client.sent == [
        cta.REPORT_ACTORS_QUERY,
        cta.INDICATOR_MARKED_RECORDS_QUERY,
        lk.CYPHER_FOLDED_FAMILIES_READ,
        lk.CYPHER_LINK_ACTORS_READ,
        lk.PAIR_TABLE_QUERY,
    ], "no statement only counts the skipped entries (2026-12-21)"


def _counted(kind: link_tlp.Kind) -> float:
    import metrics_server

    labels = {"read": kind[0], "kind": link_tlp.kind_label(kind)}
    return metrics_server.REGISTRY.get_sample_value("edgeguard_link_entries_malformed_total", labels) or 0.0


def test_each_whole_graph_read_notes_the_entries_it_skipped_from_its_own_rows(monkeypatch, caplog):
    """2026-12-21: a read's rows carry the count of the entries it skipped (``malformed``); the marks and the pair table
    each note theirs, as when a statement of its own counted them: one line and the metric per read, under the kind.
    The other kinds' series do not move."""
    monkeypatch.setattr(lk, "_actor_reference", lambda: None)
    before = {kind: _counted(kind) for kind in KINDS}
    with caplog.at_level("WARNING", logger="link_tlp"):
        lk.read_k5_params(_Client(malformed=3))
        lk.read_k6_params(_K6Client(malformed=2))
    assert {kind: _counted(kind) - before[kind] for kind in KINDS} == {lk.K5: 6, lk.K6: 2, lk.K7: 0}
    assert [r.getMessage() for r in caplog.records if r.name == "link_tlp"] == [
        f"[LINK-ENTRIES-MALFORMED] {link_tlp.kind_label(kind)}: {n} record or fact entries skipped (not of the entry form)"
        for kind, n in ((lk.K5, 3), (lk.K5, 3), (lk.K6, 2))
    ]


@pytest.mark.parametrize("query", ["INDICATOR_MARKED_RECORDS_QUERY", "PAIR_TABLE_QUERY", "FAMILY_LABELS_QUERY"])
def test_a_whole_graph_read_without_a_row_is_a_failed_read(monkeypatch, query):
    """0.8: the read gives a row with its count whatever it finds, so an answer without one is no empty input."""
    monkeypatch.setattr(lk, "_actor_reference", lambda: None)
    client = _Client() if query != "FAMILY_LABELS_QUERY" else _K6Client()
    real = client.run_strict
    monkeypatch.setattr(client, "run_strict", lambda q, p=None: [] if q == getattr(lk, query) else real(q, p))
    with pytest.raises(RuntimeError, match="no row"):
        (lk.read_k5_params if query != "FAMILY_LABELS_QUERY" else lk.read_k6_params)(client)


def test_a_k5_batch_gets_the_pair_rows_of_its_own_malware_only():
    """2026-12-21: ``k5_pairs`` is read once per pass and sent narrowed to the batch's start nodes, by every statement
    that takes a batch; the outer rows read the whole table."""
    spec = lc.get_kind(lk.K5)
    pairs = {f"m{i}": [{"a": "a1", "pid": None}] for i in range(4)}
    base = {"lc_ids": ["m1", "m3", "m9"], "k5_pairs": pairs, "k5_several_refs": ["r"], "link_levels": {}}
    got = lc._batch_params(None, spec, base)  # type: ignore[arg-type]
    assert got == {**base, "k5_pairs": {"m1": pairs["m1"], "m3": pairs["m3"]}}
    assert base["k5_pairs"] is pairs, "the pass's table is left as it is"
    assert lc._batch_params(None, spec, {**base, "lc_ids": []})["k5_pairs"] == {}  # type: ignore[arg-type]


class _SkippedClient(_Client):
    """The pair table's rows from an indicator OTX edge that holds an entry the read skips (``skipped``), and from one
    that holds none."""

    def run_strict(self, query: str, params: Any = None) -> List[Dict[str, Any]]:
        if query != lk.PAIR_TABLE_QUERY:
            return super().run_strict(query, params)
        self.sent.append(query)
        row = {"malware": "m", "actor": "a"}
        return [{**row, "indicator": f"i{x}", "skipped": x, "doubtful": x} for x in (True, False, None)]


def test_the_pair_table_s_rows_say_whether_their_edge_holds_a_skipped_entry(monkeypatch):
    """2026-12-21 (owner decision): g2d asserts a pair without a pulse id once more, red, when its row's indicator OTX
    edge holds an entry the read skips, and doubtful when every pulse of the row may name several actors; the row
    carries both (false when the read does not say so)."""
    monkeypatch.setattr(lk, "_actor_reference", lambda: None)
    rows = lk.read_k5_params(_SkippedClient())["k5_pairs"]["m"]
    for flag in ("skipped", "doubtful"):
        assert {r["i"]: r[flag] for r in rows} == {"iTrue": True, "iFalse": False, "iNone": False}


@pytest.mark.parametrize("which", ["REPORTS_ACTOR", "fromJsonMap(t).sa", "merged_from", "rec.pp"])
def test_a_failed_per_run_read_raises(monkeypatch, which):
    """0.5.5, 0.8: a failed read is a plan failure, the folded-families read included (step 2d took an empty map)."""
    monkeypatch.setattr(lk, "_actor_reference", lambda: None)
    with pytest.raises(RuntimeError):
        lk.read_k5_params(_Client(fail=which))


def test_an_unreadable_canonical_reference_fails_the_k5_read(monkeypatch):
    """0.5.5, 0.8: ``$canonical_actor_names`` and the several-actor set need the reference; a reference that cannot
    be read is a failed per-run read (a plan failure), never a pass that tells a pulse's actors apart by name."""

    def unavailable():
        raise cta.ReferenceUnavailable("missing")

    monkeypatch.setattr(lk, "load_canonical_reference", unavailable)
    client = _Client()
    with pytest.raises(cta.ReferenceUnavailable):
        lk.read_k5_params(client)
    assert lk.PAIR_TABLE_QUERY not in client.sent


def test_g2d_reads_the_records_for_the_several_actor_rule_of_a_bare_pair():
    """0.5.10 with the owner's accepted follow-up e (2026-12-19, S2c): the pair table drops a pair without a pid by the
    refs both nodes' OTX records cite (their OTX edges' ``source_refs``), no longer by the node lists ``pulse_ids``
    build step 1c writes; g2d declares the records read on both nodes, and the K5 lookup of an affected pid reads the
    records too."""
    for query in (lk.PAIR_TABLE_QUERY, lk.K5_PID_MALWARE_QUERY):
        assert "pulse_ids" not in query
        assert "source_refs" in query
    g2d = next(g for g in lc.get_kind(lk.K5).generators if g.gid == "g2d")
    reads = {r.label: r.what for r in g2d.reads}
    assert "pulse_ids" not in reads["Malware"] and "pulse_ids" not in reads["ThreatActor"]
    assert "OTX records" in reads["Malware"] and "OTX records" in reads["ThreatActor"]


def test_the_check_loads_no_service_setting():
    """Check 18e runs on an operator's machine without the services' secrets: importing the link compiler and
    building every kind's check statement does not import ``config`` (which requires ``MISP_API_KEY``)."""
    import os
    import subprocess

    env = {k: v for k, v in os.environ.items() if k not in ("MISP_API_KEY", "MISP_URL", "NEO4J_PASSWORD")}
    code = (
        "import sys; sys.path.insert(0, 'src'); import link_compiler as lc; "
        "[lc.check_statement(s) for s in lc.registered_kinds()]; "
        "assert 'config' not in sys.modules, 'config imported'; print(len(lc.registered_kinds()))"
    )
    out = subprocess.run(
        [sys.executable, "-c", code], cwd=TESTS.parent, env=env, capture_output=True, text=True, timeout=120
    )
    assert out.returncode == 0, out.stderr[-2000:]
    assert out.stdout.strip() == str(len(link_tlp.COMPILED_KINDS))


def _python(code: str, *flags: str) -> Any:
    """*code* in a fresh interpreter without the services' secrets, ``src`` on its path."""
    import os
    import subprocess

    env = {k: v for k, v in os.environ.items() if k not in ("MISP_API_KEY", "MISP_URL", "NEO4J_PASSWORD")}
    return subprocess.run(
        [sys.executable, *flags, "-c", "import sys; sys.path.insert(0, 'src')\n" + code],
        cwd=TESTS.parent,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )


_SECTOR_CHECK = """
import link_compiler as lc, link_tlp

class Client:
    sent = []

    def run_strict(self, query, params=None):
        self.sent.append(query)
        if query.startswith("CALL () {"):
            return [{"id": "4:x:1"}]
        if "RETURN count(_lc_r) AS own" in query:
            return [{"own": 1}]
        if "AS differs_examples" in query:
            return [{"nodes": 1, "pairs": 2, "own_links": 1, **dict.fromkeys(lc.LINK_CHECK_DEFECTS, 0), "missing": 1}]
        return []

spec = lc.register(lc.LinkKind("TARGETS", "LcStart", "Sector", (lc.Generator(
    gid="z1",
    body='UNWIND coalesce(n.lc_zones, []) AS _z RETURN _z AS e, {g: "z1", kind: "F", feed: "misp", key: "misp"} AS a',
    starts="MATCH (n:LcStart) RETURN n",
    reads=(lc.Reads("LcStart", "lc_zones"),),
),)))
client = Client()
row = lc.check_kind(client, spec.kind, {"link_levels": link_tlp.LinkLevels({}, {}, ())})
assert (row["own"], row["pairs"], row["missing"]) == (1, 2, 1), row
(check,) = [q for q in client.sent if "AS differs_examples" in q]
assert 'e IN ["energy", "finance", "healthcare"]' in check
lc.debug_statement(spec), lc.compile_statement(spec), lc.plan_statement(spec)
assert "config" not in sys.modules, "config imported"
print("ok")
"""


def test_check_18e_of_a_sector_kind_needs_no_secret():
    """2026-12-22: the sectors a link may name come from ``graph_shape_checks.SECTOR_ZONES`` (pinned to
    ``config.VALID_ZONES`` in ``test_graph_shape_checks.py``), so ``check_kind`` judges a kind that ends at a ``Sector``
    without ``NEO4J_PASSWORD`` and ``MISP_API_KEY``; ``config`` refuses to load without them."""
    out = _python(_SECTOR_CHECK)
    assert out.returncode == 0 and out.stdout.strip() == "ok", out.stderr[-2000:]
    assert _python("import config").returncode != 0, "the variables are unset: config does not load"


@pytest.mark.parametrize("flags", [(), ("-O",)], ids=["python", "python -O"])
@pytest.mark.parametrize("kinds", ['(*k, ("TARGETS", "Indicator", "Sector"))', "k[:-1]", "k[::-1]"])
def test_the_register_and_compiled_kinds_cannot_disagree(kinds, flags):
    """2026-12-22: a kind only in ``link_tlp.COMPILED_KINDS`` (the sync would drop its rows and nothing would compile
    it), a kind only in the register, or another build order stops the import, with ``python -O`` too."""
    out = _python(
        f"import link_tlp\nk = link_tlp.COMPILED_KINDS\nlink_tlp.COMPILED_KINDS = {kinds}\nimport link_compiler", *flags
    )
    assert out.returncode != 0 and "the kinds link_kinds registers are not link_tlp.COMPILED_KINDS" in out.stderr
    assert _python("import link_compiler", *flags).returncode == 0


def test_the_compile_fills_the_per_run_values_and_a_failed_read_fails_the_plan(monkeypatch):
    calls: List[int] = []

    def reader(_client: Any) -> Dict[str, Any]:
        calls.append(1)
        return {"k5_pairs": {}, "k5_several_refs": [], "k5_doubtful_refs": []}

    spec = lc.get_kind(lk.K5)
    spec2 = lc.LinkKind(spec.rel_type, spec.start, spec.end, spec.generators, params=spec.params, read_params=reader)
    out = lc._with_kind_params(object(), spec2, {"link_levels": {}})
    assert out["k5_pairs"] == {} and calls == [1]
    values = {"k5_pairs": {"x": []}, "k5_several_refs": [], "k5_doubtful_refs": []}
    given = lc._with_kind_params(object(), spec2, {"link_levels": {}, **values})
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


class _K6Client:
    """Answers the per-run reads of K6 from canned rows; the labels read skipped *malformed* entries."""

    def __init__(self, fail: str = "", malformed: int = 0) -> None:
        self.fail, self.malformed = fail, malformed
        self.sent: List[str] = []

    def run_strict(self, query: str, params: Any = None) -> List[Dict[str, Any]]:
        self.sent.append(query)
        if self.fail and self.fail in query:
            raise RuntimeError("read failed")
        if query == lk.FAMILY_LABELS_QUERY:
            assert {k: params[k] for k in link_records.ENTRY_PARAMS} == link_records.ENTRY_PARAMS
            rows = [{"family": "SalatStealer", "records": 2}, {"family": "Unknown malware", "records": 1}]
            return [{**r, "malformed": self.malformed} for r in rows]
        if query == lk.CYPHER_MALWARE_NAMES_READ:
            return [{"name": "salat stealer", "aliases": [], "source": ["alienvault_otx"], "mitre_id": None}]
        if query == lk.REPORT_EVENTS_QUERY:
            return [
                {"ref": "alienvault_otx:p1", "events": ["501"]},
                {"ref": "cisa_ics:ICSA-1", "events": []},
                {"ref": "not-a-ref", "events": ["9"]},
            ]
        return []


def test_read_k6_params_resolves_the_record_labels_once(monkeypatch):
    client = _K6Client()
    out = lk.read_k6_params(client)
    assert out["family_targets"] == {"SalatStealer": ["salat stealer"]}, "step 9's resolution, placeholders none"
    assert out["k6_report_events"] == {"alienvault_otx:p1": ["501"], "cisa_ics:ICSA-1": []}
    assert out["software_id_suffix"] and "unknown" in out["placeholders"] and out["folded_families"] == {}
    assert set(out) == set(lk.K6_PARAMS)
    assert client.sent == [
        lk.FAMILY_LABELS_QUERY,
        lk.CYPHER_MALWARE_NAMES_READ,
        lk.CYPHER_FOLDED_FAMILIES_READ,
        lk.REPORT_EVENTS_QUERY,
        lk.cited_reports_query(lk.K6),
    ], "each read once per pass, and none only counts the skipped entries (2026-12-21)"
    assert "record_tlps" in lk.FAMILY_LABELS_QUERY and "malware_family" not in lk.FAMILY_LABELS_QUERY
    assert "'" not in lk.FAMILY_LABELS_QUERY + lk.REPORT_EVENTS_QUERY


@pytest.mark.parametrize("which", ["record_tlps", "m.aliases", "merged_from", "misp_event_ids"])
def test_a_failed_k6_read_raises(which):
    """0.5.5, 0.8: a failed per-run read of K6 is a plan failure."""
    with pytest.raises(RuntimeError):
        lk.read_k6_params(_K6Client(fail=which))


class _K7Client:
    """Answers K7's per-run read from canned rows."""

    def __init__(self, fail: bool = False) -> None:
        self.fail = fail
        self.sent: List[str] = []

    def run_strict(self, query: str, params: Any = None) -> List[Dict[str, Any]]:
        self.sent.append(query)
        assert query == lk.cited_reports_query(lk.K7) and params == {
            "otx": "alienvault_otx",
            "prefix": "alienvault_otx:",
        }
        if self.fail:
            raise RuntimeError("read failed")
        rows = [("i2", "p1", "r1"), ("i1", "p2", "r2"), ("i1", "p1", "r1")]
        return [{"indicator": i, "ref": f"alienvault_otx:{p}", "report": r} for i, p, r in rows]


def test_read_k7_params_reads_the_reports_that_let_go_once():
    """2026-12-22 (owner decision): one read per pass, of EdgeGuard's own report nodes and report links, and no entry
    parsed; a failed read is a plan failure."""
    client = _K7Client()
    p1, p2 = ({"ref": f"alienvault_otx:p{n}", "report": f"r{n}"} for n in (1, 2))
    assert lk.read_k7_params(client) == {"cited_reports": {"i1": [p1, p2], "i2": [p1]}}
    q = lk.cited_reports_query(lk.K7)
    assert client.sent == [q] and "'" not in q and "record_tlps" not in q and "fromJsonMap" not in q
    assert q.count("edgeguard_managed = true") == 3, "the report node and both of its links are EdgeGuard's"
    with pytest.raises(RuntimeError):
        lk.read_k7_params(_K7Client(fail=True))


def test_k7_s_lookup_and_batch_value_read_nothing():
    """The settle finds an indicator a report let go of by the ref it cites, in the per-run value; without that value
    there is nothing to find (a link the generator stated cites its report). A batch gets its own indicators' rows."""
    p1, p2 = ({"ref": f"alienvault_otx:p{n}", "report": f"r{n}"} for n in (1, 2))
    values = {"cited_reports": {"i1": [p1, p2], "i2": [p1], "i3": [p2]}}
    touched = lc.Touched(report_refs=frozenset({"alienvault_otx:p1", "cisa_ics:x"}))
    assert lk.cited_visit_lookup(None, touched, values) == ["i1", "i2"]
    assert lk.cited_visit_lookup(None, touched, None) == [] and lk.cited_visit_lookup(None, lc.Touched(), values) == []
    assert lk.cited_batch_params(None, ["i3", "i9"], values) == {"cited_reports": {"i3": [p2]}}


def test_the_18e_statement_is_read_only_and_reports_every_class():
    for kind in KINDS:
        text = lc.check_statement(lc.get_kind(kind))
        for verb in ("MERGE", "CREATE", "SET ", "DELETE", "REMOVE"):
            assert verb not in text.replace("toSet(", ""), (kind, verb)
        for d in lc.LINK_CHECK_DEFECTS:
            assert f"AS {d}, " in text and f"AS {d}_examples" in text, (kind, d)
        assert 'coalesce(n.uuid, "?") + " -> " + coalesce(_lc_e.uuid, "?")' in text, "examples are node uuids"
    assert lc.LINK_CHECK_DEFECTS == ("differs", "missing", "stale", "beside_partner")


_LIST_RE = re.compile(r"=~ \$entry_(?:record|fact)_list_re")
_ONE_RE = re.compile(r"=~ \$entry_(?:record|fact)_re")


def _parses_of_kept_entries(text: str) -> int:
    """The ``apoc.convert.fromJsonMap`` calls of *text* that parse an entry the form filter kept: every call but those
    of the filters themselves (2026-12-19, S2c: ``cypher_entries_of_form`` holds two, the keys of the whole list and
    of one entry, ``cypher_entry_of_form`` one; each holds one match of an entry's pattern, which stands twice in the
    list filter, the list filter also one of a list's)."""
    return text.count("apoc.convert.fromJsonMap(") - len(_ONE_RE.findall(text)) - len(_LIST_RE.findall(text))


@pytest.mark.parametrize("kind", [lk.K5, lk.K6, lk.K7])
def test_the_report_join_reads_the_start_records_once_and_filters_the_end_entries(kind):
    """Follow-up h (2026-12-19, S2c): the report join collects a start node's joined rows and computes its records
    once, before the rows are unwound; the end node's entries are parsed only when their text holds the joined ref."""
    text = lk._report_join(kind, "_t")
    collect, records, unwind = (
        text.index("collect({e: e, rp: _trp})"),
        text.index("AS _tns"),
        text.index("UNWIND _trows AS _trow"),
    )
    assert collect < records < unwind
    assert _parses_of_kept_entries(text) == 2, "one parse for the start node, one for the end node"
    kept = link_records.cypher_entries_of_form("_tee.sf.record_tlps", "_teq", link_records.RECORD_TLPS)
    assert f"[_tek IN [{kept}] | " in text and "[_tet IN [_tey IN _tek WHERE _tey CONTAINS _tref] | " in text
    assert "_tny CONTAINS" not in text, "the start node's entries are not filtered by the ref"


def test_the_generators_parse_only_the_entries_of_the_entry_form():
    """Follow-up b (2026-12-19, S2c): every parse of a record or fact entry in a generator is of an entry
    ``link_records.cypher_entries_of_form`` kept, and the compiler passes ``link_records.ENTRY_PARAMS`` with every
    batch statement, whatever the caller passed: an entry is corrupt exactly when it is not of that form, in every
    pass."""
    for kind in (lk.K5, lk.K6, lk.K7):
        spec = lc.get_kind(kind)
        for gen in spec.generators:
            text = gen.body
            parses = _parses_of_kept_entries(text)
            assert parses and len(_LIST_RE.findall(text)) >= parses, (spec.label, gen.gid)
    for given in ({}, dict.fromkeys(link_records.ENTRY_PARAMS)):
        params = lc._cypher_params(lc.get_kind(lk.K7), {"link_levels": {}, **given})
        assert {k: params[k] for k in link_records.ENTRY_PARAMS} == link_records.ENTRY_PARAMS


def test_every_whole_graph_read_parses_the_entries_of_the_entry_form_only():
    """2026-12-19 (S2c): the per-pass reads and the settle's lookups parse no entry before the filter; none has a
    plain variant any more."""
    for query in (
        lk.PAIR_TABLE_QUERY,
        lk.FAMILY_LABELS_QUERY,
        lk.K6_CREATED_MALWARE_QUERY,
        lk.K5_MARKED_PIDS_QUERY,
        lk.K5_FACT_MALWARE_QUERY,
        cta.INDICATOR_MARKED_RECORDS_QUERY,
        *link_tlp.MISSING_REFS_QUERIES.values(),
    ):
        assert _ONE_RE.search(query), query[:60]
    for query in (lk.PAIR_TABLE_QUERY, cta.INDICATOR_MARKED_RECORDS_QUERY, *link_tlp.MISSING_REFS_QUERIES.values()):
        assert _LIST_RE.search(query), "a whole list is matched once in the common case"
        assert "'" not in query
    for name in ("PAIR_TABLE_TOLERANT_QUERY", "FAMILY_LABELS_TOLERANT_QUERY", "K6_CREATED_MALWARE_TOLERANT_QUERY"):
        assert not hasattr(lk, name)
    assert not hasattr(link_tlp, "MISSING_REFS_TOLERANT_QUERIES")


# --------------------------------------------------------------------------- #
# K5's settle visit (2026-12-19, S2c, owner decision): the whole kind when the run touched an OTX input
# --------------------------------------------------------------------------- #


class _VisitClient:
    """Answers the OTX-input read (``K5_OTX_TOUCHED_QUERY``) with *otx* hits, the outer statement with the whole
    kind, and every other read with nothing; records the statements."""

    def __init__(self, otx: int = 0) -> None:
        self.otx = otx
        self.sent: List[str] = []

    def run_strict(self, query: str, params: Any = None) -> List[Dict[str, Any]]:
        self.sent.append(query)
        if query == lk.K5_OTX_TOUCHED_QUERY:
            assert params["otx"] == "alienvault_otx" and params["lc_ids"]
            return [{"n": self.otx}]
        if query == lc.outer_statement(lc.get_kind(lk.K5)):
            assert params == {"k5_pairs": {"m-pairs": []}}
            return [{"id": "m-all-1"}, {"id": "m-all-2"}]
        return [{"pids": []}] if "AS pids" in query else []


@pytest.mark.parametrize(
    "touched, otx, whole",
    [
        ({"nodes": {"Indicator": frozenset({"i1"})}}, 1, True),
        ({"nodes": {"ThreatActor": frozenset({"a1"})}}, 0, True),
        ({"nodes": {"Malware": frozenset({"m1"})}}, 1, True),
        ({"created": {"ThreatActor": frozenset({"a1"})}}, 0, True),
        ({"created": {"Malware": frozenset({"m1"})}}, 0, False),
        ({"report_refs": frozenset({"alienvault_otx:p1"})}, 0, True),
        ({"nodes": {"Indicator": frozenset({"i1"})}, "removed": {"Indicator": frozenset({"i1"})}}, 0, True),
        ({"nodes": {"ThreatActor": frozenset({"a1"})}, "removed": {"ThreatActor": frozenset({"a1"})}}, 0, True),
        ({"nodes": {"Malware": frozenset({"m1"})}, "removed": {"Malware": frozenset({"m1"})}}, 0, True),
        ({"nodes": {"CVE": frozenset({"c1"})}, "removed": {"CVE": frozenset({"c1"})}}, 0, False),
        ({"nodes": {"Indicator": frozenset({"i1"})}}, 0, False),
        ({"report_refs": frozenset({"cisa_ics:x"})}, 0, False),
        ({}, 0, False),
        ({"nodes": {"ThreatActor": frozenset({"a1"})}, "sync_run": False}, 1, False),
        ({"report_refs": frozenset({"alienvault_otx:p1"}), "sync_run": False}, 0, False),
    ],
    ids=[
        "otx-indicator",
        "actor-of-any-feed",
        "otx-malware",
        "created-actor-of-any-feed",
        "created-malware-of-another-feed",
        "otx-ref",
        "removed-edge-indicator",
        "removed-edge-actor",
        "removed-edge-malware",
        "removed-edge-cve",
        "no-otx-edge",
        "ics-ref",
        "nothing",
        "merge-otx-actor",
        "merge-otx-ref",
    ],
)
def test_k5_s_settle_visits_the_whole_kind_when_the_run_touched_an_otx_input(touched, otx, whole):
    """The sync's settle (``sync_run``) visits the whole kind when the run touched an OTX input, a node whose
    ``SOURCED_FROM`` edge a write deleted included (its feed is not kept; 2026-12-19, S2c); the compile after a merge
    (``sync_run`` false) keeps the narrow lookups."""
    client = _VisitClient(otx)
    ids = lk.k5_visit_lookup(
        client,
        lc.Touched(**{"sync_run": True, **touched}),
        {"k5_pairs": {"m-pairs": []}, "k5_several_refs": []},
    )
    outer = lc.outer_statement(lc.get_kind(lk.K5))
    assert (ids == ["m-all-1", "m-all-2"]) is whole
    assert (outer in client.sent) is whole
    if not whole:
        assert ids == []


def test_without_its_values_k5_s_lookup_keeps_its_superset():
    """The per-run values could not be read (0.8): no whole-kind read (the kind fails and closes the superset of its
    own links with an OTX assertion, as before)."""
    client = _VisitClient(1)
    lk.k5_visit_lookup(client, lc.Touched(nodes={"Indicator": frozenset({"i1"})}), None)
    assert lc.outer_statement(lc.get_kind(lk.K5)) not in client.sent
    assert lc.visit_feed_statement(lc.get_kind(lk.K5)) in client.sent


def test_the_settle_of_every_kind_reads_what_each_kind_reads_alone():
    """2026-12-23: the sync settles all kinds with one read of the touched nodes. It covers the labels each kind asks
    for on its own, the nodes created in the run included; a label left out there means a changed record no settle
    follows. The one-kind scenarios of the fuzz settle one kind each, so they do not see it."""
    specs = lc.registered_kinds()
    assert tuple(spec.kind for spec in specs) == link_tlp.COMPILED_KINDS
    labels, created = lc._declared(specs)
    for spec in specs:
        own_labels, own_created = lc._declared([spec])
        assert spec.start in own_labels
        assert set(own_labels) <= set(labels) and set(own_created) <= set(created), spec.label
    assert set().union(*(lc._declared([spec])[0] for spec in specs)) == set(labels), "and no other label"


def test_the_otx_input_read_takes_ids_only():
    q = lk.K5_OTX_TOUCHED_QUERY
    assert "'" not in q and "$lc_ids" in q and "$otx" in q and "elementId(t) = _id" in q
