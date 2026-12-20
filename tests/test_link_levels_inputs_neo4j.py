"""The levels map reads its missing refs from the link inputs (2026-12-19, build spec slice S2a: S2-7, S2-T15 live part,
the levels-map part of GC-T6 2d-9108, GAP-11).

A report ref without a report node is missing (amber in ``$link_levels``) whatever input of an item's ``SOURCED_FROM``
edge to the feed carries it: ``source_refs``, a record entry's ``r`` (``record_tlps``) or an R fact's ``r``
(``link_facts``). An F or C fact's ``r`` and a ref that only a feed link (not a technique link of steps 5b and 6b)
carries are not read. GC-T6 2d-9108: a ref that only the records of an item carry, while the feed has other report
nodes, reads as amber, so a link the item's record states is not built open from it.

Same guards as ``tests/test_actor_alias_merge_neo4j.py``: runs only with ``EDGEGUARD_IT_NEO4J_URI``; every node it
writes holds the test label, and it deletes them.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, List

import neo4j
import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from test_actor_alias_merge_neo4j import LABEL, URI, open_test_database  # noqa: E402  (same guards)

import link_records  # noqa: E402
import link_tlp  # noqa: E402

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

KEY = "3f1c9b9e-4a51-4c4e-9a7e-0d8a1f2b3c4d"
OTHER_KEY = "5d2e8a7f-1b3c-4d5e-8f9a-0b1c2d3e4f5a"
SPLIT_KEY = "6e3f9b80-2c4d-4e6f-9a0b-1c2d3e4f5a6b"


@pytest.fixture(scope="module")
def raw_driver():
    yield from open_test_database()


@pytest.fixture
def session(raw_driver):
    with raw_driver.session() as s:
        s.run(f"MATCH (n:{LABEL}) DETACH DELETE n").consume()
        for source_id in ("alienvault_otx", "cisa_ics", "misp"):
            s.run(f"CREATE (:Source:{LABEL} {{source_id: $s}})", s=source_id).consume()
        # Each feed has report nodes, so its missing refs are read: the OTX one is open, the ICS one amber.
        s.run(f'CREATE (:ThreatReport:{LABEL} {{record_ref: "alienvault_otx:present", tlp: "white"}})').consume()
        s.run(f'CREATE (:VulnerabilityAdvisory:{LABEL} {{record_ref: "cisa_ics:present", tlp: "amber"}})').consume()
        yield s
        s.run(f"MATCH (n:{LABEL}) DETACH DELETE n").consume()
        foreign = s.run(f"MATCH (n) WHERE NOT n:{LABEL} RETURN count(n) AS c").single()["c"]
    assert foreign == 0, "the test wrote a node without the test label"


def _record(refs: List[str], level: str = "white", a: str = KEY) -> str:
    return link_records.record_entry({"a": a, "e": "52", "l": level, "r": refs})


def _fact(kind: str, refs: List[str], feed: str = "alienvault_otx") -> str:
    return link_records.fact_entry(
        {
            "a": KEY,
            "t": "INDICATES",
            "to": "m-uuid",
            "k": "uuid",
            "q": kind,
            "f": feed,
            "r": refs,
            "l": "white",
            "e": "52",
        }
    )


def _item(session, feed: str, *, source_refs=None, records=None, facts=None, uuid: str = "i-1") -> None:
    session.run(
        f"CREATE (n:Indicator:{LABEL} {{uuid: $uuid}}) WITH n MATCH (s:Source:{LABEL} {{source_id: $feed}}) "
        "CREATE (n)-[:SOURCED_FROM {source_refs: $refs, record_tlps: $recs, link_facts: $facts}]->(s)",
        uuid=uuid,
        feed=feed,
        refs=source_refs,
        recs=records,
        facts=facts,
    ).consume()


def _levels(session) -> link_tlp.LinkLevels:
    def run(query: str, params: Dict[str, Any]):
        return [dict(r) for r in session.run(query, params)]

    return link_tlp.load_link_levels(run)


def test_a_ref_only_in_a_record_entry_is_missing(session):
    _item(session, "alienvault_otx", records=[_record(["alienvault_otx:gone", "alienvault_otx:present"])])
    _item(session, "cisa_ics", records=[_record(["cisa_ics:gone"])], uuid="i-2")
    levels = _levels(session)
    assert levels.missing == {"alienvault_otx": ["alienvault_otx:gone"], "cisa_ics": ["cisa_ics:gone"]}
    assert levels.as_param()["alienvault_otx:gone"] == "amber" and "alienvault_otx:present" not in levels.as_param()


def test_a_ref_only_in_an_r_fact_is_missing(session):
    _item(session, "alienvault_otx", facts=[_fact("R", ["alienvault_otx:gone-r"])])
    _item(session, "cisa_ics", facts=[_fact("R", ["cisa_ics:gone-r"], feed="cisa_ics")], uuid="i-2")
    assert _levels(session).missing == {"alienvault_otx": ["alienvault_otx:gone-r"], "cisa_ics": ["cisa_ics:gone-r"]}


def test_an_f_or_c_fact_ref_is_not_read(session):
    _item(session, "alienvault_otx", facts=[_fact("F", []), _fact("C", ["alienvault_otx:cited-by-a-claim"])])
    assert _levels(session).missing == {"alienvault_otx": [], "cisa_ics": []}


def test_a_ref_only_a_feed_link_carries_is_not_read(session):
    session.run(
        f"CREATE (:Indicator:{LABEL} {{uuid: 'i-9'}})-[:INDICATES {{edgeguard_managed: true, "
        f"source_refs: ['alienvault_otx:link-only']}}]->(:Malware:{LABEL} {{name: 'm'}})"
    ).consume()
    assert _levels(session).missing == {"alienvault_otx": [], "cisa_ics": []}


def test_a_record_on_another_feeds_edge_is_not_read_for_this_feed(session):
    _item(session, "misp", records=[_record(["alienvault_otx:gone-elsewhere"])])
    assert _levels(session).missing == {"alienvault_otx": [], "cisa_ics": []}


def test_a_report_nodes_own_edge_is_not_read(session):
    session.run(
        f"MATCH (t:ThreatReport:{LABEL} {{record_ref: 'alienvault_otx:present'}}), "
        f"(s:Source:{LABEL} {{source_id: 'alienvault_otx'}}) CREATE (t)-[:SOURCED_FROM {{record_tlps: $recs}}]->(s)",
        recs=[_record(["alienvault_otx:gone-on-the-report"])],
    ).consume()
    assert _levels(session).missing == {"alienvault_otx": [], "cisa_ics": []}


def test_gc_t6_2d_9108_a_record_without_its_report_node_reads_amber(session):
    # Item A's only report record (no report node, others of the feed exist) carries a ref in its record entry and in
    # its R fact, not in source_refs (a writer that left the ref out of the open list).
    _item(
        session,
        "alienvault_otx",
        source_refs=[],
        records=[_record(["alienvault_otx:p-9108"], a=KEY), _record([], a=OTHER_KEY)],
        facts=[_fact("R", ["alienvault_otx:p-9108"])],
    )
    param = _levels(session).as_param()
    assert param["alienvault_otx:p-9108"] == "amber"
    assert link_tlp.level_of(param.get("alienvault_otx:p-9108", "white")) not in link_tlp.PUBLIC_TLP


@pytest.mark.parametrize(
    "bad",
    [
        "{not json",  # apoc.convert.fromJsonMap fails on it
        '{"r": ["alienvault_otx:x"], "n": 123456789012345678901}',  # an integer APOC cannot hold
        '{"r": {"nested": 1}}',  # APOC parses it, but it is not of the entry form: corrupt too (2026-12-19, S2c)
    ],
)
def test_a_malformed_entry_is_skipped_counted_and_its_refs_read_red(session, caplog, bad):
    """2026-12-19 (S2c, the owner's accepted follow-up b): an entry not of the entry form (whether or not APOC can
    parse it) does not fail the levels map. It is skipped and counted (a WARNING with counts only, and the metric),
    and the refs of the edge that holds it (``source_refs``) read red (owner decision, 2026-12-19:
    ``LinkLevels.forced``, ``MALFORMED_REF_LEVEL``), even a ref whose report node exists, because the skipped entry's
    own refs and levels are unknown. A ref without a report node that the edge does not carry stays amber (0.5.3). The
    edge's other entries are read as before."""
    import metrics_server

    def counted() -> float:
        value = metrics_server.REGISTRY.get_sample_value(
            "edgeguard_link_entries_malformed_total", {"read": "levels map"}
        )
        return value or 0.0

    _item(
        session,
        "alienvault_otx",
        source_refs=["alienvault_otx:present"],
        records=[bad, _record(["alienvault_otx:gone"], a=OTHER_KEY)],
    )
    _item(session, "alienvault_otx", records=[_record(["alienvault_otx:present"])], uuid="i-2")
    before = counted()
    caplog.set_level("WARNING", logger="link_tlp")
    levels = _levels(session)
    assert levels.missing == {"alienvault_otx": ["alienvault_otx:gone", "alienvault_otx:present"], "cisa_ics": []}
    assert levels.forced == ("alienvault_otx:present",)
    assert levels.as_param()["alienvault_otx:present"] == "red"
    assert levels.as_param()["alienvault_otx:gone"] == "amber", "a missing ref the edge does not carry: amber"
    assert counted() == before + 1
    lines = [r.getMessage() for r in caplog.records if "[LINK-ENTRIES-MALFORMED]" in r.getMessage()]
    assert lines == [
        "[LINK-ENTRIES-MALFORMED] levels map alienvault_otx: 1 record or fact entries skipped (not of the entry "
        "form); 1 ref(s) of their edges read as red"
    ]
    assert "not json" not in lines[0] and "123456789012345678901" not in lines[0], "no entry text in the log"


def test_a_failure_that_is_not_an_entry_fails_the_read(session):
    """A failed read still fails the levels map (fail closed): only an entry not of the entry form is skipped."""

    def run(query: str, params: Dict[str, Any]):
        if "AS refs" in query and "record_tlps" in query:
            raise neo4j.exceptions.TransientError("lost the leader")
        return [dict(r) for r in session.run(query, params)]

    _item(session, "alienvault_otx", records=[_record(["alienvault_otx:gone"])])
    with pytest.raises(neo4j.exceptions.TransientError):
        link_tlp.load_link_levels(run)


def test_cypher_keeps_the_entries_python_keeps(session):
    """2026-12-19 (S2c): ``link_records.cypher_entries_of_form`` on Neo4j keeps exactly the entries
    ``link_records.has_entry_form`` keeps, whatever else the list holds (the one match per list in the common case, the
    match per entry otherwise), and a null list stays null; ``cypher_entry_of_form`` judges one entry alike. A
    repeated key, a number or a key past APOC's parser limits, and a number that would read as infinity are left out
    (APOC raises on the second and third, so the read would fail), and none stops the read. 2026-12-20 (S2c
    follow-up): a key of 25,001 emoji (50,002 UTF-16 units, the parser's limit is 50,000) in an entry of about 25,000
    characters is left out; one of 25,000 is kept; so is an entry holding the separator before an empty object, beside
    entries of the form."""
    import random

    pieces = [
        _record(["alienvault_otx:p"]),
        _record([], a=OTHER_KEY),
        '{"zz":{"q":1},"a":"9/3","e":"5","l":"white","r":[]}',
        '{"a":"9/4","e":"5","l":"white","r":[]}{"a":"9/5"}',
        '{"zz":1234567890123456789012,"a":"9/6"}',
        "{not json",
        "",
        '{"a":"9/7"}\x1e{"a":"9/8"}',
        "\x1e",
        ' {"a" : [1, 2.5e3, true, null] } ',
        '{"a":"9/10","e":"5","l":"red","l":"white","r":[]}',
        '{"a":"9/11","e":"x:\\":y","r":["p:q"],"sa":["p"],"sa":[]}',
        '{"a":"9/12","e":"x:\\":y","r":["p:q"],"z":null}',
        '{"a":"9/13","c":0.' + "1" * 1100 + "}",
        '{"a":"9/14","c":1e400}',
        '{"a":"9/15","c":1.5e290}',
        '{"' + "k" * 60_000 + '":1}',
        '{"' + "\U0001f600" * 25_000 + '":1}',
        '{"' + "\U0001f600" * 25_001 + '":1}',
        _record([], a=SPLIT_KEY) + "\x1e{}",
    ]
    rng = random.Random(20261219)
    lists = [[], *([p] for p in pieces)] + [[rng.choice(pieces) for _ in range(rng.randint(1, 5))] for _ in range(300)]
    # 2026-12-20 (S2c follow-up): an entry holding the separator and an empty object after it passes the joined
    # list's match and the count of its members (the empty object has none, and APOC reads the first object), so only
    # the count of the separators leaves it out
    lists += [[pieces[0], pieces[-1], pieces[1]], [pieces[-1], pieces[1]]]
    statement = f"UNWIND $lists AS l RETURN {link_records.cypher_entries_of_form('l', '_t')} AS k"
    rows = [r["k"] for r in session.run(statement, lists=lists, **link_records.ENTRY_PARAMS)]
    assert rows == [[x for x in entries if link_records.has_entry_form(x)] for entries in lists]
    one = f"UNWIND $pieces AS x RETURN {link_records.cypher_entry_of_form('x', '_o')} AS ok"
    verdicts = [r["ok"] for r in session.run(one, pieces=pieces, **link_records.ENTRY_PARAMS)]
    assert verdicts == [link_records.has_entry_form(x) for x in pieces]
    assert sum(verdicts) == 6, "two records, the spaced object, the text holding colons and quotes, 1.5e290, a key"
    nulls = session.run(f"RETURN {link_records.cypher_entries_of_form('null', '_t')} AS k", **link_records.ENTRY_PARAMS)
    assert nulls.single()["k"] is None


_MB = 1_000_000


def _long_entries() -> Dict[str, str]:
    """2026-12-20 (S2c follow-up, owner decision): long entries by name, each of the entry form, and the near misses
    of the same size that are not (no closing brace, a bad escape at the end, a repeated key at the end)."""
    head = '{"a":"9/1","k":'
    of_form: Dict[str, str] = {}
    for n in (49_999, 50_000, 50_001, 50_002):
        of_form[f"{n:,} characters, one text"] = head + '"' + "v" * (n - 18) + '"}'
        of_form[f"{n:,} characters, list items"] = head + "[" + ",".join(['"ab"'] * ((n - 20) // 5)) + "]}"
    families = [f"family-ascii-{i:05d}" for i in range(4000)]
    of_form["a record of 4,000 families"] = link_records.record_entry(
        {"a": KEY, "e": "52", "l": "white", "r": ["alienvault_otx:present"], "pf": families}
    )
    of_form["5 MB of list items"] = head + "[" + ",".join(['"ab"'] * ((5 * _MB - 20) // 5)) + "]}"
    of_form["1 MB of members"] = '{"a":"9/1",' + ",".join(f'"k{i:08d}":0' for i in range(_MB // 13)) + "}"
    of_form["1 MB of numbers"] = head + "[" + ",".join(["1234567"] * (_MB // 8)) + "]}"
    of_form["1 MB of escapes"] = head + '"' + "\\u00e9" * (_MB // 6) + '"}'
    out = dict(of_form)
    for name, text in of_form.items():
        if name.startswith(("49,999", "50,002")):
            continue
        out[f"{name}: no closing brace"] = text[:-1]
        out[f"{name}: a bad escape at the end"] = text[:-1] + ',"zz":"\\q"}'
        out[f"{name}: a repeated key at the end"] = text[:-1] + ',"a":"9/2"}'
    return out


def test_cypher_and_python_agree_on_long_entries_and_each_one_of_the_form_parses(session):
    """2026-12-20 (S2c follow-up, owner decision): no length bounds an entry, so Cypher's entry form (the expressions
    every read uses, ``cypher_entry_of_form`` and ``cypher_entries_of_form``) and Python's ``has_entry_form`` agree
    on long entries: around the 50,000 characters that once bounded one, a record of 4,000 families (about 84,000
    characters), 5 MB of list items and a megabyte of members, numbers or escapes, each beside its near misses of the
    same size that are not of the form; and at the parser's limit on a text (``MAX_ENTRY_TEXT_CHARS``: 10,000,000
    emoji are 20,000,000 UTF-16 units, APOC's most). APOC's ``fromJsonMap`` parses every entry of the form and no read
    fails on any entry. Before, an entry of more than 50,000 characters was not of the form."""
    n = link_records.MAX_ENTRY_TEXT_CHARS
    emoji = "\U0001f600"
    entries = _long_entries()
    limit = {
        "a text of the limit": ('{"k":"' + "v" * n + '"}', True),
        "a text past the limit": ('{"k":"' + "v" * (n + 1) + '"}', False),
        "emoji of the limit": ('{"k":"' + emoji * n + '"}', True),
        "a list item of emoji past it": ('{"k":["x","' + emoji * (n + 1) + '"]}', False),
    }
    expected = {name: not name.endswith(("brace", "the end")) for name in entries}
    expected.update({name: form for name, (_text, form) in limit.items()})
    entries.update({name: text for name, (text, _form) in limit.items()})
    statement = (
        f"WITH $x AS x WITH x, {link_records.cypher_entry_of_form('x', '_o')} AS one, "
        f"{link_records.cypher_entries_of_form('[x]', '_t')} AS kept "
        "RETURN one, size(kept) AS kept, CASE WHEN one THEN size(keys(apoc.convert.fromJsonMap(x))) END AS keys"
    )
    for name, text in entries.items():
        row = session.run(statement, x=text, **link_records.ENTRY_PARAMS).single()
        form = link_records.has_entry_form(text)
        assert form is expected[name], name
        assert (row["one"], row["kept"]) == (form, 1 if form else 0), name
        if form:
            assert row["keys"] == len(json.loads(text)), name
    short = [x for name, x in entries.items() if len(x) < 100_000]
    lists = [[_record(["alienvault_otx:p"]), x, _record([], a=OTHER_KEY)] for x in short]
    lists += [short[i : i + 3] for i in range(0, len(short), 3)]
    statement = f"UNWIND $lists AS l RETURN {link_records.cypher_entries_of_form('l', '_t')} AS k"
    rows = [r["k"] for r in session.run(statement, lists=lists, **link_records.ENTRY_PARAMS)]
    assert rows == [[x for x in each if link_records.has_entry_form(x)] for each in lists]
