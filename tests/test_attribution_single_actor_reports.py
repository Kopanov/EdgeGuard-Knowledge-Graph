"""Attribution from a source report only when the report names one actor (2026-10).

An OTX pulse that names several actors does not say which of its malware families is whose. On the
hosted graph of 2026-10-15, 515 of 3,727 same-pulse ``ATTRIBUTED_TO`` links came from 29 pulses
naming 2 to 7 actors, e.g. the "Indonesian Banking Sector Threat Landscape" pulse below, whose 10
families (ValleyRAT, LOTUSLITE, ...) went to each of its 8 actors. The rule, with the aliases of one
actor counted as one (canonical threat-actor reference), is applied by:

* the OTX collector, on the pulse's whole adversary list: it writes ``family::adversary::pulse`` pairs
  only for a pulse naming one actor, and records a pulse naming several in ``several_actor_pulses`` on
  every item of it (``OTX_META.sap`` / ``MITRE_USES_TECHNIQUES.sap`` in MISP). MISP drops an actor it
  already holds, so after the baseline an event may carry only some of a pulse's actors. Without the
  canonical reference the mark goes to ``several_actor_pulses_by_name`` (``sapn``), which the sync uses
  for its own run and never stores (2026-10);
* the MISP writer: it writes the mark into the attributes it pushes and never into a stored copy (MISP
  keeps what the sources said; 2026-10). An IOC MISP already holds is not pushed again, so a pulse edited
  to name several actors, whose IOCs MISP holds and which brings no new IOC, is marked on no node (a known
  limit, to be closed by a per-pulse MISP record); its new IOCs carry the mark;
* the link compiler's K5 (2026-12-19, S2c; ``link_kinds``, in the sync's settle and build step 2d): it
  attributes from a report, a pair or a fact only when no pulse naming several actors supports it, and a
  link that loses its support is deleted or closed by the compiler (the sync's report rows and step 2d's
  statements with their removal and trim are gone);
* the acceptance script ``scripts/verify_fresh_baseline.py`` (its tests: ``tests/test_verify_fresh_baseline.py``).

The statements on a real Neo4j: ``tests/test_attribution_single_actor_reports_neo4j.py``.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest

_SRC = Path(__file__).resolve().parent.parent / "src"
_TESTS = Path(__file__).resolve().parent
for _p in (_SRC, _TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

os.environ.setdefault("NEO4J_PASSWORD", "test")
os.environ.setdefault("MISP_API_KEY", "test")

import json  # noqa: E402

import test_pulse_scoped_linking as _pulse_scoped  # noqa: E402  (its collector harness)

import build_relationships  # noqa: E402
import canonical_threat_actors as cta  # noqa: E402
import run_misp_to_neo4j  # noqa: E402
from collectors import otx_collector as oc  # noqa: E402
from collectors.misp_writer import MISPWriter  # noqa: E402
from run_misp_to_neo4j import MISPToNeo4jSync, _dedupe_parsed_items  # noqa: E402

# OTX pulse 6a4fdf500b5e6dffde939998, "Indonesian Banking Sector Threat Landscape" (public, read
# 2026-10-15): its adversary field and malware families.
LANDSCAPE_PULSE = "6a4fdf500b5e6dffde939998"
LANDSCAPE_ACTORS = [
    "SilverFox",
    "Mustang Panda",
    "Amaranth-Dragon",
    "Lotus Blossom",
    "Shadow Campaigns",
    "TripleX",
    "ICARUS",
    "The Gen",
]
LANDSCAPE_FAMILIES = [
    "ValleyRAT",
    "ABCDoor",
    "LOTUSLITE",
    "Cobalt Strike - S0154",
    "Chrysalis",
    "TGAmaranth RAT",
    "Amaranth Loader",
    "Havoc",
    "ShadowGuard",
    "RustSL",
]


@pytest.fixture(scope="module")
def reference():
    return cta.load_canonical_reference()


# --------------------------------------------------------------------------- shared helpers
class TestActorIdentities:
    def test_aliases_of_one_actor_are_one_actor(self, reference):
        assert cta.actor_identities(["The Gentlemen", "Storm-2697"], reference) == {"the gentlemen"}
        assert cta.actor_identities(["Nimbus Manticore", "TA455"], reference) == {"nimbus manticore"}

    def test_different_actors_and_names_the_reference_does_not_resolve(self, reference):
        assert len(cta.actor_identities(["Gamaredon", "Turla"], reference)) == 2
        assert len(cta.actor_identities(LANDSCAPE_ACTORS, reference)) == 8
        # never_merge in the reference: each name stays an actor of its own
        assert cta.actor_identities(["Famous Chollima", "Wagemole"], reference) == {"famous chollima", "wagemole"}

    def test_without_the_reference_every_name_is_an_actor(self):
        assert len(cta.actor_identities(["The Gentlemen", "Storm-2697"], None)) == 2

    def test_names_without_a_key_are_left_out(self, reference):
        assert cta.actor_identities(["", None, 7, " APT28 "], reference) == {"apt28"}

    def test_names_the_reference_lists_as_no_actors_are_left_out(self, reference):
        # 2026-11-05: a ThreatActor node the graph holds under a listed name (written before the name was
        # listed) does not make its pulse name several actors: step 2d and the acceptance check judge the
        # pulse as the OTX collector does, which drops the name from the adversary field.
        assert cta.actor_identities(["TAG-124", "ClickFix"], reference) == {"tag-124"}
        assert cta.actor_identities(["Proton66"], reference) == frozenset()
        rows = [
            {"pid": "p-listed", "names": ["tag-124", "clickfix"]},
            {"pid": "p-groups", "names": ["gamaredon", "turla", "clickfix"]},
        ]
        assert cta.reports_naming_several_actors(rows, reference) == ["p-groups"]
        assert cta.reports_naming_several_actors(rows, None) == ["p-groups", "p-listed"]

    def test_several_actor_reports_is_the_union_with_the_indicator_marks(self, reference):
        # 2026-10: the graph-derived pulses are judged with the reference; a mark is the OTX collector's
        # judgement of the pulse's whole adversary list and is taken as it is.
        rows = [
            {"pid": "p-groups", "names": ["gamaredon", "turla"]},
            {"pid": "p-alias", "names": ["the gentlemen", "storm-2697"]},
        ]
        assert cta.several_actor_reports(rows, [], reference) == ["p-groups"]
        assert cta.several_actor_reports(rows, ["p-edited", "p-groups"], reference) == ["p-edited", "p-groups"]
        assert cta.several_actor_reports(rows, ["p-alias"], reference) == ["p-alias", "p-groups"], "not re-judged"
        assert cta.several_actor_reports([], [" p-edited ", "", None, 7], reference) == ["p-edited"]
        assert cta.several_actor_reports(rows, ["p-edited"], None) == ["p-alias", "p-edited", "p-groups"]

    def test_an_actor_left_without_a_source_counts_as_the_actor_its_name_leads_to(self, reference):
        """2026-12-25: as in a graph that no longer has its node: the node a name its report states for it leads to (the
        node of that name, of its canonical actor, or the one it was folded into), else none."""

        def counted(names, left, actors, ref=reference, cited=()):
            stated = [{"name": name, "stated": [name, *cited]} for name in left]
            row = {
                "reports": [
                    {"pid": "p", "names": names, "left": stated},
                    {"pid": "q", "names": ["a", "b"], "left": []},
                ],
                "actors": actors,
            }
            reports = cta.counted_actors(row, ref)
            assert reports[1]["names"] == ["a", "b"]
            assert cta.several_actor_reports(reports, [], ref) == (
                ["p", "q"] if len(reports[0]["names"]) > 1 else ["q"]
            )
            return reports[0]["names"]

        apt28 = {"name": "apt28", "merged_from": []}
        gentlemen = {"name": "the gentlemen", "merged_from": []}
        pulse = (["storm-2697", "apt28"], ["storm-2697"])
        assert counted(*pulse, [apt28]) == ["apt28"], "no node its name leads to"
        assert counted(*pulse, [apt28, gentlemen]) == ["apt28", "the gentlemen"]
        assert counted(*pulse, [apt28, gentlemen], None) == ["apt28"], "no reference: the name alone"
        folded = {"name": "other", "merged_from": ["storm-2697"]}
        assert counted(*pulse, [apt28, folded], None) == ["apt28", "other"]
        assert counted(["storm-2697", "apt28"], [], [apt28]) == ["storm-2697", "apt28"], "it has a source"
        assert counted(["storm-2697", "the gentlemen"], ["storm-2697"], [gentlemen]) == ["the gentlemen"]
        # The report states another name of the actor, and that name has a node of its own by now.
        alias = {"name": "1937cn group", "merged_from": []}
        turla = {"name": "turla", "merged_from": []}
        moved = (["1937cn", "turla"], ["1937cn"], [alias, turla])
        assert counted(*moved) == ["turla"], "a restricted report's link states no name"
        assert counted(*moved, cited=["1937CN Group"]) == ["1937cn group", "turla"]
        # A name two nodes hold leads to neither: it counts as itself, so the pulse gives no attribution.
        second = {"name": "third", "merged_from": ["Storm-2697"]}
        assert counted(*pulse, [apt28, folded, second], None) == ["apt28", "storm-2697"]

    def test_the_marks_query_answers_one_row(self):
        query = cta.INDICATOR_MARKED_REPORTS_QUERY
        assert query.startswith("MATCH (i:Indicator) WHERE i.several_actor_pulses IS NOT NULL ")
        assert query.endswith("RETURN collect(DISTINCT pid) AS pulses, count(DISTINCT i) AS indicators")
        assert "'" not in query

    def test_reports_naming_several_actors(self, reference):
        rows = [
            {"pid": "p-groups", "names": ["gamaredon", "turla"]},
            {"pid": "p-alias", "names": ["the gentlemen", "storm-2697"]},
            {"pid": "", "names": ["a", "b"]},
            {"pid": "p-empty", "names": []},
        ]
        assert cta.reports_naming_several_actors(rows, reference) == ["p-groups"]
        assert cta.reports_naming_several_actors(rows, None) == ["p-alias", "p-groups"]

    def test_the_reports_fragment_has_no_single_quote(self):
        # It is used inside statements apoc.periodic.iterate wraps in single quotes.
        fragment = cta.attribution_reports_cypher("r")
        assert "'" not in fragment
        assert "r.source_refs" in fragment and "$otx_ref_prefix" in fragment
        assert "'" not in cta.attribution_feeds_only_cypher("r", "$feeds")
        assert "'" not in cta.ATTRIBUTION_CHECK_QUERY

    def test_no_statement_reads_the_dropped_report_ids(self):
        """2026-11-02: ``report_ids`` was dropped from relationships in 2026-10 (the acceptance check
        ``no_legacy_relationship_properties`` fails an edge that carries it). Step 2d still read it as a
        fallback, and each read of a property key the database does not hold made Neo4j return an
        ``UnknownPropertyKeyWarning`` notice: 8 per run of the 730-day baseline of 2026-11-01 (4 in the
        count of each of the removal and the trim), WARNING lines in the task log."""
        # 2026-12-19 (S2c): step 2d's statements are gone; the link compiler's K5 reads no ``report_ids`` either.
        import link_compiler
        import link_tlp

        spec = link_compiler.get_kind(link_tlp.COMPILED_KINDS[0])
        for text in (link_compiler.compile_statement(spec), link_compiler.plan_statement(spec)):
            assert ".report_ids" not in text
        assert "report_ids" not in cta.attribution_reports_cypher("r")
        assert "report_ids" not in cta.ATTRIBUTION_CHECK_QUERY

    def test_lists_stored_as_a_string_are_read_as_one_entry(self):
        # The actor alias merge's APOC combine stores two equal one-element lists as a string until
        # its normalising statement runs; step 2d and the acceptance check read them through as_list.
        import link_tlp
        from relationship_provenance import as_list

        fragment = cta.attribution_reports_cypher("r")
        # 2026-12-19 (S2c, build spec S2-11): both lists, each read as a list (``link_tlp.cited_refs``)
        assert link_tlp._cy_as_list("r.source_refs") in fragment
        assert link_tlp._cy_as_list("r.restricted_refs") in fragment
        # 2026-11-30 (L4 review): the pulses of an actor's OTX edge, read as a list too
        assert ("UNWIND " + as_list("sf.source_refs") + " AS ref") in cta.REPORT_ACTORS_QUERY
        assert ("all(s IN " + as_list("r.sources") + " WHERE s IN $feeds)") in cta.ATTRIBUTION_CHECK_QUERY
        assert ("all(e IN " + as_list("r.restricted_refs") + " WHERE") in cta.ATTRIBUTION_CHECK_QUERY


# --------------------------------------------------------------------------- the collector and MISP
_HARNESS = _pulse_scoped.TestCollectorStampsPulseFamiliesAndAdversariesOnIndicators()
_pulse = _HARNESS._pulse


class TestTheCollector:
    def test_a_pulse_naming_several_actors_writes_no_pair_and_marks_every_item(self):
        items = _HARNESS._collect(
            [_pulse(LANDSCAPE_PULSE, LANDSCAPE_FAMILIES[:3], ", ".join(LANDSCAPE_ACTORS), ["203.0.113.5"])]
        )
        ioc = next(i for i in items if i.get("value") == "203.0.113.5")
        assert ioc["pulse_malware_actor_pairs"] == [], "the pulse does not say which family is whose"
        assert ioc["pulse_malware_families"] == LANDSCAPE_FAMILIES[:3], "INDICATES is unaffected"
        marked = {(i.get("type") or "indicator"): i["several_actor_pulses"] for i in items}
        assert marked == {"indicator": [LANDSCAPE_PULSE], "malware": [LANDSCAPE_PULSE], "actor": [LANDSCAPE_PULSE]}

    def test_a_pulse_naming_one_actor_pairs_with_its_pulse_id(self):
        items = _HARNESS._collect([_pulse("p-alias", ["Gentlemen"], "The Gentlemen, Storm-2697", ["203.0.113.6"])])
        ioc = next(i for i in items if i.get("value") == "203.0.113.6")
        assert ioc["pulse_malware_actor_pairs"] == [
            "Gentlemen::The Gentlemen::p-alias",
            "Gentlemen::Storm-2697::p-alias",
        ], "two names of one actor (canonical reference)"
        assert all(i["several_actor_pulses"] == [] for i in items)

    def test_the_whole_adversary_list_is_judged_before_the_cap(self, monkeypatch):
        monkeypatch.setattr(oc, "_MAX_PULSE_ADVERSARIES", 1)
        items = _HARNESS._collect([_pulse("p-two", ["Kazuar"], "Gamaredon, Turla", ["203.0.113.7"])])
        ioc = next(i for i in items if i.get("value") == "203.0.113.7")
        assert ioc["pulse_malware_actor_pairs"] == [] and ioc["several_actor_pulses"] == ["p-two"]

    def test_an_ioc_in_two_pulses_keeps_the_pairs_of_one_and_the_mark_of_the_other(self):
        items = _HARNESS._collect(
            [
                _pulse("p-one", ["Emotet"], "TA542", ["203.0.113.8"]),
                _pulse("p-two", ["Kazuar"], "Gamaredon, Turla", ["203.0.113.8"]),
            ]
        )
        shared = [i for i in items if i.get("value") == "203.0.113.8"]
        assert len(shared) == 1
        assert shared[0]["pulse_malware_actor_pairs"] == ["Emotet::TA542::p-one"]
        assert shared[0]["several_actor_pulses"] == ["p-two"]
        assert shared[0]["pulse_malware_families"] == ["Emotet", "Kazuar"]

    def test_without_the_reference_the_mark_is_by_name(self, monkeypatch):
        # 2026-10: the aliases of one actor count as several without the reference. The pulse still writes
        # no pair, but its mark is kept apart from the marks judged with the reference: the sync stores
        # those on the Indicator node, and step 2d would later remove links on a judgement made by name.
        def unavailable(*_a, **_k):
            raise cta.ReferenceUnavailable("test: not found")

        with monkeypatch.context() as patched:
            patched.setattr(oc, "load_canonical_reference", unavailable)
            items = _HARNESS._collect([_pulse("p-alias", ["X-Agent"], "APT28, Fancy Bear", ["203.0.113.9"])])
        ioc = next(i for i in items if i.get("value") == "203.0.113.9")
        assert ioc["pulse_malware_actor_pairs"] == [], "two names count as two actors without the reference"
        assert all(i["several_actor_pulses"] == [] for i in items)
        assert all(i["several_actor_pulses_by_name"] == ["p-alias"] for i in items)
        # With the reference the same pulse names one actor: pairs, and no mark of either kind. (A context,
        # not ``monkeypatch.undo()``, which would also undo the suite's autouse settings for the rest.)
        items = _HARNESS._collect([_pulse("p-alias", ["X-Agent"], "APT28, Fancy Bear", ["203.0.113.9"])])
        ioc = next(i for i in items if i.get("value") == "203.0.113.9")
        assert ioc["pulse_malware_actor_pairs"] == ["X-Agent::APT28::p-alias", "X-Agent::Fancy Bear::p-alias"]
        assert ioc["several_actor_pulses"] == [] and ioc["several_actor_pulses_by_name"] == []

    def test_the_pair_encoder(self):
        assert oc._pulse_actor_pairs(["Emotet"], ["apt28"], "p1") == ["Emotet::apt28::p1"]
        assert oc._pulse_actor_pairs(["Emotet"], ["apt28"], " ") == ["Emotet::apt28"]
        assert oc._pulse_actor_pairs(["Emotet"], ["apt28"], "a::b") == ["Emotet::apt28"], "never four parts"
        assert oc._pulse_actor_pairs(["Emotet"], ["apt28"]) == ["Emotet::apt28"]


def _writer():
    return MISPWriter(url="http://127.0.0.1:9", api_key="dummy", verify_ssl=False)


def _meta(comment, prefix):
    return json.loads(comment.split("\n", 1)[0][len(prefix) :])


_EVENT = {"id": 7, "info": "EdgeGuard-alienvault_otx-2026-10-15", "date": "2026-10-15", "Tag": []}
_OTX = {"tag": "alienvault_otx", "source": ["alienvault_otx"], "zone": ["global"], "confidence_score": 0.5}


class TestMispRoundTrip:
    def test_the_mark_travels_on_indicators_malware_and_actors(self):
        writer = _writer()
        syncer = MISPToNeo4jSync(neo4j_client=MagicMock())
        indicator = writer.create_attribute(
            {
                **_OTX,
                "indicator_type": "ipv4",
                "value": "203.0.113.5",
                "pulse_id": "p-two",
                "several_actor_pulses": ["p-two"],
            }
        )
        assert _meta(indicator["comment"], "OTX_META:")["sap"] == ["p-two"]
        malware = writer.create_malware_attribute(
            {**_OTX, "type": "malware", "name": "Kazuar", "pulse_id": "p-two", "several_actor_pulses": ["p-two"]}
        )
        actor = writer.create_actor_attribute(
            {**_OTX, "type": "actor", "name": "Turla", "pulse_id": "p-two", "several_actor_pulses": ["p-two"]}
        )
        for attr in (malware, actor):
            assert _meta(attr["comment"], "MITRE_USES_TECHNIQUES:")["sap"] == ["p-two"]
        for attr in (indicator, malware, actor):
            item = syncer.parse_attribute({**attr, "uuid": "20000000-0000-0000-0000-00000000abcd"}, _EVENT)
            assert item["several_actor_pulses"] == ["p-two"], attr["type"]

    def test_the_sync_carries_the_mark_into_the_indicator_batch_rows(self):
        # 2026-10: the mark is stored on the Indicator node (accumulated like the pairs), where step 2d
        # and the acceptance check read it: the actor nodes miss a pulse edited to name several actors.
        from neo4j_client import Neo4jClient

        attr = _writer().create_attribute(
            {
                **_OTX,
                "indicator_type": "ipv4",
                "value": "203.0.113.5",
                "pulse_id": "p-one",
                "report_ids": ["p-edited"],
                "pulse_malware_actor_pairs": ["Kazuar::Turla::p-one"],
                "several_actor_pulses": ["p-edited"],
            }
        )
        item = MISPToNeo4jSync(neo4j_client=MagicMock()).parse_attribute(
            {**attr, "uuid": "20000000-0000-0000-0000-00000000abcd"}, _EVENT
        )
        client = Neo4jClient.__new__(Neo4jClient)
        client.driver = MagicMock()
        client._connection_healthy = True
        session = MagicMock()
        session.run.return_value.single.return_value = None
        client.driver.session.return_value.__enter__ = MagicMock(return_value=session)
        client.driver.session.return_value.__exit__ = MagicMock(return_value=False)
        client.merge_indicators_batch([item], source_id="alienvault_otx")
        rows = [
            v
            for call in session.run.call_args_list
            for v in list(call.kwargs.values()) + list(call.args[1:])
            if isinstance(v, list) and v and isinstance(v[0], dict) and "value" in v[0]
        ]
        assert rows and rows[0][0]["several_actor_pulses"] == ["p-edited"]
        assert rows[0][0]["pulse_malware_actor_pairs"] == ["Kazuar::Turla::p-one"]
        cypher = "\n".join(call.args[0] for call in session.run.call_args_list if call.args)
        assert (
            "n.several_actor_pulses = CASE WHEN item.create_tlp IS NOT NULL THEN n.several_actor_pulses ELSE "
            "apoc.coll.toSet(coalesce(n.several_actor_pulses, []) + coalesce(item.several_actor_pulses, [])) END"
        ) in cypher, "a row without records adds to the list, never overwrites it"

    def test_a_mark_by_name_serves_the_sync_run_and_is_never_stored(self):
        # 2026-10: ``sapn`` (judged by name, without the reference) travels like ``sap`` and keeps the
        # sync from attributing the pulse's malware in its run, but the indicator batch rows do not carry
        # it, so no Indicator node records it and step 2d removes nothing on it.
        from neo4j_client import Neo4jClient

        writer = _writer()
        syncer = MISPToNeo4jSync(neo4j_client=MagicMock())
        marked = {"pulse_id": "p-alias", "several_actor_pulses_by_name": ["p-alias"]}
        indicator = writer.create_attribute({**_OTX, "indicator_type": "ipv4", "value": "203.0.113.5", **marked})
        malware = writer.create_malware_attribute({**_OTX, "type": "malware", "name": "X-Agent", **marked})
        actor = writer.create_actor_attribute({**_OTX, "type": "actor", "name": "APT28", **marked})
        assert _meta(indicator["comment"], "OTX_META:")["sapn"] == ["p-alias"]
        assert "sap" not in _meta(indicator["comment"], "OTX_META:")
        for attr in (malware, actor):
            assert _meta(attr["comment"], "MITRE_USES_TECHNIQUES:")["sapn"] == ["p-alias"]
        items = []
        for n, attr in enumerate((indicator, malware, actor)):
            item = syncer.parse_attribute({**attr, "uuid": f"20000000-0000-0000-0000-00000000ab{n:02d}"}, _EVENT)
            assert item["several_actor_pulses_by_name"] == ["p-alias"], attr["type"]
            assert not item.get("several_actor_pulses"), attr["type"]
            items.append(item)

        client = Neo4jClient.__new__(Neo4jClient)
        client.driver = MagicMock()
        client._connection_healthy = True
        session = MagicMock()
        session.run.return_value.single.return_value = None
        client.driver.session.return_value.__enter__ = MagicMock(return_value=session)
        client.driver.session.return_value.__exit__ = MagicMock(return_value=False)
        client.merge_indicators_batch([items[0]], source_id="alienvault_otx")
        rows = [
            v
            for call in session.run.call_args_list
            for v in list(call.kwargs.values()) + list(call.args[1:])
            if isinstance(v, list) and v and isinstance(v[0], dict) and "value" in v[0]
        ]
        assert rows and rows[0][0]["value"] == "203.0.113.5"
        assert "several_actor_pulses" not in rows[0][0] and "several_actor_pulses_by_name" not in rows[0][0]

    def test_a_pair_too_long_for_its_pulse_id_is_left_out_not_cut(self):
        pair = "Emotet::" + "x" * 320 + "::6a4fdf500b5e6dffde939998"
        ok = "Emotet::TA542::6a4fdf500b5e6dffde939998"
        attr = _writer().create_attribute(
            {
                **_OTX,
                "indicator_type": "ipv4",
                "value": "203.0.113.5",
                "pulse_id": "p1",
                "pulse_malware_actor_pairs": [pair, ok],
            }
        )
        assert _meta(attr["comment"], "OTX_META:")["pa"] == [ok], "a cut pair would name another actor or pulse"

    def test_a_pair_keeps_its_pulse_when_the_family_loses_its_attack_id(self):
        # Pairs written before the twin fix name "Cobalt Strike - S0154"; the sync reads them by the base
        # name, both forms, and a three-part pair keeps its pulse.
        from run_misp_to_neo4j import _pair_without_software_id

        assert _pair_without_software_id("Cobalt Strike - S0154::apt29::p1") == "Cobalt Strike::apt29::p1"
        assert _pair_without_software_id("Cobalt Strike - S0154::apt29") == "Cobalt Strike::apt29"
        assert _pair_without_software_id("no separator") == "no separator"

    def test_no_mark_no_key(self):
        writer = _writer()
        indicator = writer.create_attribute(
            {**_OTX, "indicator_type": "ipv4", "value": "203.0.113.5", "pulse_id": "p1"}
        )
        malware = writer.create_malware_attribute({**_OTX, "type": "malware", "name": "Emotet", "pulse_id": "p1"})
        assert "sap" not in _meta(indicator["comment"], "OTX_META:")
        assert "sap" not in _meta(malware["comment"], "MITRE_USES_TECHNIQUES:")

    def test_one_event_unions_the_marks_of_its_duplicates(self):
        items = _dedupe_parsed_items(
            [
                {"type": "indicator", "indicator_type": "ipv4", "value": "203.0.113.5", "pulse_id": "p-one"},
                {
                    "type": "indicator",
                    "indicator_type": "ipv4",
                    "value": "203.0.113.5",
                    "pulse_id": "p-two",
                    "several_actor_pulses": ["p-two"],
                },
            ]
        )
        assert len(items) == 1
        assert items[0]["report_ids"] == ["p-two"] and items[0]["several_actor_pulses"] == ["p-two"]


# --------------------------------------------------------------------------- held IOCs are not edited
_OTX_MISP_TAG = "source:AlienVault-OTX"
_HELD_EVENT = {"id": "41", "info": "EdgeGuard-alienvault_otx-2026-10-01", "org_id": "1", "distribution": "0"}


def _held_rows(items, written_days_ago=2):
    """The stored copies of the indicators among *items*, as MISP 2.5 ``attributes/restSearch`` lists the
    attributes ``MISPWriter.create_attribute`` wrote for them in an earlier run."""
    import time

    writer = _writer()
    rows = []
    for n, item in enumerate(i for i in items if i.get("indicator_type")):
        attr = writer.create_attribute(item)
        rows.append(
            {
                **attr,
                "id": str(1200 + n),
                "event_id": _HELD_EVENT["id"],
                "uuid": f"6f3c1d5e-0000-4000-8000-{n:012d}",
                "timestamp": str(int(time.time()) - written_days_ago * 86400),
                "deleted": False,
                "Event": dict(_HELD_EVENT),
            }
        )
    return rows


class TestHeldIndicatorsAreNotEdited:
    """2026-10: no EdgeGuard judgement is written into a stored MISP record. MISP does not push an IOC it
    already holds (cross-event de-duplication), so when a pulse is edited to name several actors the
    collector's mark on its held IOCs reaches no Indicator node; the writer used to add it to the stored
    copies' ``OTX_META.sap`` (comment-only edits, ``[MARK]``). It no longer edits them: the mark travels
    only in the attributes the run pushes, the pulse's new IOCs. A pulse whose IOCs MISP all holds stays
    unmarked, a known limit."""

    P = "6a4fdf500b5e6dffde93a001"
    IOCS = ["203.0.113.21", "203.0.113.22", "203.0.113.23", "203.0.113.24"]

    @pytest.fixture(autouse=True)
    def _misp(self, monkeypatch):
        from collectors import misp_writer as mw

        monkeypatch.setattr(mw, "MISP_PREFETCH_EXISTING_ATTRS", True)
        monkeypatch.setattr(mw, "MISP_CROSS_EVENT_DEDUP", True)
        monkeypatch.setenv("EDGEGUARD_MISP_BATCH_THROTTLE_SEC", "0")
        monkeypatch.delenv("EDGEGUARD_MISP_REFRESH_LAST_SEEN_DAYS", raising=False)
        monkeypatch.setattr(mw.time, "sleep", lambda _s: None)

    def _runs(self, iocs, run_two_iocs=None):
        """Run 1: the pulse names Turla alone; run 2: it was edited to name Turla and Gamaredon."""
        first = _HARNESS._collect([_pulse(self.P, ["Crutch"], "Turla", iocs)])
        second = _HARNESS._collect([_pulse(self.P, ["Crutch"], "Turla, Gamaredon", run_two_iocs or iocs)])
        return first, second

    @staticmethod
    def _push(items, rows):
        from test_misp_reobserved_indicator_refresh import _Misp, _push

        misp = _Misp(rows, tag=_OTX_MISP_TAG)
        result, pushed, writer = _push(items, misp)
        return misp, result, pushed, writer

    def test_the_held_copies_of_an_edited_pulse_are_not_edited(self, caplog):
        first, second = self._runs(self.IOCS)
        rows = _held_rows(first)
        comments = [r["comment"] for r in rows]
        assert "sap" not in _meta(comments[0], "OTX_META:")
        ioc = next(i for i in second if i.get("indicator_type"))
        assert ioc["several_actor_pulses"] == [self.P], "the collector still judges the edited pulse"

        with caplog.at_level("INFO", logger="collectors.misp_writer"):
            misp, result, pushed, writer = self._push(second, rows)
        assert not [a for a in pushed if a.get("type") == "ip-dst"], "MISP holds every IOC: none is pushed"
        assert misp.edits == [], "no stored copy is edited: the mark is EdgeGuard's judgement, not the source's"
        assert [r["comment"] for r in rows] == comments
        assert not any(k.startswith("attributes_mark") for k in writer.stats)
        assert "[MARK]" not in caplog.text
        # The known limit: the stored copies, read as the sync reads them, carry no mark of the edited pulse.
        item = MISPToNeo4jSync(neo4j_client=MagicMock()).parse_attribute(rows[0], _EVENT)
        assert "several_actor_pulses" not in item
        assert item["pulse_malware_actor_pairs"] == [f"Crutch::Turla::{self.P}"]

    def test_the_new_iocs_of_an_edited_pulse_carry_the_mark(self):
        first, second = self._runs(self.IOCS[:2], run_two_iocs=self.IOCS[:2] + ["203.0.113.25"])
        rows = _held_rows(first)
        misp, _result, pushed, _writer = self._push(second, rows)
        new = [a for a in pushed if a.get("type") == "ip-dst"]
        assert [a["value"] for a in new] == ["203.0.113.25"]
        assert _meta(new[0]["comment"], "OTX_META:")["sap"] == [self.P], "the pushed attribute holds the mark"
        assert misp.edits == []
        item = MISPToNeo4jSync(neo4j_client=MagicMock()).parse_attribute(
            {**new[0], "uuid": "6f3c1d5e-0000-4000-8000-000000009999"}, _EVENT
        )
        assert item["several_actor_pulses"] == [self.P], "the sync stores it on that Indicator; step 2d reads it"

    def test_a_due_refresh_of_a_held_copy_sends_last_seen_only(self):
        # The #209 refresh still edits a held copy MISP last wrote more than 30 days ago: last_seen only,
        # the source's own date; the comment and the mark stay out of the edit.
        first, second = self._runs(self.IOCS[:1])
        rows = _held_rows(first, written_days_ago=40)
        comment = rows[0]["comment"]
        misp, _result, _pushed, writer = self._push(second, rows)
        assert [set(body["Attribute"]) for _uuid, body in misp.edits] == [{"last_seen"}]
        assert rows[0]["comment"] == comment
        assert writer.stats["attributes_refreshed"] == 1


# --------------------------------------------------------------------------- the sync and the build
# 2026-12-19 (S2c, build spec S2-6, S2-9): the sync writes no ATTRIBUTED_TO (Malware -> ThreatActor) any more and build
# step 2d no longer runs the same-pulse statements with their removal and trim: the link compiler's K5
# (``link_kinds``) applies the rule from the report links, the pair table of the OTX records and the several-actor set
# (``read_k5_params``: the reports' actors and the collector's marks, judged with the canonical reference). Its tests:
# ``tests/test_link_kinds.py`` and ``tests/test_link_kinds_neo4j.py``.
class TestTheSync:
    def test_a_malware_attributes_tag_is_a_fact_only(self):
        """The tag row of a malware's actor (K5) is a fact on the malware's edge to its feed, never a link row."""
        syncer = MISPToNeo4jSync(neo4j_client=MagicMock())
        record = {"a": "6f3c1d5e-0000-4000-8000-0000000000aa", "l": "white", "e": "7"}
        rows = [
            {
                "rel_type": "ATTRIBUTED_TO",
                "from_type": "Malware",
                "from_key": {"name": "emotet"},
                "to_type": "ThreatActor",
                "to_key": {"name": "ta542"},
                "match_type": "misp_attribute_tag",
                "confidence": 0.7,
                "misp_event_id": "7",
                run_misp_to_neo4j.TAG_FACT_KEY: True,
            }
        ]
        facts = run_misp_to_neo4j._tag_facts(record, [dict(r, source="alienvault_otx") for r in rows])
        assert len(facts) == 1
        item = {"type": "malware", "name": "emotet", "tag": "alienvault_otx", "misp_attribute_id": record["a"]}
        out = syncer._with_provenance(item, [dict(r) for r in rows])
        assert "relationships" not in out, "the link compiler writes the link from the fact"


class _Strict:
    """A client with strict reads (the build compiles the kinds only for such a client)."""

    def run_strict(self, query, params=None):
        raise AssertionError("compile_kind is replaced here")


class TestStep2d:
    def test_a_client_without_strict_reads_compiles_nothing(self, monkeypatch, caplog):
        import link_compiler
        import link_tlp

        monkeypatch.setattr(link_compiler, "compile_kind", lambda *a, **k: pytest.fail("not compiled"))
        with caplog.at_level("INFO", logger="build_relationships"):
            assert build_relationships._compile_kinds_step(object(), link_tlp.EMPTY_LINK_LEVELS, {}) == 0
        assert "the client has no strict reads; not compiled" in caplog.text

    def test_step_2d_compiles_the_three_kinds_in_order(self, monkeypatch):
        import link_compiler
        import link_tlp

        calls: list = []

        def compile_kind(client, kind, params, visit=None, **kw):
            calls.append((kind.kind, params, visit, kw))
            return link_compiler.CompileResult(kind=kind.label, pass_name=kw.get("pass_name") or "build")

        monkeypatch.setattr(link_compiler, "compile_kind", compile_kind)
        stats = build_relationships._StepStats()
        levels = link_tlp.EMPTY_LINK_LEVELS
        assert build_relationships._compile_kinds_step(_Strict(), levels, stats) == 0
        assert [c[0] for c in calls] == list(link_tlp.COMPILED_KINDS)
        for _kind, params, visit, kw in calls:
            assert params == {"link_levels": levels} and visit is None and kw == {"pass_name": "build"}
        assert set(stats) == {link_compiler.get_kind(k).stat_key for k in link_tlp.COMPILED_KINDS}

    def test_a_kind_that_fails_counts_once_and_the_next_still_runs(self, monkeypatch):
        import link_compiler
        import link_tlp

        seen: list = []

        def compile_kind(client, kind, params, visit=None, **kw):
            seen.append(kind.kind)
            if kind.kind == link_tlp.COMPILED_KINDS[0]:
                raise RuntimeError("down")
            result = link_compiler.CompileResult(kind=kind.label, pass_name="build")
            if kind.kind == link_tlp.COMPILED_KINDS[1]:
                result.ok, result.failed = False, ["refused"]
            return result

        monkeypatch.setattr(link_compiler, "compile_kind", compile_kind)
        stats = build_relationships._StepStats()
        assert build_relationships._compile_kinds_step(_Strict(), link_tlp.EMPTY_LINK_LEVELS, stats) == 2
        assert seen == list(link_tlp.COMPILED_KINDS)

    def test_the_old_statements_are_gone(self):
        for name in (
            "_q2d_remove_outer",
            "_q2d_trim_outer",
            "_remove_several_actor_attributions",
            "_reports_naming_several_actors",
            "_family_target_params",
        ):
            assert not hasattr(build_relationships, name), name
        text = (Path(build_relationships.__file__)).read_text()
        assert "_q2d_inner" not in text and "_q9_inner" not in text and "_q9b_inner" not in text
