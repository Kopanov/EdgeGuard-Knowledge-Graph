"""The plan of a report record's links (2026-11-28; build spec PR5-4, the plan halves of tests T5-4 to T5-10).

``report_links.plan_links(record, ctx)`` derives, from a record and the link pass's context, the rows the MATCH-only
link writer sends per link type, the node counters it decides and each type's ``link_version``. The writer, which
decides which targets exist, comes with the Neo4j halves of these tests; here a target "exists" when the graph names
of ``tests/fixtures/report_links_live_2026_11_27`` hold it (the nodes the iMac graph held on 2026-11-26 for the names
these records state), and ``_write`` keeps the rows whose target exists, as the writer's MATCH does.

Real data: the OTX records of ``tests/fixtures/report_records_live_2026_11_27/records`` and of
``tests/fixtures/report_links_live_2026_11_27`` (TLP:WHITE, neutral descriptions; see their PROVENANCE.md), the
canonical threat-actor reference and the revoked ATT&CK id map of this commit. Rows marked constructed change a real
record through ``report_records.build_record``.
"""

from __future__ import annotations

import json
import logging
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Set, Tuple
from unittest.mock import MagicMock

import pytest

TESTS = Path(__file__).resolve().parent
SRC = TESTS.parent / "src"
for _p in (SRC, TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))
os.environ.setdefault("NEO4J_PASSWORD", "unit-test")
os.environ.setdefault("MISP_API_KEY", "unit-test")

from stub_cleanup import clear_graphql_api_magicmock_stubs  # noqa: E402

if any(isinstance(m, MagicMock) for k, m in list(sys.modules.items()) if k == "neo4j_client" or k.startswith("neo4j")):
    clear_graphql_api_magicmock_stubs()

import graph_member_keys as gmk  # noqa: E402
import ics_sectors  # noqa: E402
import neo4j_client as nc  # noqa: E402
import report_graph_checks as rgc  # noqa: E402
import report_links as rl  # noqa: E402
import report_nodes as rn  # noqa: E402
import report_records as rr  # noqa: E402
import text_caps  # noqa: E402
from attack_revoked import RevokedAttackIds, load_revoked_ids  # noqa: E402
from canonical_threat_actors import load_canonical_reference  # noqa: E402
from node_identity import _REJECTED_PLACEHOLDER_NAMES  # noqa: E402

PR4 = TESTS / "fixtures" / "report_records_live_2026_11_27" / "records"
LINKS = json.loads(
    (TESTS / "fixtures" / "report_links_live_2026_11_27" / "report_links_live_2026_11_27.json").read_text("utf-8")
)
GRAPH = LINKS["graph"]
REFERENCE = load_canonical_reference()
REVOKED = load_revoked_ids()
OTX = rr.SOURCE_OTX
RI, RC, RM, RA, RT, RS = (
    rl.REPORTS_INDICATOR,
    rl.REPORTS_CVE,
    rl.REPORTS_MALWARE,
    rl.REPORTS_ACTOR,
    rl.REPORTS_TECHNIQUE,
    rl.STATES_TARGETED_SECTOR,
)
TYPES = rl.THREAT_REPORT_LINK_TYPES
# The targets the iMac graph held (fixture): what the writer's MATCH finds.
EXISTING: Dict[str, Set[str]] = {
    RM: {m["name"] for m in GRAPH["malware"]},
    RA: {a["name"] for a in GRAPH["threat_actors"]},
    RT: set(GRAPH["techniques"]),
    RS: set(GRAPH["sectors"]),
}
TARGET_FIELD = {RM: "name", RA: "name", RT: "mitre_id", RS: "sector"}


def _config() -> Any:
    """The ``config`` module the sector rule reads now (``report_links`` imports it when called; another test may have
    imported it again)."""
    import config

    return config


def _imac_context(**kw: Any) -> rl.LinkContext:
    """The link context of the iMac graph of 2026-11-26: the folded-family read returns MITRE nodes and nodes with
    ``merged_from`` (``CYPHER_FOLDED_FAMILIES_READ``), the actor read every actor."""
    kw.setdefault("reference", REFERENCE)
    kw.setdefault("revoked", REVOKED)
    kw.setdefault("malware_rows", [m for m in GRAPH["malware"] if m["mitre"] or m["merged_from"]])
    kw.setdefault("actor_rows", GRAPH["threat_actors"])
    return rl.build_link_context(**kw)


CTX = _imac_context()


def _pr4_record(name: str) -> Tuple[Dict[str, Any], str]:
    payload = json.loads((PR4 / f"alienvault_otx_{name}.json").read_text("utf-8"))
    row = payload["event_report_index_row"]["EventReport"]
    record = rr.record_from_content(row["content"])
    assert record is not None
    return record, str(row["event_id"])


def _links_record(record_id: str) -> Tuple[Dict[str, Any], str]:
    entry = LINKS["records"][f"{OTX}:{record_id}"]
    return entry["record"], str(entry["misp_event_id"])


def _plan(record: Mapping[str, Any], event: str = "137", ctx: rl.LinkContext = CTX, **kw: Any) -> rl.ReportLinkPlan:
    return rl.plan_links(record, ctx, misp_event_ids=[event], **kw)


def _changed(record: Mapping[str, Any], **fields: Any) -> Dict[str, Any]:
    """Constructed: *record* with *fields* replaced, normalised again (``build_record``)."""
    given = {k: v for k, v in record.items() if k not in ("schema", "source", "record_ref", "digest")}
    given.update(fields)
    return rr.build_record(OTX, given, max_indicators=rr.INDICATORS_HARD_MAX)


def _targets(links: rl.TypeLinks) -> List[str]:
    return [row[TARGET_FIELD[links.rel_type]] for row in links.rows]


def _write(links: rl.TypeLinks) -> Tuple[List[Dict[str, Any]], Dict[str, int]]:
    """The rows the writer's MATCH keeps (their target exists on the iMac graph) and the counters it then writes."""
    field = TARGET_FIELD[links.rel_type]
    written = [row for row in links.rows if row[field] in EXISTING[links.rel_type]]
    return written, rl.linked_counters(links, [row["members"] for row in written], len(written))


def _cited(links: rl.TypeLinks) -> Dict[str, Optional[List[str]]]:
    return {row[TARGET_FIELD[links.rel_type]]: row[rl.CITED_LISTS[links.rel_type]] for row in links.rows}


# --------------------------------------------------------------------------- every row states its record


@pytest.mark.parametrize("name", sorted(p.stem[len("alienvault_otx_") :] for p in PR4.glob("alienvault_otx_*.json")))
def test_every_row_carries_its_record_s_provenance_and_the_type_s_version(name):
    record, event = _pr4_record(name)
    plan = _plan(record, event)
    assert list(plan.types) == list(TYPES) and plan.label == "ThreatReport"
    assert plan.link_versions == [f"{t}:{plan.types[t].link_version}" for t in TYPES]
    assert plan.link_rules == CTX.link_rules("ThreatReport")
    for rel_type, links in plan.types.items():
        key_fields = {field for _prop, field in rl.LINK_TARGETS[rel_type].keys}
        cited = {rl.CITED_LISTS[rel_type]} if rel_type in rl.CITED_LISTS else set()
        for row in links.rows:
            assert set(row) == key_fields | cited | {
                "members",
                "record_ref",
                "source",
                "misp_event_ids",
                "match_type",
                "confidence",
                "tlp",
                "link_version",
            }
            assert row["record_ref"] == record["record_ref"] and row["source"] == OTX
            assert row["misp_event_ids"] == [event] and row["tlp"] == record["tlp"]
            assert (row["match_type"], row["confidence"]) == ("source_report", 1.0)
            assert row["link_version"] == links.link_version and re.fullmatch(r"[0-9a-f]{16}", links.link_version)
            assert row["members"] and all(0 <= m < links.members for m in row["members"])


# --------------------------------------------------------------------------- T5-4 CVEs from cve_ids, capped flag


def test_t5_4_a_capped_record_links_the_cve_its_list_left_out():
    """``alienvault_otx:68b9d266…`` lists 2,000 of its 3,833 indicators; CVE-2023-42793 is in ``cve_ids`` only."""
    record, event = _pr4_record("otx_capped_cve_beyond_cap")
    plan = _plan(record, event)
    assert plan.capped and (plan.indicator_count, plan.indicators_listed) == (3833, 2000)
    assert ["vulnerability", "CVE-2023-42793"] not in record["indicators"]
    cves = plan.types[RC]
    assert [row["cve_id"] for row in cves.rows] == ["CVE-2023-42793"] and cves.members == 1
    indicators = plan.types[RI]
    assert len(indicators.rows) == indicators.members == indicators.counters["indicator_keys"] == 2000
    assert indicators.counters["indicators_unkeyable"] == 0
    assert not [row for row in indicators.rows if "42793" in row["value"]]
    assert indicators.inputs["capped"] is True


def test_t5_4_a_cve_id_keys_as_the_graph_keys_it_and_a_vulnerability_pair_links_no_indicator():
    record, _event = _pr4_record("otx_cve_revoked_technique")
    assert ["vulnerability", "CVE-2025-14847"] in record["indicators"]
    plan = _plan(_changed(record, cve_ids=["cve-2025-14847", "CVE-2025-14847"]))
    assert [row["cve_id"] for row in plan.types[RC].rows] == ["CVE-2025-14847"]
    assert [row["value"] for row in plan.types[RI].rows if "cve" in row["value"].lower()] == []
    assert plan.types[RI].counters == {"indicator_keys": 4, "indicators_unkeyable": 0}


# --------------------------------------------------------------------------- T5-5 a revised record replaces its links


def test_t5_5_a_record_revised_to_no_indicators_plans_none_and_no_join():
    """``alienvault_otx:6ad96472…`` lists no indicator in revision 2. Revision 1 (constructed: 9 documentation
    addresses) plans 9 Indicator rows; revision 2 none, under another version, so the writer's token delete removes
    the old links. Both are uncapped: no join."""
    record, event = _pr4_record("otx_revised_to_zero_indicators")
    assert record["indicators"] == [] and record["indicator_count"] == 0
    revision_1 = _changed(record, indicators=[["ip-dst", f"198.51.100.{n}"] for n in range(1, 10)], indicator_count=9)
    first, second = _plan(revision_1, event), _plan(record, event)
    assert [(row["indicator_type"], row["value"]) for row in first.types[RI].rows] == [
        ("ipv4", f"198.51.100.{n}") for n in range(1, 10)
    ]
    assert second.types[RI].rows == () and second.types[RI].counters["indicator_keys"] == 0
    assert not first.capped and not second.capped
    assert first.version_of(RI) != second.version_of(RI)
    assert [first.version_of(t) for t in TYPES if t != RI] == [second.version_of(t) for t in TYPES if t != RI]


# --------------------------------------------------------------------------- T5-6 an uncapped record: its list only


def test_t5_6_an_uncapped_record_links_its_listed_pairs():
    """``alienvault_otx:6afd5a8a…`` (event 245) lists 15 pairs and no item edge cites it: the plan reads the record
    and the context only, never an item's ``source_refs``, so its 15 pairs are its 15 links: 14 Indicators and the
    CVE of its ``vulnerability`` pair (from ``cve_ids``)."""
    record, event = _links_record("6afd5a8a1dc37870181386de")
    assert event == "245" and len(record["indicators"]) == 15 == record["indicator_count"]
    plan = _plan(record, event)
    assert not plan.capped
    rows = plan.types[RI].rows
    assert len(rows) == 14 == plan.types[RI].counters["indicator_keys"]
    pairs = [(t, v) for t, v in record["indicators"] if t != "vulnerability"]
    assert {(r["indicator_type"], r["value"]) for r in rows} == {gmk.record_pair_key(t, v) for t, v in pairs}
    assert [r["cve_id"] for r in plan.types[RC].rows] == ["CVE-2026-84869"] == record["cve_ids"]
    empty = rl.build_link_context(reference=None, revoked=RevokedAttackIds())
    assert rl.plan_links(record, empty, misp_event_ids=[event]).types[RI].rows == rows


def test_a_pair_keys_to_the_indicator_of_the_value_misp_stores():
    """``alienvault_otx:6389edf4…`` was written before the collector refanged a value: it lists the defanged URL, MISP
    and the graph hold the refanged one, which the plan names (``record_pair_key``, never the graph key of the value
    as listed). Constructed: an ``ip-dst`` sent as a /32 block, which MISP stores as the address."""
    record, event = _pr4_record("otx_defanged_url")
    defanged, refanged = "https://bashupload.com/uCiPm/SENT_Kill[.]zip", "https://bashupload.com/uCiPm/SENT_Kill.zip"
    assert ["url", defanged] in record["indicators"]
    values = [row["value"] for row in _plan(record, event).types[RI].rows]
    assert refanged in values and defanged not in values
    rows = _plan(_changed(record, indicators=[["ip-dst", "198.51.100.7/32"]])).types[RI].rows
    assert [(row["indicator_type"], row["value"]) for row in rows] == [("ipv4", "198.51.100.7")]


def test_the_first_pair_of_a_key_wins_and_unkeyable_pairs_are_counted():
    """``alienvault_otx:5d8dcf19…`` (99 pairs, 94 keys: five URLs listed again with an upper-case host), plus
    constructed pairs the sync makes no Indicator of."""
    record, _event = _pr4_record("otx_url_host_case_fold")
    plan = _plan(record)
    values = [row["value"] for row in plan.types[RI].rows]
    assert len(values) == 94 == len(set(values)) and plan.types[RI].counters["indicators_unkeyable"] == 0
    assert values.count("http://setseta.com/set.exe") == 1, "two spellings, one key"
    extra = [["text", "T1059.001 - PowerShell"], ["threat-actor", "APT28"]]
    plan = _plan(_changed(record, indicators=record["indicators"] + extra, indicator_count=101))
    assert plan.types[RI].counters == {"indicator_keys": 94, "indicators_unkeyable": 2}
    small = rl.build_link_context(reference=None, revoked=REVOKED, max_value_bytes=64)
    plan = rl.plan_links(_changed(record, indicators=[["url", "https://e.example/" + "a" * 100]]), small)
    assert plan.types[RI].counters == {"indicator_keys": 0, "indicators_unkeyable": 1}


# --------------------------------------------------------------------------- T5-7 actors


def test_t5_7_a_name_resolves_by_its_key():
    record, event = _pr4_record("otx_actor_malware_energy")
    actors = _plan(record, event).types[RA]
    assert _targets(actors) == ["cyberav3ngers"] and _cited(actors) == {"cyberav3ngers": None}
    assert actors.notes["resolved_by_name"] == 1 and actors.counters["actor_names"] == ["CyberAv3ngers"]


def test_t5_7_conti_resolves_by_its_key_or_on_the_imac_through_the_reference():
    """``Conti`` (``alienvault_otx:68db677b…``): on a graph with a ``conti`` actor node it resolves by its key; the iMac
    graph had merged that node into ``wizard spider`` (whose ``merged_from`` holds ``conti``), which the canonical
    reference names, so there it resolves in step 2."""
    record, event = _pr4_record("otx_actor_malware_industries")
    assert record["adversary"] == "Conti" and "Conti - S0575" in record["malware_families"]
    imac = _plan(record, event).types[RA]
    assert _targets(imac) == ["wizard spider"] and _cited(imac) == {"wizard spider": ["Conti"]}
    assert imac.notes["resolved_by_canonical"] == 1
    with_node = _imac_context(actor_rows=GRAPH["threat_actors"] + [{"name": "conti", "merged_from": None}])
    named = _plan(record, event, ctx=with_node).types[RA]
    assert _targets(named) == ["conti"] and _cited(named) == {"conti": None} and named.notes["resolved_by_name"] == 1


@pytest.mark.parametrize(
    "record_id, adversary, targets",
    [
        ("6ada5f1e04fbf3494e4114a7", "UAC-0099, Sandworm", {"uac-0099": None, "sandworm team": ["Sandworm"]}),
        ("6ad8db024c84442cd0085496", "INC Ransom, The Gentlemen", {"inc ransom": None, "the gentlemen": None}),
    ],
)
def test_t5_7_a_composite_adversary_gives_two_names(record_id, adversary, targets):
    record, event = _links_record(record_id)
    assert record["adversary"] == adversary
    actors = _plan(record, event).types[RA]
    assert actors.members == 2 and _cited(actors) == targets
    written, counters = _write(actors)
    assert len(written) == 2 and counters == {"actors_linked": 2, "unresolved_actors": 0}
    assert actors.counters["actor_names"] == [n.strip() for n in adversary.split(",")]


def test_t5_7_a_description_names_no_actor():
    record, event = _links_record("67cc2ca27d4672d04ef4eb01")
    assert record["adversary"] == "Multiple Russian state-backed groups"
    actors = _plan(record, event).types[RA]
    assert actors.rows == () and actors.members == 0
    assert actors.counters == {"actor_names": None, "actor_names_dropped": 0}


def test_t5_7_a_name_the_reference_lists_as_no_actor_is_dropped_and_counted():
    record, event = _links_record("69f36a0940fe2fa665ebe32e")
    assert record["adversary"] == "ClickFix" and REFERENCE.is_not_actor("ClickFix")
    actors = _plan(record, event).types[RA]
    assert actors.rows == () and actors.members == 0
    assert actors.counters == {"actor_names": None, "actor_names_dropped": 1}


def test_t5_7_a_name_the_pulse_also_lists_as_its_malware_is_dropped_and_counted():
    """``Stanley`` (``alienvault_otx:69772b44…``) is the pulse's adversary and its malware family; the reference does
    not resolve it to an actor."""
    record, event = _pr4_record("otx_cve_revoked_technique")
    assert record["adversary"] == "Stanley" and record["malware_families"] == ["Stanley"]
    actors = _plan(record, event).types[RA]
    assert actors.rows == () and actors.counters == {"actor_names": None, "actor_names_dropped": 1}


def test_t5_7_an_unresolved_name_is_counted_after_the_write():
    """``Godfather Tech`` (``alienvault_otx:6b088071…``) names no actor node of the iMac graph and no canonical actor."""
    record, event = _links_record("6b0880718d39da854175cfda")
    actors = _plan(record, event).types[RA]
    assert actors.members == 1 and actors.unresolvable == 1 and actors.rows == ()
    assert _write(actors)[1] == {"actors_linked": 0, "unresolved_actors": 1}


def _sandworm_record() -> Dict[str, Any]:
    record, _event = _links_record("6ada5f1e04fbf3494e4114a7")
    return _changed(record, adversary="Sandworm")


def test_t5_7_the_resolution_order_is_name_canonical_merged_from():
    """Constructed actor nodes: the node of the name's key wins over the canonical actor's, which wins over a node
    whose ``merged_from`` holds the key. No step reads ``aliases``."""
    record = _sandworm_record()

    def target(actor_rows, reference=REFERENCE):
        ctx = rl.build_link_context(reference=reference, revoked=REVOKED, actor_rows=actor_rows)
        actors = rl.plan_links(record, ctx).types[RA]
        return _targets(actors), {k: v for k, v in actors.notes.items() if v}

    team = {"name": "sandworm team", "merged_from": ["sandworm"]}
    assert target([{"name": "sandworm", "merged_from": None}, team]) == (["sandworm"], {"resolved_by_name": 1})
    assert target([team]) == (["sandworm team"], {"resolved_by_canonical": 1})
    assert target([team], reference=None) == (["sandworm team"], {"resolved_by_merged_from": 1})
    other = {"name": "voodoo bear", "merged_from": "sandworm"}  # a scalar, as APOC's combine can leave it
    assert target([team, other], reference=None) == ([], {})
    ctx = rl.build_link_context(reference=None, revoked=REVOKED, actor_rows=[team, other])
    assert ctx.actor_merged_ambiguous == 1 and "sandworm" not in ctx.actor_merged_into
    aliased = {"name": "sandworm team", "merged_from": None, "aliases": ["Sandworm"]}
    assert target([aliased], reference=None) == ([], {})


def test_t5_7_two_names_of_one_actor_are_one_link_citing_both():
    record = _changed(_sandworm_record(), adversary="Sandworm, FROZENBARENTS")
    actors = _plan(record).types[RA]
    assert actors.members == 2 and len(actors.rows) == 1
    assert actors.rows[0]["name"] == "sandworm team" and actors.rows[0]["members"] == [0, 1]
    assert actors.rows[0]["cited_names"] == ["FROZENBARENTS", "Sandworm"]


# --------------------------------------------------------------------------- T5-8 malware: the step 9b rule


def test_t5_8_attack_suffixed_families_link_the_nodes_the_imac_held():
    """``alienvault_otx:68db677b…``: the suffixed names find the ATT&CK nodes by their name without the id; the
    names as given are tried as well (as step 9b does) and are no node on the iMac."""
    record, event = _pr4_record("otx_actor_malware_industries")
    malware = _plan(record, event).types[RM]
    written, counters = _write(malware)
    assert {row["name"]: row["cited_names"] for row in written} == {
        "cobalt strike": ["Cobalt Strike - S0154"],
        "conti": ["Conti - S0575"],
        "ryuk": ["Ryuk - S0446"],
        "trickbot": ["TrickBot - S0266"],
        "tspy_trickload": None,
        "totbrick": None,
    }
    assert counters == {"malware_linked": 6, "unresolved_malware": 0}
    assert {"cobalt strike - s0154", "conti - s0575", "ryuk - s0446", "trickbot - s0266"} <= set(_targets(malware))
    assert malware.counters["malware_names"] == record["malware_families"]


def test_t5_8_finfisher_resolves_through_the_suffix_strip():
    record, event = _links_record("6b0880718d39da854175cfda")
    malware = _plan(record, event).types[RM]
    written, counters = _write(malware)
    assert [row["name"] for row in written] == ["finfisher", "flying eagle"]
    assert written[0]["cited_names"] == ["FinFisher - S0182"]
    assert counters == {"malware_linked": 2, "unresolved_malware": 5}, "FinSpy, Galaxy V6, ... are no node"


def test_t5_8_qbot_links_qbot_never_qakbot():
    """``alienvault_otx:6adf5e6a…`` names ``QBot`` and ``QakBot - S0650``. The iMac's ``qakbot`` node lists ``QBot``
    among its aliases; the rule never reads them, so ``QBot`` links ``qbot`` and only ``QakBot - S0650`` links
    ``qakbot``."""
    record, event = _links_record("6adf5e6a54877322e0ed8a09")
    (qakbot,) = [m for m in GRAPH["malware"] if m["name"] == "qakbot"]
    assert "QBot" in qakbot["aliases"]
    malware = _plan(record, event).types[RM]
    families = list(dict.fromkeys(name.lower() for name in record["malware_families"]))
    by_member = {
        families[m]: [row["name"] for row in malware.rows if m in row["members"]] for m in range(len(families))
    }
    assert by_member["qbot"] == ["qbot"]
    assert by_member["qakbot - s0650"] == ["qakbot - s0650", "qakbot"]
    assert _cited(malware)["qakbot"] == ["QakBot - S0650"] and _cited(malware)["qbot"] is None


def test_t5_8_a_placeholder_family_has_no_target():
    """``alienvault_otx:68af2b56…`` names ``Banking Trojan`` and ``Spyware``; ``spyware`` is a placeholder name."""
    record, event = _links_record("68af2b5648f9ceb82d43d3b9")
    malware = _plan(record, event).types[RM]
    assert _targets(malware) == ["banking trojan"] and malware.unresolvable == 1
    assert malware.notes["placeholder_families"] == 1 and malware.counters["malware_names"] == [
        "Banking Trojan",
        "Spyware",
    ]
    assert _write(malware)[1] == {"malware_linked": 1, "unresolved_malware": 1}


@pytest.mark.parametrize(
    "family, folded, variants",
    [
        ("cobalt strike - s0154", {}, ["cobalt strike - s0154", "cobalt strike"]),
        ("njrat  -  s0385 ", {}, ["njrat  -  s0385 ", "njrat"]),
        ("qbot", {}, ["qbot"]),
        # the step strips the id of any name, and its placeholder list drops the base ``unknown``
        ("unknown - s0154", {}, ["unknown - s0154"]),
        ("spyware", {}, []),
        ("", {}, []),
        ("agenttesla - s0331", {"agenttesla - s0331": "agent tesla", "agenttesla": "agent tesla"}, ["agent tesla"]),
        ("agenttesla", {"agenttesla": "agent tesla"}, ["agent tesla"]),
        ("cobalt strike - s0154x", {}, ["cobalt strike - s0154x"]),
    ],
)
def test_t5_8_the_variants_are_step_9b_s(family, folded, variants):
    assert rl.family_variants(family, folded) == variants


def test_t5_8_the_mirror_uses_step_9b_s_pattern_names_and_placeholders():
    """The plan mirrors step 9b's Cypher: the same suffix pattern, the same lower-trim of the family and the same
    placeholder list. Since 2026-12-19 (S2c) step 9b is the link compiler's g9b (K6, ``link_kinds``), pinned here."""
    import link_compiler as lc
    import link_kinds as lk
    from attack_software_names import CYPHER_SOFTWARE_ID_SUFFIX, cypher_family_name_variants

    body = {g.gid: g.body for g in lc.get_kind(lk.K6).generators}["g9b"]
    assert cypher_family_name_variants("toLower(trim(_k6b_fam))") in body
    assert 'WHERE _k6b_name <> "" AND NOT _k6b_name IN $placeholders ' in body
    assert "MATCH (e:Malware {name: _k6b_name}) " in body
    assert "aliases" not in body.split("MATCH (e:Malware {name: _k6b_name})")[1]
    # No label: one row with the count of the entries not of the entry form (a read of the entries gives a row on Neo4j,
    # whatever it finds; without one it fails the plan pass, 0.8).
    reads = MagicMock(side_effect=lambda query, params=None: [{"malformed": 0}] if " AS malformed" in query else [])
    values = lk.read_k6_params(MagicMock(run_strict=reads))
    assert values["placeholders"] == sorted(_REJECTED_PLACEHOLDER_NAMES)
    assert values["software_id_suffix"] == CYPHER_SOFTWARE_ID_SUFFIX
    assert rl._SOFTWARE_ID_SUFFIX_RE.pattern == CYPHER_SOFTWARE_ID_SUFFIX


def test_t5_8_a_folded_family_links_the_node_it_was_folded_into():
    """Constructed: the twin merge folded ``agenttesla`` into the ATT&CK node ``agent tesla``
    (``folded_family_names`` of the folded-family read); a pulse naming ``AgentTesla`` links that node."""
    record, _event = _pr4_record("otx_actor_malware_energy")
    record = _changed(record, malware_families=["AgentTesla"], adversary=None)
    rows = [{"name": "agent tesla", "merged_from": ["agenttesla - s0331"], "mitre": True}]
    ctx = rl.build_link_context(reference=REFERENCE, revoked=REVOKED, malware_rows=rows)
    assert ctx.folded_families == {"agenttesla": "agent tesla", "agenttesla - s0331": "agent tesla"}
    malware = rl.plan_links(record, ctx).types[RM]
    assert _cited(malware) == {"agent tesla": ["AgentTesla"]}
    assert _cited(_plan(record).types[RM]) == {"agenttesla": None}, "without the fold: the name as given"


def test_t5_8_case_variants_of_one_family_are_one_member():
    record, _event = _pr4_record("otx_actor_malware_energy")
    malware = _plan(
        _changed(record, malware_families=["QBot", "Qbot", "Cobalt Strike", "Cobalt Strike - S0154"])
    ).types[RM]
    assert malware.members == 3
    assert {row["name"]: (row["members"], row["cited_names"]) for row in malware.rows} == {
        "cobalt strike": ([0, 1], ["Cobalt Strike - S0154"]),
        "cobalt strike - s0154": ([1], None),
        "qbot": ([2], None),
    }
    assert malware.counters["malware_names"] == ["Cobalt Strike", "Cobalt Strike - S0154", "QBot", "Qbot"]


# --------------------------------------------------------------------------- T5-9 techniques


def test_t5_9_a_revoked_id_links_its_successor_and_cites_the_stated_id():
    record, event = _pr4_record("otx_cve_revoked_technique")
    assert "T1562.001" in record["attack_ids"] and REVOKED.technique_successor("T1562.001") == "T1685"
    techniques = _plan(record, event).types[RT]
    assert _cited(techniques)["T1685"] == ["T1562.001"] and "T1562.001" not in _cited(techniques)
    assert techniques.counters["revoked_ids_translated"] == 1
    assert techniques.counters["technique_ids"] == ["T1008", "T1176", "T1185", "T1539", "T1685"]
    assert _write(techniques)[1] == {"techniques_linked": 5, "unresolved_techniques": 0, "revoked_ids_translated": 1}


def test_t5_9_a_translation_to_a_technique_without_a_node_is_not_counted_once_written():
    """Review fix 2026-11-28 (17i failed on the live graph: 973 planned translations, 966 cited on links): a revoked id
    whose successor has no Technique node (T1441 -> T1475, ATT&CK Mobile) has no link to cite it, so the node's
    ``revoked_ids_translated`` counts the translations of the techniques written only. Constructed on the PR4 record
    of T5-9; the plan still counts both translations (its counter is the record's statement)."""
    assert REVOKED.technique_successor("T1441") == "T1475" and "T1475" not in EXISTING[RT]
    assert "T1685" in EXISTING[RT]
    record, _event = _pr4_record("otx_cve_revoked_technique")
    techniques = _plan(_changed(record, attack_ids=["T1562.001", "T1441"])).types[RT]
    assert _cited(techniques) == {"T1685": ["T1562.001"], "T1475": ["T1441"]}
    assert techniques.counters["revoked_ids_translated"] == 2
    written, counters = _write(techniques)
    assert [row["mitre_id"] for row in written] == ["T1685"]
    assert counters == {"techniques_linked": 1, "unresolved_techniques": 1, "revoked_ids_translated": 1}
    # what 17i compares: the cited ids of the links written that name another technique
    assert counters["revoked_ids_translated"] == sum(
        len([c for c in row["cited_ids"] or [] if c != row["mitre_id"]]) for row in written
    )
    # a link of the type written, none linked: no translation
    none = rl.linked_counters(techniques, [], 0)
    assert none == {"techniques_linked": 0, "unresolved_techniques": 2, "revoked_ids_translated": 0}
    # the other types' counters gain no key
    assert set(rl.linked_counters(_plan(record).types[RC], [], 0)) == {"cves_linked", "unresolved_cves"}


def test_t5_9_tactic_ids_are_kept_and_not_linked():
    record, event = _pr4_record("otx_tactic_ids")
    techniques = _plan(record, event).types[RT]
    assert techniques.counters["cited_tactic_ids"] == ["TA0009", "TA0010"]
    assert _targets(techniques) == ["T1102", "T1552.005"] and techniques.members == 2
    assert techniques.counters["invalid_attack_ids"] is None


def test_t5_9_a_mobile_id_is_unresolved():
    """``alienvault_otx:68e93aa6…`` states T1464 (ATT&CK Mobile, no node, B36) and the revoked T1031."""
    record, event = _pr4_record("otx_mobile_technique_id")
    techniques = _plan(record, event).types[RT]
    assert "T1464" in _targets(techniques) and _cited(techniques)["T1543.003"] == ["T1031"]
    written, counters = _write(techniques)
    assert "T1464" not in [row["mitre_id"] for row in written]
    assert counters == {"techniques_linked": 6, "unresolved_techniques": 1, "revoked_ids_translated": 1}


def test_t5_9_two_revoked_ids_of_one_successor_count_two_translations():
    """Constructed: T1031 and T1050 were both replaced by T1543.003; T1562.001 by T1685."""
    assert {REVOKED.technique_successor(t) for t in ("T1031", "T1050")} == {"T1543.003"}
    record, _event = _pr4_record("otx_mobile_technique_id")
    techniques = _plan(_changed(record, attack_ids=["T1031", "T1050", "T1562.001"])).types[RT]
    assert _cited(techniques) == {"T1543.003": ["T1031", "T1050"], "T1685": ["T1562.001"]}
    assert techniques.counters["revoked_ids_translated"] == 3 == sum(len(v or []) for v in _cited(techniques).values())


def test_t5_9_a_revoked_id_and_its_successor_give_one_link_citing_both():
    record, _event = _pr4_record("otx_cve_revoked_technique")
    techniques = _plan(_changed(record, attack_ids=record["attack_ids"] + ["T1685"])).types[RT]
    assert [row["mitre_id"] for row in techniques.rows].count("T1685") == 1
    assert _cited(techniques)["T1685"] == ["T1562.001", "T1685"]
    assert techniques.counters["revoked_ids_translated"] == 1 and techniques.members == 5


def test_t5_9_ids_are_read_upper_case_and_other_values_are_invalid():
    record, _event = _pr4_record("otx_tactic_ids")
    stated = ["t1102", "T1102", "T12345", "TA00", "Initial Access", "T1059.0001", "ta0001", "T1059.001"]
    techniques = _plan(_changed(record, attack_ids=stated)).types[RT]
    assert _cited(techniques) == {"T1059.001": None, "T1102": None}
    assert techniques.counters["invalid_attack_ids"] == ["Initial Access", "T1059.0001", "T12345", "TA00"]
    assert techniques.counters["cited_tactic_ids"] == ["TA0001"]
    many = [f"TA{n:04d}" for n in range(1, 61)]
    assert _plan(_changed(record, attack_ids=many)).types[RT].counters["cited_tactic_ids"] == many[:50]


# --------------------------------------------------------------------------- T5-10 sectors


def test_t5_10_industries_state_their_sectors_with_the_industries_cited():
    record, event = _pr4_record("otx_actor_malware_industries")
    assert record["industries"] == ["Education", "Energy", "Finance", "Government", "Healthcare"]
    sectors = _plan(record, event).types[RS]
    assert _cited(sectors) == {"energy": ["Energy"], "finance": ["Finance"], "healthcare": ["Healthcare"]}
    stated = [
        "Banking",
        "Finance",
        "Financial Services",
        "Gas",
        "Oil",
        "Oil and Gas",
        "Pharmacy",
        "Retail",
        "Utilities",
    ]
    sectors = _plan(_changed(record, industries=stated)).types[RS]
    assert _cited(sectors) == {
        "finance": ["Banking", "Finance", "Financial Services"],
        "energy": ["Gas", "Oil", "Utilities"],
        "healthcare": ["Pharmacy"],
    }
    assert _plan(_changed(record, industries=["Oil and Gas"])).types[RS].rows == ()


def test_t5_10_global_is_never_a_target_and_at_most_20_industries_are_cited(monkeypatch):
    record, _event = _pr4_record("otx_actor_malware_industries")
    config = _config()
    table = {**config.OTX_INDUSTRY_ZONE_ALIASES, "worldwide": "global"}
    table.update({f"fintech {n:02d}": "finance" for n in range(25)})
    monkeypatch.setattr(config, "OTX_INDUSTRY_ZONE_ALIASES", table)
    assert config.otx_industry_zones(["Worldwide"]) == ["global"]
    industries = ["Worldwide", "Energy"] + [f"Fintech {n:02d}" for n in range(25)]
    sectors = _plan(_changed(record, industries=industries), ctx=_imac_context()).types[RS]
    assert _targets(sectors) == ["energy", "finance"]
    assert _cited(sectors)["finance"] == sorted(f"Fintech {n:02d}" for n in range(25))[:20]


def test_t5_10_the_rule_version_follows_the_industry_table(monkeypatch):
    record, _event = _pr4_record("otx_actor_malware_industries")
    before = _plan(record)
    config = _config()
    monkeypatch.setattr(config, "OTX_INDUSTRY_ZONE_ALIASES", {**config.OTX_INDUSTRY_ZONE_ALIASES, "power": "energy"})
    ctx = _imac_context()
    assert ctx.rule_versions[RS] != CTX.rule_versions[RS] and ctx.rule_versions[RS].startswith("sec-v1+ind:")
    assert {t: v for t, v in ctx.rule_versions.items() if t != RS} == {
        t: v for t, v in CTX.rule_versions.items() if t != RS
    }
    after = _plan(record, ctx=ctx)
    assert [t for t in TYPES if after.version_of(t) != before.version_of(t)] == [RS]
    assert after.link_rules != before.link_rules


# --------------------------------------------------------------------------- restricted reports


def test_a_restricted_report_keeps_its_links_and_states_no_text():
    """Constructed amber copy of ``alienvault_otx:68db677b…`` (Conti): the same targets; no cited names or industries
    on its rows and no stated name lists among its counters; its ids stay."""
    record, event = _pr4_record("otx_actor_malware_industries")
    record = _changed(record, attack_ids=record["attack_ids"] + ["T1086", "TA0002", "Not An Id"])
    white, amber = _plan(record, event), _plan(record, event, tlp="amber")
    assert (white.tlp, white.restricted, amber.tlp, amber.restricted) == ("white", False, "amber", True)
    for rel_type in TYPES:
        w, a = white.types[rel_type], amber.types[rel_type]
        assert [row["members"] for row in w.rows] == [row["members"] for row in a.rows]
        if rel_type in TARGET_FIELD:
            assert _targets(w) == _targets(a)
        assert all(row["tlp"] == "amber" for row in a.rows)
        assert w.link_version != a.link_version
    for rel_type in (RM, RA, RS):
        assert any(_cited(white.types[rel_type]).values())
        assert not any(_cited(amber.types[rel_type]).values())
    assert _cited(amber.types[RT]) == _cited(white.types[RT]) and any(_cited(amber.types[RT]).values())
    stated = rn.LINK_PHASE_STATED_LISTS["ThreatReport"]
    counters = {k: v for links in amber.types.values() for k, v in links.counters.items()}
    assert {k for k, v in counters.items() if v is None} >= stated
    assert counters["actor_names_dropped"] == 0 and counters["cited_tactic_ids"] == ["TA0002"]
    dumped = json.dumps([[links.rows, links.counters] for links in amber.types.values()])
    for text in ("Cobalt Strike - S0154", "Conti", "Energy", "Healthcare", "Not An Id"):
        assert text not in dumped, text


def test_a_restricted_version_digests_the_record_so_it_confirms_no_guessed_name():
    """Two amber records that state the same members (their descriptions differ) get different versions; two white
    ones the same: an amber version changes with every fact of its record."""
    record, event = _pr4_record("otx_actor_malware_industries")
    other = _changed(record, description="Another neutral description.")
    assert other["digest"] != record["digest"]
    assert _plan(record, event).link_versions == _plan(other, event).link_versions
    amber = [_plan(r, event, tlp="amber").link_versions for r in (record, other)]
    assert all(a != b for a, b in zip(amber[0], amber[1], strict=True))


def test_a_restricted_version_is_made_of_node_values_only_so_no_stated_name_is_an_input():
    """Review fix 2026-11-28: ``record_digest``, ``tlp``, ``misp_event_ids`` and the rule versions (``link_rules``)
    are all on a restricted node, so a version that also digested the stated names would let a graph reader confirm a
    guessed name the node withholds (try a name, compare with the edge's ``link_version``). A restricted version is
    therefore exactly ``link_version(type, rule version, None, tlp, events, record digest)``: two amber records that
    differ only in their stated names but carry the same digest (constructed) get the same versions; white ones do
    not."""
    record, event = _pr4_record("otx_actor_malware_industries")
    guessed = _changed(record, adversary="A Guessed Group", malware_families=["Guessed Loader"], industries=["Oil"])
    guessed["digest"] = record["digest"]
    plans = [_plan(r, event, tlp="amber") for r in (record, guessed)]
    assert plans[0].link_versions == plans[1].link_versions
    for rel_type in TYPES:
        assert plans[0].version_of(rel_type) == rl.link_version(
            rel_type, CTX.rule_versions[rel_type], None, "amber", [event], record["digest"]
        ), rel_type
    open_plans = [_plan(r, event) for r in (record, guessed)]
    assert {t for t in TYPES if open_plans[0].version_of(t) != open_plans[1].version_of(t)} == {RM, RA, RS}, (
        "an open record's version follows its stated members"
    )


@pytest.mark.parametrize(
    "tlp, gating", [(None, "white"), ("TLP:GREEN", "green"), ("tlp:unclear", "amber"), ("red", "red")]
)
def test_the_gating_tlp_is_the_node_s(tlp, gating):
    record, event = _pr4_record("otx_tactic_ids")
    plan = _plan(record, event, tlp=tlp)
    assert plan.tlp == gating and plan.restricted == (gating not in ("white", "green"))
    assert {row["tlp"] for links in plan.types.values() for row in links.rows} == {gating}


# --------------------------------------------------------------------------- link versions


def _versions(record: Mapping[str, Any], *, ctx: rl.LinkContext = CTX, tlp: Optional[str] = None, events=("137",)):
    plan = rl.plan_links(record, ctx, tlp=tlp, misp_event_ids=events)
    return {rel_type: links.link_version for rel_type, links in plan.types.items()}


def _differ(a: Mapping[str, str], b: Mapping[str, str]) -> Set[str]:
    return {rel_type for rel_type in TYPES if a[rel_type] != b[rel_type]}


def test_a_link_version_changes_exactly_when_its_type_s_inputs_rule_or_tlp_change():
    """On ``alienvault_otx:68db677b…`` (Conti; every type has members), one change at a time (constructed)."""
    record, _event = _pr4_record("otx_actor_malware_industries")
    base = _versions(record)
    url = "http://contirec7nchr45rx6ympez5rjldibnqzh7lsa56lvjvaeywhvoj3wad.onion/"
    cases = [
        ({"indicators": record["indicators"] + [["domain", "evil.example"]], "indicator_count": 3}, {RI}),
        # the same Indicator in another spelling: the keys, hence the inputs, are unchanged
        ({"indicators": record["indicators"] + [["url", url.replace("contirec7", "CONTIREC7")]]}, set()),
        ({"cve_ids": ["CVE-2021-44228"]}, {RC}),
        ({"malware_families": record["malware_families"] + ["Emotet"]}, {RM}),
        # a family that is also the adversary: the actor chain drops the adversary
        ({"adversary": "Conti, SomeCrew", "malware_families": record["malware_families"] + ["SomeCrew"]}, {RM, RA}),
        ({"adversary": "Conti, APT28"}, {RA}),
        ({"attack_ids": record["attack_ids"] + ["T1086"]}, {RT}),
        ({"attack_ids": record["attack_ids"] + [record["attack_ids"][0].lower()]}, set()),
        ({"attack_ids": record["attack_ids"] + ["TA0002"]}, {RT}),
        ({"industries": record["industries"] + ["Banking"]}, {RS}),
        ({"industries": record["industries"] + ["Legal"]}, set()),
        ({"description": "Another neutral description.", "title": "Another title", "tags": ["x"]}, set()),
        ({"targeted_countries": ["Canada"], "references": ["https://e.example/r"], "revision": 9}, set()),
    ]
    for fields, expected in cases:
        assert _differ(base, _versions(_changed(record, **fields))) == expected, fields
    # rule versions: each table moves its own type only
    other_ref = load_canonical_reference()
    object.__setattr__(other_ref, "not_actors", frozenset(other_ref.not_actors | {"somecrew"}))
    assert _differ(base, _versions(record, ctx=_imac_context(reference=other_ref))) == {RA}
    assert _differ(base, _versions(record, ctx=_imac_context(reference=None))) == {RA}
    revoked = RevokedAttackIds(loaded=True, version="2099.01.01", techniques=dict(REVOKED.techniques))
    assert _differ(base, _versions(record, ctx=_imac_context(revoked=revoked))) == {RT}
    # the graph state is no input: another actor or folded-family read keeps every version
    assert _differ(base, _versions(record, ctx=_imac_context(actor_rows=[], malware_rows=[]))) == set()
    # the gating TLP and the node's events: every type
    assert _differ(base, _versions(record, tlp="green")) == set(TYPES)
    assert _differ(base, _versions(record, events=("138",))) == set(TYPES)
    assert _differ(base, _versions(record, events=("137", "137"))) == set()


def test_rule_versions_name_their_tables():
    assert CTX.rule_versions == {
        RI: "keys-v1",
        RC: "cve-v1",
        RM: "mal-v1",
        RA: f"act-v1+ref:{rl.reference_version(REFERENCE)}",
        RT: f"tech-v1+rev:{REVOKED.version}",
        RS: CTX.rule_versions[RS],
        # 2026-11-28 (build spec PR6b-4 item 3): the advisory types name the text caps and the ICS sector tables
        rl.ADVISES_ON_CVE: f"adv-v1+caps:{text_caps.TEXT_CAPS_VERSION}",
        rl.STATES_DEPLOYMENT_SECTOR: f"dep-v1+{ics_sectors.ICS_SECTOR_TABLE_VERSION}",
    }
    assert re.fullmatch(r"sec-v1\+ind:[0-9a-f]{12}", CTX.rule_versions[RS])
    assert re.fullmatch(r"dep-v1\+ics-sectors-v1:[0-9a-f]{12}", CTX.rule_versions[rl.STATES_DEPLOYMENT_SECTOR])
    assert re.fullmatch(r"[0-9a-f]{12}", rl.reference_version(REFERENCE)) and REVOKED.loaded
    empty = rl.build_link_context(reference=None, revoked=RevokedAttackIds())
    assert empty.rule_versions[RA] == "act-v1+ref:none" and empty.rule_versions[RT] == "tech-v1+rev:none"
    # the reference's decisions make its version, not its file's version or path
    again = load_canonical_reference()
    object.__setattr__(again, "version", "2099.01.01")
    object.__setattr__(again, "path", "/elsewhere.json")
    assert again is not REFERENCE and rl.reference_version(again) == rl.reference_version(REFERENCE)
    object.__setattr__(again, "blocked", frozenset(again.blocked | {"sandworm"}))
    assert rl.reference_version(again) != rl.reference_version(REFERENCE)


def test_link_rules_and_stored_link_versions():
    assert CTX.link_rules("ThreatReport") == ";".join(f"{t}={CTX.rule_versions[t]}" for t in sorted(TYPES))
    assert CTX.link_rules("VulnerabilityAdvisory") == (
        f"ADVISES_ON_CVE={CTX.rule_versions[rl.ADVISES_ON_CVE]};"
        f"STATES_DEPLOYMENT_SECTOR={CTX.rule_versions[rl.STATES_DEPLOYMENT_SECTOR]}"
    )
    assert len(CTX.link_rules("ThreatReport")) < 600, "17e: a node string holds at most 600 characters"
    plan = _plan(_pr4_record("otx_tactic_ids")[0])
    assert rl.parse_link_versions(plan.link_versions) == {t: plan.version_of(t) for t in TYPES}
    assert rl.parse_link_versions(None) == {} and rl.parse_link_versions("REPORTS_CVE:abc") == {"REPORTS_CVE": "abc"}
    assert rl.parse_link_versions(["bad", ":x", "T:", 5]) == {}


# --------------------------------------------------------------------------- labels, schema, contract


def test_an_advisory_plans_its_two_link_types_and_another_source_raises():
    """2026-11-28 (build spec PR6b-4): a CISA ICS record plans ADVISES_ON_CVE and STATES_DEPLOYMENT_SECTOR (the
    advisory tests are ``tests/test_advisory_links.py``); ``plan_advisory_links`` refuses an OTX record."""
    payload = json.loads((PR4 / "cisa_ics_ics_medical_kind.json").read_text("utf-8"))
    advisory = rr.record_from_content(payload["event_report_index_row"]["EventReport"]["content"])
    plan = rl.plan_links(advisory, CTX, misp_event_ids=["201"])
    assert plan.label == "VulnerabilityAdvisory" and tuple(plan.types) == rl.VULNERABILITY_ADVISORY_LINK_TYPES
    assert plan.link_rules == CTX.link_rules("VulnerabilityAdvisory")
    assert rl.plan_advisory_links(advisory, CTX, misp_event_ids=["201"]) == plan
    with pytest.raises(ValueError):
        rl.plan_links({**advisory, "source": "nvd"}, CTX)
    with pytest.raises(ValueError):
        rl.plan_advisory_links(_pr4_record("otx_tactic_ids")[0], CTX)


def test_the_type_counters_are_the_link_phase_keys_of_a_threat_report():
    # 2026-11-28: per label (an advisory's ADVISES_ON_CVE writes cves_linked like a ThreatReport's REPORTS_CVE)
    for label, types in rl.LINK_TYPES.items():
        owned = [key for t in types for key in rl.TYPE_NODE_COUNTERS[t]] + list(rl.NODE_LINK_STATE)
        assert len(owned) == len(set(owned)), f"{label}: each key belongs to one type"
        # 2026-11-29: the settler's stamp is the one link-phase key the link writer does not write.
        assert rn.LINK_TLP_SETTLED not in owned
        assert set(owned) | {rn.LINK_TLP_SETTLED} == rn.LINK_PHASE_NODE_PROPS[label], label
    for rel_type, keys in rl.TYPE_NODE_COUNTERS.items():
        kind = rl.MEMBER_KINDS[rel_type]
        assert {f"{kind}_linked", f"unresolved_{kind}"} <= set(keys)
    record, _event = _pr4_record("otx_actor_malware_industries")
    for rel_type, links in _plan(record).types.items():
        assert set(links.counters) <= set(rl.TYPE_NODE_COUNTERS[rel_type])
    import run_misp_to_neo4j

    for label, types in rl.LINK_TYPES.items():
        source = rgc.LABEL_SOURCES[label]
        assert tuple(rl.MEMBER_KINDS[t] for t in types) == run_misp_to_neo4j.REPORT_MEMBER_KINDS[source], label


def test_the_link_types_are_those_the_checks_judge():
    for rel_type in TYPES:
        spec = rgc.REPORT_REL_SPEC[rel_type]
        assert (spec.start, spec.end) == ("ThreatReport", rl.LINK_TARGETS[rel_type].label)
        assert spec.match_types[rl.MATCH_TYPE] == rl.CONFIDENCE
    assert rgc.REPORT_REL_SPEC[RI].match_types[rl.BEYOND_LIST_MATCH_TYPE] == rl.BEYOND_LIST_CONFIDENCE
    assert set(rl.REPORT_LINK_TYPES) == set(rgc.REPORT_REL_TYPES)
    assert rl.STATED_TEXT_LISTS <= set(rgc.EDGE_TEXT_KEYS) and "cited_ids" not in rgc.EDGE_TEXT_KEYS
    # 2026-11-28: what a restricted report's links never hold is the checks' edge text (17f), type by type
    assert set().union(*rl.RESTRICTED_EDGE_TEXT.values()) == set(rgc.EDGE_TEXT_KEYS)
    for rel_type in rl.VULNERABILITY_ADVISORY_LINK_TYPES:
        spec = rgc.REPORT_REL_SPEC[rel_type]
        assert (spec.start, spec.end) == ("VulnerabilityAdvisory", rl.LINK_TARGETS[rel_type].label)
        assert dict(spec.match_types) == {rl.MATCH_TYPE: rl.CONFIDENCE}


def test_report_links_are_no_sector_evidence():
    """§3.5 / B1: neither the report link types nor their evidence labels enter the sector-evidence tables
    (``sector_evidence.LABEL_CONFIDENCE`` / ``STATEMENT_LABELS``, ``graph_shape_checks.SECTOR_LINK_TYPES``), and no
    link statement takes its provenance from the items' per-sector feeds (``relationship_provenance.zone_prov_with``):
    ``STATES_TARGETED_SECTOR`` is the report's statement, never a ``TARGETS`` label."""
    from graph_shape_checks import SECTOR_LINK_TYPES
    from relationship_provenance import zone_prov_with
    from sector_evidence import LABEL_CONFIDENCE, STATEMENT_LABELS

    labels = {rl.MATCH_TYPE, rl.BEYOND_LIST_MATCH_TYPE}
    assert not labels & set(LABEL_CONFIDENCE)
    assert not labels & {label for by_feed in STATEMENT_LABELS.values() for label in by_feed.values()}
    assert not set(rl.REPORT_LINK_TYPES) & (set(STATEMENT_LABELS) | set(SECTOR_LINK_TYPES.values()))
    tree_names = re.findall(r"\b\w+\b", (SRC / "report_links.py").read_text(encoding="utf-8"))
    assert "zone_prov_with" not in tree_names and "sector_evidence" not in tree_names
    # the names zone_prov_with binds per sector (the feeds that gave it, their references and events, the feeds that
    # stated it) appear in no link statement
    per_sector = {"_feeds", "_prov_refs", "_prov_events", "_stated_by", "zone_name"}
    assert per_sector <= set(re.findall(r"\b(_?[a-z_]+)\b", zone_prov_with("n", "['energy']")))
    for name, statement in rl.REPORT_LINK_STATEMENTS.items():
        assert not per_sector & set(re.findall(r"\b(_?[a-z_]+)\b", statement)), name


def test_linked_counters_count_a_member_once_whatever_its_targets():
    record, _event = _pr4_record("otx_actor_malware_industries")
    malware = _plan(record).types[RM]
    assert malware.members == 6 and len(malware.rows) == 10
    assert rl.linked_counters(malware, [[0], [0], 3, None, True, False, [99], [-1], ["2"]], 4) == {
        "malware_linked": 4,
        "unresolved_malware": 4,
    }, "a member is an index of the plan's own members; True is no index"


def test_a_stated_name_over_its_cap_is_linked_and_left_out_of_the_name_lists():
    """Constructed: an adversary name of 238 characters (the record keeps adversary texts up to 500): it is a member
    and links, but no node or edge list holds it (17e caps the graph's list items)."""
    long_name = "Longname" + "x" * 230
    record = _changed(_sandworm_record(), adversary=f"Sandworm, {long_name}")
    ctx = _imac_context(actor_rows=GRAPH["threat_actors"] + [{"name": long_name.lower(), "merged_from": None}])
    actors = _plan(record, ctx=ctx).types[RA]
    assert actors.members == 2 and _cited(actors) == {"sandworm team": ["Sandworm"], long_name.lower(): None}
    assert actors.counters["actor_names"] == ["Sandworm"]
    assert rl.STATED_NAME_MAX_CHARS == 200 < len(long_name)


# --------------------------------------------------------------------------- the link context and its read


class _Client:
    def __init__(self, rows):
        self.rows = rows
        self.calls = 0

    def report_link_context_rows(self):
        self.calls += 1
        return self.rows


def test_the_context_is_loaded_from_one_read(caplog):
    client = _Client(([m for m in GRAPH["malware"] if m["mitre"]], GRAPH["threat_actors"]))
    with caplog.at_level(logging.INFO, logger="report_links"):
        ctx = rl.load_link_context(client, reference=REFERENCE, revoked=REVOKED, max_value_bytes=99)
    assert client.calls == 1 and ctx is not None and ctx.max_value_bytes == 99
    assert ctx.actor_nodes == EXISTING[RA] and ctx.actor_merged_into["sandworm"] == "sandworm team"
    assert ctx.rule_versions == CTX.rule_versions
    (line,) = [r.getMessage() for r in caplog.records if r.getMessage().startswith("[REPORT-LINK] context:")]
    assert "10 ThreatActor nodes" in line
    assert rl.load_link_context(_Client(None), reference=REFERENCE) is None


def _recording_client(answer):
    from test_report_nodes_write import _client

    return _client(answer)


def test_the_context_read_is_two_read_only_statements_in_one_read_session(monkeypatch):
    def answer(query, params):
        if query == rl.CYPHER_LINK_ACTORS_READ:
            return [{"name": "sandworm team", "merged_from": ["sandworm"]}]
        assert params == {"mitre_source": "mitre_attck"}
        return [{"name": "agent tesla", "merged_from": ["agenttesla"], "mitre": True}]

    client = _recording_client(answer)
    malware, actors = client.report_link_context_rows()
    assert malware == [{"name": "agent tesla", "merged_from": ["agenttesla"], "mitre": True}]
    assert actors == [{"name": "sandworm team", "merged_from": ["sandworm"]}]
    assert client.driver.sessions == [{"default_access_mode": nc.READ_ACCESS}]
    assert [q for q, _p, _t in client.driver.calls] == [rl.CYPHER_FOLDED_FAMILIES_READ, rl.CYPHER_LINK_ACTORS_READ]
    assert all(t and t > 0 for _q, _p, t in client.driver.calls)
    for query, _p, _t in client.driver.calls:
        assert not re.search(r"\b(CREATE|MERGE|SET|DELETE|REMOVE|DETACH)\b", query)


def test_a_failed_context_read_returns_none_and_logs_the_type_only(monkeypatch, caplog):
    monkeypatch.setattr(nc.time, "sleep", lambda *_a, **_k: None)
    secret = "do-not-log-this-1f3a"

    def broken(query, params):
        raise nc.neo4j_exceptions.ClientError(f"bad {secret}")

    with caplog.at_level(logging.DEBUG):
        assert _recording_client(broken).report_link_context_rows() is None
    assert any("[REPORT-LINK-FAILED] stage=context: ClientError" in r.getMessage() for r in caplog.records)
    assert not any(secret in r.getMessage() for r in caplog.records)
    attempts: List[int] = []

    def flaky(query, params):
        attempts.append(1)
        if len(attempts) < 3:
            raise nc.neo4j_exceptions.TransientError("lock")
        return []

    assert _recording_client(flaky).report_link_context_rows() == ([], [])
    client = nc.Neo4jClient.__new__(nc.Neo4jClient)
    client.driver = None
    assert client.report_link_context_rows() is None


def test_the_module_reads_no_alias_and_no_feed_family_rule():
    """B4 / PR-N14: neither the malware nor the actor rule reads ``aliases`` or ``family_resolution``; the module's
    only read is the actor read, and no statement of the link writer (2026-11-28) reads ``aliases`` either."""
    import ast

    tree = ast.parse((SRC / "report_links.py").read_text("utf-8"))
    names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    names |= {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    modules = {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
    modules |= {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    strings = [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)]
    cypher = [s for s in strings if s.lstrip().startswith(("MATCH ", "UNWIND ", "WITH "))]
    writer = list(rl.REPORT_LINK_STATEMENTS.values())
    reads = [s for s in cypher if not any(s in statement for statement in writer)]
    assert reads == [rl.CYPHER_LINK_ACTORS_READ]
    assert "family_resolution" not in modules and "resolve_feed_families" not in names
    assert "aliases" not in names and not [s for s in cypher + writer if "aliases" in s]
    assert not [s for s in reads if re.search(r"\b(CREATE|MERGE|SET|DELETE|REMOVE)\b", s)]
    assert "aliases" not in rl.CYPHER_FOLDED_FAMILIES_READ


# --------------------------------------------------------------------------- D1: the links an enrichment merge moves

# A rebuilt graph before the enrichment (D1 of the PR5 trial, 2026-11-28): the ATT&CK actor ``apt38`` (which an earlier
# merge folded ``bureau 121`` into), two OTX nodes of its aliases, the ATT&CK node ``cobalt strike`` and an OTX twin
# named with its software id; and the same graph after the actor alias merge and the twin merge.
D1_BEFORE = rl.build_link_context(
    reference=None,
    revoked=RevokedAttackIds(),
    actor_rows=[
        {"name": "apt38", "merged_from": ["bureau 121"]},
        {"name": "bluenoroff"},
        {"name": "stardust chollima"},
    ],
    malware_rows=[{"name": "cobalt strike", "merged_from": None, "mitre": True}],
)
D1_AFTER = rl.build_link_context(
    reference=None,
    revoked=RevokedAttackIds(),
    actor_rows=[{"name": "apt38", "merged_from": ["bureau 121", "bluenoroff", "stardust chollima"]}],
    malware_rows=[{"name": "cobalt strike", "merged_from": ["cobaltstrike - s0154"], "mitre": True}],
)
D1_NODES = {RA: ("apt38", {"bluenoroff", "stardust chollima"}), RM: ("cobalt strike", {"cobaltstrike - s0154"})}


def _merged(
    record: Mapping[str, Any], rel_type: str, tlp: str = "white", before_ctx: rl.LinkContext = D1_BEFORE
) -> Tuple[Any, Any]:
    """``merged_cited_names`` over the links the record's plan before the merges (*before_ctx*) writes (to nodes that
    exist), with the group's duplicates (every node the merge folds), and the plan after the merges: (the merge's
    list, the plan's list) for the canonical node."""
    canonical, duplicates = D1_NODES[rel_type]
    before = rl.plan_links(record, before_ctx, tlp=tlp, misp_event_ids=["302"])
    written = [row for row in before.types[rel_type].rows if row["name"] == canonical or row["name"] in duplicates]
    assert any(row["name"] in duplicates for row in written), "the record links a duplicate"
    stated = before.types[rel_type].counters[rl.STATED_NAME_LISTS[rel_type]]
    merged = rl.merged_cited_names(
        rel_type,
        report_tlp=before.tlp,
        stated=stated,
        duplicates=sorted(duplicates),
        edges=[{"tlp": row["tlp"], "cited_names": row["cited_names"]} for row in written],
        canonical=canonical,
    )
    after = rl.plan_links(record, D1_AFTER, tlp=tlp, misp_event_ids=["302"])
    (row,) = [row for row in after.types[rel_type].rows if row["name"] == canonical]
    return merged, row["cited_names"]


def _d1_record(adversary: str, families: List[str], **changes: Any) -> Dict[str, Any]:
    return _changed(
        _pr4_record("otx_actor_malware_energy")[0],
        adversary=adversary,
        malware_families=families,
        indicators=[],
        indicator_count=0,
        cve_ids=[],
        attack_ids=[],
        industries=[],
        **changes,
    )


@pytest.mark.parametrize(
    "adversary, families, actor_names, malware_names",
    [
        # two alias links collapse: the union, sorted
        (
            "Stardust Chollima, BlueNoroff",
            ["CobaltStrike - S0154"],
            ["BlueNoroff", "Stardust Chollima"],
            ["CobaltStrike - S0154"],
        ),
        # the canonical's link cites a name folded earlier; the alias link joins it
        (
            "Bureau 121, BlueNoroff",
            ["Cobalt Strike", "CobaltStrike - S0154"],
            ["BlueNoroff", "Bureau 121"],
            ["CobaltStrike - S0154"],
        ),
        # two spellings of one key: the actor hygiene keeps the first; both family spellings are cited, in code
        # point order (upper case first)
        (
            "BlueNoroff, BLUENOROFF",
            ["CobaltStrike - S0154", "COBALTSTRIKE - S0154"],
            ["BlueNoroff"],
            ["COBALTSTRIKE - S0154", "CobaltStrike - S0154"],
        ),
        # a name of the canonical itself is never cited
        ("APT38, BlueNoroff", ["cobalt strike", "CobaltStrike - S0154"], ["BlueNoroff"], ["CobaltStrike - S0154"]),
        # the twin's base name, which no node had before the merge: after it, the base name of the folded twin
        # resolves to the kept node (``folded_family_names``) and is cited there, beside the twin's spelling
        (
            "BlueNoroff",
            ["CobaltStrike - S0154", "CobaltStrike"],
            ["BlueNoroff"],
            ["CobaltStrike", "CobaltStrike - S0154"],
        ),
    ],
)
def test_d1_the_merge_cites_what_the_plan_cites_after_the_merge(adversary, families, actor_names, malware_names):
    record = _d1_record(adversary, families)
    merged, planned = _merged(record, RA)
    assert merged == planned == actor_names
    merged, planned = _merged(record, RM)
    assert merged == planned == malware_names


def test_d1_a_stated_name_of_a_folded_node_the_report_does_not_link_is_cited():
    """A name the report states whose node the record's last rebuild did not link (the node came later): after the
    merge it resolves to the kept node through ``merged_from``, so the plan cites it on the kept node's link, and so
    does the merge, which decides with every node it folds, not only the ones the report links."""
    without_stardust = rl.build_link_context(
        reference=None,
        revoked=RevokedAttackIds(),
        actor_rows=[{"name": "apt38", "merged_from": ["bureau 121"]}, {"name": "bluenoroff"}],
        malware_rows=[{"name": "cobalt strike", "merged_from": None, "mitre": True}],
    )
    record = _d1_record("BlueNoroff, Stardust Chollima", ["CobaltStrike - S0154"])
    merged, planned = _merged(record, RA, before_ctx=without_stardust)
    assert merged == planned == ["BlueNoroff", "Stardust Chollima"]


def test_d1_a_restricted_report_or_link_gets_no_name():
    record = _d1_record("Stardust Chollima, BlueNoroff", ["CobaltStrike - S0154"], tlp="amber")
    for rel_type in (RA, RM):
        merged, planned = _merged(record, rel_type, tlp="amber")
        assert merged is None and planned is None, rel_type
    stated = ["BlueNoroff"]
    white = {"tlp": "white", "cited_names": None}
    kw = {"stated": stated, "duplicates": ["bluenoroff"], "canonical": "apt38"}
    for report_tlp, edge_tlp in (
        ("white", "amber"),
        ("white", None),
        ("amber", "white"),
        (None, "white"),
        ("red", "red"),
    ):
        assert (
            rl.merged_cited_names(
                RA, report_tlp=report_tlp, edges=[white, {"tlp": edge_tlp, "cited_names": None}], **kw
            )
            is None
        ), (report_tlp, edge_tlp)
    for level in ("white", "clear", "green", "GREEN", "tlp:white"):
        assert rl.merged_cited_names(RA, report_tlp=level, edges=[{"tlp": level}], **kw) == ["BlueNoroff"], level
    assert rl.holds_stated_text() is True and rl.holds_stated_text("white", "unknown") is False


def test_d1_the_level_the_merge_gives_the_group_gates_the_names():
    """The merge statement gives every link of the type between the report and the group the most restrictive level
    of them all, a partner's link among them, before it sets the names (``group_tlp``): a group raised to amber or
    red gets no name; a public group level, or none (no link carries a level the merge ranks), leaves the names."""
    kw = {"report_tlp": "white", "stated": ["BlueNoroff"], "duplicates": ["bluenoroff"], "canonical": "apt38"}
    edges = [{"tlp": "white", "cited_names": None}]
    for group_tlp in ("amber", "AMBER", "amber+strict", "red"):
        assert rl.merged_cited_names(RA, edges=edges, group_tlp=group_tlp, **kw) is None, group_tlp
        assert not rl.merged_link_holds_stated_text("white", edges, group_tlp)
    for group_tlp in (None, "white", "green", "clear"):
        assert rl.merged_cited_names(RA, edges=edges, group_tlp=group_tlp, **kw) == ["BlueNoroff"], group_tlp
        assert rl.merged_link_holds_stated_text("white", edges, group_tlp)
    assert not rl.merged_link_holds_stated_text("white", [{"tlp": "amber"}], "white"), "a link's own level still gates"
    assert not rl.merged_link_holds_stated_text("amber", edges, None), "the report's level still gates"


def test_d1_the_merged_list_keeps_the_plan_s_rules():
    """No name: None. A stored scalar (APOC's ``combine`` of one name) counts as its name; a name over
    ``STATED_NAME_MAX_CHARS`` is left out whole (as ``_stated_names``); a stated name that resolves to no folded node
    is not added; only REPORTS_ACTOR and REPORTS_MALWARE cite stated names; the kept node must be named."""
    long_name = "B" * (rl.STATED_NAME_MAX_CHARS + 1)
    kw = {"report_tlp": "white", "canonical": "apt38"}
    assert rl.merged_cited_names(RA, stated=None, duplicates=["x"], edges=[{"tlp": "white"}], **kw) is None
    assert rl.merged_cited_names(RA, stated=["Lazarus"], duplicates=["x"], edges=[{"tlp": "white"}], **kw) is None
    edges = [{"tlp": "white", "cited_names": "Bureau 121"}, {"tlp": "white", "cited_names": [long_name, "Zeta"]}]
    assert rl.merged_cited_names(
        RA, stated=["BlueNoroff", long_name.lower()], duplicates=["bluenoroff"], edges=edges, **kw
    ) == [
        "BlueNoroff",
        "Bureau 121",
        "Zeta",
    ]
    # REPORTS_MALWARE decides as ``_malware`` with the folded names: a twin's base name and a spelling of the twin
    # resolve to the kept node; the kept node's own name, a placeholder base and another family do not
    malware = {"report_tlp": "white", "canonical": "agent tesla", "duplicates": ["agenttesla - s0331"]}
    stated = ["AgentTesla", "Agent Tesla", "AGENTTESLA - S0331", "Unknown - S0331", "Lumma", "  agenttesla "]
    assert rl.merged_cited_names(RM, stated=stated, edges=[{"tlp": "white"}], **malware) == [
        "  agenttesla ",
        "AGENTTESLA - S0331",
        "AgentTesla",
    ]
    assert rl.merged_cited_names(RA, stated=["AgentTesla"], edges=[{"tlp": "white"}], **malware) is None, (
        "an actor's key must be a folded node's name: no base name rule"
    )
    for nameless in ("", None):
        with pytest.raises(ValueError):
            rl.merged_cited_names(RA, report_tlp="white", stated=[], duplicates=[], edges=[], canonical=nameless)
    assert rl.stated_name_key(RA, "  Café Group ") == "café group", "NFC, trimmed, lower case"
    assert rl.stated_name_key(RA, "Cafe\u0301 Group") == "caf\u00e9 group", "an actor's key is NFC"
    assert rl.stated_name_key(RM, "  CobaltStrike - S0154 ") == "cobaltstrike - s0154"
    assert rl.stated_name_key(RM, " Cafe\u0301 Loader ") == "cafe\u0301 loader", "a family is not NFC (``_malware``)"
    assert rl.stated_name_key(RA, "   ") == "" and rl.stated_name_key(RM, None) == ""
    for rel_type in (RI, RC, RT, RS):
        with pytest.raises(ValueError):
            rl.stated_name_key(rel_type, "x")
        with pytest.raises(ValueError):
            rl.merged_cited_names(rel_type, stated=[], duplicates=[], edges=[], **kw)
    assert rl.MERGED_CITED_TYPES == {"ThreatActor": RA, "Malware": RM}
    assert set(rl.STATED_NAME_LISTS.values()) <= rn.LINK_PHASE_STATED_LISTS[rn.THREAT_REPORT]
    assert {rl.CITED_LISTS[t] for t in rl.STATED_NAME_LISTS} == {"cited_names"}
