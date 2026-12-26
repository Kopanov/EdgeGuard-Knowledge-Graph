"""A node shows what its open records say, through the sync's own path, on a real Neo4j (2026-12-24, S5): MISP
attributes parsed and written, retracted, settled (``_settle_link_tlp``, with the node compile) and labelled by sector.
What the compile computes from given entries is in ``test_node_view_neo4j``; which reader serves which node in
``test_node_gate_neo4j``. After every sync the acceptance check 18g holds and a second settle writes nothing."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Sequence, Tuple

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from fake_misp import FakeMisp  # noqa: E402
from restricted_records import RECORDS, plain_attribute, rich_attribute  # noqa: E402
from test_actor_alias_merge_neo4j import LABEL, URI  # noqa: E402
from test_link_records_writers_neo4j import (  # noqa: E402, F401
    _attr,
    _event,
    _label_all,
    _otx_source_tag,
    _uuid,
    client,
    raw_driver,
)
from test_record_retraction_neo4j import run  # noqa: E402, F401

import link_tlp  # noqa: E402
import node_view  # noqa: E402
import run_misp_to_neo4j as rm  # noqa: E402
from node_identity import compute_node_uuid  # noqa: E402

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

V = "openview.it.example"
OTX, FOX, MISP = "alienvault_otx", "threatfox", "misp"
FOX_TAG = next(f"source:{k}" for k, v in rm.MISPToNeo4jSync.SOURCE_MAPPING.items() if v == FOX)
OPEN_PULSE, AMBER_PULSE = "0123456789abcdef01230001", "0123456789abcdef01230002"
AMBER_WORDS = ("amberfam", "amberactor", AMBER_PULSE, "T1059")  # what only the amber pulse says


def _otx(n: int, pulse: str, tlp: str, fam: str, actor: str, technique: str, zone: str = "finance") -> Dict[str, Any]:
    """An indicator attribute of an OTX pulse, as the collector writes it."""
    meta = {
        "pulse_id": pulse,
        "pulse_tlp": tlp,
        "mf": [fam],
        "pa": [f"{fam}::{actor}::{pulse}"],
        "sap": [pulse],
        "attack_ids": [technique],
    }
    tags = [f"tlp:{tlp}", f"zone:{zone}", _otx_source_tag()]
    return dict(_attr(n, V, tags), comment="OTX_META:" + json.dumps(meta))


def _fox(n: int, tlp: str = "white", zone: str = "energy", **comment: Any) -> Dict[str, Any]:
    meta = {"comment": "TF_META:" + json.dumps(comment)} if comment else {}
    return dict(_attr(n, V, [f"tlp:{tlp}", f"zone:{zone}", FOX_TAG]), **meta)


def _reports(driver, *rows: Tuple[str, str, str]) -> None:  # noqa: F811
    """``(pulse, level, technique)``: the pulse's report node with its links, as the report phase writes them."""
    with driver.session() as session:
        for pulse, tlp, technique in rows:
            session.run(
                f"MERGE (t:Technique:{LABEL} {{mitre_id: $technique}}) "
                "ON CREATE SET t.name = $technique, t.uuid = $technique, t.edgeguard_managed = true, t.tlp = 'white' "
                f"MERGE (r:ThreatReport:{LABEL} {{record_ref: $ref}}) SET r.tlp = $tlp, r.edgeguard_managed = true, "
                "r.uuid = $ref, r.last_updated = datetime() "
                "MERGE (r)-[l:REPORTS_TECHNIQUE]->(t) SET l.edgeguard_managed = true "
                f"WITH r MATCH (i:Indicator:{LABEL} {{value: $v}}) "
                "MERGE (r)-[k:REPORTS_INDICATOR]->(i) SET k.edgeguard_managed = true",
                technique=technique,
                ref=f"{OTX}:{pulse}",
                tlp=tlp,
                v=V,
            ).consume()


def _settle(client, driver, start: Any, misp: FakeMisp) -> None:  # noqa: F811
    sync = misp.attach(rm.MISPToNeo4jSync(neo4j_client=client))
    sync.stats = dict(rm._report_phase_stats())
    sync._run_start = start
    sync._report_phase_failed = {feed: False for feed in link_tlp.REPORT_FEEDS}
    sync._settle_link_tlp()
    assert int(sync.stats.get("link_tlp_errors", 0) or 0) == 0
    client.apply_sector_labels()
    _label_all(driver)
    params = node_view.view_params("Indicator", client.read_link_levels())
    (row,) = client.run_strict(node_view.check_statement("Indicator"), params)
    assert (row["defects"], row["restricted_open"], row["fields"]) == (0, 0, {}), row
    assert node_view.compile_nodes(client, client.read_link_levels()).total("written") == 0


@pytest.fixture
def sync(client, raw_driver, run):  # noqa: F811
    """One sync over *events*, the *reports* of the run, the settle: the indicator's properties and labels. MISP holds the
    events of every sync so far, each as it was given last."""
    misp = FakeMisp()

    def go(*events: Any, reports: Sequence[Tuple[str, str, str]] = (), **kw: Any) -> Tuple[Dict[str, Any], List[str]]:
        misp.put(events)
        start = rm.MISPToNeo4jSync(neo4j_client=client)._read_run_start()
        run(*events, **kw)
        _reports(raw_driver, *reports)
        _settle(client, raw_driver, start, misp)
        return _node(raw_driver)

    return go


def _node(driver) -> Tuple[Dict[str, Any], List[str]]:  # noqa: F811
    with driver.session() as session:
        row = session.run("MATCH (n:Indicator {value: $v}) RETURN properties(n) AS p, labels(n) AS l", v=V).single()
    return dict(row["p"]), sorted(set(row["l"]) - {LABEL, "Indicator"})


def test_an_amber_pulse_leaves_no_trace_on_a_node_open_feeds_give(sync):
    """S5-T1 and T2: two open feeds hold the value, an open and an amber pulse list it."""
    node, labels = sync(
        (_event(81), [_fox(1)]),
        (_event(82), [_attr(2, V, ["tlp:green", "zone:energy"])]),
        (_event(83), [_otx(3, OPEN_PULSE, "white", "openfam", "openactor", "T1566", "energy")]),
        (_event(84), [_otx(4, AMBER_PULSE, "amber", "amberfam", "amberactor", "T1059")]),
        reports=[(OPEN_PULSE, "white", "T1566"), (AMBER_PULSE, "amber", "T1059")],
    )
    assert node["source"] == [OTX, MISP, FOX] and node["tlp"] == "white"
    assert node["misp_event_ids"] == ["83", "82", "81"]  # newest first, as every event list
    assert node["misp_attribute_ids"] == [_uuid(1), _uuid(2), _uuid(3)]
    assert node["zone"] == ["energy"] and labels == ["Energy"]
    assert node["attack_ids"] == ["T1566"]
    assert node["pulse_malware_families"] == ["openfam"] and node["several_actor_pulses"] == [OPEN_PULSE]
    # Without the clock: a fraction of a second can hold the digits of the event's id. No surface shows the internal ones.
    public = {k: v for k, v in node.items() if k not in node_view.INTERNAL_PROPERTIES}
    stated = json.dumps({k: v for k, v in public.items() if not hasattr(v, "iso_format")}, default=str)
    assert "misp_event_ids" in stated and not [w for w in (*AMBER_WORDS, "84", _uuid(4)) if w in stated]


def test_a_node_only_an_amber_pulse_gives_is_created_closed_and_stays_closed(sync, run, raw_driver):  # noqa: F811
    """S5-T11 and T7: closed from its first write on, before the settle knows the pulse's level."""
    event = (_event(84), [_otx(4, AMBER_PULSE, "amber", "amberfam", "amberactor", "T1059")])
    run(event)
    assert _node(raw_driver)[0]["tlp"] == "amber"
    node, labels = sync(event, reports=[(AMBER_PULSE, "amber", "T1059")])
    assert node["tlp"] == "amber" and labels == []
    assert not [k for k in ("source", "misp_event_ids", "attack_ids", "zone", "tags") if node.get(k)]
    assert not [w for w in AMBER_WORDS if w in json.dumps(node, default=str)]


def test_an_open_pulse_s_node_waits_for_its_report_and_then_opens(sync, run, raw_driver):  # noqa: F811
    event = (_event(83), [_otx(3, OPEN_PULSE, "white", "openfam", "openactor", "T1566")])
    run(event)
    assert _node(raw_driver)[0]["tlp"] == "amber", "its report has no node yet: the level is not known"
    node, _ = sync(event, reports=[(OPEN_PULSE, "white", "T1566")])
    assert node["tlp"] == "white" and node["attack_ids"] == ["T1566"]


@pytest.mark.parametrize("order", [(0, 1), (1, 0)], ids=["open first", "amber first"])
def test_an_amber_record_gives_no_value_whichever_comes_first(sync, order):
    """S5-T4: a value of an amber record (its family, its text) never reaches the node, in one event or two."""
    rows = (
        (_event(81), [_fox(1, "white", malware_family="openfam")]),
        (_event(82), [_fox(2, "amber", malware_family="amberfam")]),
    )
    node, _ = sync(*(rows[i] for i in order))
    assert node["tlp"] == "white" and node["misp_event_ids"] == ["81"]
    assert "amberfam" not in json.dumps(node, default=str)
    again, _ = sync(*(rows[i] for i in order))
    volatile = ("last_updated", "last_imported_from", "aging_evaluated_at")
    assert {k: v for k, v in again.items() if k not in volatile} == {k: v for k, v in node.items() if k not in volatile}


def test_a_node_whose_only_record_is_tagged_stricter_loses_its_values(sync):
    """S5-T4, T5 and T10: MISP tags the record amber; a sector it gave leaves the zones and the labels."""
    node, labels = sync((_event(81), [_fox(1, "white", malware_family="openfam")]))
    assert (node["tlp"], node["zone"], labels) == ("white", ["energy"], ["Energy"])
    held = {k for k in node_view.GATED_PROPERTIES["Indicator"] if node.get(k) not in (None, [], "")}
    assert held, "it gave values"
    node, labels = sync((_event(81), [_fox(1, "amber", malware_family="openfam")]))
    assert node["tlp"] == "amber" and labels == [] and not node.get("zone")
    assert not [k for k in held if node.get(k) not in (None, [], "")]


def test_a_record_tagged_stricter_beside_an_open_one_leaves_the_node_s_lists(sync):
    """S5-T5: the lists follow at the settle; the node stays open by its other record."""
    other = (_event(82), [_attr(2, V, ["tlp:green", "zone:finance"])])
    node, _ = sync((_event(81), [_fox(1)]), other)
    assert (node["source"], node["zone"], node["tlp"]) == ([MISP, FOX], ["energy", "finance"], "white")
    node, labels = sync((_event(81), [_fox(1, "amber")]), other)
    assert (node["source"], node["zone"], node["tlp"]) == ([MISP], ["finance"], "green")
    assert node["misp_event_ids"] == ["82"] and labels == ["Finance"]


def test_a_deleted_record_leaves_the_node_and_the_last_one_closes_it(sync):
    """The retraction and the node view together: what MISP deleted is not on the node any more."""
    sync((_event(81), [_fox(1)]), (_event(82), [_attr(2, V, ["tlp:green", "zone:finance"])]))
    node, labels = sync((_event(81), []), (_event(82), [_attr(2, V, ["tlp:green", "zone:finance"])]))
    assert (node["source"], node["misp_event_ids"], node["zone"], labels) == ([MISP], ["82"], ["finance"], ["Finance"])
    node, labels = sync((_event(81), []), (_event(82), []))
    assert not link_tlp.is_open(node["tlp"]) and labels == [] and not node.get("source")


def test_a_node_an_alert_created_keeps_its_level_until_a_record_comes(client, sync, raw_driver):  # noqa: F811
    """S5-T10: a node no record gives is not judged; the first record decides."""
    assert client.create_indicator_from_alert(V, "domain", "energy")
    _label_all(raw_driver)
    before = _node(raw_driver)[0]
    client.apply_sector_labels()
    node_view.compile_nodes(client, client.read_link_levels())
    after = _node(raw_driver)[0]
    assert after.get("tlp") == before.get("tlp") and after["zone"] == before["zone"]
    node, _ = sync((_event(84), [_fox(4, "amber", "finance")]))
    assert not link_tlp.is_open(node["tlp"]), "its only record is amber"
    node, _ = sync((_event(84), [_fox(4, "amber", "finance")]), (_event(81), [_fox(1)]))
    assert (node["tlp"], node["source"], node["zone"]) == ("white", [FOX], ["energy"])


def _shared_nodes(client, driver, run, *events: Any, settle: bool = True) -> Dict[str, Dict[str, Any]]:  # noqa: F811
    """The node of every record of ``RECORDS`` after a sync over *events*: its properties, with the number of its CVSS
    nodes. Not *settle*: as the writes leave it."""
    start = rm.MISPToNeo4jSync(neo4j_client=client)._read_run_start()
    run(*events)
    if settle:
        _settle(client, driver, start, FakeMisp(*events))
    out = {}
    with driver.session() as session:
        for name, record in RECORDS.items():
            prop, value = record.key
            row = session.run(
                f"MATCH (n:{record.label} {{{prop}: $value}}) OPTIONAL MATCH (n)-[:HAS_CVSS_v31]->(s) "
                "RETURN properties(n) AS p, count(s) AS scores",
                value=value,
            ).single()
            out[name] = dict(row["p"], cvss_nodes=row["scores"])
    return out


@pytest.mark.parametrize("order", [(0, 1), (1, 0)], ids=["open first", "restricted first"])
def test_a_restricted_record_gives_no_value_to_the_node_of_any_label(client, run, raw_driver, order):  # noqa: F811
    """An amber record beside an open one of the same CVE, malware, actor, technique, tactic or tool: the node is what
    the open record alone gives, and no write puts a value of the amber one on it. Its text and its lists would
    otherwise show on an open node on every surface."""
    with raw_driver.session() as session:
        session.run(
            f"CREATE (:Source:{LABEL} {{source_id: 'cisa_kev', uuid: $uuid}})",
            uuid=compute_node_uuid("Source", {"source_id": "cisa_kev"}),
        ).consume()
    plain = (_event(81), [plain_attribute(name) for name in RECORDS])
    amber = (_event(82), [rich_attribute(name, "amber") for name in RECORDS])
    alone = _shared_nodes(client, raw_driver, run, plain)
    with raw_driver.session() as session:
        session.run(f"MATCH (n:{LABEL}) WHERE NOT n:Source DETACH DELETE n").consume()
    events = [(plain, amber)[i] for i in order]
    written = _shared_nodes(client, raw_driver, run, *events, settle=False)
    for name, record in RECORDS.items():
        given = (*record.gives, "cvss_nodes")
        assert {p: written[name].get(p) for p in given} == {p: alone[name].get(p) for p in given}, (name, "the write")
    both = _shared_nodes(client, raw_driver, run, *events)
    # The times of the write, the ATT&CK id, which names the object and is no value of the record, and the sync's notes:
    # the node names the amber record it leaves out.
    own = {"first_imported_at", "last_updated", "mitre_id"} | node_view.INTERNAL_PROPERTIES
    for name in RECORDS:
        assert both[name]["tlp"] == "white", name
        assert {k: v for k, v in both[name].items() if k not in own} == {
            k: v for k, v in alone[name].items() if k not in own
        }, name
    # The same record tagged white gives the node each of these values, so the comparison above could see them.
    opened = _shared_nodes(client, raw_driver, run, plain, (_event(82), [rich_attribute(n, "white") for n in RECORDS]))
    for name, record in RECORDS.items():
        assert not [p for p in record.gives if opened[name].get(p) in (None, [], "", alone[name].get(p))], name
    assert opened["nvd"]["cvss_nodes"] == 1
