"""The report link pass and the enrichment merges on a real Neo4j (2026-11-28; build spec PR5-7, PR5-8, PR9-7, §3.2;
tests T5-15, T5-18, T5-19, T5-20, the upgrade path and the restrict path).

``MISPToNeo4jSync.run()`` reads the test MISP's answers of 2026-11-27 (``tests/report_sync_doubles``: the views of
events 201, CISA ICS, and 302, OTX) and writes the report nodes and their links through the real ``Neo4jClient``;
the targets of the records' members are created by the tests (the run's item writes are stand-ins). The merge and
API tests write report nodes and links through the same client calls the sync makes.

Same guards as ``tests/test_actor_alias_merge_neo4j.py``: runs only with ``EDGEGUARD_IT_NEO4J_URI``, writes only nodes
labelled ``EdgeGuardIT`` (report nodes get the label after each write), refuses a database holding any other node.
"""

from __future__ import annotations

import copy
import dataclasses
import json
import logging
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Sequence
from unittest.mock import MagicMock

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from stub_cleanup import clear_graphql_api_magicmock_stubs  # noqa: E402

# tests/test_graphql_api.py replaces neo4j_client (and neo4j, pymisp) with MagicMocks when it is collected first.
if any(isinstance(m, MagicMock) for k, m in list(sys.modules.items()) if k == "neo4j_client" or k.startswith("neo4j")):
    clear_graphql_api_magicmock_stubs()

from report_sync_doubles import MISP_URL, ReportMisp, index_row, rebuilt, record_row, view_event  # noqa: E402
from test_actor_alias_merge_neo4j import LABEL, URI, open_test_database  # noqa: E402  (same guards)

import link_compiler  # noqa: E402
import neo4j_client  # noqa: E402
import report_graph_checks as rgc  # noqa: E402
import report_links as rl  # noqa: E402
import report_nodes as rn  # noqa: E402
import report_records as rr  # noqa: E402
import run_misp_to_neo4j as rm  # noqa: E402
from attack_revoked import RevokedAttackIds, load_revoked_ids  # noqa: E402
from canonical_threat_actors import ReferenceUnavailable, load_canonical_reference, name_key  # noqa: E402
from node_identity import compute_node_uuid  # noqa: E402

pytestmark = [
    pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)"),
    pytest.mark.report_fetch,
]

TR = rn.THREAT_REPORT
RI, RC, RM, RA, RT, RS = (
    rl.REPORTS_INDICATOR,
    rl.REPORTS_CVE,
    rl.REPORTS_MALWARE,
    rl.REPORTS_ACTOR,
    rl.REPORTS_TECHNIQUE,
    rl.STATES_TARGETED_SECTOR,
)
ROWS = [index_row(201), index_row(302)]
SINCE = datetime(2026, 1, 1, tzinfo=timezone.utc)
OTX_ROWS = view_event(302)["EventReport"]
OTX = {rr.record_from_content(r["content"])["record_ref"]: rr.record_from_content(r["content"]) for r in OTX_ROWS}
OTX_UUIDS = {rr.record_from_content(r["content"])["record_ref"]: r["uuid"] for r in OTX_ROWS}
BRAODO, ZULT = sorted(OTX)  # 25 md5 pairs, one family; 17 domains, CVEs, an adversary, five industries
LINK_TYPE_NAMES = list(rl.REPORT_LINK_TYPES)


@pytest.fixture(scope="module")
def raw_driver():
    yield from open_test_database()


@pytest.fixture
def database(raw_driver, monkeypatch, tmp_path):
    monkeypatch.setenv("EDGEGUARD_MISP_EVENT_FETCH_THROTTLE_SEC", "0")
    monkeypatch.setenv("EDGEGUARD_DESTRUCTIVE_OPS_AUDIT_PATH", str(tmp_path / "audit.jsonl"))
    for name in ("EDGEGUARD_REPORT_RELINK_MAX", "EDGEGUARD_REPORT_RELINK_VIEW_MAX"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(rm, "record_collection_success", lambda *a, **k: None)
    monkeypatch.setattr(rm, "record_collection_failure", lambda *a, **k: None)
    rm.INDEX_FETCH_STATE["truncated"] = False
    _cypher(raw_driver, f"MATCH (n:{LABEL}) DETACH DELETE n")
    for source_id in rr.REPORT_SOURCES + ("mitre_attck",):
        _cypher(
            raw_driver,
            f"CREATE (:Source:{LABEL} {{source_id: $source_id, uuid: $uuid}})",
            source_id=source_id,
            uuid=compute_node_uuid("Source", {"source_id": source_id}),
        )
    yield raw_driver
    _label_report_nodes(raw_driver)


def _cypher(raw_driver, query: str, **params: Any) -> List[Dict[str, Any]]:
    with raw_driver.session() as session:
        return [dict(r) for r in session.run(query, **params)]


def _label_report_nodes(raw_driver) -> None:
    _cypher(raw_driver, f"MATCH (n) WHERE (n:ThreatReport OR n:VulnerabilityAdvisory) AND NOT n:{LABEL} SET n:{LABEL}")


def _client() -> neo4j_client.Neo4jClient:
    client = neo4j_client.Neo4jClient(
        URI, os.getenv("EDGEGUARD_IT_NEO4J_USER", "neo4j"), os.getenv("EDGEGUARD_IT_NEO4J_PASSWORD", "")
    )
    assert client.connect()
    return client


def _events() -> Dict[str, Dict[str, Any]]:
    return {"201": view_event(201), "302": view_event(302)}


def _run(raw_driver, events, monkeypatch, *, rows=None, expect=True, **run_args) -> rm.MISPToNeo4jSync:
    """One ``run()`` that lists the index *rows* (default: events 201 and 302) and reads MISP's answers over *events*
    (the events a re-read may reach); the report nodes and links go to Neo4j."""
    sync = rm.MISPToNeo4jSync(neo4j_client=_client())
    sync.misp_url = MISP_URL
    sync.session = ReportMisp(events)
    listed = copy.deepcopy(rows if rows is not None else ROWS)
    monkeypatch.setattr(sync, "check_services_available", lambda: (True, "ok"))
    monkeypatch.setattr(sync, "connect", lambda: True)
    monkeypatch.setattr(sync, "fetch_edgeguard_events", lambda since=None, sector=None: copy.deepcopy(listed))
    monkeypatch.setattr(sync, "sync_to_neo4j", lambda items: (len(items), 0))
    try:
        assert sync.run(**run_args) is expect, sync._last_sync_failure_reason
    finally:
        _label_report_nodes(raw_driver)
        sync.neo4j.close()
    return sync


def _sync_ctx() -> rl.LinkContext:
    """A link context with the run's rule tables (its reference and revoked map) and no graph names."""
    try:
        reference = load_canonical_reference()
    except ReferenceUnavailable:
        reference = None
    return rl.build_link_context(reference=reference, revoked=load_revoked_ids())


def _create_targets(raw_driver, record: Dict[str, Any], *, skip: Sequence[tuple] = ()) -> List[tuple]:
    """The nodes every member of *record* links to (its plan's rows; for the adversary names it keeps, a
    ``ThreatActor`` named by each key), except the ``(link type, key)`` pairs in *skip*. Returns what was made."""
    plan = rl.plan_links(record, _sync_ctx(), misp_event_ids=["302"])
    made = []
    for rel_type, links in plan.types.items():
        target = rl.LINK_TARGETS[rel_type]
        for row in links.rows:
            props = {prop: row[fld] for prop, fld in target.keys}
            key = tuple(props.values())
            if (rel_type, key) in skip:
                continue
            made.append((rel_type, key))
            _target(raw_driver, target.label, props)
    for name in plan.types[RA].inputs["names"]:
        if (RA, (name_key(name),)) not in skip:
            made.append((RA, (name_key(name),)))
            _target(raw_driver, "ThreatActor", {"name": name_key(name)})
    return made


def _target(raw_driver, label: str, props: Dict[str, Any]) -> None:
    _cypher(
        raw_driver,
        f"MERGE (t:{label}:{LABEL} {{{', '.join(f'{k}: ${k}' for k in props)}}}) SET t.uuid = $uuid",
        uuid=compute_node_uuid(label, props),
        **props,
    )


def _links(raw_driver, ref: str) -> List[Dict[str, Any]]:
    return _cypher(
        raw_driver,
        "MATCH (r:ThreatReport {record_ref: $ref})-[e]->(t) WHERE type(e) IN $types "
        "RETURN type(e) AS type, coalesce(t.value, t.cve_id, t.mitre_id, t.name) AS target, properties(e) AS props "
        "ORDER BY type, target",
        ref=ref,
        types=LINK_TYPE_NAMES,
    )


def _node(raw_driver, ref: str) -> Dict[str, Any]:
    rows = _cypher(raw_driver, "MATCH (r {record_ref: $ref}) RETURN properties(r) AS p, labels(r) AS l", ref=ref)
    assert len(rows) == 1, ref
    return {**dict(rows[0]["p"]), "_labels": rows[0]["l"]}


# --------------------------------------------------------------------------- T5-18


def test_t5_18_an_unresolved_member_is_linked_once_its_target_exists_and_the_backoff_ran_out(database, monkeypatch):
    """Run 1 links the OTX record ``ZULT`` without one CVE (no node yet). The CVE node appears; run 2 lists another
    event only: the record is not read again (the backoff, 2 days, holds). Once its retry time has passed, run 3 reads
    it through ``/eventReports/view/<uuid>``, binds it and links the CVE; its retry state is reset. The bound: with
    both OTX records due and ``EDGEGUARD_REPORT_RELINK_MAX=1``, one is read and one is deferred."""
    raw = database
    missing_cve = OTX[ZULT]["cve_ids"][0]
    _create_targets(raw, OTX[ZULT], skip=[(RC, (missing_cve,))])
    _run(raw, _events(), monkeypatch, incremental=False)
    node = _node(raw, ZULT)
    assert node["unresolved_cves"] == 1 and node["unresolved_total"] >= 1 and node["links_retry_count"] == 1
    assert missing_cve not in {e["target"] for e in _links(raw, ZULT)}

    _target(raw, "CVE", {"cve_id": missing_cve})
    sync = _run(raw, _events(), monkeypatch, rows=[index_row(201)], incremental=True, since=SINCE)
    assert not [p for p in sync.session.paths("GET") if p.startswith("/eventReports/view/")], "backoff honoured"
    assert missing_cve not in {e["target"] for e in _links(raw, ZULT)}

    _cypher(raw, "MATCH (r:ThreatReport) SET r.links_retry_after = datetime() - duration('PT1M')")
    monkeypatch.setenv("EDGEGUARD_REPORT_RELINK_MAX", "1")
    sync = _run(raw, _events(), monkeypatch, rows=[index_row(201)], incremental=True, since=SINCE)
    views = [p for p in sync.session.paths("GET") if p.startswith("/eventReports/view/")]
    assert views == [f"/eventReports/view/{OTX_UUIDS[BRAODO]}"], "bound honoured: the first due record only"
    assert sync.stats["report_relink_deferred"] == 1

    monkeypatch.delenv("EDGEGUARD_REPORT_RELINK_MAX")
    sync = _run(raw, _events(), monkeypatch, rows=[index_row(201)], incremental=True, since=SINCE)
    views = [p for p in sync.session.paths("GET") if p.startswith("/eventReports/view/")]
    assert views == [f"/eventReports/view/{OTX_UUIDS[ZULT]}"], "BRAODO waits 4 days now"
    cve_links = [e for e in _links(raw, ZULT) if e["type"] == RC]
    assert missing_cve in {e["target"] for e in cve_links}
    assert all(e["props"]["match_type"] == "source_report" and e["props"]["tlp"] == "white" for e in cve_links)
    node = _node(raw, ZULT)
    assert (node["unresolved_cves"], node["cves_linked"]) == (0, len(OTX[ZULT]["cve_ids"]))
    assert node["links_pending"] is False and sync.stats["report_errors"] == 0
    assert sync.stats["report_relink"]["read"] == 1


# --------------------------------------------------------------------------- a run that ended before its settle

SHARED_TECHNIQUE = "T1190"  # stated by both records of the next tests


def _employs(raw) -> List[Dict[str, Any]]:
    """The compiled links of the actor both records name to ``SHARED_TECHNIQUE``."""
    query = "MATCH (:ThreatActor)-[r:EMPLOYS_TECHNIQUE]->(:Technique {mitre_id: $technique}) RETURN properties(r) AS p"
    kept = ("tlp", "sources", "source_refs", "restricted_refs")
    return [{k: row["p"].get(k) for k in kept} for row in _cypher(raw, query, technique=SHARED_TECHNIQUE)]


def _report_event(*records: Dict[str, Any], timestamp: int = 1795500000) -> Dict[str, Dict[str, Any]]:
    event = view_event(302)
    event["EventReport"] = [
        record_row(record, "302", report_id=str(900 + n), timestamp=timestamp) for n, record in enumerate(records)
    ]
    return {"302": event}


def _killed_before_its_settle(raw, events, monkeypatch, **run_args) -> None:
    with monkeypatch.context() as m:

        def gone(*a: Any, **k: Any) -> Any:
            raise KeyboardInterrupt

        m.setattr(link_compiler, "read_touched", gone)
        with pytest.raises(KeyboardInterrupt):
            _run(raw, events, m, **run_args)


@pytest.fixture
def misp_source(database):
    uuid = compute_node_uuid("Source", {"source_id": "misp"})
    _cypher(database, f"CREATE (:Source:{LABEL} {{source_id: 'misp', uuid: $uuid}})", uuid=uuid)
    return database


@pytest.mark.parametrize("change", ["edited", "deleted"])
def test_a_report_a_killed_run_linked_again_or_deleted_is_carried_on_by_the_next(misp_source, monkeypatch, change):
    """2026-12-26. Two records, one white and one amber, name an actor and a technique. The white one drops the technique,
    or is deleted, in a run that ends before its settle: the next run finds nothing new, and the link must rest on the
    amber record alone, as a build gives it."""
    raw = misp_source
    monkeypatch.setenv("EDGEGUARD_LINK_REMOVAL_MIN_LINKS", "1000")
    white = OTX[ZULT]
    amber = rebuilt(OTX[BRAODO], tlp="amber", adversary=white["adversary"], attack_ids=[SHARED_TECHNIQUE, "T1018"])
    less = rebuilt(white, attack_ids=[t for t in white["attack_ids"] if t != SHARED_TECHNIQUE], revision=3)
    _create_targets(raw, white)
    _create_targets(raw, amber)
    rows = [index_row(302)]
    _run(raw, _report_event(white, amber), monkeypatch, rows=rows, incremental=False)
    (link,) = _employs(raw)
    assert (link["tlp"], link["source_refs"]) == (None, [ZULT]), "an open link"
    records = (less, amber) if change == "edited" else (amber,)
    changed = _report_event(*records, timestamp=1795500100)
    args = {"rows": rows, "incremental": True, "since": SINCE}
    _killed_before_its_settle(raw, changed, monkeypatch, **args)
    assert _employs(raw) == [link], "no settle ran"
    _run(raw, changed, monkeypatch, **args)
    (after,) = _employs(raw)
    assert (after["tlp"], after["source_refs"]) == ("amber", [])
    client = _client()
    kind = ("EMPLOYS_TECHNIQUE", "ThreatActor", "Technique")
    assert link_compiler.compile_kind(client, kind, {"link_levels": client.read_link_levels()}).ok
    client.close()
    assert _employs(raw) == [after], "what a build gives"
    assert _cypher(
        raw, "MATCH (s:Source {source_id: 'misp'}) RETURN s.settle_due_since AS due, s.settle_refs_due AS refs"
    ) == [{"due": None, "refs": None}]


@pytest.mark.parametrize("fault", [False, True], ids=["settles", "fails"])
def test_a_run_without_an_event_makes_the_settle_a_killed_run_left_due(misp_source, monkeypatch, fault):
    """2026-12-26: with ``EDGEGUARD_SYNC_MIN_EVENTS=0`` a run that finds no event succeeds, but not before a report made
    amber by a run that ended early is amber on its links too."""
    raw = misp_source
    monkeypatch.setenv("EDGEGUARD_SYNC_MIN_EVENTS", "0")
    _create_targets(raw, OTX[ZULT])
    args = {"incremental": True, "since": SINCE}
    _run(raw, _report_event(OTX[ZULT]), monkeypatch, rows=[index_row(302)], incremental=False)
    quiet = _run(raw, {}, monkeypatch, rows=[], **args)
    assert quiet.stats["zero_events"] is True and quiet._settle_was_due is False
    closed = _report_event(rebuilt(OTX[ZULT], tlp="amber", revision=3), timestamp=1795500100)
    _killed_before_its_settle(raw, closed, monkeypatch, rows=[index_row(302)], **args)
    assert _employs(raw)[0]["tlp"] is None
    if fault:
        with monkeypatch.context() as m:
            m.setattr(link_compiler, "read_touched", MagicMock(side_effect=RuntimeError("no read")))
            failed = _run(raw, {}, m, rows=[], expect=False, **args)
        assert "settle" in (failed._last_sync_failure_reason or "")
    _run(raw, {}, monkeypatch, rows=[], **args)
    assert _employs(raw)[0]["tlp"] == "amber"


# --------------------------------------------------------------------------- T5-19 and the restrict path


def _stated_text(edges: List[Dict[str, Any]]) -> List[Any]:
    return [e["props"].get(k) for e in edges for k in ("cited_names", "cited_industries") if e["props"].get(k)]


def test_t5_19_an_event_tag_that_tightens_the_tlp_restamps_every_edge(database, monkeypatch):
    """The record's digest is unchanged; a ``tlp:amber`` tag on its event makes the node amber, and the same run
    re-stamps every link of the record: ``tlp`` amber, no stated text (``cited_names``, ``cited_industries``), a new
    ``link_version``; the same targets."""
    raw = database
    _create_targets(raw, OTX[ZULT])
    _run(raw, _events(), monkeypatch, incremental=False)
    before = _links(raw, ZULT)
    digest = _node(raw, ZULT)["record_digest"]
    assert {e["type"] for e in before} == set(rl.THREAT_REPORT_LINK_TYPES)
    assert all(e["props"]["tlp"] == "white" for e in before) and _stated_text(before)

    events = _events()
    events["302"]["Tag"].append({"name": "tlp:amber"})
    _run(raw, events, monkeypatch, incremental=True, since=SINCE)
    after = _links(raw, ZULT)
    assert [(e["type"], e["target"]) for e in after] == [(e["type"], e["target"]) for e in before]
    assert all(e["props"]["tlp"] == "amber" for e in after) and _stated_text(after) == []
    assert all(a["props"]["link_version"] != b["props"]["link_version"] for a, b in zip(after, before, strict=True))
    node = _node(raw, ZULT)
    assert (node["tlp"], node["record_digest"], node["links_pending"]) == ("amber", digest, False)
    assert "title" not in node and "malware_names" not in node and "actor_names" not in node


def test_a_node_restricted_because_its_row_no_longer_binds_loses_its_edge_text_in_the_same_run(database, monkeypatch):
    """The restrict path: the record's event is renamed in MISP (its rows no longer bind) and tagged ``tlp:amber``.
    The run keeps the node and rewrites it restricted (``restrict_report_nodes``); in the same statement every
    EdgeGuard link of the node gets the node's ``tlp`` and loses its stated text. A partner's edge is not touched."""
    raw = database
    _create_targets(raw, OTX[ZULT])
    _run(raw, _events(), monkeypatch, incremental=False)
    _target(raw, "Malware", {"name": "partner family"})
    _cypher(
        raw,
        "MATCH (r:ThreatReport {record_ref: $ref}), (m:Malware {name: 'partner family'}) "
        "CREATE (r)-[:REPORTS_MALWARE {cited_names: ['Partner Name'], tlp: 'white', sources: ['partner']}]->(m)",
        ref=ZULT,
    )
    events = _events()
    events["302"]["info"] = "Renamed by a MISP user"
    events["302"]["Tag"].append({"name": "tlp:amber"})
    sync = _run(raw, events, monkeypatch, incremental=True, since=SINCE)
    assert sync.stats["report_nodes_restricted_unbound"] == 2 and sync.stats["report_errors"] == 0
    edges = _links(raw, ZULT)
    ours = [e for e in edges if e["props"].get("edgeguard_managed") is True]
    (partner,) = [e for e in edges if e["props"].get("edgeguard_managed") is not True]
    assert ours and all(e["props"]["tlp"] == "amber" for e in ours) and _stated_text(ours) == []
    assert partner["props"] == {"cited_names": ["Partner Name"], "tlp": "white", "sources": ["partner"]}
    node = _node(raw, ZULT)
    assert node["tlp"] == "amber" and "title" not in node and not {"Energy", "Finance"} & set(node["_labels"])
    # review fix 2026-11-28: the statement re-stamps the links itself, so links_pending keeps its value (false): 17i
    # passes, and the re-link pass does not read the record again every run while it does not bind
    assert node["links_pending"] is False
    ok, detail = rgc.links_follow_counters_verdict(
        {
            lb: _cypher(raw, rgc.LINKS_FOLLOW_COUNTERS_QUERIES[lb], **rgc.links_follow_counters_params())[0]
            for lb in rgc.REPORT_NODE_LABELS
        }
    )
    assert ok is True, detail
    sync = _run(raw, events, monkeypatch, rows=[index_row(201)], incremental=True, since=SINCE)
    assert not [p for p in sync.session.paths("GET") if p.startswith("/eventReports/")], "not due: not read again"
    assert _node(raw, ZULT)["links_pending"] is False


def test_a_due_record_whose_row_no_longer_binds_is_read_once_held_and_released_by_its_node_write(database, monkeypatch):
    """Review fix 2026-11-28: both OTX records are due (retry time passed) and their event, which the next runs do not
    list, is renamed in MISP (the rows no longer bind). The first run reads them again, counts them rejected once and
    holds the nodes out of the re-link pass (``relink_held_at``, which 17u and 17f allow); the next run neither reads
    nor counts them. Once their event is listed again under its name, the node write removes the hold and the next
    due re-link reads the record again."""
    raw = database
    _run(raw, _events(), monkeypatch, incremental=False)
    _cypher(raw, "MATCH (r:ThreatReport) SET r.links_retry_after = datetime() - duration('PT1M')")
    events = copy.deepcopy(_events())
    events["302"]["info"] = "Not an EdgeGuard event"
    first = _run(raw, events, monkeypatch, rows=[index_row(201)], incremental=True, since=SINCE)
    assert first.stats["report_records_rejected"]["alienvault_otx"] == {"rejected/event_name": 2}
    assert first.stats["report_relink_held"] == 2 and first.stats["report_errors"] == 0
    held = {ref: _node(raw, ref)[rn.RELINK_HELD_AT] for ref in (BRAODO, ZULT)}
    assert all(held.values())
    rows = {lb: _cypher(raw, rgc.CLOSED_SCHEMA_QUERIES[lb], **rgc.node_params(lb))[0] for lb in rgc.REPORT_NODE_LABELS}
    assert rgc.closed_schema_verdict(rows)[0] is True, rows
    client = _client()
    try:
        states = {s["record_ref"]: s for s in client.report_node_states() or []}
    finally:
        client.close()
    assert isinstance(states[ZULT][rn.RELINK_HELD_AT], datetime), "the state read gives the hold"

    again = _run(raw, events, monkeypatch, rows=[index_row(201)], incremental=True, since=SINCE)
    assert not [p for p in again.session.paths("GET") if p.startswith("/eventReports/")], "held: not read again"
    assert again.stats["report_records_rejected"].get("alienvault_otx", {}) == {}, "not counted again"
    assert {ref: _node(raw, ref)[rn.RELINK_HELD_AT] for ref in (BRAODO, ZULT)} == held, "the first hold stays"

    listed = _run(raw, _events(), monkeypatch, incremental=True, since=SINCE)
    assert listed.stats["report_records"]["alienvault_otx"]["written"] == 2, "the hold is part of the node's state"
    assert all(rn.RELINK_HELD_AT not in _node(raw, ref) for ref in (BRAODO, ZULT)), "the node write removes it"
    _cypher(raw, "MATCH (r:ThreatReport {record_ref: $ref}) SET r.links_pending = true", ref=ZULT)
    sync = _run(raw, _events(), monkeypatch, rows=[index_row(201)], incremental=True, since=SINCE)
    assert f"/eventReports/view/{OTX_UUIDS[ZULT]}" in sync.session.paths("GET"), "due again: read again"
    assert _node(raw, ZULT)["links_pending"] is False


def test_a_node_write_that_restricts_a_record_restamps_its_links_even_when_the_link_write_fails(database, monkeypatch):
    """Review fix 2026-11-28 (build spec §3.2: edge tlp = node tlp, restricted links carry no stated text): the node
    write re-stamps the node's EdgeGuard links in its own statement, so a link write that then fails (the run fails)
    leaves no link marked looser than its node and no stated name on a restricted report's links. A record tightened
    to green (public) keeps its stated text and gets the green TLP; one tightened to amber loses the text."""
    raw = database
    _create_targets(raw, OTX[ZULT])
    _run(raw, _events(), monkeypatch, incremental=False)
    before = _links(raw, ZULT)
    assert all(e["props"]["tlp"] == "white" for e in before) and _stated_text(before)

    def down(self, plans, **kw):
        raise RuntimeError("the link write is down")

    for tag, restricted in (("tlp:green", False), ("tlp:amber", True)):
        events = _events()
        events["302"]["Tag"].append({"name": tag})
        with monkeypatch.context() as m:
            m.setattr(neo4j_client.Neo4jClient, "write_report_links", down)
            _run(raw, events, monkeypatch, incremental=True, since=SINCE, expect=False)
        node = _node(raw, ZULT)
        level = tag.split(":")[1]
        assert node["tlp"] == level and node["links_pending"] is True, "the link write did not run"
        after = _links(raw, ZULT)
        assert [(e["type"], e["target"]) for e in after] == [(e["type"], e["target"]) for e in before]
        assert all(e["props"]["tlp"] == level for e in after), level
        assert all(e["props"]["link_version"] == b["props"]["link_version"] for e, b in zip(after, before, strict=True))
        if restricted:
            assert _stated_text(after) == []
            row = _cypher(
                raw,
                rgc.RESTRICTED_QUERIES[TR],
                public=list(rgc.PUBLIC_TLP),
                keep=sorted(rgc.RESTRICTED_NODE_KEYS[TR]),
                sector_labels=list(rgc.SECTOR_LABELS),
                edge_text_keys=list(rgc.EDGE_TEXT_KEYS),
            )[0]
            assert row["restricted_nodes"] == 2 and row["edges_with_text"] == 0, row  # both records of event 302
        else:
            assert _stated_text(after) == _stated_text(before), "a public record keeps its stated text"
    # the next run's link write rebuilds the links at the node's level
    events = _events()
    events["302"]["Tag"].append({"name": "tlp:amber"})
    _run(raw, events, monkeypatch, incremental=True, since=SINCE)
    assert _node(raw, ZULT)["links_pending"] is False
    assert all(e["props"]["tlp"] == "amber" for e in _links(raw, ZULT)) and _stated_text(_links(raw, ZULT)) == []


# --------------------------------------------------------------------------- review fix 2026-11-28: no stated text in logs

SENTINELS = ("SentinelActorAlpha", "SentinelFamilyBeta", "SentinelAttackGamma", "SentinelTitleDelta", "SentinelDescEps")


def _sentinel_record(**fields: Any) -> Dict[str, Any]:
    """Constructed: ``ZULT`` with a marker in its adversary (a name that links), a malware family (one that links), an
    ATT&CK value that is no id, an industry no table maps, its title and its description."""
    base = OTX[ZULT]
    return rebuilt(
        base,
        adversary="SentinelActorAlpha, GreyNoise Threat 13",
        malware_families=list(base["malware_families"]) + ["SentinelFamilyBeta"],
        attack_ids=list(base["attack_ids"]) + ["SentinelAttackGamma"],
        industries=list(base["industries"]) + ["SentinelIndustry"],
        title="SentinelTitleDelta report",
        description="SentinelDescEpsilon, a neutral test description.",
        **fields,
    )


def _events_with(record: Dict[str, Any], tag: str) -> Dict[str, Dict[str, Any]]:
    events = _events()
    rows = events["302"]["EventReport"]
    for i, row in enumerate(rows):
        if row["uuid"] == OTX_UUIDS[ZULT]:
            new = record_row(record, "302", report_id=row["id"], timestamp=int(row["timestamp"]) + 10)
            new["Tag"] = [{"name": "EdgeGuard"}, {"name": tag}]
            assert new["uuid"] == row["uuid"]
            rows[i] = new
    return events


def test_an_amber_record_s_stated_text_reaches_no_log_line_stat_or_link(database, monkeypatch, caplog):
    """Review fix 2026-11-28 (PR4-14 / C10 for the link pass): an amber record with a marker in every stated text is
    planned, written and linked by a full run, then read again by the re-link pass (its links pending, its event not
    listed) and linked again: no log line of ours at DEBUG, no stat and no property of the report or its links holds a
    marker, while the names resolve and link (the targets carry them, as they do for any report)."""
    import logging

    raw = database
    white = _sentinel_record()
    made = _create_targets(raw, white)
    assert (RA, ("sentinelactoralpha",)) in made and (RM, ("sentinelfamilybeta",)) in made
    amber = _sentinel_record(tlp="amber")
    events = _events_with(amber, "tlp:amber")

    def leaks(sync) -> List[str]:
        logs = "\n".join(
            r.getMessage() for r in caplog.records if r.name != "neo4j" and not r.name.startswith("neo4j.")
        )
        graph = _cypher(
            raw,
            "MATCH (r:ThreatReport {record_ref: $ref}) OPTIONAL MATCH (r)-[e]->() "
            "RETURN properties(r) AS n, collect(properties(e)) AS e",
            ref=ZULT,
        )
        out = []
        for where, blob in (("logs", logs), ("stats", json.dumps(sync.stats, default=str)), ("graph", str(graph))):
            out += [f"{where}:{m}" for m in SENTINELS if m.lower() in blob.lower()]
        return out

    caplog.set_level(logging.DEBUG)
    sync = _run(raw, events, monkeypatch, incremental=False)
    node = _node(raw, ZULT)
    assert node["tlp"] == "amber" and node["links_pending"] is False
    targets = {(e["type"], e["target"]) for e in _links(raw, ZULT)}
    assert {(RA, "sentinelactoralpha"), (RM, "sentinelfamilybeta")} <= targets, "the amber record's names link"
    assert leaks(sync) == []

    caplog.clear()
    _cypher(raw, "MATCH (r:ThreatReport {record_ref: $ref}) SET r.links_pending = true", ref=ZULT)
    sync = _run(raw, events, monkeypatch, rows=[index_row(201)], incremental=True, since=SINCE)
    assert f"/eventReports/view/{OTX_UUIDS[ZULT]}" in sync.session.paths("GET"), "read again by the re-link pass"
    assert _node(raw, ZULT)["links_pending"] is False and sync.stats["report_errors"] == 0
    assert leaks(sync) == []


# --------------------------------------------------------------------------- the upgrade path


def test_upgrade_a_graph_of_report_nodes_without_links_is_linked_in_one_full_run(database, monkeypatch):
    """A graph a sync before the link writer left (every node ``links_pending``, no link): an incremental run reads
    at most ``EDGEGUARD_REPORT_RELINK_MAX`` of the records it does not list; the first run after the deploy is full
    (the state file's ``report_nodes`` marker, 3 since the advisory links, ``dags/edgeguard_pipeline.py``) and links
    every record in that run."""
    raw = database
    made = {ref: {rel_type for rel_type, _key in _create_targets(raw, record)} for ref, record in OTX.items()}
    with monkeypatch.context() as m:
        m.setattr(rm.MISPToNeo4jSync, "_run_report_link_pass", lambda self, accepted, mode: {})
        _run(raw, _events(), monkeypatch, incremental=False)
    nodes = _cypher(raw, "MATCH (r) WHERE r:ThreatReport OR r:VulnerabilityAdvisory RETURN properties(r) AS p")
    assert len(nodes) == 7 and all(n["p"]["links_pending"] is True and "link_rules" not in n["p"] for n in nodes)
    assert all(_links(raw, ref) == [] for ref in OTX)

    monkeypatch.setenv("EDGEGUARD_REPORT_RELINK_MAX", "1")
    sync = _run(raw, _events(), monkeypatch, rows=[index_row(201)], incremental=True, since=SINCE)
    assert sync.stats["report_relink_deferred"] == 1 and _links(raw, ZULT) == [], "a bounded run links one of two"

    sync = _run(raw, _events(), monkeypatch, incremental=False)
    assert sync.stats["report_relink_deferred"] == 0 and sync.stats["report_errors"] == 0
    nodes = _cypher(raw, "MATCH (r) WHERE r:ThreatReport OR r:VulnerabilityAdvisory RETURN properties(r) AS p")
    assert all(n["p"]["links_pending"] is False and n["p"]["link_rules"] is not None for n in nodes)
    for ref, record in OTX.items():
        plan = rl.plan_links(record, _sync_ctx(), misp_event_ids=["302"])
        assert _node(raw, ref)["link_versions"] == plan.link_versions
        assert {e["type"] for e in _links(raw, ref)} == made[ref], "every type whose target exists"


# --------------------------------------------------------------------------- T5-15: the enrichment merges


def _attack_raw(name: str, attack_id: str) -> str:
    """The ``raw_data`` of a MITRE Malware node's SOURCED_FROM (as ``tests/test_malware_twin_merge_neo4j.py``)."""
    return json.dumps(
        {
            "type": "malware",
            "aliases": [name],
            "malware_types": ["malware"],
            "family": name,
            "description": f"[{name}](https://attack.mitre.org/software/{attack_id}) is a remote access tool.",
            "tag": "mitre_attck",
            "source": ["mitre_attck"],
        }
    )


MERGE_FIXTURE = f"""
MATCH (mitre:Source {{source_id: 'mitre_attck'}})
CREATE (apt29:ThreatActor:{LABEL} {{name: 'apt29', uuid: 'u-apt29', edgeguard_managed: true, source: ['mitre_attck'],
        aliases: ['APT29', 'Cozy Bear'], merged_from: ['the dukes']}})
CREATE (:ThreatActor:{LABEL} {{name: 'cozy bear', uuid: 'u-cb', edgeguard_managed: true, source: ['alienvault_otx'], merged_from: ['cozyduke']}})
CREATE (cs:Malware:{LABEL} {{name: 'cobalt strike', uuid: 'u-cs', edgeguard_managed: true, source: ['mitre_attck']}})
CREATE (cs)-[:SOURCED_FROM {{source: 'mitre_attck', raw_data: $cs_raw, src_uuid: 'u-cs'}}]->(mitre)
CREATE (:Malware:{LABEL} {{name: 'cobalt strike - s0154', uuid: 'u-twin', edgeguard_managed: true, source: ['alienvault_otx']}})
"""


def _otx_record(record_id: str, **fields: Any) -> Dict[str, Any]:
    """Constructed: the ``ZULT`` record of event 302 with another id and *fields* (no other member)."""
    given = {k: v for k, v in OTX[ZULT].items() if k not in ("schema", "source", "record_ref", "digest")}
    given.update(
        record_id=record_id,
        indicators=[],
        indicator_count=0,
        cve_ids=[],
        attack_ids=[],
        industries=[],
        malware_families=[],
        adversary="",
    )
    given.update(fields)
    return rr.build_record(rr.SOURCE_OTX, given, max_indicators=rr.INDICATORS_HARD_MAX)


def _write_report(client, raw_driver, record: Dict[str, Any]) -> None:
    states = {s["record_ref"]: s for s in client.report_node_states() or []}
    row = rn.node_row(
        record,
        misp_event_id="302",
        misp_report_timestamp=1764288000,
        tlp=record["tlp"],
        report_tag_tlp=record["tlp"],
        description_edited=False,
    )
    try:
        assert client.merge_reports_batch(TR, [row], states=states).written == {record["record_ref"]}
    finally:
        _label_report_nodes(raw_driver)


def _stamp(raw_driver, ref: str) -> datetime:
    return _cypher(raw_driver, "MATCH (r:ThreatReport {record_ref: $ref}) RETURN r.links_updated_at AS t", ref=ref)[0][
        "t"
    ].to_native()


def test_t5_15_merges_collapse_report_links_into_one_edge_each_and_stamp_the_report(database, monkeypatch, tmp_path):
    """One report names two actor nodes (an ATT&CK actor and an OTX node of its alias) and both nodes of an ATT&CK
    software twin. After ``merge_alias_duplicate_actors`` and ``merge_malware_attack_twins`` the report has one edge
    to each canonical node; ``cited_names`` is a list holding the union of the collapsed edges' names, the edge's
    ``tlp`` the most restrictive of them, ``link_version`` and ``links_write_id`` stay strings; the report's
    ``links_updated_at`` moves with each merge (PR9-7 item 3), and a report linking only the canonical keeps its own."""
    import enrichment_jobs

    raw = database
    monkeypatch.setenv("EDGEGUARD_CANONICAL_THREAT_ACTORS", str(tmp_path / "no_reference.json"))
    monkeypatch.delenv(enrichment_jobs._ACTOR_ALIAS_MERGE_ENV_FLAG, raising=False)
    monkeypatch.delenv(enrichment_jobs._MALWARE_TWIN_MERGE_ENV_FLAG, raising=False)
    monkeypatch.setattr(enrichment_jobs, "query_pause", lambda: None)
    _cypher(raw, MERGE_FIXTURE, cs_raw=_attack_raw("Cobalt Strike", "S0154"))
    both = _otx_record(
        "aaaaaaaaaaaaaaaaaaaa0001", adversary="The Dukes, CozyDuke", malware_families=["Cobalt Strike - S0154"]
    )
    canonical_only = _otx_record("aaaaaaaaaaaaaaaaaaaa0002", adversary="APT29")
    client = _client()
    try:
        for record in (both, canonical_only):
            _write_report(client, raw, record)
        ctx = rl.load_link_context(client, reference=None, revoked=RevokedAttackIds())
        assert ctx is not None
        plans = [rl.plan_links(r, ctx, misp_event_ids=["302"]) for r in (both, canonical_only)]
        result = client.write_report_links(plans)
        assert result.written == {both["record_ref"], canonical_only["record_ref"]}
        edges = {(e["type"], e["target"]): e["props"] for e in _links(raw, both["record_ref"])}
        assert edges[(RA, "apt29")]["cited_names"] == ["The Dukes"]
        assert edges[(RA, "cozy bear")]["cited_names"] == ["CozyDuke"]
        assert edges[(RM, "cobalt strike")]["cited_names"] == ["Cobalt Strike - S0154"]
        assert edges[(RM, "cobalt strike - s0154")].get("cited_names") is None
        # an edge stamped when the report was stricter: the merge keeps the most restrictive level
        _cypher(
            raw,
            "MATCH (:ThreatReport {record_ref: $ref})-[e:REPORTS_ACTOR]->(:ThreatActor {name: 'cozy bear'}) "
            "SET e.tlp = 'amber'",
            ref=both["record_ref"],
        )
        stamps = (_stamp(raw, both["record_ref"]), _stamp(raw, canonical_only["record_ref"]))

        # 2026-12-19 (S2c): without a canonical reference the compile after the merge fails closed for
        # ATTRIBUTED_TO:Malware->ThreatActor (it needs the reference); that is the job's one error
        merged = enrichment_jobs.merge_alias_duplicate_actors(client)
        assert (merged["merged"], merged["errors"], merged["link_compile_failed"]) == (1, 1, 1)
        actors = [e for e in _links(raw, both["record_ref"]) if e["type"] == RA]
        assert [e["target"] for e in actors] == ["apt29"], "one edge to the canonical"
        props = actors[0]["props"]
        assert isinstance(props["cited_names"], list) and sorted(props["cited_names"]) == ["CozyDuke", "The Dukes"]
        assert props["tlp"] == "amber"
        assert isinstance(props["link_version"], str) and isinstance(props["links_write_id"], str)
        assert isinstance(props["source_refs"], list) and props["source_refs"] == [both["record_ref"]]
        node = _node(raw, both["record_ref"])
        assert 1 <= len(actors) <= node["actors_linked"] == 2, "17i: merges may collapse edges"
        after_actor = _stamp(raw, both["record_ref"])
        assert after_actor > stamps[0], "the report linking a duplicate is stamped"
        assert _stamp(raw, canonical_only["record_ref"]) == stamps[1], "a report linking only the canonical is not"

        twins = enrichment_jobs.merge_malware_attack_twins(client)
        assert (twins["merged"], twins["errors"], twins["link_compile_failed"]) == (1, 1, 1)
        malware = [e for e in _links(raw, both["record_ref"]) if e["type"] == RM]
        assert [e["target"] for e in malware] == ["cobalt strike"]
        assert malware[0]["props"]["cited_names"] == ["Cobalt Strike - S0154"]
        assert isinstance(malware[0]["props"]["link_version"], str)
        assert _stamp(raw, both["record_ref"]) > after_actor
    finally:
        client.close()


# --------------------------------------------------------------------------- D1: the merges cite what the plan cites

# A rebuilt graph (D1 of the PR5 trial, 2026-11-28): the link pass ran before the enrichment, so the OTX alias nodes of
# an ATT&CK actor and an ATT&CK software twin still exist and every stated name resolved by its own node. ``apt38``
# and the alias node ``bluenoroff`` each hold a name folded by an earlier merge (``bureau 121``, ``bluenoroff apt``),
# which a report cites already.
D1_FIXTURE = f"""
MATCH (mitre:Source {{source_id: 'mitre_attck'}})
CREATE (:ThreatActor:{LABEL} {{name: 'apt38', uuid: 'u-apt38', edgeguard_managed: true, source: ['mitre_attck'],
        aliases: ['APT38', 'BlueNoroff', 'Stardust Chollima'], merged_from: ['bureau 121']}})
CREATE (:ThreatActor:{LABEL} {{name: 'bluenoroff', uuid: 'u-bn', edgeguard_managed: true, source: ['alienvault_otx'], merged_from: ['bluenoroff apt']}})
CREATE (:ThreatActor:{LABEL} {{name: 'stardust chollima', uuid: 'u-sc', edgeguard_managed: true, source: ['alienvault_otx']}})
CREATE (cs:Malware:{LABEL} {{name: 'cobalt strike', uuid: 'u-cs', edgeguard_managed: true, source: ['mitre_attck']}})
CREATE (cs)-[:SOURCED_FROM {{source: 'mitre_attck', raw_data: $cs_raw, src_uuid: 'u-cs'}}]->(mitre)
CREATE (:Malware:{LABEL} {{name: 'cobaltstrike - s0154', uuid: 'u-twin', edgeguard_managed: true, source: ['alienvault_otx']}})
"""


def _cited(raw_driver, ref: str, rel_type: str) -> Dict[str, Any]:
    """The report's links of *rel_type*: target -> ``cited_names``."""
    return {e["target"]: e["props"].get("cited_names") for e in _links(raw_driver, ref) if e["type"] == rel_type}


def _planned_cited(plan: rl.ReportLinkPlan, rel_type: str) -> Dict[str, Any]:
    return {row["name"]: row["cited_names"] for row in plan.types[rel_type].rows}


def _read_rows(raw_driver):
    """The acceptance script's ``_post`` on the test database (read-only, as its HTTP Query API reads)."""
    from neo4j import READ_ACCESS

    def post(statement: str, params: Any = None, timeout: int = 180) -> List[Dict[str, Any]]:
        with raw_driver.session(default_access_mode=READ_ACCESS) as session:
            return session.execute_read(lambda tx: [r.data() for r in tx.run(statement, params or {})])

    return post


def _misp_of(records: Sequence[Dict[str, Any]]):
    import misp_report_reader as mrr

    out = mrr.MispReports(unbound={"alienvault_otx": [], "cisa_ics": []}, events={"alienvault_otx": ["302"]})
    for record in records:
        ref = record["record_ref"]
        out.records[ref] = mrr.MispRecord(
            ref,
            rr.SOURCE_OTX,
            rr.record_uuid(record),
            "302",
            ("302",),
            1764288000,
            record["tlp"],
            record["digest"],
            record,
        )
    return out


def _link_checks(raw_driver, monkeypatch, records) -> Dict[str, Any]:
    """17p's plan half (``verify_fresh_baseline._report_links_sample_check``) and ``verify_report_links.verify`` on the
    test database, for *records* as MISP holds them."""
    import importlib.util

    post = _read_rows(raw_driver)
    spec = importlib.util.spec_from_file_location(
        "verify_fresh_baseline_d1", TESTS.parent / "scripts" / "verify_fresh_baseline.py"
    )
    assert spec is not None and spec.loader is not None
    vfb = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(vfb)
    monkeypatch.setattr(vfb, "_post", post)
    report = vfb.Report()
    vfb._report_links_sample_check(report, _misp_of(records), post(rgc.MISP_MATCH_NODES_QUERY), cutoff=None)
    (check,) = [c for c in report.checks if c["check"] == "report_links_match_misp_sample"]
    scripts = str(TESTS.parent / "scripts")
    if scripts not in sys.path:
        sys.path.insert(0, scripts)
    import verify_report_links

    return {"17p": check, "script": verify_report_links.verify(_misp_of(records), post=post)}


def test_d1_merges_cite_the_names_the_plan_cites_after_them(database, monkeypatch, tmp_path, caplog):
    """D1 (trial of 2026-11-28): on a rebuilt graph the link pass runs before the enrichment merges, so a report that
    states an alias of an ATT&CK actor (``BlueNoroff``) or an ATT&CK software twin (``CobaltStrike - S0154``) links the
    alias node, citing nothing. ``merge_alias_duplicate_actors`` and ``merge_malware_attack_twins`` move those links to
    the canonical; afterwards every REPORTS_ACTOR / REPORTS_MALWARE link carries exactly the ``cited_names`` that
    ``plan_links`` gives with the context after the merges: two alias links collapsing into one keep the sorted union,
    a canonical or alias link citing an earlier folded name keeps it beside the new one, a stated name of a folded
    node the record's links predate is cited, the base name of a folded twin is cited, a restricted report cites
    nothing, and a partner's link is left as it is (2026-12-24: also one to the group beside EdgeGuard's, which yields:
    the merge leaves the pair to the partner).
    Each merge batch logs its counts (links given names, distinct reports, distinct restricted reports) and no name.
    17p and ``verify_report_links.py`` pass on that graph, and both fail (counts only, no name) on a planted
    ``cited_names`` difference, of a white and of an amber record."""
    import enrichment_jobs

    raw = database
    monkeypatch.setenv("EDGEGUARD_CANONICAL_THREAT_ACTORS", str(tmp_path / "no_reference.json"))
    monkeypatch.delenv(enrichment_jobs._ACTOR_ALIAS_MERGE_ENV_FLAG, raising=False)
    monkeypatch.delenv(enrichment_jobs._MALWARE_TWIN_MERGE_ENV_FLAG, raising=False)
    monkeypatch.setattr(enrichment_jobs, "query_pause", lambda: None)
    _cypher(raw, D1_FIXTURE, cs_raw=_attack_raw("Cobalt Strike", "S0154"))
    two_aliases = _otx_record(
        "dddddddddddddddddddd0001", adversary="Stardust Chollima, BlueNoroff", malware_families=["CobaltStrike - S0154"]
    )
    cited_and_alias = _otx_record(
        "dddddddddddddddddddd0002",
        adversary="Bureau 121, BlueNoroff",
        malware_families=["Cobalt Strike", "CobaltStrike - S0154"],
    )
    restricted = _otx_record(
        "dddddddddddddddddddd0003", adversary="BlueNoroff", malware_families=["CobaltStrike - S0154"], tlp="amber"
    )
    alias_cites = _otx_record("dddddddddddddddddddd0004", adversary="APT38, BlueNoroff APT, BlueNoroff")
    # linked while no node of ``stardust chollima`` was on the graph (a later sync wrote it): that name unresolved
    later_alias = _otx_record("dddddddddddddddddddd0005", adversary="BlueNoroff, Stardust Chollima")
    # the twin's spelling and its base name, of which no node exists before the merge
    base_name = _otx_record("dddddddddddddddddddd0006", malware_families=["CobaltStrike - S0154", "CobaltStrike"])
    records = (two_aliases, cited_and_alias, restricted, alias_cites, later_alias, base_name)
    refs = [r["record_ref"] for r in records]
    # a partner's link of the type from a white report to an alias node (the report states the alias): never matched,
    # changed or deleted; the link writer leaves the pair to the partner
    partner = _otx_record("dddddddddddddddddddd0009", adversary="BlueNoroff")
    # a white report linking the alias node, beside a partner's amber link of the type to the canonical
    partner_amber = _otx_record("dddddddddddddddddddd0010", adversary="BlueNoroff")
    client = _client()
    try:
        for record in records + (partner, partner_amber):
            _write_report(client, raw, record)
        _cypher(
            raw,
            "MATCH (r:ThreatReport {record_ref: $ref}), (a:ThreatActor {name: 'bluenoroff'}) "
            "CREATE (r)-[:REPORTS_ACTOR {cited_names: ['Partner'], source_refs: ['partner:1'], tlp: 'white'}]->(a)",
            ref=partner["record_ref"],
        )
        _cypher(
            raw,
            "MATCH (r:ThreatReport {record_ref: $ref}), (a:ThreatActor {name: 'apt38'}) "
            "CREATE (r)-[:REPORTS_ACTOR {cited_names: ['Partner'], source_refs: ['partner:2'], tlp: 'amber'}]->(a)",
            ref=partner_amber["record_ref"],
        )
        before = rl.load_link_context(client, reference=None, revoked=RevokedAttackIds())
        assert before is not None
        earlier = dataclasses.replace(before, actor_nodes=before.actor_nodes - {"stardust chollima"})
        result = client.write_report_links(
            [
                rl.plan_links(r, earlier if r is later_alias else before, tlp=r["tlp"], misp_event_ids=["302"])
                for r in records + (partner, partner_amber)
            ]
        )
        assert result.written == set(refs) | {partner["record_ref"], partner_amber["record_ref"]}
        assert _node(raw, partner["record_ref"])["actor_names"] == ["BlueNoroff"], "the partner's report states it"
        # rebuild-shaped: each stated alias resolved by its own node, citing nothing
        assert _cited(raw, refs[0], RA) == {"bluenoroff": None, "stardust chollima": None}
        assert _cited(raw, refs[0], RM) == {"cobaltstrike - s0154": None}
        assert _cited(raw, refs[1], RA) == {"apt38": ["Bureau 121"], "bluenoroff": None}
        assert _cited(raw, refs[1], RM) == {"cobalt strike": None, "cobaltstrike - s0154": None}
        assert _cited(raw, refs[2], RA) == {"bluenoroff": None}
        assert _cited(raw, refs[3], RA) == {"apt38": None, "bluenoroff": ["BlueNoroff APT"]}
        assert _cited(raw, refs[4], RA) == {"bluenoroff": None}
        assert _node(raw, refs[4])["unresolved_actors"] == 1
        assert _cited(raw, refs[5], RM) == {"cobaltstrike - s0154": None}
        assert _cited(raw, partner_amber["record_ref"], RA) == {"apt38": ["Partner"], "bluenoroff": None}

        with caplog.at_level(logging.INFO):
            # 2026-12-19 (S2c): without a canonical reference the compile after each merge fails closed for
            # ATTRIBUTED_TO:Malware->ThreatActor (it needs the reference); that is each job's one error
            actors = enrichment_jobs.merge_alias_duplicate_actors(client)
            assert (actors["merged"], actors["errors"], actors["link_compile_failed"]) == (2, 1, 1)
            twins = enrichment_jobs.merge_malware_attack_twins(client)
            assert (twins["merged"], twins["errors"], twins["link_compile_failed"]) == (1, 1, 1)
        # EdgeGuard's log lines only: the driver's own loggers (``neo4j``, ``neo4j.*``; not ``neo4j_client``) quote the
        # text of this test's fixture statements in a notification (the partner links above: a cartesian product) once
        # an earlier test file of the same run has left the root logger at INFO.
        lines = [r.getMessage() for r in caplog.records if r.name != "neo4j" and not r.name.startswith("neo4j.")]
        # links given names: 2 + 2 + 2 + 1 of the white reports 0, 1, 3 and 4; restricted: the amber report
        (actor_line,) = [line for line in lines if line.startswith("[ACTOR-ALIAS-MERGE] batch 1/1: merged")]
        assert actor_line.endswith(
            "merged 2 duplicate(s) into 1 canonical actor(s); report links: 7 link(s) of 4 report(s) given the names "
            "stated for the folded nodes, 1 restricted report(s) given none"
        ), actor_line
        # 1 + 2 + 1 of the white reports 0, 1 and 5; restricted: the amber report
        (twin_line,) = [line for line in lines if line.startswith("[MALWARE-TWIN-MERGE] batch 1/1: merged")]
        assert twin_line.endswith(
            "merged 1 duplicate(s) into 1 target Malware node(s); report links: 4 link(s) of 3 report(s) given the "
            "names stated for the folded nodes, 1 restricted report(s) given none"
        ), twin_line
        for name in ("BlueNoroff", "Stardust", "Bureau", "CobaltStrike", "Partner"):
            assert not [line for line in lines if name in line], f"no stated name in the log: {name}"

        after = rl.load_link_context(client, reference=None, revoked=RevokedAttackIds())
        assert after is not None and after.actor_merged_into["bluenoroff"] == "apt38"
        for record in records:
            plan = rl.plan_links(record, after, tlp=record["tlp"], misp_event_ids=["302"])
            for rel_type in (RA, RM):
                assert _cited(raw, record["record_ref"], rel_type) == _planned_cited(plan, rel_type), (
                    record["record_ref"],
                    rel_type,
                )
        assert _cited(raw, refs[0], RA) == {"apt38": ["BlueNoroff", "Stardust Chollima"]}, "two alias links: the union"
        assert _cited(raw, refs[0], RM) == {"cobalt strike": ["CobaltStrike - S0154"]}
        assert _cited(raw, refs[1], RA) == {"apt38": ["BlueNoroff", "Bureau 121"]}, "the old citation and the new one"
        assert _cited(raw, refs[1], RM) == {"cobalt strike": ["CobaltStrike - S0154"]}
        assert _cited(raw, refs[2], RA) == {"apt38": None} and _cited(raw, refs[2], RM) == {"cobalt strike": None}
        assert _cited(raw, refs[3], RA) == {"apt38": ["BlueNoroff", "BlueNoroff APT"]}, "the alias link's citation too"
        assert _cited(raw, refs[4], RA) == {"apt38": ["BlueNoroff", "Stardust Chollima"]}, "a folded node not linked"
        assert _cited(raw, refs[5], RM) == {"cobalt strike": ["CobaltStrike", "CobaltStrike - S0154"]}, "the base name"
        assert [
            (e["target"], e["props"].get("cited_names"), e["props"].get("tlp"))
            for e in _links(raw, partner_amber["record_ref"])
        ] == [("apt38", ["Partner"], "amber")], "the partner's link only, as it was"
        assert [
            (e["type"], e["target"], e["props"].get("cited_names"), e["props"].get("edgeguard_managed"))
            for e in _links(raw, partner["record_ref"])
        ] == [(RA, "apt38", ["Partner"], None)], "the partner's link moved by the merge, its names untouched"
        types = _cypher(
            raw,
            "MATCH (:ThreatReport)-[e:REPORTS_ACTOR|REPORTS_MALWARE]->() WHERE e.cited_names IS NOT NULL "
            "RETURN collect(DISTINCT apoc.meta.cypher.type(e.cited_names)) AS types",
        )[0]["types"]
        assert types == ["LIST OF STRING"], "a one-name list stays a list"

        checks = _link_checks(raw, monkeypatch, records)
        plan_half = checks["17p"]["detail"]["plan"]
        assert plan_half["records_with_differences"] == 0 and plan_half["compared"] == 6, plan_half
        assert plan_half["by_type"][RA]["cited_names"] == 0 and plan_half["by_type"][RM]["cited_names"] == 0
        assert checks["script"]["differing_written"] == [] and checks["script"]["not_planned"] == 0

        # planted: a white record's actor link and an amber record's malware link cite other names than the plan
        _cypher(
            raw,
            "MATCH (:ThreatReport {record_ref: $ref})-[e:REPORTS_ACTOR]->() SET e.cited_names = ['BlueNoroff']",
            ref=refs[0],
        )
        _cypher(
            raw,
            "MATCH (:ThreatReport {record_ref: $ref})-[e:REPORTS_MALWARE]->() SET e.cited_names = ['CobaltStrike - S0154']",
            ref=refs[2],
        )
        checks = _link_checks(raw, monkeypatch, records)
        assert checks["17p"]["ok"] is False
        plan_half = checks["17p"]["detail"]["plan"]
        assert (plan_half["by_type"][RA]["cited_names"], plan_half["by_type"][RM]["cited_names"]) == (1, 1)
        assert sorted(plan_half["examples"], key=lambda e: e["record_ref"]) == [
            {"record_ref": refs[0], RA: {"missing": 0, "extra": 0, "cited_names": 1}},
            {"record_ref": refs[2], RM: {"missing": 0, "extra": 0, "cited_names": 1}},
        ]
        script = checks["script"]
        assert script["differing_written"] == sorted([refs[0], refs[2]])
        by_ref = {item["record_ref"]: item["types"] for item in script["results"]}
        assert by_ref[refs[0]][RA]["cited_names"] == 1 and by_ref[refs[2]][RM]["cited_names"] == 1
        dumped = json.dumps(checks, default=str)
        for name in ("BlueNoroff", "Stardust", "Bureau", "CobaltStrike"):
            assert name not in dumped, f"counts only: {name}"
    finally:
        client.close()


# --------------------------------------------------------------------------- T5-20: /search/indicator


def test_t5_20_search_indicator_returns_report_neighbours_through_the_api_projection(database, monkeypatch):
    """End to end: a white and an amber report record, written by the node writer and linked by the link writer to
    one Indicator, reached through ``/search/indicator``: the white one gives exactly ``API_FIELDS`` and the amber one
    exactly ``API_FIELDS_RESTRICTED``, each plus the API-only keys (``node_label``, ``text_withheld``,
    ``misp_report_url``)."""
    from fastapi.testclient import TestClient

    raw = database
    monkeypatch.setenv("EDGEGUARD_MISP_PUBLIC_URL", "https://misp.example.test")
    energy = json.loads(
        (
            TESTS
            / "fixtures"
            / "report_records_live_2026_11_27"
            / "records"
            / "alienvault_otx_otx_actor_malware_energy.json"
        ).read_text(encoding="utf-8")
    )
    record = rr.record_from_content(energy["event_report_index_row"]["EventReport"]["content"])
    given = {k: v for k, v in record.items() if k not in ("schema", "source", "record_ref", "digest")}
    given.update(indicators=[["ip-dst", "203.0.113.77"]], indicator_count=1)
    white = rr.build_record(rr.SOURCE_OTX, given, max_indicators=rr.INDICATORS_HARD_MAX)
    amber = rr.build_record(
        rr.SOURCE_OTX, {**given, "record_id": "bbbbbbbbbbbbbbbbbbbb0002", "tlp": "amber"}, max_indicators=2000
    )
    _cypher(
        raw,
        f"CREATE (:Indicator:{LABEL} {{indicator_type: 'ipv4', value: '203.0.113.77', uuid: $uuid, "
        "edgeguard_managed: true})",
        uuid=compute_node_uuid("Indicator", {"indicator_type": "ipv4", "value": "203.0.113.77"}),
    )
    client = _client()
    try:
        for r in (white, amber):
            _write_report(client, raw, r)
        ctx = rl.build_link_context(reference=None, revoked=RevokedAttackIds())
        plans = [rl.plan_links(r, ctx, tlp=r["tlp"], misp_event_ids=["302"]) for r in (white, amber)]
        assert client.write_report_links(plans).linked[RI] == 2

        previous = os.environ.get("EDGEGUARD_ENV")
        os.environ["EDGEGUARD_ENV"] = "dev"
        try:
            import query_api
        finally:
            if previous is None:
                os.environ.pop("EDGEGUARD_ENV", None)
            else:
                os.environ["EDGEGUARD_ENV"] = previous
        monkeypatch.setattr(query_api, "neo4j_client", client)
        monkeypatch.setattr(query_api, "_API_KEY", None)
        body = TestClient(query_api.app).post("/search/indicator", json={"value": "203.0.113.77"}).json()
    finally:
        client.close()
    reports = {n["record_ref"]: n for n in body["related"] if n.get("node_label") == TR}
    assert set(reports) == {white["record_ref"], amber["record_ref"]}
    assert set(reports[white["record_ref"]]) == set(rn.API_FIELDS[TR]) | rn.API_ONLY_KEYS
    assert set(reports[amber["record_ref"]]) == set(rn.API_FIELDS_RESTRICTED[TR]) | rn.API_ONLY_KEYS
    assert (
        reports[amber["record_ref"]]["text_withheld"] is True and reports[white["record_ref"]]["text_withheld"] is False
    )


# --------------------------------------------------------------------------- T9-19: the exported modified


def _exported_modified(client, ref: str) -> str:
    """The STIX ``modified`` of the report *ref* (``export_report``; the bundle parses strictly)."""
    import stix2

    from stix_exporter import StixExporter

    bundle = StixExporter(client).export_report(ref)
    stix2.parse(copy.deepcopy(bundle), allow_custom=False)
    (report,) = [o for o in bundle["objects"] if o["type"] == "report"]
    return report["modified"]


def test_t9_19_each_merge_moves_the_exported_modified_of_a_report_it_touches(database, monkeypatch, tmp_path):
    """T9-19 (merges): ``merge_alias_duplicate_actors`` and ``merge_malware_attack_twins`` re-point a report's links
    and stamp ``links_updated_at`` (PR9-7 item 3); the report's exported ``modified`` moves with each, and a report
    neither merge touches keeps its ``modified``."""
    import enrichment_jobs

    raw = database
    monkeypatch.setenv("EDGEGUARD_CANONICAL_THREAT_ACTORS", str(tmp_path / "no_reference.json"))
    monkeypatch.delenv(enrichment_jobs._ACTOR_ALIAS_MERGE_ENV_FLAG, raising=False)
    monkeypatch.delenv(enrichment_jobs._MALWARE_TWIN_MERGE_ENV_FLAG, raising=False)
    monkeypatch.setattr(enrichment_jobs, "query_pause", lambda: None)
    _cypher(raw, MERGE_FIXTURE, cs_raw=_attack_raw("Cobalt Strike", "S0154"))
    _cypher(raw, f"MATCH (n:{LABEL}) WHERE n:ThreatActor OR n:Malware SET n.edgeguard_managed = true")
    both = _otx_record(
        "aaaaaaaaaaaaaaaaaaaa0001", adversary="The Dukes, CozyDuke", malware_families=["Cobalt Strike - S0154"]
    )
    canonical_only = _otx_record("aaaaaaaaaaaaaaaaaaaa0002", adversary="APT29")
    client = _client()
    try:
        for record in (both, canonical_only):
            _write_report(client, raw, record)
        ctx = rl.load_link_context(client, reference=None, revoked=RevokedAttackIds())
        assert ctx is not None
        plans = [rl.plan_links(r, ctx, misp_event_ids=["302"]) for r in (both, canonical_only)]
        assert client.write_report_links(plans).written == {both["record_ref"], canonical_only["record_ref"]}
        before = (
            _exported_modified(client, both["record_ref"]),
            _exported_modified(client, canonical_only["record_ref"]),
        )
        assert before[0] == _stamp(raw, both["record_ref"]).strftime("%Y-%m-%dT%H:%M:%S.%f")[:23] + "Z"

        assert enrichment_jobs.merge_alias_duplicate_actors(client)["merged"] == 1
        after_actor = _exported_modified(client, both["record_ref"])
        assert after_actor > before[0], "the actor merge moved the report's modified"
        assert _exported_modified(client, canonical_only["record_ref"]) == before[1], "an untouched report keeps it"

        assert enrichment_jobs.merge_malware_attack_twins(client)["merged"] == 1
        assert _exported_modified(client, both["record_ref"]) > after_actor, "the malware twin merge moved it"
        assert _exported_modified(client, canonical_only["record_ref"]) == before[1]
    finally:
        client.close()
