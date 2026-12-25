"""The order of the events in one MISP -> Neo4j sync run: curated packages last (2026-11-28).

A curated package's claims link nodes that exist and create none (``tests/test_curated_packages.py``). ``run()`` took the
events smallest first, so on a full sync into an empty graph the package events (8 and 19 attributes on the test
instance) ran before the ATT&CK event (1,889) and the NVD and OTX events that create the claims' ends: 0 of 580 claims
attached, and nothing retried them (verification trial of 2026-11-28). Now every event whose listing row carries a
registered curated source's ``source:*`` tag is held back until every other event of the run is done, its deferred
large events and its retries included; the smallest goes first within each group.

The listing rows are the hosted MISP's ``/events/index`` rows of 2026-11-01 (``fixtures/misp_events_index_2026_11_01
.json``: ``attribute_count`` as a string, the event tags as ``EventTag[].Tag``); a package row is one of them with the
tags ``scripts/import_curated_package.py`` gives a package event. ``_process_single_event`` is replaced by a stand-in
graph: an event creates its nodes, and a claim is written as a fact when the event that creates its subject was processed
before it. The links are compiled at the end of the run (2026-12-23), so a claim has its link when the graph holds its
object by then; the sync's own ``_count_curated_claims`` counts them.
"""

from __future__ import annotations

import copy
import json
import logging
import sys
from pathlib import Path
from typing import Dict, List, Sequence, Tuple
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

import run_misp_to_neo4j as rm  # noqa: E402
from source_registry import curated_source_ids, get_source  # noqa: E402

INDEX = json.loads((TESTS / "fixtures" / "misp_events_index_2026_11_01.json").read_text(encoding="utf-8"))
ROWS = {row["id"]: row for row in INDEX}
KEV, MITRE, OTX, NVD = "53", "54", "55", "56"  # 1,766 / 1,890 / 150,683 / 20,000 attributes
CURATED_TAGS = [get_source(source).misp_tag for source in curated_source_ids()]
PACKAGE_TAG = CURATED_TAGS[0]


def _row(event_id: str) -> Dict:
    return copy.deepcopy(ROWS[event_id])


def _package_row(event_id: str, attributes: int, *, tags: Sequence[str] = (PACKAGE_TAG, "tlp:green"), shape="index"):
    """A listing row of a package event: a recorded row with the package's id, title, size and event tags (the
    importer's ``EdgeGuard``, the package source's tag and the TLP tag), as ``EventTag`` rows or as ``Tag``."""
    row = _row(KEV)
    row.update(id=event_id, info=f"2026-11-06_EdgeGuard_curated_package_{event_id}", attribute_count=str(attributes))
    template = row["EventTag"][0]
    names = ["EdgeGuard", *tags]
    if shape == "index":
        row["EventTag"] = [
            dict(copy.deepcopy(template), id=str(k), event_id=event_id, Tag=dict(template["Tag"], id=str(k), name=n))
            for k, n in enumerate(names, 1)
        ]
    else:
        del row["EventTag"]
        row["Tag"] = [{"id": str(k), "name": n} for k, n in enumerate(names, 1)]
    return row


class StandInGraph:
    """``_process_single_event`` over a graph that holds what the processed events created.

    ``claims[event]`` lists the claims of a package event, each as the events that create its ends, the subject's
    first. A claim whose subject exists is a fact; ``read_curated_claims`` answers as the graph does after the settle.
    ``fail_once`` events raise on their first attempt, before writing anything (a MISP 5xx).
    """

    def __init__(self, sync: rm.MISPToNeo4jSync, claims: Dict[str, List[Tuple[str, ...]]], fail_once=(), dead=()):
        self.sync = sync
        self.claims = claims
        self.fail_once = set(fail_once)
        self.dead = set(dead)
        self.created: set = set()
        self.order: List[str] = []
        self.facts: List[Tuple[str, ...]] = []
        self.settled = False  # the links are compiled by the settle, so the count comes after it

    def __call__(self, event_id: str, info: str, attribute_count: int = 0) -> Tuple[int, int]:
        self.order.append(event_id)
        if event_id in self.dead:
            raise ConnectionError("Neo4j connection refused")
        if event_id in self.fail_once:
            self.fail_once.discard(event_id)
            raise RuntimeError("MISP answered HTTP 500")
        self.sync.stats["events_processed"] += 1
        if event_id in self.claims:
            ends = self.claims[event_id]
            kept = [needed for needed in ends if needed[0] in self.created]
            self.facts.extend(kept)
            self.sync.stats["curated_claims_read"] += len(ends)
            self.sync.stats["curated_claims_subject_missing"] += len(ends) - len(kept)
            return len(ends), 0
        self.created.add(event_id)
        return attribute_count, 0

    def read_curated_claims(self, _client, _sample: int) -> Dict:
        linked = sum(1 for needed in self.facts if set(needed) <= self.created) if self.settled else 0
        return {"claims": len(self.facts), "linked": linked, "ends": []}


@pytest.fixture(autouse=True)
def _quiet(monkeypatch):
    monkeypatch.setenv("EDGEGUARD_MISP_EVENT_FETCH_THROTTLE_SEC", "0")
    monkeypatch.setenv("EDGEGUARD_MISP_RETRY_COOLDOWN_SEC", "0")
    monkeypatch.delenv("EDGEGUARD_MAX_EVENT_ATTRIBUTES", raising=False)  # 50,000: the OTX event is deferred
    monkeypatch.setattr(rm.time, "sleep", lambda *_a, **_k: None)
    monkeypatch.setattr(rm, "record_collection_success", lambda *a, **k: None)
    monkeypatch.setattr(rm, "record_collection_failure", lambda *a, **k: None)
    rm.INDEX_FETCH_STATE["truncated"] = False
    yield
    rm.INDEX_FETCH_STATE["truncated"] = False


def _run(monkeypatch, rows, claims, *, incremental=False, created=(), fail_once=(), dead=(), sync=None):
    sync = sync or rm.MISPToNeo4jSync(neo4j_client=MagicMock())
    graph = StandInGraph(sync, claims, fail_once=fail_once, dead=dead)
    graph.created.update(created)
    monkeypatch.setattr(sync, "check_services_available", lambda: (True, "ok"))
    monkeypatch.setattr(sync, "connect", lambda: True)
    monkeypatch.setattr(sync, "fetch_edgeguard_events", lambda since=None, sector=None: copy.deepcopy(rows))
    monkeypatch.setattr(sync, "_process_single_event", graph)
    monkeypatch.setattr(rm.link_kinds, "read_curated_claims", graph.read_curated_claims)
    settle = sync._settle_link_tlp
    monkeypatch.setattr(sync, "_settle_link_tlp", lambda: (settle(), setattr(graph, "settled", True)))
    phase = sync._run_report_phase
    monkeypatch.setattr(sync, "_run_report_phase", lambda mode: (graph.order.append("report phase"), phase(mode)))
    ok = sync.run(incremental=incremental)
    return sync, graph, ok


def _accounted(sync) -> bool:
    return sync.stats["events_processed"] + sync.stats["events_failed"] == sync.stats["events_index_total"]


def _not_held_back(sync) -> Tuple[int, int]:
    return sync.stats["curated_claims_not_held_back"], sync.stats["curated_claims_not_held_back_unattached"]


def _order_lines(caplog) -> List[logging.LogRecord]:
    return [r for r in caplog.records if r.getMessage().startswith("[CURATED-ORDER]")]


# --------------------------------------------------------------------------- the order of a run


def test_packages_go_after_every_other_event_its_deferred_and_retried_events_included(monkeypatch, caplog):
    """The smallest event is a package (8 attributes, its row with ``EventTag``); a second package (19, ``Tag``) needs
    the ATT&CK and KEV events. NVD (20,000) fails on the first pass and is retried; OTX (150,683) is over
    ``EDGEGUARD_MAX_EVENT_ATTRIBUTES`` and deferred. Every claim needs an end one of those creates."""
    rows = [_row(OTX), _package_row("179", 19, shape="tag"), _row(NVD), _row(MITRE), _package_row("178", 8), _row(KEV)]
    claims = {"178": [(MITRE,), (MITRE, NVD), (OTX,), (MITRE, OTX)], "179": [(MITRE,), (MITRE, KEV)]}
    with caplog.at_level(logging.INFO, logger="run_misp_to_neo4j"):
        sync, graph, ok = _run(monkeypatch, rows, claims, fail_once={NVD})

    assert ok is True, sync._last_sync_failure_reason
    # smallest first among the other events, the deferred large event, the retry, then the packages smallest first
    assert graph.order == [KEV, MITRE, NVD, OTX, NVD, "178", "179", "report phase"]
    assert (sync.stats["curated_claims_attached"], sync.stats["curated_claims_unattached"]) == (6, 0)
    assert _not_held_back(sync) == (0, 0)
    assert _accounted(sync) and sync.stats["events_failed"] == 0
    messages = [r.getMessage() for r in caplog.records]
    assert (
        "[EVENT-ORDER] 2 curated package event(s) (178, 179) are synced after the run's 4 other event(s), whose "
        "nodes their claims link"
    ) in messages
    assert "Curated package claims: 6 attached, 0 not attached" in " ".join(messages)
    assert not [m for m in messages if m.startswith("[CURATED-ORDER]")]


def test_a_package_that_fails_is_retried_after_the_other_packages_and_counted_once(monkeypatch, caplog):
    rows = [_package_row("178", 8), _package_row("179", 19), _row(MITRE), _row(KEV)]
    claims = {"178": [(MITRE,), (KEV,)], "179": [(MITRE, KEV)]}
    with caplog.at_level(logging.INFO, logger="run_misp_to_neo4j"):
        sync, graph, ok = _run(monkeypatch, rows, claims, fail_once={"178"})

    assert ok is True, sync._last_sync_failure_reason
    assert graph.order == [KEV, MITRE, "178", "179", "178", "report phase"]
    assert (sync.stats["curated_claims_attached"], sync.stats["curated_claims_unattached"]) == (3, 0)
    assert _accounted(sync) and sync.stats["events_processed"] == 4
    assert "Event 178 recovered on retry" in [r.getMessage() for r in caplog.records]
    # the retry of a held-back event is still held back: nothing counted or logged as not held back
    assert _not_held_back(sync) == (0, 0) and not _order_lines(caplog)


def test_packages_over_the_attribute_limit_are_deferred_within_their_own_group(monkeypatch, caplog):
    """With ``EDGEGUARD_MAX_EVENT_ATTRIBUTES`` at 10 the ATT&CK event (1,890) and the second package (19) are deferred:
    ATT&CK in the other events' group, the package in the package group, so it still comes after ATT&CK and after the
    smaller package; each event is processed once and counted."""
    monkeypatch.setenv("EDGEGUARD_MAX_EVENT_ATTRIBUTES", "10")
    rows = [_package_row("179", 19), _row(MITRE), _package_row("178", 8)]
    with caplog.at_level(logging.INFO, logger="run_misp_to_neo4j"):
        sync, graph, ok = _run(monkeypatch, rows, {"178": [(MITRE,)], "179": [(MITRE,)]})

    assert ok is True, sync._last_sync_failure_reason
    assert graph.order == [MITRE, "178", "179", "report phase"]
    assert (sync.stats["curated_claims_attached"], sync.stats["curated_claims_unattached"]) == (2, 0)
    assert _accounted(sync) and sync.stats["events_processed"] == 3 and sync.stats["events_failed"] == 0
    assert _not_held_back(sync) == (0, 0) and not _order_lines(caplog)
    assert [r.getMessage().split(" (")[0] for r in caplog.records if r.getMessage().startswith("Deferring event")] == [
        f"Deferring event {MITRE}",
        "Deferring event 179",
    ]


def test_the_first_package_fetch_is_paced_after_the_other_events(monkeypatch):
    """``EDGEGUARD_MISP_EVENT_FETCH_THROTTLE_SEC`` pauses between two event fetches, the last other event and the first
    package event included; a run that lists only packages does not pause before its first fetch."""
    monkeypatch.setenv("EDGEGUARD_MISP_EVENT_FETCH_THROTTLE_SEC", "0.5")
    for rows, expected in (
        ([_package_row("178", 8), _row(KEV)], [KEV, "pause 0.5", "178", "report phase"]),
        ([_package_row("179", 19), _package_row("178", 8)], ["178", "pause 0.5", "179", "report phase"]),
    ):
        sync = rm.MISPToNeo4jSync(neo4j_client=MagicMock())
        # the stand-in graph is ``sync._process_single_event`` once ``_run`` has set it; a pause goes into its order
        monkeypatch.setattr(
            rm.time, "sleep", lambda seconds, s=sync: s._process_single_event.order.append(f"pause {seconds}")
        )
        _sync, graph, ok = _run(monkeypatch, rows, {"178": [(KEV,)], "179": [(KEV,)]}, created={KEV}, sync=sync)
        assert ok is True, sync._last_sync_failure_reason
        assert graph.order == expected


def test_an_incremental_run_that_lists_only_a_package_syncs_it(monkeypatch, caplog):
    """A package imported after the baseline is the only event of the next incremental run; its ends are in the graph
    from earlier runs."""
    with caplog.at_level(logging.INFO, logger="run_misp_to_neo4j"):
        sync, graph, ok = _run(
            monkeypatch,
            [_package_row("178", 8)],
            {"178": [(MITRE,), (MITRE, NVD)]},
            incremental=True,
            created={MITRE, NVD},
        )

    assert ok is True, sync._last_sync_failure_reason
    assert graph.order == ["178", "report phase"]
    assert (sync.stats["curated_claims_attached"], sync.stats["curated_claims_unattached"]) == (2, 0)
    assert _accounted(sync)
    assert (
        "[EVENT-ORDER] 1 curated package event(s) (178) are synced after the run's 0 other event(s), whose nodes "
        "their claims link"
    ) in [r.getMessage() for r in caplog.records]


def test_without_a_package_the_order_is_smallest_first_as_before(monkeypatch, caplog):
    with caplog.at_level(logging.INFO, logger="run_misp_to_neo4j"):
        sync, graph, ok = _run(monkeypatch, [_row(NVD), _row(OTX), _row(MITRE), _row(KEV)], {})
    assert ok is True
    assert graph.order == [KEV, MITRE, NVD, OTX, "report phase"]
    assert not [r for r in caplog.records if r.getMessage().startswith("[EVENT-ORDER]")]


def test_with_neo4j_dead_after_the_other_events_each_package_counts_as_one_failure(monkeypatch, caplog):
    """Three connection failures in a row stop the run (``events_index_total == events_processed + events_failed``):
    the packages are never fetched and count as failed, once each."""
    rows = [_row(KEV), _row(MITRE), _row(NVD), _package_row("178", 8), _package_row("179", 19)]
    with caplog.at_level(logging.ERROR, logger="run_misp_to_neo4j"):
        sync, graph, ok = _run(monkeypatch, rows, {"178": [(MITRE,)], "179": [(MITRE,)]}, dead={KEV, MITRE, NVD})

    assert ok is False
    assert graph.order == [KEV, MITRE, NVD, "report phase"], "no package was fetched"
    assert sync.stats["events_failed"] == 5 and _accounted(sync)
    assert sync.stats["curated_claims_attached"] == sync.stats["curated_claims_unattached"] == 0
    assert "Skipping 2 curated package event(s) — Neo4j connection failed (3 consecutive errors)" in [
        r.getMessage() for r in caplog.records
    ]


def test_a_package_row_without_its_source_tag_is_synced_among_the_others_and_reported(monkeypatch, caplog):
    """A listing row that names no registered curated source (only ``EdgeGuard``, the title naming a package) is not
    held back: its claims are read before the ATT&CK event creates their subjects and are not written;
    ``[CURATED-ORDER]`` and the run summary count its claims and those without a subject. The package whose row carries the tag is still held back
    and counts nothing."""
    rows = [_row(MITRE), _package_row("178", 8, tags=()), _package_row("179", 19)]
    claims = {"178": [(MITRE,), (MITRE,)], "179": [(MITRE,)]}
    with caplog.at_level(logging.INFO, logger="run_misp_to_neo4j"):
        sync, graph, ok = _run(monkeypatch, rows, claims)

    assert ok is True
    assert graph.order == ["178", MITRE, "179", "report phase"]
    assert (sync.stats["curated_claims_attached"], sync.stats["curated_claims_unattached"]) == (1, 2)
    assert _not_held_back(sync) == (2, 2)
    early = _order_lines(caplog)
    assert [r.levelno for r in early] == [logging.WARNING]
    assert early[0].getMessage() == (
        "[CURATED-ORDER] event 178 holds 2 curated claim(s), 2 of them of a subject not in the graph, without being "
        "held back to the end of the run: its listing row names no registered curated source tag; a claim whose "
        "subject an event after it creates is written at the next full sync"
    )
    assert (
        "Curated package claims of events not held back to the end of the run: 2, 2 of them of a subject not in the "
        "graph (an event's listing row named no registered curated source tag; grep -F '[CURATED-ORDER]')"
    ) in [r.getMessage() for r in caplog.records]


@pytest.mark.parametrize(
    "rows, incremental, created, order",
    [
        # an incremental run that lists only the package; its claims' ends are in the graph from earlier runs
        ([_package_row("178", 8, tags=())], True, {MITRE}, ["178", "report phase"]),
        # the package is the largest event of the run, so it goes after the ATT&CK event its claims link
        ([_package_row("178", 9_999, tags=()), _row(MITRE)], False, set(), [MITRE, "178", "report phase"]),
    ],
    ids=["only-event", "after-the-others"],
)
def test_a_package_row_without_its_source_tag_whose_claims_attach_reports_none_unattached(
    monkeypatch, caplog, rows, incremental, created, order
):
    """The row is still not held back, so the claims are counted and logged, but with 0 without a subject: the count says
    what was measured (the event's claims and how many had no subject in the graph), not that an event came after it."""
    with caplog.at_level(logging.INFO, logger="run_misp_to_neo4j"):
        sync, graph, ok = _run(
            monkeypatch, rows, {"178": [(MITRE,), (MITRE,)]}, incremental=incremental, created=created
        )

    assert ok is True, sync._last_sync_failure_reason
    assert graph.order == order
    assert (sync.stats["curated_claims_attached"], sync.stats["curated_claims_unattached"]) == (2, 0)
    assert _not_held_back(sync) == (2, 0)
    messages = [r.getMessage() for r in _order_lines(caplog)]
    assert messages == [
        "[CURATED-ORDER] event 178 holds 2 curated claim(s), 0 of them of a subject not in the graph, without being "
        "held back to the end of the run: its listing row names no registered curated source tag; a claim whose "
        "subject an event after it creates is written at the next full sync"
    ]
    assert not [m for m in messages if "before the run's other events" in m or "did not attach" in m]
    assert (
        "Curated package claims of events not held back to the end of the run: 2, 0 of them of a subject not in the "
        "graph (an event's listing row named no registered curated source tag; grep -F '[CURATED-ORDER]')"
    ) in [r.getMessage() for r in caplog.records]


def test_a_claim_whose_object_a_later_event_creates_has_its_link_in_the_same_run(monkeypatch, caplog):
    """2026-12-23: a claim needs its subject only when its event is read. The object may come later in the run, and even
    from an event that is retried after the packages: the links are compiled at the end of the run."""
    rows = [_row(MITRE), _package_row("178", 9_999, tags=()), _row(NVD)]
    with caplog.at_level(logging.INFO, logger="run_misp_to_neo4j"):
        sync, graph, ok = _run(monkeypatch, rows, {"178": [(MITRE, NVD)]})

    assert ok is True and graph.order == [MITRE, "178", NVD, "report phase"]
    assert (sync.stats["curated_claims_attached"], sync.stats["curated_claims_unattached"]) == (1, 0)
    assert "[CURATED] 1 of 1 curated claim(s) have their link" in [r.getMessage() for r in caplog.records]


@pytest.mark.parametrize("answer, said", [(True, "Neo4j reconnected successfully"), (False, "Neo4j reconnect failed")])
def test_the_log_says_whether_the_reconnect_worked(monkeypatch, caplog, answer, said):
    """2026-12-25: ``connect`` returns ``False`` when it does not raise; the log said "reconnected" for both."""
    sync = rm.MISPToNeo4jSync(neo4j_client=MagicMock())
    sync.neo4j.connect.return_value = answer
    with caplog.at_level(logging.INFO, logger="run_misp_to_neo4j"):
        _run(monkeypatch, [_row(KEV), _row(NVD)], {}, dead={KEV}, sync=sync)
    assert [m for r in caplog.records if (m := r.getMessage()).startswith("Neo4j reconnect")] == [said]


def test_connection_failures_of_an_earlier_run_do_not_skip_the_packages(monkeypatch, caplog):
    """The counter of consecutive Neo4j connection failures is the run's own: an instance whose earlier run ended with
    three of them still syncs a run that lists only a package (the check before the package group reads it)."""
    sync = rm.MISPToNeo4jSync(neo4j_client=MagicMock())
    sync._consecutive_conn_failures = 3
    with caplog.at_level(logging.INFO, logger="run_misp_to_neo4j"):
        sync, graph, ok = _run(
            monkeypatch, [_package_row("178", 8)], {"178": [(MITRE,)]}, incremental=True, created={MITRE}, sync=sync
        )

    assert ok is True, sync._last_sync_failure_reason
    assert graph.order == ["178", "report phase"]
    assert sync.stats["events_processed"] == 1 and sync.stats["events_failed"] == 0 and _accounted(sync)
    assert sync.stats["curated_claims_attached"] == 1
    assert not [r for r in caplog.records if r.getMessage().startswith("Skipping 1 curated package event(s)")]


# --------------------------------------------------------------------------- which rows are package events


def _sync() -> rm.MISPToNeo4jSync:
    return rm.MISPToNeo4jSync(neo4j_client=MagicMock())


@pytest.mark.parametrize("tag", CURATED_TAGS)
@pytest.mark.parametrize("shape", ["index", "tag"])
def test_a_registered_curated_source_tag_marks_a_package_event(tag, shape):
    assert _sync()._is_curated_package_event(_package_row("178", 8, tags=(tag, "tlp:green"), shape=shape))


@pytest.mark.parametrize(
    "tags",
    [
        (),  # the title names a package; the row has no source tag
        ("source:NVD", "tlp:white"),  # a registered source that is not curated
        ("source:SomeUnregisteredPackage",),  # a name the registry does not know
        ("tlp:green", "zone:Global"),
    ],
)
def test_any_other_row_is_not_a_package_event(tags):
    sync = _sync()
    assert not sync._is_curated_package_event(_package_row("178", 8, tags=tags))
    assert not sync._is_curated_package_event(_package_row("178", 8, tags=tags, shape="tag"))
    assert "_unmapped_source_tags_seen" not in sync.__dict__, "the attribute-level unmapped-tag log stays untouched"


def test_every_recorded_collector_row_is_an_ordinary_event():
    sync = _sync()
    assert not [row["id"] for row in INDEX if sync._is_curated_package_event(row)]


@pytest.mark.parametrize(
    "row",
    [
        {"id": "1", "EventTag": "source:x"},
        {"id": "1", "EventTag": [None, {"Tag": None}, {"Tag": {"name": None}}]},
        {"id": "1", "Tag": PACKAGE_TAG},  # a bare string, as ``normalize_misp_tag_list`` reads it
        {"id": "1"},
    ],
)
def test_odd_tag_shapes_are_read_without_error(row):
    expected = row.get("Tag") == PACKAGE_TAG
    assert _sync()._is_curated_package_event(row) is expected
