"""Doubles for the report phase of the MISP -> Neo4j sync (2026-11-28, build spec PR4-2 to PR4-5).

``ReportMisp`` answers what the sync asks MISP for an event and its reports, in the shapes MISP 2.5.50 answered on
the test instance (``tests/fixtures/report_records_live_2026_11_27``): the event view without galaxy clusters
(``/events/view/<id>/excludeGalaxy:1``; its ``EventReport`` list with each row's ``Tag``), the named reports index
(``/eventReports/index/event_id:<id>/context:all``; rows without tags, wrapped as the recorded index rows), one
report (``/eventReports/view/<uuid>``), the event metadata (``POST /events/restSearch``), the attribute pages
(``POST /attributes/restSearch``) and ``/users/view/me``. Every request is recorded; a status or body can be set per
event and path.

``ReportGraph`` stands in for the Neo4j client's report methods (``report_node_states``, ``merge_reports_batch``,
``restrict_report_nodes``, ``delete_report_nodes``; 2026-11-28 also the link pass's ``report_link_context_rows``,
``write_report_links`` and ``join_capped_report_indicators``, and the re-link hold ``hold_report_relinks``) over an
in-memory node store, with the results the real client returns. As the real node write, a write of an EdgeGuard node
removes its re-link hold (``report_nodes.RELINK_HELD_AT``, kept by no node write). Its link write validates the plans as the client does (``neo4j_client._report_link_work``), links a
row when its target is in ``targets`` (or ``target_exists`` says so), and writes the node counters and the link state
(``links_pending`` cleared, the retry backoff) the real statements write.
"""

from __future__ import annotations

import copy
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

import requests
from misp_fakes import Response as _RecordedResponse

import neo4j_client
import report_links as rl
import report_nodes as rn
import report_records as rr


class Response(_RecordedResponse):
    """A MISP answer with ``raise_for_status`` (``_misp_post_json`` calls it)."""

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise requests.exceptions.HTTPError(f"{self.status_code} for url", response=self)


LIVE = Path(__file__).resolve().parent / "fixtures" / "report_records_live_2026_11_27"
MISP_URL = "https://misp.test"
WRITER_ORG_UUID = "fcdb77ee-81ac-4884-864d-c97a6f1a07b7"


def load(name: str) -> Any:
    return json.loads((LIVE / name).read_text(encoding="utf-8"))


def view_event(number: int) -> Dict[str, Any]:
    """The recorded event view (``Event`` without the wrapper) of event 201 (CISA ICS) or 302 (OTX, derived)."""
    names = {
        201: "misp_event_view_201_cisa_ics_excludeGalaxy.json",
        302: "misp_event_view_302_alienvault_otx_excludeGalaxy.json",
    }
    return copy.deepcopy(load(names[number])["answer"]["Event"])


META = load("misp_event_meta_2026_11_27.json")


def index_row(number: int) -> Dict[str, Any]:
    """The recorded event row of event 201 or 302 (``info``, ``Orgc`` with its uuid, ``attribute_count``)."""
    return copy.deepcopy(META["events"][str(number)])


def users_view_me() -> Dict[str, Any]:
    return copy.deepcopy(META["users_view_me"])


_INDEX_TEMPLATE = load("records/alienvault_otx_otx_tlp_green.json")["event_report_index_row"]


def index_item(row: Dict[str, Any], event: Dict[str, Any]) -> Dict[str, Any]:
    """*row* (an ``EventReport`` of a view) as the named index answers it: the recorded index row's shape
    (``EventReport`` without ``Tag``, ``Event``, ``SharingGroup``, ``RelationshipInbound``)."""
    item = copy.deepcopy(_INDEX_TEMPLATE)
    item["EventReport"] = {k: v for k, v in copy.deepcopy(row).items() if k != "Tag"}
    item["Event"] = {**item["Event"], "id": event["id"], "info": event["info"]}
    return item


def record_row(record: Dict[str, Any], event_id: str, *, report_id: str, timestamp: int = 1795500000, **overrides):
    """A view row (``EventReport`` with ``Tag``) holding *record*, in the recorded row shape."""
    row = {
        "id": report_id,
        "uuid": rr.record_uuid(record),
        "event_id": str(event_id),
        "name": record.get("title") or "report",
        "content": rr.render_content(record),
        "distribution": "5",
        "sharing_group_id": "0",
        "timestamp": str(timestamp),
        "deleted": False,
        "Tag": [{"name": "EdgeGuard"}, {"name": f"tlp:{record.get('tlp') or 'white'}"}],
    }
    row.update(overrides)
    return row


def rebuilt(record: Dict[str, Any], **fields) -> Dict[str, Any]:
    """*record* with *fields* changed, rebuilt as the collector builds it (new digest and self-digest)."""
    given = {k: v for k, v in record.items() if k not in ("schema", "source", "record_ref", "digest")}
    given.update(fields)
    return rr.build_record(record["source"], given, max_indicators=rr.INDICATORS_HARD_MAX)


class ReportMisp:
    """A requests session answering the sync's MISP reads over ``events`` (id -> the view's ``Event``)."""

    def __init__(self, events: Dict[str, Dict[str, Any]]):
        self.events = {str(k): copy.deepcopy(v) for k, v in events.items()}
        self.calls: List[tuple] = []
        self.view_status: Dict[str, int] = {}
        self.view_without_reports: set = set()  # event ids whose view answer has no EventReport key
        # event id -> a status, or a callable(attempt) -> Response (a sequence of answers)
        self.index_answer: Dict[str, Any] = {}
        self.user_answer: Any = (200, users_view_me())
        self.gone: set = set()  # event ids /events/restSearch lists no event for
        self.meta_status: Dict[str, int] = {}
        self.verify = True
        self.headers: Dict[str, str] = {}

    def _path(self, url: str) -> str:
        assert url.startswith(MISP_URL), url
        return url[len(MISP_URL) :]

    def index_body(self, event_id: str) -> List[Dict[str, Any]]:
        event = self.events[event_id]
        return [index_item(row, event) for row in event.get("EventReport") or []]

    def get(self, url: str, params: Any = None, **_kw: Any) -> Response:
        path = self._path(url)
        self.calls.append(("GET", path, params))
        if path.startswith("/events/view/") and path.endswith("/excludeGalaxy:1"):
            event_id = path.split("/")[3]
            status = self.view_status.get(event_id, 200)
            if status != 200:
                return Response(status, {"message": "Internal error"})
            event = copy.deepcopy(self.events[event_id])
            if event_id in self.view_without_reports:
                event.pop("EventReport", None)
            return Response(200, {"Event": event})
        prefix = "/eventReports/index/event_id:"
        if path.startswith(prefix) and path.endswith("/context:all"):
            event_id = path[len(prefix) : -len("/context:all")]
            answer = self.index_answer.get(event_id, 200)
            attempt = sum(1 for c in self.calls if c[1] == path)
            if callable(answer):
                return answer(attempt)
            if answer != 200:
                return Response(answer, {"message": "report listing refused"})
            return Response(200, self.index_body(event_id))
        if path.startswith("/eventReports/view/"):
            uuid = path.rsplit("/", 1)[1]
            for event in self.events.values():
                for row in event.get("EventReport") or []:
                    if row["uuid"] == uuid:
                        return Response(200, {"EventReport": {k: v for k, v in row.items() if k != "Tag"}})
            return Response(404, {"message": "Invalid Event Report"})
        if path == "/users/view/me":
            status, body = self.user_answer
            return Response(status, body)
        raise AssertionError(f"unexpected GET {path}")

    def post(self, url: str, json: Any = None, **_kw: Any) -> Response:
        path = self._path(url)
        self.calls.append(("POST", path, copy.deepcopy(json)))
        body = json or {}
        event_id = str(body.get("eventid"))
        if path == "/events/restSearch":
            status = self.meta_status.get(event_id, 200)
            if status != 200:
                return Response(status, {"message": "x"})
            if event_id in self.gone or event_id not in self.events:
                return Response(200, {"response": []})
            meta = {k: v for k, v in self.events[event_id].items() if k not in ("Attribute", "EventReport", "Object")}
            return Response(200, {"response": [{"Event": meta}]})
        if path == "/attributes/restSearch" and "uuid" in body:  # the settle reads the open records of a node again
            rows = [
                {**copy.deepcopy(a), "event_id": eid, "Event": {"id": eid}}
                for eid, event in self.events.items()
                for a in event.get("Attribute") or []
                if a.get("uuid") in body["uuid"]
            ]
            return Response(200, {"response": {"Attribute": rows} if rows else []})
        if path == "/attributes/restSearch":
            rows = copy.deepcopy(self.events[event_id].get("Attribute") or []) if body.get("page") == 1 else []
            return Response(200, {"response": {"Attribute": rows}})
        raise AssertionError(f"unexpected POST {path}")

    def paths(self, method: Optional[str] = None) -> List[str]:
        return [c[1] for c in self.calls if method is None or c[0] == method]


class ReportGraph:
    """The report methods of the Neo4j client over an in-memory store (``nodes``: record_ref -> properties)."""

    def __init__(self):
        self.driver: Any = object()  # connected
        self.nodes: Dict[str, Dict[str, Any]] = {}
        self.writes: List[tuple] = []
        self.deletes: List[tuple] = []
        self.calls: List[str] = []
        self.fail_states = False
        self.fail_write: set = set()
        # A delete that deletes the first ref only and reports a failed statement (``ok`` False), as the client does
        # when its first statement ran and a later one raised.
        self.fail_delete = False
        self.restricts: List[tuple] = []
        self.fail_restrict = False
        # The re-link holds (label, refs) of every hold_report_relinks call; fail_hold: none is written.
        self.holds: List[tuple] = []
        self.fail_hold = False
        self.on_call: Optional[Callable[[str], None]] = None
        # The link pass (2026-11-28): target keys that exist, by link type (the key fields of
        # ``report_links.LINK_TARGETS`` in order), or a callable (rel_type, key) -> bool; the links written (record_ref,
        # rel_type) -> the target keys; every write_report_links call (plans, rebuild); the capped joins (rebuilt refs).
        self.targets: Dict[str, Set[Tuple[Any, ...]]] = {}
        self.target_exists: Optional[Callable[[str, Tuple[Any, ...]], bool]] = None
        self.links: Dict[Tuple[str, str], List[Tuple[Any, ...]]] = {}
        self.link_writes: List[tuple] = []
        self.joins: List[Tuple[str, ...]] = []
        self.fail_links: set = set()
        self.fail_context = False
        self.join_result = neo4j_client.CappedJoinResult(True, 0, ())

    def _note(self, name: str) -> None:
        self.calls.append(name)
        if self.on_call:
            self.on_call(name)

    def record_entry_owners(self, events):
        """No node of this double holds a record entry: the retraction finds nothing to remove."""
        return []

    def report_node_states(self) -> Optional[List[Dict[str, Any]]]:
        self._note("report_node_states")
        if self.fail_states:
            return None
        return [
            {key: copy.deepcopy(node.get(key)) for key in neo4j_client.REPORT_NODE_STATE_KEYS}
            for node in self.nodes.values()
        ]

    def merge_reports_batch(self, label, rows, *, states=None):
        self._note("merge_reports_batch")
        written, failed = set(), {}
        for row in rows:
            if row.record_ref in self.fail_write:
                failed[row.record_ref] = "not written"
                continue
            node = self.nodes.get(row.record_ref) or {"uuid": row.uuid, "edgeguard_managed": True}
            # As the real statement: links pending when the content changed (without states every row did).
            changed = states is None or rn.content_changed(row.props, states.get(row.record_ref))
            node.update(copy.deepcopy(row.props))
            node.update(label=label, record_ref=row.record_ref)
            node["links_pending"] = True if changed else bool(node.get("links_pending", False))
            if node.get("edgeguard_managed"):
                node.pop(rn.RELINK_HELD_AT, None)
            self.nodes[row.record_ref] = node
            written.add(row.record_ref)
        self.writes.append((label, sorted(r.record_ref for r in rows)))
        return neo4j_client.ReportWriteResult(frozenset(written), failed)

    def restrict_report_nodes(self, label, rows):
        """The node keeps ``RESTRICTED_KEEP`` only, gets the row's levels and ``links_pending`` (no sector labels in
        this store)."""
        self._note("restrict_report_nodes")
        rows = list(rows)
        self.restricts.append((label, [dict(r) for r in rows]))
        if self.fail_restrict:
            return neo4j_client.ReportWriteResult(frozenset(), {r["record_ref"]: "not written" for r in rows})
        written = set()
        for row in rows:
            node = self.nodes.get(row["record_ref"])
            if node is None or node.get("label") != label or not node.get("edgeguard_managed"):
                continue
            kept = {k: v for k, v in node.items() if k in rn.RESTRICTED_KEEP[label] or k == "label"}
            kept.update(tlp=row["tlp"], report_tag_tlp=row.get("report_tag_tlp"), links_pending=True)
            self.nodes[row["record_ref"]] = kept
            written.add(row["record_ref"])
        failed = {r["record_ref"]: "not written" for r in rows if r["record_ref"] not in written}
        return neo4j_client.ReportWriteResult(frozenset(written), failed)

    def hold_report_relinks(self, label, record_refs):
        """An EdgeGuard node of *label* gets the hold (an earlier one stays); a ref of no such node is not written."""
        self._note("hold_report_relinks")
        refs = list(dict.fromkeys(record_refs))
        self.holds.append((label, refs))
        if self.fail_hold:
            return neo4j_client.ReportWriteResult(frozenset(), {ref: "not written" for ref in refs})
        written = set()
        for ref in refs:
            node = self.nodes.get(ref)
            if node is None or node.get("label") != label or not node.get("edgeguard_managed"):
                continue
            node[rn.RELINK_HELD_AT] = node.get(rn.RELINK_HELD_AT) or datetime.now(timezone.utc)
            written.add(ref)
        return neo4j_client.ReportWriteResult(frozenset(written), {r: "not written" for r in refs if r not in written})

    def delete_report_nodes(self, label, record_refs, reason, *, event_id=None):
        self._note("delete_report_nodes")
        refs = list(dict.fromkeys(record_refs))
        deleted = [
            ref
            for ref in refs
            if ref in self.nodes and self.nodes[ref].get("label") == label and self.nodes[ref].get("edgeguard_managed")
        ]
        if self.fail_delete:
            deleted = deleted[:1]
        for ref in deleted:
            del self.nodes[ref]
        self.deletes.append((label, tuple(refs), reason, event_id, tuple(deleted)))
        return neo4j_client.ReportDeleteResult(tuple(deleted), not self.fail_delete)

    def report_link_context_rows(self):
        self._note("report_link_context_rows")
        return None if self.fail_context else ([], [])

    def _exists(self, rel_type: str, key: Tuple[Any, ...]) -> bool:
        if self.target_exists is not None:
            return bool(self.target_exists(rel_type, key))
        return key in self.targets.get(rel_type, set())

    def write_report_links(self, plans, *, rebuild=None, write_id=None):
        """The real client's validation, then per report the rebuilt types' links (rows whose target exists), counters
        and link state, as ``Neo4jClient.write_report_links`` writes them."""
        self._note("write_report_links")
        work, _duplicates = neo4j_client._report_link_work(plans, rebuild)
        self.link_writes.append(([w.plan for w in work], {w.ref: w.rebuild for w in work}))
        token = write_id or "fake-write"
        written, failed, missing, refs = set(), {}, set(), []
        rows = dict.fromkeys(rl.REPORT_LINK_TYPES, 0)
        linked, unresolved = dict(rows), dict(rows)
        by_source: Dict[str, Dict[str, int]] = {}
        totals = {"rows": 0, "created": 0, "dropped": 0, "invalid": 0}
        now = datetime.now(timezone.utc)
        for w in work:
            if w.ref in self.fail_links:
                failed[w.ref] = "non_retryable ClientError"
                continue
            node = self.nodes.get(w.ref)
            if node is None or node.get("label") != w.plan.label:
                missing.add(w.ref)
                continue
            for rel_type in w.rebuild:
                links = w.plan.types[rel_type]
                fields = [fld for _prop, fld in rl.LINK_TARGETS[rel_type].keys]
                hits = [row for row in links.rows if self._exists(rel_type, tuple(row[f] for f in fields))]
                before = set(self.links.get((w.ref, rel_type), []))
                keys = [tuple(row[f] for f in fields) for row in hits]
                self.links[(w.ref, rel_type)] = keys
                totals["created"] += len(set(keys) - before)
                counters = dict(links.counters)
                counters.update(rl.linked_counters(links, [row["members"] for row in hits], len(hits)))
                if rel_type == rl.REPORTS_INDICATOR:
                    counters.update(indicators_beyond_list=0, links_write_id_indicators=token)
                    counters["indicators_beyond_cap_unlinked"] = rl.indicators_beyond_cap_unlinked(
                        w.plan.indicator_count, w.plan.indicators_listed, 0
                    )
                node.update({k: counters.get(k) for k in rl.TYPE_NODE_COUNTERS[rel_type]})
                kind = rl.MEMBER_KINDS[rel_type]
                rows[rel_type] += len(links.rows)
                totals["rows"] += len(links.rows)
                linked[rel_type] += counters[f"{kind}_linked"]
                unresolved[rel_type] += counters[f"unresolved_{kind}"]
                bucket = by_source.setdefault(w.plan.source, {})
                bucket[kind] = bucket.get(kind, 0) + counters[f"unresolved_{kind}"]
                if rel_type == rl.REPORTS_ACTOR:
                    totals["dropped"] += int(links.counters.get("actor_names_dropped") or 0)
                if rel_type == rl.REPORTS_TECHNIQUE:
                    totals["invalid"] += int(links.notes.get("invalid_ids") or 0)
            versions = w.plan.link_versions or None
            reset = node.get("links_pending") is True or (node.get("link_versions") or []) != (versions or [])
            total = sum(
                int(node.get(key) or 0)
                for key in rn.LINK_PHASE_NODE_PROPS[w.plan.label]
                if key.startswith("unresolved_") and key != "unresolved_total"
            )
            count = (1 if reset else int(node.get("links_retry_count") or 0) + 1) if total > 0 else 0
            node.update(
                unresolved_total=total,
                link_versions=versions,
                link_rules=w.plan.link_rules,
                links_pending=False,
                links_updated_at=now,
                links_retry_count=count,
                links_retry_after=now + timedelta(days=min(2**count, rl.LINKS_RETRY_MAX_DAYS)) if total else None,
            )
            written.add(w.ref)
            if total > 0:
                refs.append(w.ref)
        return neo4j_client.ReportLinkResult(
            written=frozenset(written),
            failed=failed,
            missing=frozenset(missing),
            rows=rows,
            linked=linked,
            unresolved=unresolved,
            rows_written=totals["rows"],
            created=totals["created"],
            deleted=0,
            beyond_list=0,
            unresolved_by_source=by_source,
            unresolved_refs=tuple(sorted(refs)),
            actor_names_dropped=totals["dropped"],
            attack_ids_invalid=totals["invalid"],
            write_id=token,
        )

    def join_capped_report_indicators(self, rebuilt=()):
        self._note("join_capped_report_indicators")
        self.joins.append(tuple(rebuilt))
        return self.join_result

    def seed(self, ref: str, **props: Any) -> None:
        """A node as an earlier run left it."""
        self.nodes[ref] = {"edgeguard_managed": True, "record_ref": ref, **props}

    def apply_sector_labels(self) -> int:
        self._note("apply_sector_labels")
        return 0

    def connect(self) -> bool:
        return True

    def close(self) -> None:
        return None
