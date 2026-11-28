"""Doubles for the report phase of the MISP -> Neo4j sync (2026-11-28, build spec PR4-2 to PR4-5).

``ReportMisp`` answers what the sync asks MISP for an event and its reports, in the shapes MISP 2.5.50 answered on
the test instance (``tests/fixtures/report_records_live_2026_11_27``): the event view without galaxy clusters
(``/events/view/<id>/excludeGalaxy:1``; its ``EventReport`` list with each row's ``Tag``), the named reports index
(``/eventReports/index/event_id:<id>/context:all``; rows without tags, wrapped as the recorded index rows), one
report (``/eventReports/view/<uuid>``), the event metadata (``POST /events/restSearch``), the attribute pages
(``POST /attributes/restSearch``) and ``/users/view/me``. Every request is recorded; a status or body can be set per
event and path.

``ReportGraph`` stands in for the Neo4j client's report methods (``report_node_states``, ``merge_reports_batch``,
``restrict_report_nodes``, ``delete_report_nodes``) over an in-memory node store, with the results the real client
returns.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import requests
from misp_fakes import Response as _RecordedResponse

import neo4j_client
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
        if path == "/attributes/restSearch":
            rows = copy.deepcopy(self.events[event_id].get("Attribute") or []) if body.get("page") == 1 else []
            return Response(200, {"response": {"Attribute": rows}})
        raise AssertionError(f"unexpected POST {path}")

    def paths(self, method: Optional[str] = None) -> List[str]:
        return [c[1] for c in self.calls if method is None or c[0] == method]


class ReportGraph:
    """The report methods of the Neo4j client over an in-memory store (``nodes``: record_ref -> properties)."""

    def __init__(self):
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
        self.on_call: Optional[Callable[[str], None]] = None

    def _note(self, name: str) -> None:
        self.calls.append(name)
        if self.on_call:
            self.on_call(name)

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
            node.update(copy.deepcopy(row.props))
            node.update(label=label, record_ref=row.record_ref)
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
