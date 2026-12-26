"""MISP as the sync asks it for single attributes and event metadata, from events held in memory (2026-12-26). For the
tests of the settle: it reads the open records of a node again when another record of the node is not open
(``MISPToNeo4jSync._rebuild_open_values``)."""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

EventRow = Tuple[Dict[str, Any], List[Dict[str, Any]]]


class FakeMisp:
    """``events``: event id -> (event, attributes), as MISP holds them. ``asked``: every attribute uuid read. ``down``:
    each read raises. ``filtered``: the attribute uuids a search leaves out, though their event lists them. ``viewed``:
    every event read whole."""

    def __init__(self, *events: EventRow) -> None:
        self.events: Dict[str, EventRow] = {}
        self.asked: List[str] = []
        self.down = False
        self.filtered: Set[str] = set()
        self.viewed: List[str] = []
        self.put(events)

    def put(self, events: Iterable[EventRow]) -> None:
        for event, attributes in events:
            self.events[str(event["id"])] = (event, list(attributes))

    def attach(self, sync: Any) -> Any:
        """*sync* reads from this MISP."""
        sync._misp_post_json, sync._event_metadata, sync.fetch_event_details = self.post, self.metadata, self.view
        return sync

    def post(self, path: str, body: Dict[str, Any]) -> Dict[str, Any]:
        assert path == "/attributes/restSearch"
        self.asked += body["uuid"]
        if self.down:
            raise ConnectionError("MISP is down")
        rows = [
            {"timestamp": "1700000000", **attribute, "event_id": event_id, "Event": {"id": event_id}}
            for event_id, (_event, attributes) in self.events.items()
            for attribute in attributes
            if attribute["uuid"] in body["uuid"] and attribute["uuid"] not in self.filtered
        ]
        return {"response": {"Attribute": rows} if rows else []}

    def metadata(self, event_id: str) -> Optional[Dict[str, Any]]:
        if event_id not in self.events:
            return None
        event, attributes = self.events[event_id]
        return {"attribute_count": str(len(attributes)), **event}

    def view(self, event_id: str) -> Optional[Dict[str, Any]]:
        self.viewed.append(event_id)
        event = self.metadata(event_id)
        rows = [{"timestamp": "1700000000", **a, "event_id": event_id} for a in self.events.get(event_id, ({}, []))[1]]
        return event and {**event, "Attribute": rows}
