"""The report records MISP holds, read over its REST API with the standard library (2026-11-28).

The acceptance checks that compare the graph with MISP (``scripts/verify_fresh_baseline.py --misp``: 17o and 17p) and
``scripts/verify_report_links.py`` read MISP's Event Reports here, the way the sync binds them (``report_records``,
build spec §3.3), without the sync's client (PyMISP, ``requests``) and without ``config`` (which needs every setting
of a deployment):

* the writer's organisation from ``GET /users/view/me`` (the key is the writer's and the sync's);
* the events from ``GET /events/index/limit:<n>/page:<p>`` (named paging, which MISP 2.5.45 also reads; rows de-duplicated
  by id, stopping on a short page, on a page with no new id and on a page longer than asked for), of which only those
  whose ``info`` names a report source's event (``report_records.event_source``) are read further, each by its own
  named report index ``GET /eventReports/index/event_id:<id>/context:all`` (never the instance-wide report index, 28 MB
  in 15 s on the iMac, and never the ``?event_id=`` form, which lists every event's reports);
* each row is bound by ``report_records.classify_report`` with the event's name, its creator organisation and its tags
  from the index row, and ``source_trust.is_attribute_creator_trusted`` when an allowlist is set; a record listed in
  two events is the newer row (else the later event), as the sync takes it;
* an item of an answer that is no report row (``ReportRowList.skipped``) is no row, as in the sync
  (``report_items_unreadable``): counted per source in ``items_unreadable``, never among the rows' kinds.

Settings (read when called): ``MISP_URL`` (default ``https://localhost:8443``, as the services'), ``MISP_API_KEY``,
``MISP_HTTP_USER_AGENT`` (default a browser's: a Cloudflare proxy rejects urllib's own agent, as for Neo4j in
``neo4j_http_endpoint``), ``EDGEGUARD_MISP_HTTP_HOST`` (a ``Host`` header, as the services send it) and TLS
verification by ``EDGEGUARD_SSL_VERIFY`` / ``SSL_VERIFY`` (``tls_verify``, the services' rule). Any answer other than
HTTP 200 with a JSON body raises ``MispReadError`` naming the request and the status or error type, never the body:
the callers exit 2 (a partial read would judge a partial MISP).

Nothing is written; nothing a report states is logged.
"""

from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, FrozenSet, List, Mapping, NamedTuple, Optional, Sequence, Tuple

import report_records
import source_trust
import tls_verify
from neo4j_http_endpoint import BROWSER_USER_AGENT

DEFAULT_MISP_URL = "https://localhost:8443"
USER_AGENT_VARIABLE = "MISP_HTTP_USER_AGENT"
HOST_VARIABLE = "EDGEGUARD_MISP_HTTP_HOST"
# Rows per /events/index page and the most pages read (the sync's defaults: MISP_EVENTS_INDEX_PAGE_SIZE 500,
# EDGEGUARD_MISP_MAX_PAGES 100); a listing still full at the last page is incomplete and raises.
INDEX_PAGE_SIZE = 500
INDEX_MAX_PAGES = 1000
REQUEST_TIMEOUT = 300


class MispReadError(RuntimeError):
    """A MISP request that did not answer HTTP 200 with a JSON body (the message names the request and the status or
    the error type, never the body), or settings that cannot be used."""


@dataclass(frozen=True)
class MispSettings:
    url: str
    api_key: str
    user_agent: str = BROWSER_USER_AGENT
    verify: bool = True
    host: str = ""
    timeout: int = REQUEST_TIMEOUT


def settings_from_env(environ: Optional[Mapping[str, str]] = None) -> MispSettings:
    """The MISP settings of the environment (*environ*, default ``os.environ``). Raises ``MispReadError`` without
    ``MISP_API_KEY`` or with a ``MISP_URL`` that is not an http(s) URL with a host."""
    import os

    env = os.environ if environ is None else environ
    url = (env.get("MISP_URL") or DEFAULT_MISP_URL).strip().rstrip("/")
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise MispReadError("MISP_URL is not an http:// or https:// URL with a host")
    key = (env.get("MISP_API_KEY") or "").strip()
    if not key:
        raise MispReadError("MISP_API_KEY is not set")
    return MispSettings(
        url=url,
        api_key=key,
        user_agent=(env.get(USER_AGENT_VARIABLE) or "").strip() or BROWSER_USER_AGENT,
        verify=tls_verify.read_ssl_verify_setting(env).verify,
        host=(env.get(HOST_VARIABLE) or "").strip(),
    )


Opener = Callable[[urllib.request.Request, float, Optional[ssl.SSLContext]], Any]


def _urlopen(request: urllib.request.Request, timeout: float, context: Optional[ssl.SSLContext]) -> Any:
    return urllib.request.urlopen(request, timeout=timeout, context=context)  # noqa: S310 — the configured MISP


class ReportEvent(NamedTuple):
    """An event that may hold report records: its id, name, source (``report_records.event_source``), creator
    organisation (the index row's ``Orgc``), tag names and (2026-11-30) the index row's ``timestamp`` (epoch seconds,
    None when the row gives none): check 17o's clause ``report_event_timestamps`` compares it with the event's report
    rows."""

    id: str
    info: str
    source: str
    orgc: Optional[Dict[str, Any]]
    tags: List[str]
    timestamp: Optional[int] = None


class MispReportReader:
    """Reads MISP with *settings*; *opener* (``(request, timeout, ssl context) -> response``) stands in for
    ``urllib.request.urlopen`` in tests."""

    def __init__(self, settings: MispSettings, opener: Optional[Opener] = None) -> None:
        self.settings = settings
        self._open = opener or _urlopen
        self.requests = 0
        self.listed_event_ids: Optional[FrozenSet[str]] = None
        context: Optional[ssl.SSLContext] = None
        if settings.url.startswith("https://") and not settings.verify:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        self._context = context

    def _request(self, method: str, path: str, body: Optional[Mapping[str, Any]] = None) -> Any:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        request = urllib.request.Request(f"{self.settings.url}{path}", data=data, method=method)
        request.add_header("Authorization", self.settings.api_key)
        request.add_header("Accept", "application/json")
        request.add_header("Content-Type", "application/json")
        request.add_header("User-Agent", self.settings.user_agent)
        if self.settings.host:
            request.add_header("Host", self.settings.host)
        self.requests += 1
        try:
            with self._open(request, float(self.settings.timeout), self._context) as response:
                status = getattr(response, "status", None) or response.getcode()
                if status != 200:
                    raise MispReadError(f"{method} {path}: HTTP {status}")
                raw = response.read()
        except urllib.error.HTTPError as exc:
            raise MispReadError(f"{method} {path}: HTTP {exc.code}") from None
        except MispReadError:
            raise
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise MispReadError(f"{method} {path}: {type(exc).__name__}") from None
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise MispReadError(f"{method} {path}: a body that is not JSON") from None

    def get(self, path: str) -> Any:
        return self._request("GET", path)

    def writer_org(self) -> Tuple[Optional[str], Optional[str]]:
        """``(org_id, org_uuid)`` of ``/users/view/me`` (``report_records.org_of_user_answer``); raises
        ``MispReadError`` when the answer names none (nothing could bind)."""
        org = report_records.org_of_user_answer(self.get("/users/view/me"))
        if org == (None, None):
            raise MispReadError("GET /users/view/me: the answer names no organisation")
        return org

    def report_events(self) -> List[ReportEvent]:
        """The events whose ``info`` names a report source's event, from the paged ``/events/index``, by id. The ids of
        every event of the (complete) listing are kept in ``listed_event_ids`` (2026-12-24)."""
        seen: Dict[str, Mapping[str, Any]] = {}
        for page in range(1, INDEX_MAX_PAGES + 1):
            path = f"/events/index/limit:{INDEX_PAGE_SIZE}/page:{page}"
            body = self.get(path)
            rows = body.get("response") if isinstance(body, dict) else body
            if not isinstance(rows, list):
                raise MispReadError(f"GET {path}: a {type(body).__name__} that is not an event listing")
            events = [
                r.get("Event") if isinstance(r, Mapping) and isinstance(r.get("Event"), Mapping) else r for r in rows
            ]
            new = 0
            for event in events:
                if isinstance(event, Mapping) and event.get("id") is not None and str(event["id"]) not in seen:
                    seen[str(event["id"])] = event
                    new += 1
            if not rows or len(rows) < INDEX_PAGE_SIZE or len(rows) > INDEX_PAGE_SIZE or (page > 1 and not new):
                break
        else:
            raise MispReadError(
                f"GET /events/index: still full after {INDEX_MAX_PAGES} pages (the listing is incomplete)"
            )
        self.listed_event_ids = frozenset(seen)
        out: List[ReportEvent] = []
        for event_id, event in seen.items():
            info = event.get("info")
            source = report_records.event_source(info)
            if source is None or not event_id.isdigit():
                continue
            orgc = event.get("Orgc") if isinstance(event.get("Orgc"), Mapping) else None
            if orgc is None and event.get("orgc_id") not in (None, ""):
                orgc = {"id": event.get("orgc_id")}
            out.append(
                ReportEvent(
                    event_id,
                    str(info),
                    source,
                    dict(orgc) if orgc else None,
                    _event_tags(event),
                    report_records.report_row_timestamp(event.get("timestamp")),
                )
            )
        return sorted(out, key=lambda e: int(e.id))

    def event_reports(self, event_id: str) -> report_records.ReportRowList:
        """The report rows of one event from its named index (``context:all``: soft-deleted rows included)."""
        key = str(event_id).strip()
        if not key.isdigit():
            raise MispReadError("the event id is not a number")
        path = f"/eventReports/index/event_id:{key}/context:all"
        rows = report_records.report_rows(self.get(path))
        if rows is None:
            raise MispReadError(f"GET {path}: a body that is not a list")
        return rows


def _event_tags(event: Mapping[str, Any]) -> List[str]:
    """The tag names of an ``/events/index`` row (``EventTag`` entries hold a ``Tag``; an event answer's ``Tag``)."""
    names: List[str] = []
    for key in ("EventTag", "Tag"):
        value = event.get(key)
        for entry in value if isinstance(value, list) else []:
            tag = entry.get("Tag") if isinstance(entry, Mapping) and isinstance(entry.get("Tag"), Mapping) else entry
            name = tag.get("name") if isinstance(tag, Mapping) else None
            if isinstance(name, str) and name.strip() and name.strip() not in names:
                names.append(name.strip())
    return names


class MispRecord(NamedTuple):
    """A report record MISP holds and the sync would accept: the bound row's uuid, event and report timestamp, the
    events it binds in, its TLP as the sync gates it on this read (the record's level and the event's tags; the index
    carries no report tags) and the record."""

    record_ref: str
    source: str
    uuid: str
    event_id: str
    event_ids: Tuple[str, ...]
    timestamp: Optional[int]
    tlp: str
    digest: str
    record: Dict[str, Any]


@dataclass
class MispReports:
    """What ``read_report_records`` read: ``records`` by record ref; ``unbound`` per source, the rows that do not
    bind (``uuid`` when canonical, ``kind``, ``reason``, ``event_id``); ``rows`` per source, the count of each kind;
    ``events`` per source, the event ids read; ``items_unreadable`` per source, the items of the report answers that
    are no report rows (no row, so in no kind; the sync counts them alike, ``report_items_unreadable``).

    2026-11-30 (check 17o's clause ``report_event_timestamps``): per source, ``rows_timed`` counts the report rows whose
    timestamp and event timestamp are both known, ``rows_untimed`` the others, and ``rows_newer_than_event`` lists the
    rows newer than their event's index timestamp (``event_id`` and ``uuid`` only): an incremental sync, which lists
    the events changed since its last run, would miss such an edit. A row newer than the first listing is judged
    against a second listing read after every event's rows: a report written during the read moved its event too.

    2026-12-24: ``event_ids`` holds the id of every event MISP lists, of any source (None when the events were given)."""

    records: Dict[str, MispRecord] = field(default_factory=dict)
    unbound: Dict[str, List[Dict[str, Any]]] = field(default_factory=dict)
    rows: Dict[str, Dict[str, int]] = field(default_factory=dict)
    events: Dict[str, List[str]] = field(default_factory=dict)
    items_unreadable: Dict[str, int] = field(default_factory=dict)
    rows_timed: Dict[str, int] = field(default_factory=dict)
    rows_untimed: Dict[str, int] = field(default_factory=dict)
    rows_newer_than_event: Dict[str, List[Dict[str, str]]] = field(default_factory=dict)
    event_ids: Optional[FrozenSet[str]] = None

    def by_source(self) -> Dict[str, Dict[str, Dict[str, Any]]]:
        """``report_graph_checks.misp_records_verdict``'s *misp*: source -> record_ref -> uuid, timestamp, digest,
        tlp (no text)."""
        out: Dict[str, Dict[str, Dict[str, Any]]] = {source: {} for source in report_records.REPORT_SOURCES}
        for ref, rec in self.records.items():
            out.setdefault(rec.source, {})[ref] = {
                "uuid": rec.uuid,
                "timestamp": rec.timestamp,
                "digest": rec.digest,
                "tlp": rec.tlp,
            }
        return out


def read_report_records(
    reader: MispReportReader,
    *,
    trusted: Optional[Callable[[Mapping[str, Any]], bool]] = None,
    events: Optional[Sequence[ReportEvent]] = None,
) -> MispReports:
    """Every report record MISP holds, bound as the sync binds it (build spec §3.3). *trusted*: whether an event's
    creator passes the allowlist (default ``source_trust.is_attribute_creator_trusted``, True without one);
    *events*: the events to read (default ``reader.report_events()``). When a row is newer than its event's listed
    timestamp, the events are listed once more after the reads (``reader.report_events()``) and the row is judged
    against that timestamp. Raises ``MispReadError`` on any failed read."""
    org = reader.writer_org()
    is_trusted = trusted or (lambda event: bool(source_trust.is_attribute_creator_trusted(dict(event))[0]))
    out = MispReports(
        unbound={s: [] for s in report_records.REPORT_SOURCES},
        rows={s: {} for s in report_records.REPORT_SOURCES},
        events={s: [] for s in report_records.REPORT_SOURCES},
        items_unreadable=dict.fromkeys(report_records.REPORT_SOURCES, 0),
        rows_timed=dict.fromkeys(report_records.REPORT_SOURCES, 0),
        rows_untimed=dict.fromkeys(report_records.REPORT_SOURCES, 0),
        rows_newer_than_event={s: [] for s in report_records.REPORT_SOURCES},
    )
    # Rows newer than their event's timestamp in the listing, checked again after every event was read (below).
    newer: List[Tuple[ReportEvent, str, int]] = []
    for event in events if events is not None else reader.report_events():
        rows = reader.event_reports(event.id)
        out.events.setdefault(event.source, []).append(event.id)
        counts = out.rows.setdefault(event.source, {})
        trusted_event = is_trusted({"Orgc": event.orgc or {}})
        if rows.skipped:
            # Items that are no report rows: no row of any kind (the sync's ``report_items_unreadable``).
            out.items_unreadable[event.source] = out.items_unreadable.get(event.source, 0) + int(rows.skipped)
        for row in rows:
            if event.timestamp is None or row.timestamp is None:
                out.rows_untimed[event.source] = out.rows_untimed.get(event.source, 0) + 1
            else:
                out.rows_timed[event.source] = out.rows_timed.get(event.source, 0) + 1
                if row.timestamp > event.timestamp:
                    newer.append((event, row.uuid, row.timestamp))
            read = report_records.classify_report(
                row,
                event_id=event.id,
                event_info=event.info,
                event_orgc=event.orgc,
                writer_org=org,
                trusted=trusted_event,
            )
            counts[read.kind] = counts.get(read.kind, 0) + 1
            if read.kind != report_records.KIND_RECORD or read.record is None:
                if read.kind != report_records.KIND_NOT_RECORD:
                    out.unbound.setdefault(event.source, []).append(
                        {"uuid": read.uuid, "kind": read.kind, "reason": read.reason, "event_id": event.id}
                    )
                continue
            record = read.record
            ref = str(record["record_ref"])
            tlp, _report_tag_tlp = report_records.sync_gating_tlp(record.get("tlp"), event.tags, row.tags, None)
            prior = out.records.get(ref)
            event_ids = tuple(dict.fromkeys((*(prior.event_ids if prior else ()), event.id)))
            if prior is not None and (row.timestamp or -1) < (prior.timestamp or -1):
                out.records[ref] = prior._replace(event_ids=event_ids)
                continue
            out.records[ref] = MispRecord(
                record_ref=ref,
                source=str(record["source"]),
                uuid=row.uuid,
                event_id=event.id,
                event_ids=event_ids,
                timestamp=row.timestamp,
                tlp=tlp,
                digest=str(record.get("digest") or ""),
                record=record,
            )
    if newer:
        # A writer that adds or edits an Event Report between the listing and the read of the event's rows moves the
        # event's timestamp with the row (MISP, 2026-11-29): such a row is newer than the listing's stale value but not
        # newer than its event. The events are listed again after the rows were read, and a row counts only when it is
        # newer than its event's timestamp in that second listing too (an event the second listing lacks keeps the
        # first value).
        again = {e.id: e.timestamp for e in reader.report_events()}
        for event, uuid, stamp in newer:
            current = again.get(event.id, event.timestamp)
            if current is not None and stamp > current:
                out.rows_newer_than_event.setdefault(event.source, []).append({"event_id": event.id, "uuid": uuid})
    out.event_ids = getattr(reader, "listed_event_ids", None)  # a double of the reader may have none
    return out


__all__ = [
    "DEFAULT_MISP_URL",
    "MispReadError",
    "MispRecord",
    "MispReportReader",
    "MispReports",
    "MispSettings",
    "ReportEvent",
    "read_report_records",
    "settings_from_env",
]
