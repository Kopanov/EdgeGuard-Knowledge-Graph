"""Request guards shared by the REST and the GraphQL API: the body limit and the raw Cypher filter."""

import os
import re
from typing import Any, Awaitable, Callable, List, MutableMapping

from fastapi.responses import JSONResponse

Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]

DEFAULT_MAX_BODY_BYTES = 1024 * 1024


def max_body_bytes() -> int:
    """``EDGEGUARD_MAX_BODY_BYTES``; unset, not a number or not positive gives 1 MiB."""
    try:
        value = int(os.getenv("EDGEGUARD_MAX_BODY_BYTES") or 0)
    except ValueError:
        value = 0
    return value if value > 0 else DEFAULT_MAX_BODY_BYTES


class BodySizeLimit:
    """ASGI middleware: 413 for a body over the limit, before routing, the key check and the body parse.

    The body is counted as it arrives, so a chunked request, which sends no ``Content-Length``, is held to the limit
    too. The bytes read are handed on as one message, so a body in very many small pieces costs no more than its bytes;
    at most the limit plus one piece is held in memory. A websocket is refused: neither API offers one, and its messages
    are held to no limit of ours.
    """

    def __init__(self, app: Any, limit: Callable[[], int]) -> None:
        self.app = app
        self.limit = limit

    async def __call__(self, scope: MutableMapping[str, Any], receive: Receive, send: Send) -> None:
        if scope["type"] == "websocket":
            await send({"type": "websocket.close", "code": 1008})
            return
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        limit = self.limit()
        declared = dict(scope["headers"]).get(b"content-length", b"")
        too_large = declared.isdigit() and int(declared) > limit
        body, more = bytearray(), True
        while more and not too_large:
            message = await receive()
            if message["type"] != "http.request":
                # The client left before its body was complete. Nobody reads the answer; without one, the middleware
                # around this one raises and the server logs an error with its traceback.
                await JSONResponse({"detail": "Incomplete request body"}, status_code=400)(scope, receive, send)
                return
            body += message.get("body", b"")
            too_large, more = len(body) > limit, bool(message.get("more_body"))
        if too_large:
            response = JSONResponse(
                {"detail": f"Request body too large (max {limit} bytes)"},
                status_code=413,
                headers={"Connection": "close"},  # the rest of the body is not read
            )
            await response(scope, receive, send)
            return

        whole: List[Message] = [{"type": "http.request", "body": bytes(body), "more_body": False}]

        async def replay() -> Message:
            return whole.pop() if whole else await receive()

        await self.app(scope, replay, send)


# 2026-12-24: what raw Cypher may not hold. Neo4j refuses a write in a read-only session itself; it does not refuse a
# procedure or ``LOAD CSV`` that opens a URL, nor ``TERMINATE``. A name is found in whatever way Neo4j reads it: with
# spaces or backticks around it. A comment inside a clause and a unicode escape (``\u0061poc``) would hide one, so
# both are refused, in a text value too: the caller passes such a value as a parameter. ``ai`` counts only with two
# dots (``ai.text.completion``), so a variable of that name passes.
_REFUSED_CYPHER = re.compile(
    r"\b(?:CREATE|MERGE|DELETE|SET|REMOVE|DROP|ALTER|RENAME|GRANT|DENY|REVOKE|TERMINATE)\b"
    r"|\bLOAD\W+CSV\b"
    r"|\b(?:apoc|dbms|genai)\W*\."
    r"|\bai\W*\.\W*\w+\W*\."
    r"|/\*|//|\\u",
    re.IGNORECASE,
)

# ``CALL`` of a named procedure; ``CALL {`` and ``CALL (x) {`` are subqueries, ``n.call`` a property.
_NAME = r"(?:`[^`]*`|\w+)"
_CALLED_PROCEDURE = re.compile(rf"(?<![.\w])CALL\b\s*({_NAME}(?:\s*\.\s*{_NAME})*)", re.IGNORECASE)
# The procedures that only read the graph or its schema. Any other one is refused by name, known or not: a read-only
# session also runs those that change the server (``db.clearQueryCaches``) or make it call an address the caller gives
# (``fleetManagement.registerToken``).
_READ_PROCEDURES = frozenset(
    {
        "db.info",
        "db.labels",
        "db.ping",
        "db.propertykeys",
        "db.relationshiptypes",
        "db.schema.nodetypeproperties",
        "db.schema.reltypeproperties",
        "db.schema.visualization",
        "db.index.fulltext.listavailableanalyzers",
        "db.index.fulltext.querynodes",
        "db.index.fulltext.queryrelationships",
        "db.index.vector.querynodes",
        "db.index.vector.queryrelationships",
    }
)


def is_refused_cypher(query: str) -> bool:
    """Whether a raw query holds a write or server command, ``LOAD CSV``, a name of ``apoc``, ``dbms``, ``genai`` or
    ``ai``, a call of a procedure that is not on the read list, a comment or a unicode escape."""
    if _REFUSED_CYPHER.search(query):
        return True
    called = (re.sub(r"[`\s]", "", name).lower() for name in _CALLED_PROCEDURE.findall(query))
    return any(name not in _READ_PROCEDURES for name in called)
