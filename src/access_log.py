"""The HTTP access log without query strings (2026-11-28).

uvicorn writes one access line per request on the ``uvicorn.access`` logger: the client, the method, the request path
with its query string, the HTTP version and the status. A query string can hold what a caller searched for (``GET
/search?q=``) or filtered on (``GET /reports?actor=``, ``vendor=``), and the APIs never log such text: their own lines
carry lengths, counts and ids only. ``install()`` adds a filter to that logger that cuts the query string from the
line and keeps the path; ``query_api`` and ``graphql_api`` call it at import, so every worker process that loads the
app has it (uvicorn's logging setup keeps a logger's filters). A reverse proxy in front of the APIs logs request
lines as it is configured.

Standard library only.
"""

from __future__ import annotations

import logging

ACCESS_LOGGER = "uvicorn.access"
# uvicorn's access line: ``'%s - "%s %s HTTP/%s" %d'`` with (client, method, path and query string, version, status).
_PATH_ARG = 2


class StripQueryString(logging.Filter):
    """Cuts the query string (``?`` and what follows) from the path argument of an access line; never drops a line."""

    # Names the filter across module reloads (a reloaded module defines another class of the same name).
    MARK = "edgeguard.strip_query_string"

    def filter(self, record: logging.LogRecord) -> bool:
        args = record.args
        if isinstance(args, tuple) and len(args) > _PATH_ARG:
            path = args[_PATH_ARG]
            if isinstance(path, str) and "?" in path:
                record.args = args[:_PATH_ARG] + (path.split("?", 1)[0],) + args[_PATH_ARG + 1 :]
        return True


def installed(logger_name: str = ACCESS_LOGGER) -> int:
    """How many query-string filters the logger *logger_name* holds (``install`` keeps it at one)."""
    return sum(getattr(f, "MARK", None) == StripQueryString.MARK for f in logging.getLogger(logger_name).filters)


def install(logger_name: str = ACCESS_LOGGER) -> None:
    """Add ``StripQueryString`` to the logger *logger_name* (once; calling it again changes nothing)."""
    if not installed(logger_name):
        logging.getLogger(logger_name).addFilter(StripQueryString())
