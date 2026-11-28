"""The HTTP access log without query strings (2026-11-28; review of the report APIs).

uvicorn logs every request line with its query string, so ``GET /search?q=<text>`` and ``GET /reports?actor=<name>``
put a caller's search text and filter values in the API log, which the report routes' own lines never hold (lengths
and counts only). ``access_log.install()`` cuts the query string from uvicorn's access line; both API modules install
it at import. The record below is the one uvicorn's HTTP protocol emits (``h11_impl``: ``'%s - "%s %s HTTP/%s" %d'``
with the client, method, path with query string, version and status), formatted by uvicorn's own ``AccessFormatter``.
"""

from __future__ import annotations

import logging
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

import access_log  # noqa: E402


def _access_record(path: str) -> logging.LogRecord:
    return logging.LogRecord(
        name=access_log.ACCESS_LOGGER,
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg='%s - "%s %s HTTP/%s" %d',
        args=("127.0.0.1:50237", "GET", path, "1.1", 200),
        exc_info=None,
    )


def _formatted(record: logging.LogRecord) -> str:
    from uvicorn.logging import AccessFormatter

    formatter = AccessFormatter(fmt='%(levelprefix)s %(client_addr)s - "%(request_line)s" %(status_code)s')
    return formatter.format(record)


@pytest.mark.parametrize(
    "path, kept",
    [
        ("/search?q=victim%20company%20acme%20breach", "/search"),
        ("/reports?actor=secret-actor&vendor=acme", "/reports"),
        ("/graphql?query=%7B%20threatReports%20%7B%20title%20%7D%20%7D", "/graphql"),
    ],
)
def test_the_access_line_keeps_the_path_and_drops_the_query_string(path, kept):
    record = _access_record(path)
    assert access_log.StripQueryString().filter(record) is True
    line = _formatted(record)
    assert f'"GET {kept} HTTP/1.1"' in line and "?" not in line
    for secret in ("victim", "acme", "secret-actor", "threatReports"):
        assert secret not in line


def test_a_line_without_a_query_string_or_of_another_shape_is_unchanged():
    record = _access_record("/reports/cisa_ics:ICSA-26-281-02")
    access_log.StripQueryString().filter(record)
    assert '"GET /reports/cisa_ics:ICSA-26-281-02 HTTP/1.1"' in _formatted(record)
    other = logging.LogRecord("uvicorn.access", logging.INFO, __file__, 1, "plain %s", ("x?y",), None)
    assert access_log.StripQueryString().filter(other) is True and other.args == ("x?y",)


class _Lines(logging.Handler):
    def __init__(self) -> None:
        super().__init__(logging.DEBUG)
        self.lines: list = []

    def emit(self, record: logging.LogRecord) -> None:
        self.lines.append(record.getMessage())


def test_the_filter_on_the_access_logger_cuts_what_uvicorn_logs():
    """End to end on the logger uvicorn writes to: a line logged on ``uvicorn.access`` after ``install()`` reaches a
    handler without its query string; installing twice adds one filter.

    The handler sits on ``uvicorn.access`` itself, as uvicorn's own ``access`` handler does (its logging config
    sets ``propagate: False`` there, and importing ``airflow`` does the same in a full test run),
    so the line is read where uvicorn writes it and not through the root logger."""
    logger = logging.getLogger(access_log.ACCESS_LOGGER)
    before, level = list(logger.filters), logger.level
    handler = _Lines()
    try:
        access_log.install()
        access_log.install()
        assert access_log.installed() == 1
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
        logger.info('%s - "%s %s HTTP/%s" %d', "127.0.0.1:1", "GET", "/search?q=secretword", "1.1", 200)
        assert handler.lines == ['127.0.0.1:1 - "GET /search HTTP/1.1" 200']
    finally:
        logger.removeHandler(handler)
        logger.setLevel(level)
        logger.filters[:] = before
    if before:
        assert access_log.installed() == 1
