"""An abuse.ch export the server breaks off is read on from where it stopped (2026-12-27).

The URLhaus export had grown to 73 MB, and its server ended each of a run's 8 downloads after about a minute: each retry started
over and none reached the end. The server of these tests does the same on purpose, over a real connection.
"""

from __future__ import annotations

import contextlib
import http.server
import os
import sys
import threading
from typing import Any, Dict, Iterator, List, Tuple

import pytest
import requests

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from collectors import global_feed_collector as gfc  # noqa: E402

KEY = "abcdef0123456789abcdef0123456789"
FIRST = b"# id,dateadded,url\r\n" + b"".join(b'"%d","x","http://198.51.100.7/%d"\r\n' % (i, i) for i in range(20000))
SECOND = FIRST.replace(b"198.51.100.7", b"203.0.113.90")

pytestmark = pytest.mark.network  # the local server below; nothing leaves the machine


class _Server(http.server.BaseHTTPRequestHandler):
    """Serves ``plan``: one entry per request, (file, how many bytes of the answer it sends before it hangs up)."""

    plan: List[Tuple[bytes, int]] = []
    asked: List[Dict[str, Any]] = []
    ranges = True
    etag = True
    status: Dict[int, int] = {}  # answers this status to the request of that number
    shift = 0  # by how many bytes the partial answer is off

    def do_GET(self) -> None:  # noqa: N802 - name required by http.server
        cls = type(self)
        body, cut = cls.plan[min(len(cls.asked), len(cls.plan) - 1)]
        cls.asked.append(dict(self.headers.items()))
        if len(cls.asked) in cls.status:
            self.send_error(cls.status[len(cls.asked)])
            return
        tag, start, code = f'"{hash(body)}"', 0, 200
        if cls.ranges and self.headers.get("Range") and self.headers.get("If-Range") == tag:
            start, code = int(self.headers["Range"][len("bytes=") : -1]) + cls.shift, 206
        self.send_response(code)
        self.send_header("Content-Length", str(len(body) - start))
        if cls.ranges:
            self.send_header("Accept-Ranges", "bytes")
        if cls.etag:
            self.send_header("ETag", tag)
        if code == 206:
            self.send_header("Content-Range", f"bytes {start}-{len(body) - 1}/{len(body)}")
        self.end_headers()
        with contextlib.suppress(BrokenPipeError):  # the collector refuses a wrong part and hangs up first
            self.wfile.write(body[start : start + cut])
        self.close_connection = True

    def log_message(self, *_args: object) -> None:
        """The test server's own access log (stderr) is not under test."""


@pytest.fixture
def server(monkeypatch) -> Iterator[Any]:
    pauses: List[float] = []
    monkeypatch.setattr(gfc.time, "sleep", pauses.append)
    kind = type("Server", (_Server,), {"plan": [], "asked": [], "status": {}, "pauses": pauses})
    listening = http.server.HTTPServer(("127.0.0.1", 0), kind)
    thread = threading.Thread(target=listening.serve_forever, daemon=True)
    thread.start()
    kind.url = f"http://127.0.0.1:{listening.server_address[1]}/v2/files/exports/{KEY}/recent.csv"  # type: ignore[attr-defined]
    try:
        yield kind
    finally:
        listening.shutdown()
        listening.server_close()
        thread.join(timeout=5)


def _download(server: Any) -> requests.Response:
    return gfc.download_abusech_export(server.url, KEY, context="URLhaus", timeout=(5, 5))


ALL = len(FIRST) + 1


def test_a_download_broken_off_twice_is_read_to_its_end(server, caplog) -> None:
    server.plan = [(FIRST, 300_000), (FIRST, 200_000), (FIRST, ALL)]
    with caplog.at_level("DEBUG"):
        response = _download(server)
    assert response.status_code == 200 and response.content == FIRST and response.text == FIRST.decode()
    first, second, third = server.asked
    assert "Range" not in first and "If-Range" not in first
    starts = [int(asked["Range"][len("bytes=") : -1]) for asked in (second, third)]
    assert 0 < starts[0] <= 300_000 < starts[1] <= 500_000, "each request asks for what is missing, not for all"
    assert second["If-Range"] == third["If-Range"] == f'"{hash(FIRST)}"'
    assert sum("asking for the rest" in r.getMessage() for r in caplog.records) == 2
    assert KEY not in caplog.text and KEY not in str(response.url)


def test_a_file_that_changed_in_between_is_read_from_its_start(server) -> None:
    server.plan = [(FIRST, 300_000), (SECOND, 250_000), (SECOND, ALL)]
    assert _download(server).content == SECOND, "two versions of the file are never joined"
    assert len(server.asked) == 3


@pytest.mark.parametrize("missing", ["ranges", "etag"])
def test_a_server_that_cannot_resume_fails_as_before(server, missing) -> None:
    setattr(server, missing, False)
    server.plan = [(FIRST, 300_000), (FIRST, ALL)]
    with pytest.raises(requests.exceptions.ChunkedEncodingError) as raised:
        _download(server)
    assert len(server.asked) == 1 and KEY not in str(raised.value)


def test_a_partial_answer_from_another_place_is_not_joined(server) -> None:
    server.shift = 10
    server.plan = [(FIRST, 300_000), (FIRST, ALL)]
    with pytest.raises(requests.exceptions.ChunkedEncodingError):
        _download(server)
    assert len(server.asked) == 2


def test_answers_without_any_byte_end_the_download(server) -> None:
    server.plan = [(FIRST, 300_000), (FIRST, 0)]
    with pytest.raises(requests.exceptions.ChunkedEncodingError):
        _download(server)
    assert len(server.asked) == 1 + gfc.EXPORT_RESUME_MAX_EMPTY
    assert server.pauses == sorted(server.pauses) and server.pauses[0] > 0, "each request waits, longer each time"


def test_answers_with_a_few_bytes_each_end_the_download_too(server) -> None:
    server.plan = [(FIRST, 300_000), (FIRST, 1)]
    with pytest.raises(requests.exceptions.ChunkedEncodingError):
        _download(server)
    assert len(server.asked) == 1 + gfc.EXPORT_RESUME_MAX_EMPTY


def test_a_connection_refused_once_loses_nothing(server, monkeypatch) -> None:
    real, asked = gfc.request_with_rate_limit_retries, []

    def flaky(*args: Any, **kwargs: Any) -> requests.Response:
        asked.append(kwargs.get("headers"))
        if len(asked) == 2:
            raise requests.exceptions.ConnectionError("connection refused")
        return real(*args, **kwargs)

    monkeypatch.setattr(gfc, "request_with_rate_limit_retries", flaky)
    server.plan = [(FIRST, 300_000), (FIRST, ALL)]
    assert _download(server).content == FIRST
    assert len(asked) == 3 and asked[1] == asked[2], "the same rest is asked again"


def test_an_error_status_in_between_loses_nothing(server) -> None:
    server.plan = [(FIRST, 300_000), (FIRST, ALL)]
    server.status = {number: 503 for number in (2, 3, 4, 5)}  # the request helper asks four times
    assert _download(server).content == FIRST
    assert len(server.asked) == 6


def test_a_refused_key_in_between_ends_the_download(server) -> None:
    server.plan = [(FIRST, 300_000), (FIRST, ALL)]
    server.status = {2: 403}
    with pytest.raises(requests.exceptions.ChunkedEncodingError):
        _download(server)
    assert len(server.asked) == 2


def test_the_time_limit_ends_the_download(server, monkeypatch) -> None:
    monkeypatch.setattr(gfc, "EXPORT_RESUME_MAX_SECONDS", -1.0)
    server.plan = [(FIRST, 300_000), (FIRST, ALL)]
    with pytest.raises(requests.exceptions.ChunkedEncodingError):
        _download(server)
    assert len(server.asked) == 1


def test_an_error_answer_keeps_its_text(server, monkeypatch) -> None:
    answer = requests.Response()
    answer.status_code, answer._content = 503, b"down"
    monkeypatch.setattr(gfc, "request_with_rate_limit_retries", lambda *_a, **_k: answer)
    assert _download(server).content == b"down"
