"""An abuse.ch export the server breaks off is read on from where it stopped (2026-12-27).

The URLhaus export had grown to 73 MB, and its server ended each of a run's 8 downloads after about a minute: each retry started
over and none reached the end. The server of these tests does the same on purpose, over a real connection.
"""

from __future__ import annotations

import contextlib
import http.server
import logging
import os
import sys
import threading
import types
from typing import Any, Dict, Iterator, List, Tuple

import pytest
import requests

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from collectors import global_feed_collector as gfc  # noqa: E402

KEY = "abcdef0123456789abcdef0123456789"
FIRST = b"# id,dateadded,url\r\n" + b"".join(b'"%d","x","http://198.51.100.7/%d"\r\n' % (i, i) for i in range(20000))
SECOND = FIRST.replace(b"198.51.100.7", b"203.0.113.90")

pytestmark = pytest.mark.network  # the local server below; nothing leaves the machine


stopped = threading.Event()  # never set: ``wait`` is a pause that does not use the patched ``time.sleep``


class _Server(http.server.BaseHTTPRequestHandler):
    """Serves ``plan``: one entry per request, (file, how many bytes of the answer it sends before it hangs up)."""

    plan: List[Tuple[bytes, int]] = []
    asked: List[Dict[str, Any]] = []
    ranges = True
    etag = True
    status: Dict[int, int] = {}  # answers this status to the request of that number
    shift = 0  # by how many bytes the partial answer is off
    if_range = True  # False: a server that takes Range and ignores If-Range
    weak = False  # a weak ETag, which does not promise the same bytes
    encoding = ""  # the Content-Encoding it names
    clean_end: Dict[int, str] = {}  # how the short answer of that number ends without an error
    total = 0  # what the partial answer adds to the file's size
    stall: Dict[int, float] = {}  # seconds the answer of that number pauses after its bytes

    def do_GET(self) -> None:  # noqa: N802 - name required by http.server
        cls = type(self)
        body, cut = cls.plan[min(len(cls.asked), len(cls.plan) - 1)]
        cls.asked.append(dict(self.headers.items()))
        if len(cls.asked) in cls.status:
            self.send_error(cls.status[len(cls.asked)])
            return
        tag, start, code = f'{"W/" if cls.weak else ""}"{hash(body)}"', 0, 200
        if cls.ranges and self.headers.get("Range") and (self.headers.get("If-Range") == tag or not cls.if_range):
            start, code = int(self.headers["Range"][len("bytes=") : -1]) + cls.shift, 206
        self.send_response(code)
        ending = cls.clean_end.get(len(cls.asked), "")
        if ending == "chunked":
            self.send_header("Transfer-Encoding", "chunked")
        elif ending != "no length":
            self.send_header("Content-Length", str(cut if ending else len(body) - start))
        if cls.encoding:
            self.send_header("Content-Encoding", cls.encoding)
        if cls.ranges:
            self.send_header("Accept-Ranges", "bytes")
        if cls.etag:
            self.send_header("ETag", tag)
        if code == 206:
            self.send_header("Content-Range", f"bytes {start}-{len(body) - 1}/{len(body) + cls.total}")
        self.end_headers()
        with contextlib.suppress(
            BrokenPipeError, ConnectionResetError
        ):  # the collector refuses a wrong part and hangs up first
            piece = body[start : start + cut]
            self.wfile.write(b"%x\r\n%s\r\n0\r\n\r\n" % (len(piece), piece) if ending == "chunked" else piece)
            self.wfile.flush()
            stopped.wait(cls.stall.get(len(cls.asked), 0))
        self.close_connection = True

    def log_message(self, *_args: object) -> None:
        """The test server's own access log (stderr) is not under test."""


@pytest.fixture
def server(monkeypatch) -> Iterator[Any]:
    pauses: List[float] = []
    monkeypatch.setattr(gfc.time, "sleep", pauses.append)
    kind = type(
        "Server", (_Server,), {"plan": [], "asked": [], "status": {}, "clean_end": {}, "stall": {}, "pauses": pauses}
    )
    listening = http.server.ThreadingHTTPServer(("127.0.0.1", 0), kind)
    thread = threading.Thread(target=listening.serve_forever, daemon=True)
    thread.start()
    kind.url = f"http://127.0.0.1:{listening.server_address[1]}/v2/files/exports/{KEY}/recent.csv"  # type: ignore[attr-defined]
    try:
        yield kind
    finally:
        listening.shutdown()
        listening.server_close()
        thread.join(timeout=5)


def _download(server: Any, read_timeout: float = 5) -> requests.Response:
    return gfc.download_abusech_export(server.url, KEY, context="URLhaus", timeout=(5, read_timeout))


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
    assert server.asked[1]["If-Range"] == f'"{hash(FIRST)}"' and server.asked[2]["If-Range"] == f'"{hash(SECOND)}"'
    assert all(asked["Accept-Encoding"] == "identity" for asked in server.asked[1:]), "byte places of the file itself"


@pytest.mark.parametrize("ending", ["no length", "chunked", "shorter length"])
def test_a_part_that_ends_early_without_an_error_is_not_the_whole_file(server, ending) -> None:
    """HTTP sees nothing wrong with such an answer: only the size of the file shows that bytes are missing."""
    server.plan = [(FIRST, 300_000), (FIRST, 100_000), (FIRST, ALL)]
    server.clean_end = {2: ending}
    assert _download(server).content == FIRST
    assert len(server.asked) == 3


def test_a_server_that_ignores_if_range_gets_no_two_versions_joined(server) -> None:
    other = FIRST[::-1]
    server.plan, server.if_range = [(FIRST, 300_000), (other, ALL)], False
    with pytest.raises(requests.exceptions.ChunkedEncodingError):
        _download(server)
    assert len(server.asked) == 2


def test_a_part_of_a_file_of_another_size_is_not_joined(server) -> None:
    server.plan, server.total = [(FIRST, 300_000), (FIRST, ALL)], 1
    with pytest.raises(requests.exceptions.ChunkedEncodingError):
        _download(server)
    assert len(server.asked) == 2


@pytest.mark.parametrize("setting, value", [("weak", True), ("encoding", "x-unknown")])
def test_a_file_whose_bytes_are_not_certain_is_not_resumed(server, setting, value) -> None:
    setattr(server, setting, value)
    server.plan = [(FIRST, 300_000), (FIRST, ALL)]
    with pytest.raises(requests.exceptions.ChunkedEncodingError):
        _download(server)
    assert len(server.asked) == 1


def test_a_server_that_stops_sending_is_asked_again(server) -> None:
    """A read timeout inside the first answer, and one of the next request before its answer has begun."""
    server.plan = [(FIRST, 300_000), (FIRST, ALL)]
    server.stall = {1: 3.0}
    assert _download(server, read_timeout=0.5).content == FIRST
    assert len(server.asked) == 2


def test_a_request_that_times_out_loses_nothing(server, monkeypatch) -> None:
    real, asked = gfc.request_with_rate_limit_retries, []

    def slow_once(*args: Any, **kwargs: Any) -> requests.Response:
        asked.append(kwargs["max_rate_limit_retries"])
        if len(asked) == 2:
            raise requests.exceptions.ReadTimeout("no answer")
        return real(*args, **kwargs)

    monkeypatch.setattr(gfc, "request_with_rate_limit_retries", slow_once)
    server.plan = [(FIRST, 300_000), (FIRST, ALL)]
    assert _download(server).content == FIRST
    assert asked == [3, 0, 0], "the loop waits between the requests for the rest, not the helper as well"


def test_the_file_is_not_kept_twice_after_a_break(server) -> None:
    """The cycle a break leaves in the HTTP library held the read's frame, and with it two more copies of the file."""
    import gc

    server.plan = [(FIRST, 300_000), (FIRST, 200_000), (FIRST, ALL)]
    gc.collect()
    gc.disable()
    try:
        response = _download(server)
        kept = [o for o in gc.get_objects() if isinstance(o, types.FrameType) and "_read_whole" in o.f_code.co_name]
    finally:
        gc.enable()
    assert response.content == FIRST and not kept


def test_a_malformed_header_line_does_not_log_the_key(caplog) -> None:
    """urllib3 logs the URL at WARNING then, from a logger of its own."""
    gfc.install_export_key_log_filter()
    with caplog.at_level("WARNING"):
        logging.getLogger("urllib3.connection").warning(
            "Failed to parse headers (url=%s): bad", f"https://feed.example/v2/files/exports/{KEY}/recent.csv"
        )
    assert "Failed to parse headers" in caplog.text and KEY not in caplog.text


def test_a_broken_body_is_no_refused_key() -> None:
    from collectors.collector_utils import is_auth_or_access_denied

    broken = requests.exceptions.ChunkedEncodingError("IncompleteRead(46677 bytes read, 403 more expected)")
    assert is_auth_or_access_denied(broken) is False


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


@pytest.mark.parametrize("status", [429, 500, 503])
def test_an_error_status_in_between_loses_nothing(server, status) -> None:
    server.plan = [(FIRST, 300_000), (FIRST, ALL)]
    server.status = {2: status, 3: status}
    assert _download(server).content == FIRST
    assert len(server.asked) == 4


def test_a_refused_key_in_between_ends_the_download(server) -> None:
    server.plan = [(FIRST, 300_000), (FIRST, ALL)]
    server.status = {2: 403}
    with pytest.raises(requests.exceptions.ChunkedEncodingError):
        _download(server)
    assert len(server.asked) == 2


def test_the_time_limit_ends_the_download(server, monkeypatch) -> None:
    """Each answer brings something, so only the clock ends it: 400 seconds pass with every pause."""
    clock = [0.0]
    monkeypatch.setattr(gfc.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(gfc.time, "sleep", lambda _seconds: clock.__setitem__(0, clock[0] + 400.0))
    server.plan = [(FIRST, 70_000)]
    with pytest.raises(requests.exceptions.ChunkedEncodingError, match="ended the download at"):
        _download(server)
    assert len(server.asked) == 1 + 3, "after 0, 400 and 800 seconds, not after 1,200"


def test_an_error_answer_keeps_its_text(server, monkeypatch) -> None:
    answer = requests.Response()
    answer.status_code, answer._content = 503, b"down"
    monkeypatch.setattr(gfc, "request_with_rate_limit_retries", lambda *_a, **_k: answer)
    assert _download(server).content == b"down"
