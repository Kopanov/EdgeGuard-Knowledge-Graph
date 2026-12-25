"""An indicator's value reaches MISP whole or not at all (2026-12-25).

``MISPWriter.create_attribute`` cut a value at 1,024 characters and appended ``...``: a URL no source reported,
marked for detection, in place of the one it did.
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path

import pytest

_SRC = Path(__file__).resolve().parent.parent / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from misp_fakes import FakeMisp  # noqa: E402

import report_records  # noqa: E402
from collectors import misp_writer, otx_collector  # noqa: E402
from collectors.collector_utils import status_after_misp_push  # noqa: E402
from graph_member_keys import MAX_ATTR_VALUE_BYTES, indicator_graph_key  # noqa: E402


def _url(length: int, fill: str = "a") -> str:
    head = "http://malware.example/"
    return head + fill * (length - len(head))


@pytest.fixture
def writer():
    return misp_writer.MISPWriter(url="https://misp.invalid", api_key="k", verify_ssl=True)


def _attribute(writer, value):
    return writer.create_attribute({"indicator_type": "url", "value": value, "zone": ["global"], "tag": "urlhaus"})


@pytest.mark.parametrize("length", [1023, 1024, 1025, 2000, MAX_ATTR_VALUE_BYTES])
def test_a_long_url_is_sent_as_it_was_reported(writer, length):
    value = _url(length)
    assert _attribute(writer, value)["value"] == value
    assert indicator_graph_key("url", value) is not None, "and the sync makes an indicator of it"


@pytest.mark.parametrize(
    "value", [_url(MAX_ATTR_VALUE_BYTES + 1), _url(MAX_ATTR_VALUE_BYTES // 2 + 100, "é")], ids=["characters", "bytes"]
)
def test_a_value_the_sync_does_not_read_is_not_sent_and_named(writer, value, caplog):
    with caplog.at_level(logging.WARNING):
        assert _attribute(writer, value) is None
    assert indicator_graph_key("url", value) is None
    assert any(
        "not sent to MISP" in r.getMessage() and "http://malware.example/" in r.getMessage() for r in caplog.records
    )


def test_control_characters_and_outer_spaces_still_go(writer):
    assert _attribute(writer, "  http://malware.example/\x00a \n")["value"] == "http://malware.example/a"
    assert _attribute(writer, "\x00 ") is None


def _push(writer, monkeypatch, values):
    """``push_items`` into an empty MISP, and the status the collector makes of it."""
    monkeypatch.setattr(misp_writer.time, "sleep", lambda _s: None)
    writer.url = "https://misp.test"
    writer.session = misp = FakeMisp([], event_info="", url="https://misp.test")
    items = [{"indicator_type": "url", "value": v, "zone": ["global"], "tag": "alienvault_otx"} for v in values]
    success, failed = writer.push_items(items)
    return misp.added_values(), status_after_misp_push("otx", len(items), success, failed)


@pytest.mark.parametrize("good", [0, 1, 2])
def test_a_value_that_is_never_sent_fails_no_run(writer, monkeypatch, caplog, good):
    """No later run can store it: it is reported, not failed, and OTX does not ask for its pulse again."""
    good_values = [_url(30 + n) for n in range(good)]
    with caplog.at_level(logging.WARNING):
        sent, status = _push(writer, monkeypatch, [_url(MAX_ATTR_VALUE_BYTES + 1), *good_values])
    assert sent == good_values
    assert status["success"] is True and status["failed"] == 0
    assert writer.last_push_unstored_items == []
    assert "[CONVERT] 1 indicator(s) not sent, not counted as failed: the value is over" in caplog.text
    assert "empty value" not in caplog.text and writer.stats["items_not_converted"] == 1


def test_a_payload_without_values_still_fails_the_run(writer, monkeypatch, caplog):
    sent, status = _push(writer, monkeypatch, [_url(MAX_ATTR_VALUE_BYTES + 1), "\x00", "\x00", _url(30)])
    assert sent == [_url(30)]
    assert status["success"] is False and status["failed"] == 2, "two of the three others hold no value"
    assert writer.last_push_unstored_items == [1, 2]
    assert "2 indicator with an empty value" in caplog.text


@pytest.mark.parametrize("cap", [MAX_ATTR_VALUE_BYTES, 2 * MAX_ATTR_VALUE_BYTES])
def test_the_record_keeps_every_value_the_push_sends(monkeypatch, cap):
    """The record's own limit is the setting, not a number of its own."""
    for module in (misp_writer, report_records):
        monkeypatch.setattr(module, "MAX_ATTR_VALUE_BYTES", cap)
    values = sorted([_url(30), _url(cap), _url(cap + 1), _url(cap // 2 + 100, "é")])
    sent = [v for v in values if misp_writer.whole_indicator_value(v)]
    assert _url(cap) in sent and len(sent) == 2
    assert report_records._pairs([["url", v] for v in values]) == [["url", v] for v in sent]


def test_the_pulse_record_names_what_was_sent():
    """The record's pairs and the attributes hold the same values; one that is not sent is in neither."""
    kept, dropped = _url(3000), _url(MAX_ATTR_VALUE_BYTES + 1)
    pulse = {"indicators": [{"type": "URL", "indicator": v} for v in (kept, dropped)]}
    assert otx_collector._record_pairs(pulse, lambda _type, _value: "url") == [["url", kept]]
