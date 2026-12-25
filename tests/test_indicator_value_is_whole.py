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

from collectors import misp_writer, otx_collector  # noqa: E402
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


def test_the_pulse_record_names_what_was_sent():
    """The record's pairs and the attributes hold the same values; one that is not sent is in neither."""
    kept, dropped = _url(3000), _url(MAX_ATTR_VALUE_BYTES + 1)
    pulse = {"indicators": [{"type": "URL", "indicator": v} for v in (kept, dropped)]}
    assert otx_collector._record_pairs(pulse, lambda _type, _value: "url") == [["url", kept]]
