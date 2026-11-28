"""MISP event list normalization (wrapped {'Event': ...} vs flat dicts)."""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from run_misp_to_neo4j import (  # noqa: E402
    _unwrap_single_misp_event_row,
    coerce_misp_attribute_list,
    misp_event_object_to_event_dict,
    normalize_misp_event_index_payload,
    normalize_misp_tag_list,
)


def test_unwrap_nested_event():
    row = {"Event": {"id": "42", "info": "EdgeGuard-test", "Attribute": []}}
    assert _unwrap_single_misp_event_row(row) == row["Event"]


def test_unwrap_already_flat():
    flat = {"id": "7", "info": "EdgeGuard-x"}
    assert _unwrap_single_misp_event_row(flat) is flat


def test_normalize_list_of_wrapped():
    raw = [
        {"Event": {"id": "1", "info": "a"}},
        {"Event": {"id": "2", "info": "b"}},
    ]
    out = normalize_misp_event_index_payload(raw)
    assert len(out) == 2
    assert out[0]["id"] == "1"
    assert out[1]["info"] == "b"


def test_normalize_response_wrapper():
    raw = {"response": [{"Event": {"id": "99", "info": "EdgeGuard"}}]}
    out = normalize_misp_event_index_payload(raw)
    assert len(out) == 1
    assert out[0]["id"] == "99"


def test_normalize_events_key_wrapper():
    raw = {"events": [{"Event": {"id": "3", "info": "x"}}]}
    out = normalize_misp_event_index_payload(raw)
    assert len(out) == 1
    assert out[0]["id"] == "3"


def test_normalize_single_wrapped_dict():
    raw = {"Event": {"id": "5", "info": "solo"}}
    out = normalize_misp_event_index_payload(raw)
    assert len(out) == 1
    assert out[0]["id"] == "5"


def test_empty_and_none():
    assert normalize_misp_event_index_payload(None) == []
    assert normalize_misp_event_index_payload([]) == []


def test_misp_event_object_to_event_dict_wrapped_and_flat():
    assert misp_event_object_to_event_dict({"Event": {"id": "1", "info": "x"}})["id"] == "1"
    assert misp_event_object_to_event_dict({"id": "2", "Attribute": []})["id"] == "2"


def test_coerce_misp_attribute_list():
    assert coerce_misp_attribute_list(None) == []
    assert len(coerce_misp_attribute_list({"type": "ip-dst", "value": "1.1.1.1"})) == 1
    assert len(coerce_misp_attribute_list([{"type": "x", "value": "y"}])) == 1


def test_normalize_misp_tag_list_strings_and_singleton():
    assert normalize_misp_tag_list("source:otx") == [{"name": "source:otx"}]
    assert normalize_misp_tag_list({"name": "zone:finance"}) == [{"name": "zone:finance"}]
    assert normalize_misp_tag_list(["source:nvd", {"name": "sector:energy"}])[0]["name"] == "source:nvd"
