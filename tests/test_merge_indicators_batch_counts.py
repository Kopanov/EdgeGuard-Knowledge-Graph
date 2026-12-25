"""``merge_indicators_batch`` counts every item once: as merged or as an error (2026-12-25). A row without a usable
key was an error and, with the rows sent, merged as well. It is never sent: Neo4j refuses a MERGE on a null key, and
with it the whole batch."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

_SRC = Path(__file__).resolve().parent.parent / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

import neo4j_client as nc  # noqa: E402

GOOD = {"indicator_type": "ipv4", "value": "203.0.113.5"}
NO_KEY = [{"indicator_type": "ipv4", "value": v} for v in ("", "  ", None)] + [{"indicator_type": None, "value": "x"}]


@pytest.fixture
def merge(monkeypatch):
    sent: list = []
    outcome = {"ok": True}

    def execute(_driver, _query, *, batch_len, query_kwargs, **_kw):
        assert batch_len == len(query_kwargs["batch"]) > 0
        if isinstance(outcome["ok"], Exception):
            raise outcome["ok"]
        sent.append([row["value"] for row in query_kwargs["batch"]])
        return outcome["ok"], batch_len

    monkeypatch.setattr(nc, "_execute_batch_with_retry", execute)
    client = nc.Neo4jClient.__new__(nc.Neo4jClient)
    client.driver = object()
    client._records_written = lambda *_a: None
    return (lambda items: client.merge_indicators_batch([dict(i) for i in items], source_id="urlhaus")), sent, outcome


@pytest.mark.parametrize(
    "ok, expected", [(True, (1, 4)), (False, (0, 5)), (ValueError("query"), (0, 5))], ids=["sent", "failed", "raised"]
)
def test_every_item_is_counted_once(merge, ok, expected):
    run, _sent, outcome = merge
    outcome["ok"] = ok
    assert run([GOOD, *NO_KEY]) == expected


@pytest.mark.parametrize("bad", [None, "", " ", "\t\n", "absent"])
@pytest.mark.parametrize("field", ["indicator_type", "value"])
def test_a_row_without_a_type_or_a_value_is_an_error_and_is_not_sent(merge, caplog, field, bad):
    """One such row beside two good ones: the good ones are written, the other is counted as an error and logged with
    the mark the sync tells the operator to search for."""
    run, sent, _outcome = merge
    row = {"indicator_type": "ipv4", "value": "203.0.113.6", field: bad}
    if bad == "absent":
        del row[field]
    with caplog.at_level("WARNING", logger=nc.__name__):
        assert run([GOOD, row, {**GOOD, "value": "203.0.113.7"}]) == (2, 1)
    assert sent == [["203.0.113.5", "203.0.113.7"]]
    assert [r.getMessage().startswith("[MERGE-REJECT] merge_indicators_batch") for r in caplog.records] == [True]


def test_a_batch_without_a_usable_row_is_not_sent(merge):
    run, sent, _outcome = merge
    assert run(NO_KEY) == (0, 4) and sent == []
    assert run([GOOD]) == (1, 0) and sent == [["203.0.113.5"]]


def test_a_refused_batch_does_not_stop_the_next(merge, monkeypatch):
    monkeypatch.setattr(nc, "BATCH_SIZE", 4)
    run, sent, _outcome = merge
    assert run([*NO_KEY, GOOD]) == (1, 4) and sent == [["203.0.113.5"]]
