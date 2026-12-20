"""The record side of the sync and the writers without a database (2026-12-19, build spec S1b: S1-2, S1-3, S1-6, S1-13).

The record of a parsed item (``run_misp_to_neo4j._item_record``) and its key (``attribute_record_key``); the copies
``_dedupe_parsed_items`` keeps; the record dates (``link_records.record_date``, ``record_dates``); the entries and
prefixes a writer sends (``link_records.record_entry``, ``record_inputs``); the counters of the run; the bounds of the
written lists (``Neo4jClient._note_link_input_sizes``); the event cap of D5 (``link_tlp.cap_event_ids``). The writes
themselves are checked on Neo4j in ``tests/test_link_records_writers_neo4j.py``.
"""

from __future__ import annotations

import json
import logging
import sys
from datetime import date, datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock

import pytest

SRC = Path(__file__).resolve().parent.parent / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

import link_records  # noqa: E402
import link_tlp  # noqa: E402
import neo4j_client as nc  # noqa: E402
import run_misp_to_neo4j as rm  # noqa: E402

U1 = "4444aaaa-4444-4444-8444-00000000000a"
U2 = "4444aaaa-4444-4444-8444-00000000000b"


@pytest.fixture
def sync():
    s = rm.MISPToNeo4jSync(neo4j_client=MagicMock())
    s.stats = {}
    return s


def _attr(uuid, value="rec.example", tags=(), attr_id="7"):
    return {
        "type": "domain",
        "value": value,
        "uuid": uuid,
        "id": attr_id,
        "category": "Network activity",
        "Tag": [{"name": t} for t in tags],
    }


def _event(event_id="52", tags=()):
    return {"id": event_id, "info": "EdgeGuard-misp-2026-12-19", "Tag": [{"name": t} for t in tags]}


# --------------------------------------------------------------------------------------------- record dates
class TestRecordDate:
    def test_the_instant_in_utc_to_the_second(self):
        assert link_records.record_date("2025-06-01T10:00:00.123+02:00") == "2025-06-01T08:00:00Z"
        assert link_records.record_date("2025-07-01T00:00:00Z") == "2025-07-01T00:00:00Z"
        assert link_records.record_date("2025-07-01 05:06:07") == "2025-07-01T05:06:07Z", "zone-less is UTC"
        assert link_records.record_date(date(2025, 7, 1)) == "2025-07-01T00:00:00Z"
        assert link_records.record_date(datetime(2025, 7, 1, 1, tzinfo=timezone.utc)) == "2025-07-01T01:00:00Z"

    def test_no_value_is_none(self):
        assert link_records.record_date(None) is None
        assert link_records.record_date("  ") is None

    @pytest.mark.parametrize("bad", ["garbage", "2025-13-01", 5, ["2025-07-01"], "0001-01-01T00:00:00+05:00"])
    def test_a_value_that_does_not_parse_raises(self, bad):
        with pytest.raises(ValueError):
            link_records.record_date(bad)


class TestRecordDates:
    def test_the_spec_values(self):
        # S1-T5: fsa, rep and rec; then only rep = rec.
        dates, bad = link_records.record_dates(
            "2025-06-01T10:00:00.123+02:00", None, "2025-07-01T00:00:00Z", "2025-07-02T00:00:00Z"
        )
        assert (dates, bad) == ({"fs": "2025-06-01T08:00:00Z", "ls": "2025-07-01T00:00:00Z"}, 0)
        same = "2025-07-01T00:00:00Z"
        assert link_records.record_dates(None, None, same, same) == ({"fs": same, "ls": same}, 0)

    def test_the_last_seen_claim_wins_and_a_late_report_is_not_last_seen(self):
        dates, _ = link_records.record_dates("2025-01-01", "2025-03-01", "2025-02-01", "2025-04-01")
        assert dates == {"fs": "2025-01-01T00:00:00Z", "ls": "2025-03-01T00:00:00Z"}
        # A report at or after the record time is not a sighting: last seen falls back to first seen.
        dates, _ = link_records.record_dates("2025-01-01", None, "2025-05-01", "2025-04-01")
        assert dates == {"fs": "2025-01-01T00:00:00Z", "ls": "2025-01-01T00:00:00Z"}

    def test_an_unparsed_date_is_left_out_and_counted(self):
        assert link_records.record_dates("garbage", None, None, None) == ({}, 1)
        assert link_records.record_dates("garbage", "x", "2025-07-01", "y") == (
            {"fs": "2025-07-01T00:00:00Z", "ls": "2025-07-01T00:00:00Z"},
            3,
        )


# ----------------------------------------------------------------------------------------- entries, prefixes
class TestRecordEntry:
    def test_lists_sorted_empty_keys_dropped_level_lower_case(self):
        entry = link_records.record_entry(
            {"a": U1, "e": "52", "l": "AMBER", "r": ["b", "a", "a"], "z": [], "pf": ["y", "x"], "mf": "", "_x": 1}
        )
        assert entry == '{"a":"' + U1 + '","e":"52","l":"amber","pf":["x","y"],"r":["a","b"]}'
        assert entry.startswith(link_records.record_prefix(U1))

    def test_refusals(self):
        with pytest.raises(ValueError):
            link_records.record_entry({"a": U1.upper(), "e": "1", "l": "white"})
        with pytest.raises(ValueError):
            link_records.record_entry({"a": U1, "e": 1, "l": "white"})
        with pytest.raises(ValueError):
            link_records.record_entry({"a": "52/x", "e": "1", "l": "white"})

    def test_nan_is_not_json(self):
        with pytest.raises(ValueError):
            link_records.encode({"a": float("nan")})

    def test_inputs_one_entry_per_key_sorted(self):
        recs, prefixes = link_records.record_inputs(
            [{"a": U2, "e": "2", "l": "white"}, {"a": U1, "e": "1", "l": "red"}, {"a": U2, "e": "3", "l": "red"}]
        )
        assert [json.loads(r)["a"] for r in recs] == [U1, U2] and json.loads(recs[1])["e"] == "2"
        assert prefixes == sorted([link_records.record_prefix(U1), link_records.record_prefix(U2)])
        assert link_records.record_inputs([]) == ([], [])


# ----------------------------------------------------------------------------------------- the sync's records
class TestAttributeRecordKey:
    def test_a_uuid_in_lower_case(self):
        assert rm.attribute_record_key({"uuid": U1.upper()}, "5") == (U1, True)

    def test_a_non_canonical_uuid_gives_event_and_attribute_id(self):
        assert rm.attribute_record_key({"uuid": U1 + "\n", "id": "77"}, 5) == ("5/77", False)
        assert rm.attribute_record_key({"uuid": "not-a-uuid", "id": "77"}, "5") == ("5/77", False)

    def test_no_uuid_and_no_ids_is_empty(self):
        assert rm.attribute_record_key({}, "5") == ("", False)
        assert rm.attribute_record_key({"id": "x"}, "5") == ("", False)


class TestItemRecords:
    def test_parse_gives_one_record_with_the_attribute_level(self, sync):
        item, _rows = sync.parse_attribute(_attr(U1.upper(), tags=["tlp:amber"]), _event("52"))
        assert item["misp_attribute_id"] == U1
        (record,) = item["records"]
        assert (record["a"], record["e"], record["l"], record["r"]) == (U1, "52", "amber", [])
        entry = json.loads(link_records.record_entry(record))
        assert set(entry) <= {"a", "e", "l", "r", "z", "sz", "sr", "mf", "pf", "pp", "sa", "fs", "ls"}

    def test_a_record_without_a_uuid_is_keyed_by_event_and_id_and_counted(self, sync, caplog):
        item, _rows = sync.parse_attribute(_attr("bad", attr_id="99"), _event("52"))
        assert item["records"][0]["a"] == "52/99"
        with caplog.at_level(logging.WARNING, logger="run_misp_to_neo4j"):
            sync._count_record_inputs([item])
        assert sync.stats["records_without_uuid"] == 1
        (line,) = [r.getMessage() for r in caplog.records if "[RECORD-KEY]" in r.getMessage()]
        assert "52/99" in line and "rec.example" not in line

    def test_an_item_without_a_key_has_no_record(self, sync):
        item, _rows = sync.parse_attribute({k: v for k, v in _attr("").items() if k != "id"}, _event("52"))
        assert item["records"] == [] and item["misp_attribute_id"] == ""

    def test_the_record_holds_the_pulse_lists_family_and_dates(self):
        record = rm._item_record(
            {
                "misp_attribute_id": U1,
                "misp_event_id": 7,
                "tlp": "green",
                "source_refs": ["alienvault_otx:p1", None],
                "zone": ["energy"],
                "pulse_malware_families": ["b", "a"],
                "pulse_malware_actor_pairs": ["a|x"],
                "several_actor_pulses": ["p1"],
                "malware_family": " fam ",
                "first_seen_at_source": "bad",
                "reported_at": "2025-07-01T00:00:00Z",
            }
        )
        entry = json.loads(link_records.record_entry(record))
        assert entry == {
            "a": U1,
            "e": "7",
            "l": "green",
            "r": ["alienvault_otx:p1"],
            "z": ["energy"],
            "pf": ["a", "b"],
            "pp": ["a|x"],
            "sa": ["p1"],
            "mf": "fam",
            "fs": "2025-07-01T00:00:00Z",
            "ls": "2025-07-01T00:00:00Z",
        }
        assert record[rm.RECORD_DATES_UNPARSED_KEY] == 1

    def test_the_level_is_the_attribute_f_level_not_folded(self, sync):
        white, _ = sync.parse_attribute(_attr(U1, tags=["tlp:white"]), _event("1"))
        amber, _ = sync.parse_attribute(_attr(U2, tags=["tlp:amber"]), _event("2"))
        (kept,) = rm._dedupe_parsed_items([white, amber])
        assert [(r["a"], r["e"], r["l"]) for r in kept["records"]] == [(U1, "1", "white"), (U2, "2", "amber")]
        # The item's own F level still folds (until S3); the records keep their own.
        assert kept[link_tlp.F_TLP_KEY] == "amber"

    def test_a_copy_of_the_same_attribute_is_kept_once(self, sync):
        one, _ = sync.parse_attribute(_attr(U1, tags=["tlp:white"]), _event("1"))
        two, _ = sync.parse_attribute(_attr(U1, tags=["tlp:white"]), _event("1"))
        (kept,) = rm._dedupe_parsed_items([one, two])
        assert [r["a"] for r in kept["records"]] == [U1]

    def test_a_copy_of_another_source_keeps_no_record_on_the_kept_item(self, sync):
        # Pins TODAY's value of an open owner point (0.2.1/0.2.2: should a copy of another source in one event keep
        # its record on its own feed's edge?). Whichever way it is decided, this test changes with it. Until then the
        # dropped copy is counted, never written.
        misp, _ = sync.parse_attribute(_attr(U1), _event("1"))
        other = dict(misp, tag="threatfox", records=[dict(misp["records"][0], a=U2)])
        kept = rm._dedupe_parsed_items([misp, other])
        assert [r["a"] for item in kept if item.get("tag") == "misp" for r in item["records"]] == [U1]
        assert kept[0]["records"][0][rm.OTHER_SOURCE_COPY_DROPPED_KEY] == [U2]
        fresh, _ = sync.parse_attribute(_attr(U1), _event("1"))
        assert link_records.record_inputs(kept[0]["records"]) == link_records.record_inputs(fresh["records"]), (
            "the note is never written"
        )
        sync._count_record_inputs(kept)
        sync._count_record_inputs(kept)
        assert sync.stats["records_other_source_copy_dropped"] == 2, "counted per write"


class TestRunCounters:
    def test_the_counters_are_in_the_stats_and_logged_as_counts(self, sync, caplog):
        for key in (
            "records_without_uuid",
            "record_dates_unparsed",
            "link_inputs_large",
            "records_other_source_copy_dropped",
        ):
            assert key in rm.MISPToNeo4jSync(neo4j_client=MagicMock()).stats
        sync.neo4j = MagicMock()
        sync.neo4j.take_link_input_counts.return_value = {"link_inputs_large": 2}
        sync._count_record_inputs([{"records": [{"a": U1, rm.RECORD_DATES_UNPARSED_KEY: 2}]}])
        with caplog.at_level(logging.INFO, logger="run_misp_to_neo4j"):
            sync._log_record_inputs()
        assert (sync.stats["record_dates_unparsed"], sync.stats["link_inputs_large"]) == (2, 2)
        (rec,) = [r for r in caplog.records if "[LINK-INPUTS]" in r.getMessage()]
        assert rec.levelno == logging.WARNING and rec.getMessage().endswith(
            "0; record dates not parsed: 2; SOURCED_FROM lists above 512 entries: 2; records of copies of another "
            "source not stored: 0"
        )


# ----------------------------------------------------------------------------------------- the writers' side
def _client():
    client = nc.Neo4jClient.__new__(nc.Neo4jClient)
    return client


class TestLinkInputSizes:
    def test_large_and_oversize(self, caplog, monkeypatch):
        counted = []
        monkeypatch.setattr(nc, "_record_link_inputs_oversize", counted.append)
        client = _client()
        rows = [
            {"src_uuid": "u1", "list": "record_tlps", "entries": 513, "bytes": 100, "largest": 10},
            {"src_uuid": "u1", "list": "record_tlps", "entries": 513, "bytes": 100, "largest": 10},
            {"src_uuid": "u2", "list": "link_facts", "entries": 4097, "bytes": 100, "largest": 10},
            {
                "src_uuid": "u3",
                "list": "record_tlps",
                "entries": 2,
                "bytes": link_records.MAX_LIST_BYTES + 1,
                "largest": 9,
            },
            {
                "src_uuid": "u4",
                "list": "record_tlps",
                "entries": 1,
                "bytes": 1,
                "largest": link_records.MAX_ENTRY_BYTES + 1,
            },
        ]
        with caplog.at_level(logging.WARNING, logger="neo4j_client"):
            client._note_link_input_sizes(rows)
        assert client.take_link_input_counts() == {"link_inputs_large": 2}
        assert client.take_link_input_counts() == {"link_inputs_large": 0}
        assert counted == ["link_facts", "record_tlps", "record_tlps"]
        warnings = [r for r in caplog.records if "[LINK-INPUTS-LARGE]" in r.getMessage()]
        errors = [r for r in caplog.records if "[LINK-INPUTS-OVERSIZE]" in r.getMessage()]
        assert len(warnings) == 1 and len(errors) == 3 and all(r.levelno == logging.ERROR for r in errors)

    def test_each_edge_counts_once_per_run(self, caplog):
        # Two curated edges of one subject share its src_uuid: both count; the same edge rewritten by a later batch
        # of the run counts once, until the run's take.
        client = _client()
        row = {"src_uuid": "u1", "list": "link_facts", "entries": 513, "bytes": 100, "largest": 10}
        with caplog.at_level(logging.WARNING, logger="neo4j_client"):
            client._note_link_input_sizes([dict(row, trg_uuid="s1"), dict(row, trg_uuid="s2")])
            client._note_link_input_sizes([dict(row, trg_uuid="s1")])
        assert client.take_link_input_counts() == {"link_inputs_large": 2}
        lines = [r.getMessage() for r in caplog.records if "[LINK-INPUTS-LARGE]" in r.getMessage()]
        assert len(lines) == 2 and "to source s1" in lines[0] and "to source s2" in lines[1]
        client._note_link_input_sizes([dict(row, trg_uuid="s1")])
        assert client.take_link_input_counts() == {"link_inputs_large": 1}, "a new run counts it again"

    def test_nothing_to_note(self):
        client = _client()
        client._note_link_input_sizes([])
        assert client.take_link_input_counts() == {"link_inputs_large": 0}

    def test_the_metric(self):
        import metrics_server as ms

        before = ms.LINK_INPUTS_OVERSIZE.labels(list="other")._value.get()
        ms.record_link_inputs_oversize("not-a-list")
        assert ms.LINK_INPUTS_OVERSIZE.labels(list="other")._value.get() == before + 1


class TestStatements:
    def test_the_entries_are_set_before_the_values_read_them(self):
        for text in (
            nc._sourced_from_upsert_clauses(nc._statement_param, refresh_raw_data=False),
            nc._cve_batch_sourced_from_query(False),
        ):
            assert text.index("SET r.record_tlps = ") < text.index("SET r.confidence = ")
            assert "r += CASE WHEN r.record_tlps IS NOT NULL THEN " in text  # the six values (2026-12-20)
        assert not hasattr(nc, "_sourced_tlp_item")
        assert nc._INDICATOR_RECORD_ENTRIES_ITEM.startswith("r.record_tlps = ")

    def test_the_stored_list_is_null_never_empty(self):
        item = nc._record_tlps_item("r", "$recs", "$rec_prefixes")
        assert "CASE WHEN size(_rt) = 0 THEN null ELSE _rt END" in item and "apoc.coll.sort(" in item

    def test_records_stay_out_of_raw_data(self):
        assert "records" in nc._INDICATOR_RAW_DATA_EXCLUDED
        row = nc._prepare_cve_write(
            {"cve_id": "CVE-2024-1", "tag": "nvd", "records": [{"a": U1, "e": "1", "l": "white"}]}, "nvd"
        )
        assert "records" not in json.loads(row["edge"]["raw_data"])
        assert row["edge"]["recs"] and row["edge"]["rec_prefixes"] == [link_records.record_prefix(U1)]


class TestEventCapD5:
    def test_numeric_is_1_to_18_ascii_digits_normalised(self):
        cap = link_tlp.cap_event_ids
        assert cap(["0362", "362", "1.5", "-3"]) == ["362", "-3", "1.5"]
        assert cap(["9" * 19, "9" * 18, "10"]) == ["9" * 18, "10", "9" * 19]
        assert cap(["5", "40", "300"], 2) == ["300", "40"]

    def test_the_sync_s_event_order_reads_ids_by_the_same_rule(self):
        # spec D5, "every place agrees": the order of the re-read and settle paths (``_numeric_key``) takes an id as a
        # number only with 1 to 18 ASCII digits; 19 digits and non-ASCII digits sort with the text ids.
        ids = ["9" * 19, "\uff11\uff12", "10", "9" * 18, "abc", "2"]
        assert sorted(ids, key=rm._numeric_key) == ["2", "10", "9" * 18, "9" * 19, "abc", "\uff11\uff12"]
        assert [rm._numeric_key(i)[0] < (1 << 62) for i in ids] == [link_tlp._is_digits(i) for i in ids]
