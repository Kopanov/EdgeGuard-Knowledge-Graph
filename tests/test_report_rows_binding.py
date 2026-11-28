"""The sync's read of report rows: ``report_rows``, ``report_deleted_state``, ``classify_report``, ``sync_gating_tlp``
and the helpers moved from the writer (``src/report_records.py``, 2026-11-28; build spec PR4-1, PR4-11 item 1;
tests T4-1 to T4-5).

Fixtures (``tests/fixtures/report_records_live_2026_11_27``, see its PROVENANCE.md): 17 report records read from the
test MISP on 2026-11-27 (index rows of ``/eventReports/index/context:all`` with their event) and the view of the
CISA ICS event 201 (``/events/view/201/excludeGalaxy:1``). The index answer of T4-1 wraps the view's rows in the
index row shape of that capture (``EventReport`` without ``Tag``, ``Event``, ``SharingGroup``,
``RelationshipInbound``).
"""

from __future__ import annotations

import copy
import json
import os
import sys
from pathlib import Path

import pytest

_SRC = os.path.join(os.path.dirname(__file__), "..", "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

import report_records as rr  # noqa: E402

LIVE = Path(__file__).resolve().parent / "fixtures" / "report_records_live_2026_11_27"
RECORD_FILES = sorted((LIVE / "records").glob("*.json"))
WRITER_ORG = ("1", "fcdb77ee-81ac-4884-864d-c97a6f1a07b7")  # the writer's organisation on the test MISP (ADMIN)
CURATED_PACKAGE_INFO = "2026-11-11_EdgeGuard_CoreIdeas_package"


def _load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _fixture_rows():
    """``(name, fixture, row)`` of each record fixture; *row* read by ``report_rows`` from the index row."""
    out = []
    for path in RECORD_FILES:
        fixture = _load(path)
        rows = rr.report_rows([fixture["event_report_index_row"]])
        assert rows is not None and len(rows) == 1
        out.append((path.stem, fixture, rows[0]))
    return out


FIXTURE_ROWS = _fixture_rows()


def _classify(row, fixture, **overrides):
    event = fixture["misp_event"]
    kwargs = dict(
        event_id=event["id"],
        event_info=event["info"],
        event_orgc=event["Orgc"],
        writer_org=WRITER_ORG,
        trusted=True,
    )
    kwargs.update(overrides)
    return rr.classify_report(row, **kwargs)


def _by_name(name):
    return next((f, r) for n, f, r in FIXTURE_ROWS if n == name)


# --------------------------------------------------------------------------- T4-1 report_rows


def _view():
    return _load(LIVE / "misp_event_view_201_cisa_ics_excludeGalaxy.json")["answer"]["Event"]


def _index_answer(event):
    """The index answer of the event's reports, in the shape of the recorded index rows (the OTX green record's
    row of ``/eventReports/index/context:all``): ``EventReport`` without ``Tag``, ``Event``, ``SharingGroup``,
    ``RelationshipInbound``."""
    template = _load(LIVE / "records" / "alienvault_otx_otx_tlp_green.json")["event_report_index_row"]
    answer = []
    for report in event["EventReport"]:
        item = copy.deepcopy(template)
        item["EventReport"] = {k: v for k, v in report.items() if k != "Tag"}
        item["Event"] = {**item["Event"], "id": event["id"], "info": event["info"]}
        answer.append(item)
    return answer


def test_report_rows_reads_view_and_index_rows_alike():
    event = _view()
    view_rows = rr.report_rows(event["EventReport"])
    index_rows = rr.report_rows(_index_answer(event))
    assert view_rows is not None and index_rows is not None
    assert len(view_rows) == len(index_rows) == 5
    assert view_rows.skipped == index_rows.skipped == 0
    for view_row, index_row in zip(view_rows, index_rows, strict=True):
        assert view_row._replace(tags=None) == index_row
        assert index_row.tags is None
        assert view_row.tags == ["EdgeGuard", "source:CISA-ICS", "tlp:white"]
        assert view_row.event_id == "201"
        assert view_row.deleted is False
        assert isinstance(view_row.timestamp, int)
        assert view_row.uuid == view_row.uuid.lower()
        assert rr.record_from_content(view_row.content) is not None


def test_report_rows_lower_cases_the_uuid_and_reads_types():
    rows = rr.report_rows(
        [{"uuid": "F9AFB3A6-2486-5140-9D9B-D38694A2227E", "id": 7, "event_id": 137, "timestamp": "12", "deleted": "0"}]
    )
    assert rows == [rr.ReportRow("f9afb3a6-2486-5140-9d9b-d38694a2227e", "7", "137", 12, False, None, None)]


@pytest.mark.parametrize("payload", [None, {}, {"EventReport": []}, "[]", 3])
def test_report_rows_answers_none_for_a_payload_that_is_not_a_list(payload):
    assert rr.report_rows(payload) is None


def test_report_rows_skips_and_counts_items_that_are_not_rows():
    event = _view()
    payload = [None, "x", {"EventReport": "not an object"}, *event["EventReport"][:2], 5]
    rows = rr.report_rows(payload)
    assert len(rows) == 2
    assert rows.skipped == 4


def test_report_rows_reads_a_tag_value_that_is_not_a_list_as_not_read():
    report = dict(_view()["EventReport"][0])
    report["Tag"] = None
    assert rr.report_rows([report])[0].tags is None
    report["Tag"] = []
    assert rr.report_rows([report])[0].tags == []


# --------------------------------------------------------------------------- T4-2 report_deleted_state


@pytest.mark.parametrize(
    "row, expected",
    [
        ({"deleted": True}, True),
        ({"deleted": 1}, True),
        ({"deleted": "1"}, True),
        ({"deleted": "true"}, True),
        ({"deleted": " TRUE "}, True),
        ({"deleted": False}, False),
        ({"deleted": 0}, False),
        ({"deleted": "0"}, False),
        ({"deleted": "false"}, False),
        ({}, None),
        ({"deleted": None}, None),
        ({"deleted": 2}, None),
        ({"deleted": "yes"}, None),
        ({"deleted": ""}, None),
        ({"deleted": []}, None),
        (None, None),
        ("deleted", None),
    ],
)
def test_report_deleted_state_is_three_valued(row, expected):
    assert rr.report_deleted_state(row) is expected


# --------------------------------------------------------------------------- T4-3 the live records bind


@pytest.mark.parametrize("name", [n for n, _f, _r in FIXTURE_ROWS])
def test_every_live_record_parses_re_renders_and_binds(name):
    fixture, row = _by_name(name)
    content = fixture["event_report_index_row"]["EventReport"]["content"]
    record = rr.record_from_content(content)
    assert record is not None
    assert rr.render_content(record) == content  # byte for byte
    assert rr.digest_matches(record["description"], record)
    assert record["tlp"] in ("white", "green")
    read = _classify(row, fixture)
    assert (read.kind, read.reason) == ("record", None)
    assert read.record == record
    assert read.uuid == row.uuid == rr.record_uuid(record)
    assert read.description_edited is False
    assert read.content_chars == len(content)
    assert read.content_sha16 == rr.content_sha256(content)[:16]


def test_the_fixtures_cover_both_sources():
    sources = {rr.record_from_content(r.content)["source"] for _n, _f, r in FIXTURE_ROWS}
    assert sources == {"alienvault_otx", "cisa_ics"}
    assert len(FIXTURE_ROWS) == 17


@pytest.mark.parametrize("name", [n for n, _f, _r in FIXTURE_ROWS])
def test_a_live_record_in_the_curated_package_event_is_rejected(name):
    fixture, row = _by_name(name)
    read = _classify(row, fixture, event_info=CURATED_PACKAGE_INFO)
    assert (read.kind, read.reason, read.record) == ("rejected", "event_name", None)


# --------------------------------------------------------------------------- T4-4 rejections


def _otx():
    return _by_name("alienvault_otx_otx_tlp_green")


def _ics():
    return _by_name("cisa_ics_ics_sector_multiple")


def _with_content(row, content):
    return row._replace(content=content)


def _rendered(fixture, row, **fields):
    record = rr.record_from_content(row.content)
    given = {k: v for k, v in record.items() if k not in ("schema", "source", "record_ref", "digest")}
    given.update(fields)
    new = rr.build_record(record["source"], given, max_indicators=rr.INDICATORS_HARD_MAX)
    return new, rr.render_content(new)


def _change_one_block_character(content):
    at = content.rfind('"revision": ')
    digit = content[at + len('"revision": ')]
    other = "7" if digit != "7" else "8"
    return content[: at + len('"revision": ')] + other + content[at + len('"revision": ') + 1 :]


@pytest.mark.parametrize(
    "case, build, expected",
    [
        (
            "other source's event",
            lambda f, r: (r, {"event_info": "EdgeGuard-cisa_ics-2026-11-08"}),
            ("rejected", "event_name"),
        ),
        (
            "bad suffix",
            lambda f, r: (r, {"event_info": "EdgeGuard-alienvault_otx-2026-11-08-report"}),
            ("rejected", "event_name"),
        ),
        (
            "wrong case",
            lambda f, r: (r, {"event_info": "edgeguard-alienvault_otx-2026-11-08-reports"}),
            ("rejected", "event_name"),
        ),
        (
            "foreign Orgc",
            lambda f, r: (
                r,
                {"event_orgc": {"id": "1", "name": "ADMIN", "uuid": "0e4fd2c4-6d1b-4b8e-9d5a-9c1f2d3e4f50"}},
            ),
            ("rejected", "org"),
        ),
        (
            "allowlist set and Orgc not on it",
            lambda f, r: (r, {"trusted": False}),
            ("rejected", "org_untrusted"),
        ),
        (
            "record copied under another uuid",
            lambda f, r: (r._replace(uuid="0b5c07c4-4c2a-5e4a-9b0b-3f2a1d6c7e8f"), {}),
            ("rejected", "uuid"),
        ),
        (
            "row event_id is not the event",
            lambda f, r: (r._replace(event_id="136"), {}),
            ("rejected", "event_id"),
        ),
        (
            "one block character changed",
            lambda f, r: (_with_content(r, _change_one_block_character(r.content)), {}),
            ("invalid", "block"),
        ),
        (
            "sentinel v2",
            lambda f, r: (_with_content(r, r.content.replace(rr.SENTINEL, "<!-- edgeguard:report-meta v2 -->")), {}),
            ("invalid", "schema"),
        ),
        (
            "no sentinel",
            lambda f, r: (_with_content(r, "A report a MISP user wrote by hand."), {}),
            ("not_record", None),
        ),
        ("no content", lambda f, r: (_with_content(r, None), {}), ("not_record", None)),
        ("deleted", lambda f, r: (r._replace(deleted=True, content="not even a block"), {}), ("deleted", None)),
        ("deleted unreadable", lambda f, r: (r._replace(deleted=None), {}), ("invalid", "shape")),
        ("uuid not canonical", lambda f, r: (r._replace(uuid="not-a-uuid"), {}), ("invalid", "uuid")),
        ("uuid missing", lambda f, r: (r._replace(uuid=""), {}), ("invalid", "uuid")),
    ],
)
def test_binding_rejections(case, build, expected):
    fixture, row = _otx()
    row, overrides = build(fixture, row)
    read = _classify(row, fixture, **overrides)
    assert (read.kind, read.reason) == expected, case
    assert read.record is None
    assert read.description_edited is False


def test_the_step_order_is_the_specified_one():
    """Several defects at once: the first step decides (uuid, then event, then deleted, then content, then name,
    then organisation, then record uuid)."""
    fixture, row = _otx()
    bad_uuid = row._replace(uuid="x", event_id="1", deleted=None)
    assert _classify(bad_uuid, fixture).reason == "uuid"
    unreadable_deleted_and_wrong_event = row._replace(event_id="1", deleted=None)
    read = _classify(unreadable_deleted_and_wrong_event, fixture)
    assert (read.kind, read.reason) == ("invalid", "shape"), "the deleted value is read before the event id"
    wrong_event_and_deleted = row._replace(event_id="1", deleted=True)
    assert _classify(wrong_event_and_deleted, fixture).reason == "event_id"
    deleted_and_broken = row._replace(deleted=True, content=_change_one_block_character(row.content))
    assert _classify(deleted_and_broken, fixture).kind == "deleted"
    broken_in_package = _with_content(row, _change_one_block_character(row.content))
    assert _classify(broken_in_package, fixture, event_info=CURATED_PACKAGE_INFO).reason == "block"
    foreign_in_package = _classify(row, fixture, event_info=CURATED_PACKAGE_INFO, trusted=False, event_orgc={})
    assert foreign_in_package.reason == "event_name"
    foreign_and_untrusted = _classify(row, fixture, event_orgc={"id": "9"}, trusted=False)
    assert foreign_and_untrusted.reason == "org"
    untrusted_and_copied = _classify(row._replace(uuid="0b5c07c4-4c2a-5e4a-9b0b-3f2a1d6c7e8f"), fixture, trusted=False)
    assert untrusted_and_copied.reason == "org_untrusted"


@pytest.mark.parametrize("fake", ["<!-- edgeguard:report-meta v2 -->", rr.SENTINEL])
def test_a_fake_sentinel_inside_the_description_loses_to_the_true_block(fake):
    fixture, row = _ics()
    description = f'Advisory text.\n{fake}\n```json\n{{"schema": "forged"}}\n```\nMore text.'
    record, content = _rendered(fixture, row, description=description)
    read = _classify(_with_content(row, content), fixture)
    assert (read.kind, read.reason) == ("record", None)
    assert read.record["description"] == description
    assert read.record["digest"] == record["digest"]


def test_the_organisation_binds_by_id_when_a_uuid_is_missing():
    fixture, row = _ics()
    orgc_without_uuid = {"id": "1", "name": "ADMIN"}
    assert _classify(row, fixture, event_orgc=orgc_without_uuid).kind == "record"
    assert _classify(row, fixture, event_orgc=orgc_without_uuid, writer_org=("2", WRITER_ORG[1])).reason == "org"
    assert _classify(row, fixture, writer_org=("1", None)).kind == "record"
    # Both uuids known: the uuid decides, an equal id does not help.
    other = {"id": "1", "uuid": "0e4fd2c4-6d1b-4b8e-9d5a-9c1f2d3e4f50"}
    assert _classify(row, fixture, event_orgc=other).reason == "org"
    # A free-text "uuid" is no uuid: the ids decide.
    assert _classify(row, fixture, event_orgc={"id": "1", "uuid": "ADMIN"}).kind == "record"
    assert _classify(row, fixture, event_orgc=None).reason == "org"


def test_the_writer_organisation_is_read_only_for_a_row_that_reaches_the_organisation_step():
    fixture, row = _ics()
    calls = []

    def writer():
        calls.append(1)
        return WRITER_ORG

    for early in (
        row._replace(deleted=True),
        _with_content(row, "hand-written"),
        _with_content(row, "x" + row.content[:50]),
    ):
        _classify(early, fixture, writer_org=writer)
    _classify(row, fixture, writer_org=writer, event_info=CURATED_PACKAGE_INFO)
    assert calls == []
    assert _classify(row, fixture, writer_org=writer).kind == "record"
    assert calls == [1]


@pytest.mark.parametrize("unknown", [None, (None, None), ("", "  "), "1", lambda: None, lambda: (None, None)])
def test_an_unknown_writer_organisation_fails_closed(unknown):
    fixture, row = _ics()
    with pytest.raises(rr.WriterOrgUnknown):
        _classify(row, fixture, writer_org=unknown)


def test_the_allowlist_result_of_source_trust_decides_org_untrusted(monkeypatch):
    """End to end with ``source_trust``: with an allowlist that does not hold the event's creator, the sync's
    ``trusted`` is False and the row is ``rejected/org_untrusted``; with the creator on it, the row binds."""
    import source_trust

    fixture, row = _ics()
    orgc = fixture["misp_event"]["Orgc"]
    monkeypatch.setenv("EDGEGUARD_TRUSTED_MISP_ORG_UUIDS", "0e4fd2c4-6d1b-4b8e-9d5a-9c1f2d3e4f50")
    source_trust._reload_env()
    try:
        trusted, _reason = source_trust.is_attribute_creator_trusted({"Orgc": orgc})
        assert _classify(row, fixture, trusted=trusted).reason == "org_untrusted"
        monkeypatch.setenv("EDGEGUARD_TRUSTED_MISP_ORG_UUIDS", orgc["uuid"])
        source_trust._reload_env()
        trusted, _reason = source_trust.is_attribute_creator_trusted({"Orgc": orgc})
        assert _classify(row, fixture, trusted=trusted).kind == "record"
    finally:
        monkeypatch.delenv("EDGEGUARD_TRUSTED_MISP_ORG_UUIDS", raising=False)
        source_trust._reload_env()


def test_event_source_names_the_source_of_an_event_name():
    assert rr.event_source("EdgeGuard-alienvault_otx-2026-11-08-reports") == "alienvault_otx"
    assert rr.event_source("EdgeGuard-cisa_ics-2026-11-13") == "cisa_ics"
    assert rr.event_source("EdgeGuard-cisa_ics-2026-11-13-part2") == "cisa_ics"
    assert rr.event_source(CURATED_PACKAGE_INFO) is None
    assert rr.event_source(None) is None


# --------------------------------------------------------------------------- T4-5 description edited in MISP


def _edit_description(content, old, new):
    record = rr.record_from_content(content)
    assert old in record["description"]
    head, sentinel, tail = content.rpartition("\n" + rr.SENTINEL + "\n")
    return head.replace(old, new, 1) + sentinel + tail


def test_a_description_edited_in_misp_is_accepted_and_flagged():
    fixture, row = _by_name("cisa_ics_ics_multi_cve_remediations")
    original = rr.record_from_content(row.content)
    word = original["description"].split()[0]
    edited = _edit_description(row.content, word, word + " (edited in MISP)")
    read = _classify(_with_content(row, edited), fixture)
    assert (read.kind, read.reason) == ("record", None)
    assert read.description_edited is True
    assert read.record["description"] != original["description"]
    assert read.record["digest"] == original["digest"]  # the block, and with it the gating, is unchanged
    assert read.content_sha16 == rr.content_sha256(edited)[:16]


# --------------------------------------------------------------------------- org_of_user_answer


def test_org_of_user_answer_reads_the_id_and_the_uuid():
    answer = _load(
        Path(__file__).resolve().parent
        / "fixtures"
        / "misp_event_reports_2026_11_07"
        / "users_view_me_constructed.json"
    )["answer"]
    assert rr.org_of_user_answer(answer) == ("1", None)
    with_uuid = copy.deepcopy(answer)
    with_uuid["Organisation"]["uuid"] = "FCDB77EE-81AC-4884-864D-C97A6F1A07B7"
    assert rr.org_of_user_answer(with_uuid) == WRITER_ORG
    no_user_org = {"User": {"id": "1"}, "Organisation": {"id": " 4 ", "uuid": "free text"}}
    assert rr.org_of_user_answer(no_user_org) == ("4", None)
    assert rr.org_of_user_answer([]) == (None, None)
    assert rr.org_of_user_answer({"User": {"org_id": ""}}) == (None, None)


def test_the_writer_uses_the_moved_helpers():
    from collectors import misp_writer

    assert misp_writer.org_of_user_answer is rr.org_of_user_answer
    assert misp_writer.PULSE_COPY_KEYS is rr.PULSE_COPY_KEYS
    assert misp_writer.pulse_copies_allowed is rr.pulse_copies_allowed
    assert not hasattr(misp_writer, "_writer_org_of")


# --------------------------------------------------------------------------- PR4-11 item 1


def test_otx_copy_keys():
    assert rr.PULSE_COPY_KEYS == ("pulse_name", "pulse_tags", "pulse_references", "targeted_countries")
    assert rr.OTX_COPY_TEXT_KEYS == rr.PULSE_COPY_KEYS + ("description", "pulse_author")


@pytest.mark.parametrize(
    "pulse_tlp, allowed",
    [
        ("white", True),
        ("TLP:CLEAR", True),
        ("green", True),
        ("amber", False),
        ("amber+strict", False),
        ("red", False),
        ("", False),
        (None, False),
        ("unknown", False),
    ],
)
def test_pulse_copies_allowed(pulse_tlp, allowed):
    assert rr.pulse_copies_allowed(pulse_tlp) is allowed


# --------------------------------------------------------------------------- sync_gating_tlp (§3.2)


@pytest.mark.parametrize(
    "record_tlp, event_tags, report_tags, carried, expected",
    [
        # the block alone; missing or unknown counts as amber
        ("white", None, None, None, ("white", None)),
        ("green", [], [], None, ("green", None)),
        (None, None, None, None, ("amber", None)),
        ("bogus", None, None, None, ("amber", None)),
        # event tags tighten, never loosen
        ("white", ["EdgeGuard", "tlp:amber"], None, None, ("amber", None)),
        ("red", ["tlp:white"], None, None, ("red", None)),
        ("white", ["tlp:green", "tlp:red"], None, None, ("red", None)),
        # report tags of the view
        ("white", ["EdgeGuard"], ["EdgeGuard", "tlp:green"], None, ("green", "green")),
        ("green", None, ["tlp:white"], None, ("green", "white")),
        ("white", None, ["tlp:amber", "tlp:green"], None, ("amber", "amber")),
        # the view's tags win over a carried level, also when they hold none
        ("white", None, [], "amber", ("white", None)),
        # the index: no report tags read, the node's carried level counts
        ("white", None, None, "amber", ("amber", "amber")),
        ("white", None, None, "tlp:green", ("green", "green")),
        ("white", None, None, "nonsense", ("white", None)),
        # a tlp: tag of no known level counts as amber; other tags never do
        ("white", ["tlp:ex:chr"], None, None, ("amber", None)),
        ("white", None, ["tlp:unclear"], None, ("amber", "amber")),
        ("white", ["source:CISA-ICS", "type:OSINT"], ["EdgeGuard"], None, ("white", None)),
        # white and clear rank alike; the block's spelling wins
        ("clear", ["tlp:white"], ["tlp:white"], None, ("clear", "white")),
        ("white", ["tlp:clear"], None, None, ("white", None)),
        ("TLP:GREEN", ["TLP:GREEN"], None, None, ("green", None)),
    ],
)
def test_sync_gating_tlp(record_tlp, event_tags, report_tags, carried, expected):
    assert rr.sync_gating_tlp(record_tlp, event_tags, report_tags, carried) == expected


def test_a_view_and_an_index_read_give_the_same_state_when_report_tags_are_unchanged():
    """T4-16's TLP half: the view stores report_tag_tlp, the index carries it, both give the same pair."""
    view = rr.sync_gating_tlp("white", ["EdgeGuard"], ["EdgeGuard", "tlp:green"], None)
    index = rr.sync_gating_tlp("white", ["EdgeGuard"], None, view[1])
    assert view == index == ("green", "green")


@pytest.mark.parametrize(
    "record_tlp, report_tag_tlp, mismatch",
    [
        ("white", "white", False),
        ("white", "clear", False),
        ("white", "green", True),
        (None, "amber", False),
        ("green", None, False),
    ],
)
def test_report_tlp_tag_mismatch(record_tlp, report_tag_tlp, mismatch):
    assert rr.report_tlp_tag_mismatch(record_tlp, report_tag_tlp) is mismatch


def test_the_live_view_tags_agree_with_their_blocks():
    """Live: report tags present and exact on every record (no mismatch, gating at the block's level)."""
    for row in rr.report_rows(_view()["EventReport"]):
        record = rr.record_from_content(row.content)
        tlp, report_tag_tlp = rr.sync_gating_tlp(record["tlp"], ["EdgeGuard"], row.tags, None)
        assert (tlp, report_tag_tlp) == (record["tlp"], record["tlp"])
        assert not rr.report_tlp_tag_mismatch(record["tlp"], report_tag_tlp)
