"""Report node rows (``src/report_nodes.py``, 2026-11-28; build spec PR4-6, PR6b-3, §3.4, §3.6, PR9-1).

The closed schema per label, ``node_row`` on records read from the test MISP (T4-28, the node-row parts of T6-4),
the constructed amber record (the node-row half of T4-29), the caps and their ``_truncated`` flags,
``NODE_RULES_VERSION`` (pinned; every input changes it) and the API projection.

Fixtures: ``tests/fixtures/report_records_live_2026_11_27`` (see its PROVENANCE.md). The OTX record with a
description over 500 characters keeps its real description; the other OTX records are derived (neutral
description); CISA ICS records are kept whole.
"""

from __future__ import annotations

import copy
import gzip
import json
import os
import sys
from datetime import datetime
from pathlib import Path

import pytest

_SRC = os.path.join(os.path.dirname(__file__), "..", "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

import report_nodes as rn  # noqa: E402
import report_records as rr  # noqa: E402
import text_caps  # noqa: E402

LIVE = Path(__file__).resolve().parent / "fixtures" / "report_records_live_2026_11_27"
TR, VA = "ThreatReport", "VulnerabilityAdvisory"


def _load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _record_fixture(name):
    fixture = _load(LIVE / "records" / f"{name}.json")
    row = fixture["event_report_index_row"]["EventReport"]
    return rr.record_from_content(row["content"]), row


_NODE_ROWS = _load(LIVE / "node_row_rows.json")
_ICS_ROWS = {rr.record_from_content(i["EventReport"]["content"])["record_id"]: i for i in _NODE_ROWS["cisa_ics"]}


def _ics_record(record_id):
    row = _ICS_ROWS[record_id]["EventReport"]
    return rr.record_from_content(row["content"]), row


def _row(record, row=None, *, tlp=None, report_tag_tlp=None, edited=False):
    return rn.node_row(
        record,
        misp_event_id=(row or {}).get("event_id", "137"),
        misp_report_timestamp=int((row or {}).get("timestamp", 1794145922)),
        tlp=tlp or record["tlp"] or "amber",
        report_tag_tlp=report_tag_tlp,
        description_edited=edited,
    )


def _rebuilt(record, **fields):
    given = {k: v for k, v in record.items() if k not in ("schema", "source", "record_ref", "digest")}
    given.update(fields)
    return rr.build_record(record["source"], given, max_indicators=rr.INDICATORS_HARD_MAX)


# --------------------------------------------------------------------------- the schema (§3.4)

# No ``source_id`` (build spec B60): ``source``, the label and the record_ref prefix name the source.
COMMON = {
    "record_ref", "record_id", "source", "url", "title", "title_truncated", "summary",
    "summary_truncated", "description_length", "description_edited", "published", "last_modified", "revision", "tlp",
    "report_tag_tlp", "misp_event_ids", "misp_report_timestamp", "record_digest", "node_rules_version",
}  # fmt: skip
SPEC_ROW_KEYS = {
    TR: COMMON | {
        "industries", "industries_truncated", "stated_zones", "inferred_zones", "zone", "targeted_countries",
        "targeted_countries_truncated", "targeted_country_codes", "report_tags", "report_tags_truncated",
        "reference_urls", "reference_urls_truncated", "adversary", "adversary_truncated", "indicator_count",
        "indicators_listed",
    },
    VA: COMMON | {
        "kind", "csaf_url", "csaf_version", "vendors", "vendors_truncated", "products", "product_count",
        "products_truncated", "deployment_sectors", "deployment_zones", "deployment_countries",
        "deployment_country_codes", "vendor_headquarters", "vendor_headquarters_codes", "cve_count",
    },
}  # fmt: skip
SPEC_MARKERS = {"uuid", "edgeguard_managed", "edgeguard_enriched", "first_imported_at", "last_updated"}
SPEC_LINK_PHASE = {
    TR: {
        "indicator_keys", "indicators_linked", "indicators_unkeyable", "unresolved_indicators",
        "indicators_beyond_list", "indicators_beyond_cap_unlinked", "cves_linked", "unresolved_cves", "malware_names",
        "malware_linked", "unresolved_malware", "actor_names", "actor_names_dropped", "actors_linked",
        "unresolved_actors", "technique_ids", "techniques_linked", "unresolved_techniques", "revoked_ids_translated",
        "invalid_attack_ids", "cited_tactic_ids", "sectors_linked", "unresolved_sectors", "unresolved_total",
        "link_versions", "link_rules", "links_write_id_indicators", "links_pending", "links_retry_count",
        "links_retry_after", "links_updated_at", "link_tlp_settled",
    },
    VA: {
        "cves_linked", "unresolved_cves", "cves_without_entry", "cves_with_several_entries", "sectors_linked",
        "unresolved_sectors", "unresolved_total", "link_versions", "link_rules", "links_pending", "links_retry_count",
        "links_retry_after", "links_updated_at", "link_tlp_settled",
    },
}  # fmt: skip
# 2026-11-29: ``link_tlp_settled`` is the settler's stamp (build spec L1-7): a node write and the restricted rewrite
# keep it like the link state.
# 2026-11-28 (review): the re-link hold of a node whose row does not bind; kept by a restricted node, kept by no node
# write.
SPEC_RELINK_HOLD = {"relink_held_at"}
SPEC_RESTRICTED_ROW = {
    "record_ref", "record_id", "source", "url", "published", "last_modified", "revision", "tlp",
    "report_tag_tlp", "misp_event_ids", "misp_report_timestamp", "record_digest", "node_rules_version",
    "description_edited",
}  # fmt: skip
# 2026-11-28 (review): the link-phase lists of a record's stated names are not kept on a restricted node (the spec's
# §3.4 kept every link-phase key; a restricted node holds no stated text).
SPEC_STATED_LISTS = {TR: {"malware_names", "actor_names", "invalid_attack_ids"}, VA: set()}
SPEC_RESTRICTED_KEEP = {
    TR: SPEC_RESTRICTED_ROW
    | {"indicator_count", "indicators_listed"}
    | SPEC_MARKERS
    | (SPEC_LINK_PHASE[TR] - SPEC_STATED_LISTS[TR])
    | SPEC_RELINK_HOLD,
    VA: SPEC_RESTRICTED_ROW
    | {"kind", "cve_count", "product_count"}
    | SPEC_MARKERS
    | SPEC_LINK_PHASE[VA]
    | SPEC_RELINK_HOLD,
}


@pytest.mark.parametrize("label", [TR, VA])
def test_the_schema_is_the_specified_one(label):
    assert rn.ROW_KEYS[label] == SPEC_ROW_KEYS[label]
    assert rn.MARKERS == SPEC_MARKERS
    assert rn.LINK_PHASE_NODE_PROPS[label] == SPEC_LINK_PHASE[label]
    assert rn.RESTRICTED_KEEP[label] == SPEC_RESTRICTED_KEEP[label]
    assert rn.LINK_PHASE_STATED_LISTS[label] == SPEC_STATED_LISTS[label]
    assert "actor_names_dropped" in rn.RESTRICTED_KEEP[label] or label == VA, "a count, not a name list"
    assert rn.RELINK_HOLD_KEYS == SPEC_RELINK_HOLD
    assert rn.ALLOWED[label] == SPEC_ROW_KEYS[label] | SPEC_MARKERS | SPEC_LINK_PHASE[label] | SPEC_RELINK_HOLD
    for never in ("title", "summary", "summary_truncated", "description_length"):
        assert never not in rn.RESTRICTED_KEEP[label]
    for never in ("description", "raw_data", "tags", "publisher"):
        assert never not in rn.ALLOWED[label]
    assert ("zone" in rn.ALLOWED[label]) is (label == TR)
    assert "source_id" not in rn.ALLOWED[label]


def test_the_report_labels_are_the_record_labels():
    assert set(rn.REPORT_NODE_LABELS) == set(rr.REPORT_LABELS.values())


# --------------------------------------------------------------------------- T4-28 node rows of real records


def test_the_summary_is_the_description_without_markup_and_emphasis():
    record, _row_ = _record_fixture("alienvault_otx_otx_tlp_green")
    description = (
        "**Kimsuky** used <b>new</b> loaders (Citation: Vendor 2026) described in [a blog](https://example.org/x)."
    )
    props = _row(_rebuilt(record, description=description)).props
    assert props["summary"] == "Kimsuky used new loaders described in a blog."
    assert (props["summary_truncated"], props["description_length"]) == (False, len(props["summary"]))


def test_otx_record_with_a_long_description():
    record, row = _record_fixture("alienvault_otx_otx_actor_malware_energy")
    assert len(record["description"]) > 500 and record["tlp"] == "white"
    node = _row(record, row, report_tag_tlp="white")
    props = node.props
    assert (node.label, node.restricted, node.source_id) == (TR, False, "alienvault_otx")
    assert set(props) == rn.ROW_KEYS[TR]
    assert node.uuid == rr.record_uuid(record) == row["uuid"]
    summary, truncated, length = text_caps.cap_text(record["description"], 500, older_cut=False, emphasis=True)
    assert (props["summary"], props["summary_truncated"], props["description_length"]) == (summary, True, length)
    assert len(props["summary"]) <= 500 and record["description"].startswith(props["summary"][:100])
    assert props["title"] == record["title"] and props["title_truncated"] is False
    assert props["record_ref"] == "alienvault_otx:6759e5dfca3e1d4cf399f586"
    assert props["record_ref"] == f"{props['source'][0]}:{props['record_id']}" and "source_id" not in props
    assert props["source"] == ["alienvault_otx"]
    assert props["misp_event_ids"] == ["137"]
    assert props["misp_report_timestamp"] == int(row["timestamp"])
    assert props["record_digest"] == record["digest"]
    assert props["tlp"] == "white" and props["report_tag_tlp"] == "white"
    assert props["industries"] == ["Energy", "Government"] and props["industries_truncated"] is False
    assert props["stated_zones"] == ["energy"] and props["zone"] == ["energy"]
    assert props["inferred_zones"] == ["energy"]
    assert props["targeted_countries"] == ["Israel", "United States of America"]
    assert props["targeted_country_codes"] == ["IL", "US"]
    assert props["adversary"] == "CyberAv3ngers" and props["adversary_truncated"] is False
    assert (props["indicator_count"], props["indicators_listed"]) == (5, 5)
    assert isinstance(props["published"], datetime) and props["published"].tzinfo is not None
    assert props["published"].isoformat() == record["published"]
    assert props["last_modified"].isoformat() == record["last_modified"]
    assert props["node_rules_version"] == rn.NODE_RULES_VERSION
    assert "description" not in props
    assert node.unmapped == {}


def test_the_most_capped_otx_record():
    item = _NODE_ROWS["alienvault_otx"][0]
    record = rr.record_from_content(item["EventReport"]["content"])
    assert record["record_id"] == "67cee3481de685393015d1b3"
    node = _row(record, item["EventReport"])
    props = node.props
    assert set(props) == rn.ROW_KEYS[TR]
    assert (props["indicator_count"], props["indicators_listed"]) == (29932, 2000)
    assert props["indicator_count"] > props["indicators_listed"]  # a capped record
    assert props["zone"] == ["global"] and props["stated_zones"] is None  # "Transportation" states no zone
    assert props["targeted_country_codes"] == ["US"]
    for flag in (
        "industries_truncated",
        "targeted_countries_truncated",
        "report_tags_truncated",
        "reference_urls_truncated",
    ):
        assert props[flag] is False


def test_an_otx_record_with_no_indicator_and_no_description():
    source, _row_ = _record_fixture("alienvault_otx_otx_revised_to_zero_indicators")
    record = _rebuilt(source, description="")
    assert record["indicators"] == [] and record["description"] == ""
    props = _row(record).props
    assert set(props) == rn.ROW_KEYS[TR]
    assert (props["summary"], props["summary_truncated"], props["description_length"]) == (None, False, 0)
    assert (props["indicator_count"], props["indicators_listed"]) == (0, 0)


def test_a_small_ics_record():
    record, row = _record_fixture("cisa_ics_ics_medical_kind")
    node = _row(record, row)
    props = node.props
    assert (node.label, node.source_id) == (VA, "cisa_ics")
    assert set(props) == rn.ROW_KEYS[VA]
    assert props["kind"] == "ICSMA"
    assert props["summary"] == text_caps.cap_text(record["description"], 500, emphasis=True)[0]
    assert props["summary_truncated"] is False
    assert props["csaf_url"] == record["csaf_url"] and props["url"] == record["url"]
    assert props["cve_count"] == len(record["cve_ids"])
    for never in ("zone", "tags", "description", "raw_data", "publisher"):
        assert never not in props


def test_the_largest_record_round_trips_and_caps():
    with gzip.open(LIVE / "ics_icsa_26_295_11_row.json.gz", "rt", encoding="utf-8") as f:
        item = json.load(f)
    row = item["EventReport"]
    assert len(row["content"]) == 1_028_764
    record = rr.record_from_content(row["content"])
    assert record["record_id"] == "ICSA-26-295-11"
    assert rr.render_content(record) == row["content"]
    assert rr.record_uuid(record) == row["uuid"]
    props = _row(record, row).props
    assert set(props) == rn.ROW_KEYS[VA]
    assert props["cve_count"] == 493
    assert (props["product_count"], props["products"], props["products_truncated"]) == (5, record["products"], False)
    assert props["summary"] == record["description"] and props["summary_truncated"] is False
    assert props["deployment_sectors"] == [
        "Critical Manufacturing",
        "Energy",
        "Financial Services",
        "Government Services and Facilities",
        "Healthcare and Public Health",
        "Transportation Systems",
    ]
    assert props["deployment_zones"] == ["energy", "finance", "healthcare"]
    assert props["revision"] == 4 and props["csaf_version"] == "4"
    assert props["vendor_headquarters_codes"] == ["DE"]


def test_a_long_title_is_cut_at_a_word_end():
    record, _row_ = _record_fixture("alienvault_otx_otx_tlp_green")
    long_title = " ".join(["Operation"] * 40)  # 399 characters
    props = _row(_rebuilt(record, title=long_title)).props
    assert props["title_truncated"] is True
    assert (
        len(props["title"]) <= 255 and long_title.startswith(props["title"]) and long_title[len(props["title"])] == " "
    )


def test_an_edited_description_and_the_report_tag_level_are_kept():
    record, row = _record_fixture("cisa_ics_ics_sector_multiple")
    props = _row(record, row, report_tag_tlp="tlp:white", edited=True).props
    assert props["description_edited"] is True
    assert props["report_tag_tlp"] == "white"


@pytest.mark.parametrize("bad", [{"source": "nvd"}, {"source": None}])
def test_a_record_of_another_source_is_refused(bad):
    record, _row_ = _record_fixture("cisa_ics_ics_sector_multiple")
    with pytest.raises(ValueError):
        _row({**record, **bad}, tlp="white")


def test_a_tlp_that_is_no_level_is_refused():
    record, _row_ = _record_fixture("cisa_ics_ics_sector_multiple")
    with pytest.raises(ValueError):
        _row(record, tlp="unknown")


# --------------------------------------------------------------------------- T6-4 advisory node rows

T6_4 = {
    "ICSA-24-326-05": {
        "csaf_version": "1.0.0",
        "revision": 1,
        "deployment_sectors": [
            "Chemical",
            "Commercial Facilities",
            "Critical Manufacturing",
            "Energy",
            "Healthcare and Public Health",
            "Information Technology",
            "Transportation Systems",
        ],
        "deployment_zones": ["energy", "healthcare"],
        "summary_truncated": True,
        "vendor_headquarters_codes": ["FR"],
    },
    "ICSA-24-319-07": {"product_count": 30, "products_truncated": False},
    "ICSA-24-347-02": {"product_count": 34, "products_truncated": True},
    "ICSA-24-319-02": {"deployment_sectors": ["Multiple"], "deployment_zones": None},
    "ICSA-25-063-08": {"deployment_sectors": ["Commercial Facilities"], "deployment_zones": None},
    "ICSA-25-023-06": {"deployment_sectors": ["Critical Manufacturing"]},
    "ICSA-25-079-01": {
        "deployment_sectors": [
            "Commercial Facilities",
            "Critical Manufacturing",
            "Energy",
            "Water and Wastewater Systems",
        ],
        "deployment_zones": ["energy"],
    },
    "ICSA-25-035-05": {
        "deployment_sectors": [
            "Commercial Facilities",
            "Energy",
            "Food and Agriculture",
            "Government Services and Facilities",
            "Transportation Systems",
            "Water and Wastewater Systems",
        ],
    },
    "ICSA-25-205-02": {
        "deployment_countries": ["Canada", "United States"],
        "deployment_country_codes": ["CA", "US"],
        "vendor_headquarters_codes": ["US"],
    },
    "ICSA-17-075-01": {
        "deployment_sectors": None,
        "deployment_zones": None,
        "deployment_countries": ["South America"],
        "deployment_country_codes": None,
        "vendor_headquarters": "Joinville-SC, Brazil",
        "vendor_headquarters_codes": ["BR"],
    },
    "ICSA-25-140-04": {"vendor_headquarters": "Japan, United States", "vendor_headquarters_codes": ["JP", "US"]},
    "ICSMA-24-352-01": {
        "kind": "ICSMA",
        "deployment_sectors": ["Healthcare and Public Health"],
        "deployment_zones": ["healthcare"],
    },
}


@pytest.mark.parametrize("record_id", sorted(T6_4))
def test_advisory_node_rows(record_id):
    record, row = _ics_record(record_id)
    node = _row(record, row)
    props = node.props
    assert set(props) == rn.ROW_KEYS[VA]
    for key, expected in T6_4[record_id].items():
        assert props[key] == expected, key
    assert props["product_count"] == len(record["products"])
    assert props["products"] == (record["products"][:30] or None)
    assert props["cve_count"] == len(record["cve_ids"])
    assert props["csaf_version"] == record["version"] and props["revision"] == record["revision"]
    assert props["misp_event_ids"] == [row["event_id"]]
    assert node.unmapped == {}


def test_the_t6_4_rows_cover_the_specified_records():
    assert sorted(_ICS_ROWS) == sorted(T6_4)


def test_an_unknown_sector_and_country_are_kept_and_reported():
    record, _row_ = _ics_record("ICSA-25-205-02")
    changed = _rebuilt(
        record,
        deployment_sectors=[*record["deployment_sectors"], "Space Systems"],
        deployment_countries=[*record["deployment_countries"], "Atlantis"],
    )
    node = _row(changed)
    assert node.props["deployment_sectors"] == ["Commercial Facilities", "Space Systems"]
    assert node.props["deployment_countries"] == ["Atlantis", "Canada", "United States"]
    assert node.props["deployment_country_codes"] == ["CA", "US"]
    assert node.unmapped == {"ics_sectors": ("Space Systems",), "countries": ("Atlantis",)}


def test_unmapped_otx_countries_are_reported_and_regions_are_not():
    record, _row_ = _record_fixture("alienvault_otx_otx_tlp_green")
    node = _row(_rebuilt(record, targeted_countries=["Worldwide", "Atlantis", "Korea, Republic of"]))
    assert node.props["targeted_country_codes"] == ["KR"]
    assert node.unmapped == {"countries": ("Atlantis",)}


# --------------------------------------------------------------------------- T4-29 (node half), restricted rows


@pytest.mark.parametrize("level", ["amber", "amber+strict", "red"])
def test_a_constructed_amber_record_keeps_only_the_restricted_keys(level):
    green, _row_ = _record_fixture("alienvault_otx_otx_tlp_green")
    record = _rebuilt(green, tlp=level, description="A restricted pulse's text. " * 30, adversary="Some Actor",
                      industries=["Energy"], targeted_countries=["Atlantis", "Germany"])  # fmt: skip
    tlp, report_tag_tlp = rr.sync_gating_tlp(record["tlp"], ["EdgeGuard"], [f"tlp:{level}"], None)
    assert tlp == level
    node = _row(record, tlp=tlp, report_tag_tlp=report_tag_tlp)
    props = node.props
    assert node.restricted is True
    assert set(props) == rn.ROW_KEYS[TR]  # every key written: None removes it
    kept = {k for k, v in props.items() if v is not None}
    assert kept <= rn.RESTRICTED_KEEP[TR]
    for gone in ("title", "summary", "summary_truncated", "description_length", "zone", "stated_zones",
                 "inferred_zones", "industries", "targeted_countries", "targeted_country_codes", "report_tags",
                 "reference_urls", "adversary", "adversary_truncated"):  # fmt: skip
        assert props[gone] is None, gone
    assert props["tlp"] == level and props["report_tag_tlp"] == level
    assert (props["indicator_count"], props["indicators_listed"]) == (3, 3)
    assert props["record_ref"] == green["record_ref"]
    assert node.unmapped == {}  # an amber pulse's names are never logged


def test_a_white_record_tightened_by_an_event_tag_is_restricted():
    record, row = _ics_record("ICSA-24-326-05")
    tlp, report_tag_tlp = rr.sync_gating_tlp(record["tlp"], ["tlp:amber"], ["tlp:white"], None)
    props = _row(record, row, tlp=tlp, report_tag_tlp=report_tag_tlp).props
    assert {k for k, v in props.items() if v is not None} <= rn.RESTRICTED_KEEP[VA]
    assert (props["kind"], props["cve_count"], props["product_count"]) == ("ICSA", 1, 1)
    assert props["deployment_sectors"] is None and props["deployment_zones"] is None


def test_green_is_not_restricted():
    record, row = _record_fixture("alienvault_otx_otx_tlp_green")
    node = _row(record, row)
    assert node.restricted is False and node.props["title"] == record["title"]


# --------------------------------------------------------------------------- caps and _truncated flags (§3.6)


def _base(label):
    if label == TR:
        return _record_fixture("alienvault_otx_otx_tlp_green")[0]
    return _record_fixture("cisa_ics_ics_sector_multiple")[0]


_LIST_LABEL = {
    "industries": TR,
    "targeted_countries": TR,
    "report_tags": TR,
    "reference_urls": TR,
    "vendors": VA,
    "products": VA,
}


def _items(name, n, width=12):
    if name == "reference_urls":
        return [f"https://example.org/{i:04d}" for i in range(n)]
    return [f"{name[:4]}-{i:04d}".ljust(width, "x") for i in range(n)]


@pytest.mark.parametrize("name", sorted(rn.LIST_CAPS))
def test_every_list_cap_sets_its_truncated_flag(name):
    field, max_items, max_chars = rn.LIST_CAPS[name]
    label = _LIST_LABEL[name]
    base = dict(_base(label))
    # At the cap: nothing left out.
    base[field] = _items(name, max_items)
    props = _row(base, tlp="white").props
    assert props[name] == base[field] and props[f"{name}_truncated"] is False
    # One item over the count: the first items in record order, flagged.
    base[field] = _items(name, max_items + 1)
    props = _row(base, tlp="white").props
    assert props[name] == base[field][:max_items] and props[f"{name}_truncated"] is True
    # One item over the length: left out whole, never cut, flagged.
    long_item = ("https://example.org/" + "a" * max_chars) if name == "reference_urls" else "L" * (max_chars + 1)
    base[field] = [long_item, *_items(name, 2)]
    props = _row(base, tlp="white").props
    assert props[name] == _items(name, 2) and props[f"{name}_truncated"] is True
    # An empty list: no property, no flag.
    base[field] = []
    props = _row(base, tlp="white").props
    assert props[name] is None and props[f"{name}_truncated"] is False


def test_the_list_caps_are_the_specified_ones():
    assert rn.LIST_CAPS == {
        "industries": ("industries", 30, 64),
        "targeted_countries": ("targeted_countries", 60, 100),
        "report_tags": ("tags", 30, 64),
        "reference_urls": ("references", 20, 500),
        "vendors": ("vendors", 100, 200),
        "products": ("products", 30, 300),
    }
    assert set(rn.LIST_CAPS) == set(_LIST_LABEL)


def test_a_name_over_its_cap_is_left_out_whole():
    record = dict(_base(TR))
    record["adversary"] = "A" * 201
    props = _row(record, tlp="white").props
    assert (props["adversary"], props["adversary_truncated"]) == (None, True)
    record["adversary"] = "A" * 200
    assert _row(record, tlp="white").props["adversary"] == "A" * 200


def test_a_url_over_its_cap_is_left_out():
    record = dict(_base(VA))
    record["csaf_url"] = "https://example.org/" + "a" * 481
    record["url"] = "https://example.org/" + "b" * 480
    props = _row(record, tlp="white").props
    assert props["csaf_url"] is None and props["url"] == record["url"]


def test_no_string_of_a_real_row_exceeds_the_caps():
    """§3.6: no string property over 600 characters, no list item over 500 (300 for products)."""
    rows = [_row(*_record_fixture(p.stem)).props for p in (LIVE / "records").glob("*.json")]
    rows += [_row(*_ics_record(i)).props for i in T6_4]
    for props in rows:
        for key, value in props.items():
            if isinstance(value, str):
                assert len(value) <= 600, key
            if isinstance(value, list):
                assert all(len(v) <= (300 if key == "products" else 500) for v in value if isinstance(v, str)), key


# --------------------------------------------------------------------------- NODE_RULES_VERSION

# The rule version of the rules in this commit, with the default zone detection threshold (1.5). It changes with
# any table or cap the rows depend on: update the pin together with that change.
PINNED_NODE_RULES_VERSION = "nodes-v1|6872711442a2"


def test_node_rules_version_is_pinned():
    inputs = rn.node_rules_inputs()
    assert rn.compute_node_rules_version({**inputs, "zone_detect_threshold": 1.5}) == PINNED_NODE_RULES_VERSION
    assert rn.NODE_RULES_VERSION == rn.compute_node_rules_version(inputs) == rn.node_rules_version()
    assert rn.NODE_RULES_VERSION.startswith("nodes-v1|")


def _changed(value):
    if isinstance(value, dict):
        return {**value, "__changed__": 1}
    if isinstance(value, list):
        return [*value, "__changed__"]
    if isinstance(value, float):
        return value + 0.25
    return f"{value}-changed"


@pytest.mark.parametrize(
    "key",
    [
        "otx_industry_zone_aliases",
        "sector_keywords",
        "sector_negative_keywords",
        "zone_detect_threshold",
        "ics_sector_table_version",
        "country_table_version",
        "text_caps_version",
        "row_keys",
        "restricted_keep",
        "text_caps",
        "list_caps",
    ],
)
def test_every_input_changes_the_node_rules_version(key):
    inputs = rn.node_rules_inputs()
    assert key in inputs
    changed = {**inputs, key: _changed(inputs[key])}
    assert rn.compute_node_rules_version(changed) != rn.compute_node_rules_version(inputs)


def test_the_inputs_are_the_live_rules(monkeypatch):
    import config
    import country_codes
    import ics_sectors

    inputs = rn.node_rules_inputs()
    assert inputs["otx_industry_zone_aliases"] == config.OTX_INDUSTRY_ZONE_ALIASES
    assert inputs["sector_keywords"] == {k: list(v) for k, v in config.SECTOR_KEYWORDS.items()}
    assert inputs["ics_sector_table_version"] == ics_sectors.ICS_SECTOR_TABLE_VERSION
    assert inputs["country_table_version"] == country_codes.table_version()
    assert inputs["text_caps_version"] == text_caps.TEXT_CAPS_VERSION
    assert inputs["row_keys"] == {label: sorted(keys) for label, keys in rn.ROW_KEYS.items()}
    before = rn.node_rules_version()
    threshold = config.ZONE_DETECT_THRESHOLD
    monkeypatch.setattr(config, "ZONE_DETECT_THRESHOLD", threshold + 1.0)
    assert rn.node_rules_version() != before
    monkeypatch.setattr(config, "ZONE_DETECT_THRESHOLD", threshold)
    assert rn.node_rules_version() == before
    monkeypatch.setattr(config, "SECTOR_KEYWORDS", {**config.SECTOR_KEYWORDS, "energy": ["pipeline"]})
    assert rn.node_rules_version() != before


def test_the_ics_sector_table_version_follows_the_table(monkeypatch):
    import ics_sectors

    before = ics_sectors._table_version()
    assert before == ics_sectors.ICS_SECTOR_TABLE_VERSION
    monkeypatch.setitem(ics_sectors.SECTOR_VARIANTS, "water", "Water and Wastewater Systems")
    assert ics_sectors._table_version() != before


# --------------------------------------------------------------------------- API projection (PR9-1)

_API_ONLY = {"node_label", "text_withheld", "misp_report_url"}


def _full_props(label, record, row):
    """A stored node holding every key of ``ALLOWED[label]`` (row keys from ``node_row``, markers, link-phase
    keys) plus a key the schema does not know."""
    props = dict(_row(record, row).props)
    props.update({key: f"x-{key}" for key in rn.ALLOWED[label] if key not in props or props[key] is None})
    props.update(uuid=row["uuid"], edgeguard_managed=True, first_imported_at="2026-11-28T00:00:00Z")
    props["future_property"] = "withheld"
    return props


def _projection_cases():
    otx_record, otx_row = _record_fixture("alienvault_otx_otx_actor_malware_energy")  # white, description > 500
    green_record, green_row = _record_fixture("alienvault_otx_otx_tlp_green")
    ics_record, ics_row = _ics_record("ICSA-25-205-02")
    return [(TR, otx_record, otx_row), (TR, green_record, green_row), (VA, ics_record, ics_row)]


@pytest.mark.parametrize("label", [TR, VA])
def test_every_stored_key_is_either_an_api_field_or_internal(label):
    fields = set(rn.API_FIELDS[label])
    assert len(fields) == len(rn.API_FIELDS[label])
    assert not fields & rn.REPORT_INTERNAL_KEYS[label]
    assert fields | rn.REPORT_INTERNAL_KEYS[label] == rn.ALLOWED[label]
    assert set(rn.API_FIELDS_RESTRICTED[label]) <= rn.RESTRICTED_KEEP[label]
    assert set(rn.API_FIELDS_RESTRICTED[label]) <= fields
    assert not rn.API_ONLY_KEYS & rn.ALLOWED[label]
    for internal in ("record_digest", "node_rules_version", "link_versions", "link_rules", "links_pending",
                     "misp_report_timestamp", "report_tag_tlp", "edgeguard_managed", "description_edited"):  # fmt: skip
        assert internal in rn.REPORT_INTERNAL_KEYS[label] and internal not in fields
    for text in ("title", "summary", "summary_truncated", "description_length"):
        assert text in fields and text not in rn.API_FIELDS_RESTRICTED[label]


@pytest.mark.parametrize("case", range(3))
def test_an_open_node_shows_exactly_its_api_fields(monkeypatch, case):
    monkeypatch.delenv("EDGEGUARD_MISP_PUBLIC_URL", raising=False)
    label, record, row = _projection_cases()[case]
    props = _full_props(label, record, row)
    for labels in ([label], [label, "Energy"], ["Energy", label], []):  # without labels: the record_ref prefix
        out = rn.api_projection(props, labels)
        assert set(out) == set(rn.API_FIELDS[label]) | {"node_label", "text_withheld"}, labels
        assert out["node_label"] == label and out["text_withheld"] is False
        assert out["title"] == props["title"] and "future_property" not in out
    monkeypatch.setenv("EDGEGUARD_MISP_PUBLIC_URL", "https://misp.example.org/")
    out = rn.api_projection(props, [label])
    assert set(out) == set(rn.API_FIELDS[label]) | _API_ONLY
    assert out["misp_report_url"] == f"https://misp.example.org/eventReports/view/{row['uuid']}"


@pytest.mark.parametrize("tlp", ["amber", "red", "amber+strict", None, "purple"])
@pytest.mark.parametrize("case", range(3))
def test_a_restricted_node_shows_ids_dates_and_counts_only(case, tlp):
    label, record, row = _projection_cases()[case]
    props = {**_full_props(label, record, row), "tlp": tlp}  # a node that still holds its text (a missed REMOVE)
    for labels in ([label], []):
        out = rn.api_projection(props, labels, misp_public_url=None)
        assert set(out) == set(rn.API_FIELDS_RESTRICTED[label]) | {"node_label", "text_withheld"}
        assert out["text_withheld"] is True
        assert not {"title", "summary", "report_tags", "industries", "products", "vendors"} & set(out)
    out = rn.api_projection(props, [label], misp_public_url="https://misp.example.org")
    assert set(out) == set(rn.API_FIELDS_RESTRICTED[label]) | _API_ONLY


def test_a_field_the_node_lacks_is_absent_and_other_nodes_pass_unchanged():
    record, row = _ics_record("ICSA-25-205-02")
    props = {**_row(record, row).props, "uuid": row["uuid"]}  # None values: properties the node does not hold
    stored = {key: value for key, value in props.items() if value is not None}
    out = rn.api_projection(stored, ["VulnerabilityAdvisory"], misp_public_url=None)
    assert set(out) == (set(rn.API_FIELDS[VA]) & set(stored)) | {"node_label", "text_withheld"}
    assert out["deployment_country_codes"] == ["CA", "US"]
    other = {"name": "conti", "description": "x", "record_digest": "kept: no report"}
    assert rn.api_projection(other, ["Malware"]) == other
    assert rn.api_projection(other, []) == other


def test_an_unknown_record_ref_prefix_fails_closed():
    record, row = _record_fixture("alienvault_otx_otx_tlp_green")
    props = {**_full_props(TR, record, row), "record_ref": "otherfeed:123"}
    out = rn.api_projection(props, [], misp_public_url=None)
    assert out["text_withheld"] is True and "node_label" not in out
    assert set(out) <= set(rn.API_FIELDS_RESTRICTED[TR]) & set(rn.API_FIELDS_RESTRICTED[VA]) | {"text_withheld"}
    assert "title" not in out and "indicator_count" not in out
    # With its label the node is projected as that label.
    assert rn.api_projection(props, [TR], misp_public_url=None)["text_withheld"] is False


@pytest.mark.parametrize("uuid", ["NOT-A-UUID", "6759E5DF-CA3E-41D4-8F39-9F5860000000", "", None])
def test_the_misp_link_needs_a_lower_case_canonical_uuid(uuid):
    record, row = _record_fixture("alienvault_otx_otx_tlp_green")
    props = {**_full_props(TR, record, row), "uuid": uuid}
    assert "misp_report_url" not in rn.api_projection(props, [TR], misp_public_url="https://misp.example.org")


@pytest.mark.parametrize(
    "value",
    [
        "misp.example.org",  # no scheme: a relative link
        "https://user:pw@misp.example.org",  # credentials in every link
        "https://token@misp.example.org",
        "javascript:alert(1)//",
        "ftp://misp.example.org",
        "https://misp.example.org/?x=1",
        "https://misp.example.org/#top",
        "https://misp.example.org:notaport",
        "https://",
    ],
)
def test_an_unusable_public_misp_base_counts_as_unset_and_warns_without_its_value(monkeypatch, caplog, value):
    """2026-11-28 (review): EDGEGUARD_MISP_PUBLIC_URL is copied into every report's link (REST, GraphQL, STIX), so a
    value that is no http(s) base with a host and without credentials, query string or fragment gives no link at all;
    one WARNING names the variable, never the value."""
    import logging

    import config

    monkeypatch.setattr(config, "_MISP_PUBLIC_URL_WARNED", set())
    monkeypatch.setenv("EDGEGUARD_MISP_PUBLIC_URL", value)
    with caplog.at_level(logging.WARNING, logger="config"):
        assert config.misp_public_url() is None
        assert config.misp_public_url() is None
    warnings = [r for r in caplog.records if "EDGEGUARD_MISP_PUBLIC_URL is not an http(s) address" in r.getMessage()]
    assert len(warnings) == 1, "one warning per value and process"
    assert value not in caplog.text and "pw" not in caplog.text
    record, row = _record_fixture("alienvault_otx_otx_tlp_green")
    assert "misp_report_url" not in rn.api_projection(_full_props(TR, record, row), [TR])


@pytest.mark.parametrize(
    "value, base",
    [
        ("https://misp.example.org/", "https://misp.example.org"),
        (" http://10.0.0.5:8443/misp/ ", "http://10.0.0.5:8443/misp"),
        ("HTTPS://Misp.Example.org", "HTTPS://Misp.Example.org"),
    ],
)
def test_a_usable_public_misp_base_is_kept(monkeypatch, value, base):
    import config

    monkeypatch.setenv("EDGEGUARD_MISP_PUBLIC_URL", value)
    assert config.misp_public_url() == base
    record, row = _record_fixture("alienvault_otx_otx_tlp_green")
    out = rn.api_projection(_full_props(TR, record, row), [TR])
    assert out["misp_report_url"] == f"{base}/eventReports/view/{row['uuid']}"


def test_the_api_fields_are_the_specified_ones():
    assert rn.API_FIELDS[TR] == (
        "record_ref", "record_id", "uuid", "source", "url", "title", "title_truncated", "summary",
        "summary_truncated", "description_length", "published", "last_modified", "revision", "tlp", "industries",
        "industries_truncated", "stated_zones", "inferred_zones", "zone", "targeted_countries",
        "targeted_countries_truncated", "targeted_country_codes", "report_tags", "report_tags_truncated",
        "reference_urls", "reference_urls_truncated", "adversary", "adversary_truncated", "indicator_count",
        "indicators_listed", "misp_event_ids", "first_imported_at", "last_updated",
    )  # fmt: skip
    assert rn.API_FIELDS[VA] == (
        "record_ref", "record_id", "uuid", "source", "url", "title", "title_truncated", "summary",
        "summary_truncated", "description_length", "published", "last_modified", "revision", "tlp", "kind",
        "csaf_url", "csaf_version", "vendors", "vendors_truncated", "products", "product_count", "products_truncated",
        "deployment_sectors", "deployment_zones", "deployment_countries", "deployment_country_codes",
        "vendor_headquarters", "vendor_headquarters_codes", "cve_count", "misp_event_ids", "first_imported_at",
        "last_updated",
    )  # fmt: skip
    common = (
        "record_ref", "record_id", "uuid", "source", "url", "published", "last_modified", "revision", "tlp",
        "misp_event_ids", "first_imported_at", "last_updated",
    )  # fmt: skip
    assert rn.API_FIELDS_RESTRICTED[TR] == common + ("indicator_count", "indicators_listed")
    assert rn.API_FIELDS_RESTRICTED[VA] == common + ("kind", "cve_count", "product_count")


def test_every_fixture_row_is_a_copy_safe_mapping():
    """node_row reads the record and never changes it."""
    record, row = _record_fixture("cisa_ics_ics_multi_cve_remediations")
    before = copy.deepcopy(record)
    _row(record, row)
    assert record == before
