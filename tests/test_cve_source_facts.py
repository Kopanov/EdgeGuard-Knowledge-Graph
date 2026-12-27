"""The CVE source facts the sync lifts from ``NVD_META`` (2026-11-28, ``src/cve_source_facts.py``) and KEV's notes cut
(``text_caps.cap_at_separator``).

Records: ``tests/fixtures/cve_source_text_2026_11_07.json`` and ``tests/fixtures/nvd_cve_2023_44487_2026_11_07.json``
(real NVD CVE API 2.0 and CISA KEV answers, their ``_provenance`` names each record), run through ``NVDCollector`` or
``CISACollector`` and ``MISPWriter.create_vulnerability_attribute``, the path every record takes into MISP; and
``tests/fixtures/misp_cve_attack_attributes_2026_11_28.json``, real attributes of the project's test MISP
(read-only, 2026-11-28). The expectations are computed from the raw NVD record, not from the MISP copy. Values no
source gives are marked "constructed".
"""

from __future__ import annotations

import json
import sys
import uuid
from pathlib import Path
from typing import Any, Dict, List

import pytest

TESTS = Path(__file__).resolve().parent
REPO = TESTS.parent
for _p in (REPO / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import cve_source_facts as facts  # noqa: E402
import cwe_names  # noqa: E402
from collectors.cisa_collector import CISACollector  # noqa: E402
from collectors.misp_writer import MISPWriter, nvd_meta_of_comment  # noqa: E402
from collectors.nvd_collector import NVDCollector  # noqa: E402
from text_caps import CISA_NOTES_CAP, CISA_SHORT_DESCRIPTION_CAP, cap_at_separator, cap_text  # noqa: E402

FIXTURE = json.loads((TESTS / "fixtures" / "cve_source_text_2026_11_07.json").read_text(encoding="utf-8"))
LARGEST = json.loads((TESTS / "fixtures" / "nvd_cve_2023_44487_2026_11_07.json").read_text(encoding="utf-8"))
LIVE = json.loads((TESTS / "fixtures" / "misp_cve_attack_attributes_2026_11_28.json").read_text(encoding="utf-8"))
NVD = {record["cve"]["id"]: record for record in FIXTURE["nvd"] + LARGEST["nvd"]}
KEV = {entry["cveID"]: entry for entry in FIXTURE["kev"]}
WRITER = MISPWriter.__new__(MISPWriter)


def _nvd_meta(cve_id: str) -> Dict[str, Any]:
    collector = NVDCollector.__new__(NVDCollector)
    collector.tag = collector.source_name = "nvd"
    attribute = WRITER.create_vulnerability_attribute(dict(collector._vulnerability_item(NVD[cve_id])))
    meta = nvd_meta_of_comment(attribute["comment"])
    assert meta is not None
    return meta


def _kev_meta(cve_id: str) -> Dict[str, Any]:
    collector = CISACollector.__new__(CISACollector)
    collector.tag = "cisa_kev"
    attribute = WRITER.create_vulnerability_attribute(dict(collector._kev_item(KEV[cve_id])))
    meta = nvd_meta_of_comment(attribute["comment"])
    assert meta is not None
    return meta


def nc_nvd_only(data: Dict[str, Any]) -> Dict[str, Any]:
    import neo4j_client as nc

    return nc._nvd_only_values(data)


def _live_meta(source: str, value: str) -> Dict[str, Any]:
    row = next(r for r in LIVE["attributes"] if r["source"] == source and r["attribute"]["value"] == value)
    meta = nvd_meta_of_comment(row["attribute"]["comment"])
    assert meta is not None
    return meta


def _raw_tags(cve_id: str) -> Dict[str, List[str]]:
    """The raw NVD record's URLs with the union of their tags, in NVD's order."""
    out: Dict[str, List[str]] = {}
    for ref in NVD[cve_id]["cve"].get("references", []):
        tags = out.setdefault(ref["url"].strip(), [])
        for tag in ref.get("tags", []):
            if tag not in tags:
                tags.append(tag)
    return out


def _expected_tagged(cve_id: str, wanted: List[str]) -> List[str]:
    refs = _raw_tags(cve_id)
    out: List[str] = []
    for tag in wanted:
        for url, tags in refs.items():
            if tag in tags and "Broken Link" not in tags and url not in out and len(url) <= 500:
                out.append(url)
    return out


# ------------------------------------------------------------------------------------------ the tagged lists
class TestTaggedLists:
    @pytest.mark.parametrize("cve_id", sorted(NVD))
    def test_the_three_lists_follow_the_raw_record(self, cve_id):
        values, skipped = facts.tagged_url_lists(facts.references(_nvd_meta(cve_id))[0])
        assert skipped == {}
        for field, tags in (
            ("exploit_urls", ["Exploit"]),
            ("patch_urls", ["Patch"]),
            ("advisory_urls", ["Vendor Advisory", "Third Party Advisory"]),
        ):
            expected = _expected_tagged(cve_id, tags)
            assert values[field] == (expected[:5] or None), field
            assert values[f"{field}_truncated"] == ((len(expected) > 5) if expected else None), field

    def test_the_lists_that_bind(self):
        bash = facts.tagged_url_lists(facts.references(_nvd_meta("CVE-2014-6271"))[0])[0]
        rapid = facts.tagged_url_lists(facts.references(_nvd_meta("CVE-2023-44487"))[0])[0]
        assert len(_expected_tagged("CVE-2014-6271", ["Exploit"])) == 15 and bash["exploit_urls_truncated"] is True
        assert len(_expected_tagged("CVE-2023-44487", ["Patch"])) == 22 and rapid["patch_urls_truncated"] is True
        assert len(bash["exploit_urls"]) == len(rapid["patch_urls"]) == 5

    def test_the_real_advisory_list_exactly_at_the_cap_is_whole(self):
        """The test MISP's NVD record of CVE-2026-6785 has exactly ``TAGGED_URLS_CAP`` advisory URLs: not cut."""
        values = facts.tagged_url_lists(facts.references(_live_meta("nvd", "CVE-2026-6785"))[0])[0]
        assert len(values["advisory_urls"]) == facts.TAGGED_URLS_CAP and values["advisory_urls_truncated"] is False

    @pytest.mark.parametrize(
        "tag, field", [("Exploit", "exploit_urls"), ("Patch", "patch_urls"), ("Vendor Advisory", "advisory_urls")]
    )
    def test_the_flag_at_the_cap_and_one_over(self, tag, field):
        # constructed: exactly the cap of URLs with the tag, then one more
        urls = [f"https://example.org/{field}/{i}" for i in range(facts.TAGGED_URLS_CAP + 1)]
        at_cap = facts.tagged_url_lists([(u, (tag,)) for u in urls[:-1]])[0]
        assert at_cap[field] == urls[:-1] and at_cap[f"{field}_truncated"] is False
        over = facts.tagged_url_lists([(u, (tag,)) for u in urls])[0]
        assert over[field] == urls[:-1] and over[f"{field}_truncated"] is True

    def test_vendor_advisories_come_before_third_party_ones(self):
        values = facts.tagged_url_lists(facts.references(_nvd_meta("CVE-2024-3400"))[0])[0]
        tags = _raw_tags("CVE-2024-3400")
        kinds = ["Vendor Advisory" in tags[u] for u in values["advisory_urls"]]
        assert kinds == sorted(kinds, reverse=True) and kinds[0] and not kinds[-1]

    def test_a_broken_link_is_in_no_tagged_list(self):
        refs = facts.references(_nvd_meta("CVE-2014-6271"))[0]
        broken = {url for url, tags in refs if "Broken Link" in tags}
        assert len(broken) > 50
        values = facts.tagged_url_lists(refs)[0]
        for field in ("exploit_urls", "patch_urls", "advisory_urls"):
            assert not broken & set(values[field] or [])

    def test_an_overlong_url_is_skipped_and_counted(self):
        # constructed: one URL over 500 characters tagged Exploit, one within
        long_url = "https://example.org/" + "a" * 490
        refs = [(long_url, ("Exploit",)), ("https://example.org/b", ("Exploit", "Patch"))]
        values, skipped = facts.tagged_url_lists(refs)
        assert values["exploit_urls"] == ["https://example.org/b"] and values["exploit_urls_truncated"] is False
        assert values["patch_urls"] == ["https://example.org/b"]
        assert skipped == {"exploit_urls": 1}

    def test_a_record_without_references_gives_no_lists(self):
        values, skipped = facts.tagged_url_lists(None)
        assert all(v is None for v in values.values()) and skipped == {}


# ------------------------------------------------------------------------------------------ reference_urls
class TestReferenceUrls:
    @pytest.mark.parametrize("cve_id", sorted(NVD))
    def test_ranked_by_the_best_tag_broken_links_last(self, cve_id):
        meta = _nvd_meta(cve_id)
        refs = facts.references(meta)[0]
        urls, truncated, skipped = facts.ordered_reference_urls(refs, meta.get("reference_urls"))
        tags = _raw_tags(cve_id)
        order = ["Exploit", "Patch", "Vendor Advisory", "Mitigation", "Third Party Advisory"]

        def rank(url):
            t = tags[url]
            if "Broken Link" in t:
                return 7
            if not t:
                return 6
            return min(order.index(x) if x in order else 5 for x in t)

        expected = sorted(tags, key=lambda u: (rank(u), list(tags).index(u)))
        assert urls == expected[:10]
        assert truncated is (len(tags) > 10)
        assert skipped == 0

    def test_a_broken_link_ranks_last_even_with_a_key_tag(self):
        # constructed: Broken Link and Exploit on one URL
        refs = [("https://a.example/x", ("Exploit", "Broken Link")), ("https://a.example/y", ())]
        assert facts.ordered_reference_urls(refs, None)[0] == ["https://a.example/y", "https://a.example/x"]

    def test_the_real_overlong_urls_are_skipped(self):
        """The two longest reference URLs of the test MISP (1,585 characters tagged Broken Link, 575 untagged)."""
        for cve_id, length in (("CVE-2026-6785", 1585), ("CVE-2026-6784", 575)):
            meta = _live_meta("nvd", cve_id)
            refs = facts.references(meta)[0]
            assert max(len(u) for u, _ in refs) == length
            urls, _truncated, skipped = facts.ordered_reference_urls(refs, meta.get("reference_urls"))
            assert skipped == 1 and all(len(u) <= 500 for u in urls)
            assert facts.tagged_url_lists(refs)[1] == {}

    def test_a_block_written_before_the_references_key(self):
        """constructed: the pre-2026-11-07 form (no ``references``) falls back to ``reference_urls``, de-duplicated
        in order, an overlong one skipped."""
        meta = dict(_nvd_meta("CVE-2014-6271"))
        meta.pop("references")
        legacy = list(meta["reference_urls"])
        meta["reference_urls"] = legacy[:3] + [legacy[0], "https://example.org/" + "x" * 500]
        urls, truncated, skipped = facts.ordered_reference_urls(facts.references(meta)[0], meta["reference_urls"])
        assert urls == legacy[:3] and truncated is False and skipped == 1

    def test_a_full_legacy_list_may_have_been_cut_upstream(self):
        """A pre-2026-11-07 copy of CVE-2014-6271 (``references`` removed: the collector's first 10 of NVD's 171
        URLs): whether NVD listed more is unknown, so the record gives no ``reference_urls_truncated``."""
        meta = dict(_nvd_meta("CVE-2014-6271"))
        assert facts.nvd_facts(meta)[0]["reference_urls_truncated"] is True and len(meta["references"]) == 171
        meta.pop("references")
        assert len(meta["reference_urls"]) == facts.REFERENCE_URLS_CAP
        found, urls, _ = facts.nvd_facts(meta)
        assert found["reference_urls_truncated"] is None and urls == meta["reference_urls"]

    def test_the_real_list_exactly_at_the_cap_is_whole(self):
        """The test MISP's NVD record of CVE-2026-64370 has exactly ``REFERENCE_URLS_CAP`` reference URLs."""
        meta = _live_meta("nvd", "CVE-2026-64370")
        urls, truncated, skipped = facts.ordered_reference_urls(facts.references(meta)[0], meta.get("reference_urls"))
        assert len(urls) == facts.REFERENCE_URLS_CAP and truncated is False and skipped == 0
        assert facts.nvd_facts(meta)[0]["reference_urls_truncated"] is False

    def test_the_flag_at_the_cap_and_one_over(self):
        # constructed: exactly the cap of references, then one more; the legacy form of each
        urls = [f"https://example.org/ref/{i}" for i in range(facts.REFERENCE_URLS_CAP + 1)]
        cap = facts.REFERENCE_URLS_CAP
        assert facts.ordered_reference_urls([(u, ()) for u in urls[:-1]], None) == (urls[:-1], False, 0)
        assert facts.ordered_reference_urls([(u, ()) for u in urls], None) == (urls[:cap], True, 0)
        # legacy: fewer than the collector's cap is whole; the cap may be cut upstream; more distinct ones were cut
        assert facts.ordered_reference_urls(None, urls[: cap - 1]) == (urls[: cap - 1], False, 0)
        assert facts.ordered_reference_urls(None, urls[:cap]) == (urls[:cap], None, 0)
        assert facts.ordered_reference_urls(None, urls) == (urls[:cap], True, 0)
        # the collector's raw list is counted before de-duplication
        assert facts.ordered_reference_urls(None, urls[: cap - 1] + [urls[0]]) == (urls[: cap - 1], None, 0)

    def test_another_records_list_keeps_the_same_bound(self):
        # constructed: eleven advisory URLs, one listed twice, one over 500 characters
        urls = [f"https://www.cisa.gov/news-events/ics-advisories/icsa-26-281-{i:02d}" for i in range(1, 12)]
        long_url = "https://example.org/" + "x" * 500
        assert facts.record_reference_urls(urls[:10]) == (urls[:10], 0)
        assert facts.record_reference_urls(urls + [urls[0], long_url]) == (urls[:10], 2)
        assert facts.record_reference_urls(None) == ([], 0) and facts.record_reference_urls("x") == ([], 0)


# ------------------------------------------------------------------------------------------ CNA names
class TestCnaNames:
    def test_case_folded_first_spelling_kept(self):
        # constructed: one vendor in two spellings, a placeholder, an overlong name
        affected = [
            {"vendor": "Microsoft", "product": "Windows"},
            {"vendor": "microsoft", "product": "WINDOWS"},
            {"vendor": "n/a", "product": "Office"},
            {"vendor": "x" * 257, "product": "-"},
        ]
        assert facts.cna_names(affected, "vendor") == (["Microsoft"], 1)
        assert facts.cna_names(affected, "product") == (["Windows", "Office"], 0)

    @pytest.mark.parametrize("cve_id", ["CVE-2025-10854", "CVE-2023-40660"])
    def test_package_only_products(self, cve_id):
        meta = _nvd_meta(cve_id)
        products, skipped = facts.cna_names(meta["affected"], "product")
        assert products and skipped == 0
        expected = []
        for pair in meta["affected"]:
            name = pair.get("product")
            if name and name.casefold() not in {e.casefold() for e in expected}:
                expected.append(name)
        assert products == expected

    def test_twenty_two_pairs_kept_as_twenty(self):
        """CVE-2023-28229: the CNA lists 22 distinct pairs (``_provenance``); the collector keeps 20."""
        meta = _nvd_meta("CVE-2023-28229")
        assert len(meta["affected"]) == 20
        products, skipped = facts.cna_names(meta["affected"], "product")
        assert len(products) == 20 and skipped == 0
        assert facts.cna_names(meta["affected"], "vendor")[0] == ["Microsoft"]

    def test_the_cap_counts_what_it_leaves_out(self):
        # constructed: 25 distinct products in a copy MISP should not hold
        affected = [{"product": f"p{i}"} for i in range(25)]
        names, skipped = facts.cna_names(affected, "product")
        assert names == [f"p{i}" for i in range(20)] and skipped == 5


# ------------------------------------------------------------------------------------------ status, scorers, CWE
class TestOtherNvdFacts:
    def test_status_and_its_bound(self):
        assert facts.nvd_vuln_status(_nvd_meta("CVE-2025-10854")) == ("Deferred", {})
        assert facts.nvd_vuln_status({"nvd_vuln_status": "x" * 33}) == (None, {"nvd_vuln_status": 1})

    def test_scorers_only_for_payloads_the_record_carries(self):
        meta = _nvd_meta("CVE-2024-3400")
        scorers, skipped = facts.cvss_scorers(meta, ["cvss_v31_data"])
        assert set(scorers) == {"cvss_v31_data"} and skipped == {}
        assert scorers["cvss_v31_data"] == {"scored_by": "psirt@paloaltonetworks.com", "score_type": "Secondary"}
        assert facts.cvss_scorers(meta, []) == ({}, {})

    def test_scorer_bounds(self):
        meta = {"cvss_scorers": {"cvss_v31_data": {"scored_by": "x" * 129, "score_type": "Primary"}}}
        assert facts.cvss_scorers(meta, ["cvss_v31_data"]) == (
            {"cvss_v31_data": {"scored_by": None, "score_type": "Primary"}},
            {"scored_by": 1},
        )

    def test_cwe_names_of_nvd_and_of_another_record(self):
        meta = _nvd_meta("CVE-2024-3400")
        cwe = facts.clean_cwe(meta["cwe"])
        assert facts.record_cwe_names(meta, cwe, True)[0] == meta["cwe_names"] == cwe_names.cwe_names(cwe)
        # the ICS record of CVE-2026-64370 holds ids but no names: the pinned list names them
        ics = _live_meta("cisa_ics", "CVE-2026-64370")
        assert "cwe_names" not in ics
        assert facts.record_cwe_names(ics, facts.clean_cwe(ics["cwe"]), False)[0] == [
            "CWE-20: Improper Input Validation"
        ]

    def test_unnamed_ids_give_no_names(self):
        nvd = _live_meta("nvd", "CVE-2026-64370")
        assert nvd["cwe"] == ["NVD-CWE-Other"]
        assert facts.record_cwe_names(nvd, facts.clean_cwe(nvd["cwe"]), True) == (None, {})
        assert facts.record_cwe_names({}, [], True) == (None, {})


# ------------------------------------------------------------------------------------------ KEV
class TestKevFacts:
    @pytest.mark.parametrize("cve_id", sorted(KEV))
    def test_every_kev_fact(self, cve_id):
        entry = KEV[cve_id]
        values, skipped = facts.kev_facts(_kev_meta(cve_id))
        text, truncated, _ = cap_text(entry["shortDescription"].strip(), CISA_SHORT_DESCRIPTION_CAP)
        assert (values["cisa_short_description"], values["cisa_short_description_truncated"]) == (text, truncated)
        notes = entry.get("notes", "").strip()
        assert values["cisa_notes"] == (cap_at_separator(notes, CISA_NOTES_CAP, ";")[0] if notes else None)
        assert values["cisa_vendor_project"] == entry["vendorProject"].strip()
        assert values["cisa_product"] == entry["product"].strip()
        assert values["cisa_cwes"] == (entry.get("cwes") or None)
        assert values["cisa_forensic_triage"] == entry.get("forensicTriage")
        assert skipped == {}

    def test_the_two_long_short_descriptions_are_cut(self):
        for cve_id, length in (("CVE-2026-20127", 821), ("CVE-2013-3918", 541)):
            values = facts.kev_facts(_kev_meta(cve_id))[0]
            assert len(KEV[cve_id]["shortDescription"]) == length
            assert values["cisa_short_description_truncated"] is True
            assert len(values["cisa_short_description"]) <= 500

    def test_the_179_character_product_is_kept_whole(self):
        assert len(facts.kev_facts(_kev_meta("CVE-2020-11261"))[0]["cisa_product"]) == 179

    def test_the_real_longest_notes_and_short_description(self):
        notes = facts.kev_facts(_live_meta("cisa_kev", "CVE-2026-46300"))[0]
        assert len(_live_meta("cisa_kev", "CVE-2026-46300")["cisa_notes"]) == 1099
        assert notes["cisa_notes_truncated"] is False
        short = facts.kev_facts(_live_meta("cisa_kev", "CVE-2026-20127"))[0]
        assert short["cisa_short_description_truncated"] is True

    def test_empty_texts_and_bounds(self):
        values, skipped = facts.kev_facts(
            {
                "description": "  ",
                "vendor": "v" * 256,
                "product": "p",
                "cisa_cwes": ["CWE-79", "x" * 17],
                "cisa_forensic_triage": "Yes",
            }
        )
        assert values["cisa_short_description"] is None and values["cisa_short_description_truncated"] is None
        assert values["cisa_notes"] is None and values["cisa_notes_truncated"] is None
        assert values["cisa_vendor_project"] is None and values["cisa_product"] == "p"
        assert values["cisa_cwes"] == ["CWE-79"]
        assert skipped == {"cisa_vendor_project": 1, "cisa_cwes": 1}

    def test_a_first_word_longer_than_the_cap(self):
        # constructed: a 600-character token keeps nothing; the flag says the text was cut
        values, skipped = facts.kev_facts({"description": "x" * 600})
        assert values["cisa_short_description"] is None and values["cisa_short_description_truncated"] is True
        assert skipped == {"cisa_short_description": 1}


# ------------------------------------------------------------------------------------------ input boundary
class TestMalformedShapes:
    @pytest.mark.parametrize(
        "meta",
        [
            None,
            "x",
            3,
            [],
            {"references": "x"},
            {"references": [None, 1, {"url": 3}, {"url": " "}, {"tags": ["Exploit"]}]},
            {"affected": [None, {"vendor": 3}], "cvss_scorers": [], "nvd_vuln_status": 5},
            {
                "references": [{"url": "https://e.example", "tags": "Exploit"}],
                "affected": "x",
                "cvss_scorers": {"cvss_v31_data": 3},
            },
            {"description": 3, "cisa_notes": ["a"], "cisa_cwes": "CWE-79", "vendor": 1, "product": None},
        ],
    )
    def test_never_raises(self, meta):
        values, urls, _ = facts.nvd_facts(meta)
        assert set(values) == set(facts.NVD_FACT_KEYS) and isinstance(urls, list)
        kev, _ = facts.kev_facts(meta)
        assert set(kev) == set(facts.KEV_FACT_KEYS)
        assert facts.cvss_scorers(meta, facts.CVSS_PAYLOAD_KEYS)[0] == {}
        assert (
            facts.record_cwe_names(meta, facts.clean_cwe(getattr(meta, "get", lambda *_: None)("cwe")), True)[0] is None
        )

    def test_bad_reference_entries_are_counted(self):
        refs, skipped = facts.references({"references": [None, {"url": 3}, {"url": "https://e.example"}]})
        assert refs == [("https://e.example", ())] and skipped == {"references": 2}

    def test_the_fact_keys(self):
        assert facts.CVE_SOURCE_FACT_KEYS == set(facts.NVD_FACT_KEYS) | set(facts.KEV_FACT_KEYS) | {
            "cwe_names",
            "kev_record",
            "cvss_scorers",
        }
        assert "reference_urls" not in facts.CVE_SOURCE_FACT_KEYS


# ------------------------------------------------------------------------------------------ cap_at_separator (T13-2)
class TestCapAtSeparator:
    @pytest.mark.parametrize("cve_id", ["CVE-2026-20127", "CVE-2026-19868"])
    def test_real_notes_pass_unchanged(self, cve_id):
        notes = KEV[cve_id]["notes"]
        assert cap_at_separator(notes, CISA_NOTES_CAP, ";") == (notes, False, len(notes))

    def test_a_long_note_is_cut_after_the_last_separator(self):
        # constructed, in KEV's form ("BOD 26-04: https://... ; https://..."): labelled parts of 103 characters
        # separated by " ; ", so the window ends inside a part whose label holds a word end; a cut at a word end
        # would keep half a part ("... ; Advisory 11")
        parts = [f"Advisory {i:02d}: https://example.org/{i:02d}/" + "p" * 67 for i in range(15)]
        notes = " ; ".join(parts)
        text, truncated, full = cap_at_separator(notes, CISA_NOTES_CAP, ";")
        assert truncated is True and full == len(notes) and len(text) <= CISA_NOTES_CAP
        assert text == " ; ".join(parts[:11]), "cut after the last separator within the cap"
        assert not text.endswith((";", " ")) and notes.startswith(text)

    def test_without_a_separator_the_cut_is_at_a_word_end(self):
        notes = " ".join(f"w{i}" for i in range(600))  # constructed
        text, truncated, _ = cap_at_separator(notes, CISA_NOTES_CAP, ";")
        assert truncated and len(text) <= CISA_NOTES_CAP and notes.startswith(text) and notes[len(text)] == " "

    def test_a_first_token_over_the_cap(self):
        assert cap_at_separator("x" * 1300, CISA_NOTES_CAP, ";") == ("", True, 1300)
        assert cap_at_separator(";" + "x" * 1300, CISA_NOTES_CAP, ";") == ("", True, 1301)

    def test_idempotent(self):
        for notes in (" ; ".join(["a" * 90] * 20), " ".join(["word"] * 400), KEV["CVE-2025-39682"]["notes"]):
            once = cap_at_separator(notes, CISA_NOTES_CAP, ";")[0]
            assert cap_at_separator(once, CISA_NOTES_CAP, ";")[0] == once

    def test_bad_arguments(self):
        assert cap_at_separator(None, 10, ";") == ("", False, 0)
        with pytest.raises(ValueError):
            cap_at_separator("a", 0, ";")
        with pytest.raises(ValueError):
            cap_at_separator("a", 10, "")


def test_the_fixture_attributes_are_real_misp_rows():
    assert {r["source"] for r in LIVE["attributes"]} >= {"nvd", "cisa_kev", "cisa_ics", "mitre_attck", "alienvault_otx"}
    for row in LIVE["attributes"]:
        uuid.UUID(row["attribute"]["uuid"])


# ------------------------------------------------------------------------------------------ the sync's parse (T13-3)
class TestSyncParse:
    """``parse_attribute`` on attributes MISPWriter builds from the records above and on the real attributes of the
    test MISP: the item carries the facts the derivation gives, and only for the record that owns them."""

    NVD_ONLY = set(facts.NVD_FACT_KEYS) | {"cvss_scorers"}
    KEV_ONLY = set(facts.KEV_FACT_KEYS)

    @staticmethod
    def _parse(attribute: Dict[str, Any], event: Dict[str, Any]) -> Dict[str, Any]:
        from unittest.mock import MagicMock

        from run_misp_to_neo4j import MISPToNeo4jSync

        item = MISPToNeo4jSync(neo4j_client=MagicMock()).parse_attribute(dict(attribute), event)
        assert item is not None
        return item

    def _live(self, source: str, value: str) -> Dict[str, Any]:
        row = next(r for r in LIVE["attributes"] if r["source"] == source and r["attribute"]["value"] == value)
        attribute = dict(row["attribute"])
        event = attribute.pop("Event")
        return self._parse(attribute, {"id": event["id"], "info": event["info"], "Tag": []})

    @pytest.mark.parametrize("cve_id", sorted(NVD))
    def test_an_nvd_item_carries_the_derivation(self, cve_id):
        collector = NVDCollector.__new__(NVDCollector)
        collector.tag = collector.source_name = "nvd"
        attribute = WRITER.create_vulnerability_attribute(dict(collector._vulnerability_item(NVD[cve_id])))
        attribute.update(uuid=str(uuid.uuid5(uuid.NAMESPACE_URL, cve_id)), event_id="601", timestamp="1")
        item = self._parse(attribute, {"id": "601", "info": "EdgeGuard-nvd-2026-11-07", "Tag": []})
        meta = nvd_meta_of_comment(attribute["comment"])
        expected, urls, _ = facts.nvd_facts(meta)
        assert {k: item[k] for k in facts.NVD_FACT_KEYS} == expected and item["reference_urls"] == urls
        assert (item["nvd_record"], item["kev_record"]) == (True, False)
        assert item["cwe_names"] == (meta.get("cwe_names") or None)
        assert "version_constraints" not in item and not self.KEV_ONLY & set(item)
        for key, payload in ((k, item.get(k)) for k in facts.CVSS_PAYLOAD_KEYS):
            assert not payload or not {"scored_by", "score_type"} & set(payload), key
            assert (key in item["cvss_scorers"]) is bool(payload), key

    @pytest.mark.parametrize("cve_id", sorted(KEV))
    def test_a_kev_item_carries_the_kev_facts(self, cve_id):
        collector = CISACollector.__new__(CISACollector)
        collector.tag = "cisa_kev"
        attribute = WRITER.create_vulnerability_attribute(dict(collector._kev_item(KEV[cve_id])))
        attribute.update(uuid=str(uuid.uuid5(uuid.NAMESPACE_URL, cve_id + "k")), event_id="602", timestamp="1")
        item = self._parse(attribute, {"id": "602", "info": "EdgeGuard-cisa_kev-2026-11-07", "Tag": []})
        assert (item["nvd_record"], item["kev_record"]) == (False, True)
        assert {k: item[k] for k in facts.KEV_FACT_KEYS} == facts.kev_facts(nvd_meta_of_comment(attribute["comment"]))[
            0
        ]
        assert item["cwe_names"] is None, "KEV's own ids are cisa_cwes"
        assert not self.NVD_ONLY & set(item) and "version_constraints" not in item
        if cve_id == "CVE-2020-11261":
            assert len(item["cisa_product"]) == 179

    def test_real_ics_items_carry_names_from_the_pinned_list_and_no_owned_fact(self):
        for cve_id in ("CVE-2026-64370", "CVE-1999-0524"):
            item = self._live("cisa_ics", cve_id)
            assert (item["nvd_record"], item["kev_record"]) == (False, False)
            assert item["cwe_names"] == cwe_names.cwe_names(item["cwe"]) and item["cwe_names"]
            assert not (self.NVD_ONLY | self.KEV_ONLY) & set(item), "an ICS record's vendor and product are not read"
        assert self._live("cisa_ics", "CVE-1999-0524")["reference_urls"] == [
            "https://www.cisa.gov/news-events/ics-advisories/icsa-25-105-08"
        ]

    def test_an_ics_cve_named_by_eleven_advisories_keeps_ten_urls(self):
        """A CVE that 11 advisories name (constructed: the sample advisory's item for CVE-2026-32645 as 11
        advisories, each with its own cisa.gov URL) through ``merge_items_per_cve``, MISPWriter and the sync: MISP
        holds the 11 URLs, the node gets 10 (``reference_urls``' bound) and the one left out is counted."""
        import copy
        from unittest.mock import MagicMock

        from test_cisa_ics_collector import SAMPLE_ADVISORY

        import neo4j_client as nc
        from collectors.cisa_ics_collector import CISAICSCollector, merge_items_per_cve
        from run_misp_to_neo4j import MISPToNeo4jSync
        from source_registry import cisa_ics_advisory_url

        items, _ = CISAICSCollector(misp_writer=MagicMock()).parse_advisory(
            copy.deepcopy(SAMPLE_ADVISORY), "2026/icsa-26-281-01.json"
        )
        (item,) = [i for i in items if i["cve_id"] == "CVE-2026-32645"]
        copies = []
        for n in range(1, 12):
            advisory_id = f"ICSA-26-281-{n:02d}"
            url = cisa_ics_advisory_url(advisory_id)
            copies.append(
                dict(copy.deepcopy(item), advisory_id=advisory_id, advisory_ids=[advisory_id], reference_urls=[url])
            )
        (merged,) = merge_items_per_cve(copies)
        attribute = WRITER.create_vulnerability_attribute(merged)
        assert len(nvd_meta_of_comment(attribute["comment"])["reference_urls"]) == 11, "MISP holds every URL"
        attribute.update(uuid=str(uuid.uuid5(uuid.NAMESPACE_URL, "CVE-2026-32645ics")), event_id="140", timestamp="1")
        sync = MISPToNeo4jSync(neo4j_client=MagicMock())
        parsed = sync.parse_attribute(attribute, {"id": "140", "info": "EdgeGuard-cisa_ics-2026-11-28", "Tag": []})
        assert parsed is not None and parsed["nvd_record"] is False
        assert parsed["reference_urls"] == sorted(merged["reference_urls"])[:10]
        assert "reference_urls_truncated" not in parsed, "an NVD-only fact"
        assert sync.stats["cve_source_values_skipped"] == {"reference_urls": 1}
        extra, fill = nc._cve_node_props(parsed, "cisa_ics")
        assert len({**extra, **fill}["reference_urls"]) == 10

    @staticmethod
    def legacy_nvd_attribute(cve_id: str) -> Dict[str, Any]:
        """NVD's attribute of ``cve_id`` in the form MISP holds it from before 2026-11-07: the collector's first 10
        URLs in ``reference_urls``, no ``references`` (constructed from the real record by removing the key)."""
        collector = NVDCollector.__new__(NVDCollector)
        collector.tag = collector.source_name = "nvd"
        attribute = WRITER.create_vulnerability_attribute(dict(collector._vulnerability_item(NVD[cve_id])))
        meta = nvd_meta_of_comment(attribute["comment"])
        assert meta is not None and meta.pop("references")
        attribute["comment"] = "NVD_META:" + json.dumps(meta)
        attribute.update(uuid=str(uuid.uuid5(uuid.NAMESPACE_URL, cve_id + "legacy")), event_id="601", timestamp="1")
        return attribute

    def test_a_legacy_nvd_copy_writes_no_reference_urls_truncated(self):
        """CVE-2014-6271 written before 2026-11-07 (10 URLs of NVD's 171): whether NVD listed more is unknown, so the
        item's flag is None and so is the NVD statement's parameter, which removes the property; ``bool(None)``
        would store false, claiming the list is whole."""
        import neo4j_client as nc

        item = self._parse(
            self.legacy_nvd_attribute("CVE-2014-6271"), {"id": "601", "info": "EdgeGuard-nvd-2026-11-07", "Tag": []}
        )
        assert item["nvd_record"] is True and len(item["reference_urls"]) == facts.REFERENCE_URLS_CAP
        assert item["reference_urls_truncated"] is None
        row = nc._prepare_cve_write(dict(item), "nvd")
        assert row is not None and row["nvd"]["reference_urls_truncated"] is None
        assert row["nvd"]["exploit_urls"] is None and row["nvd"]["exploit_urls_truncated"] is None, "no tagged list"

    def test_the_nvd_flags_follow_the_record(self):
        urls = {"reference_urls": ["https://a.example/1"]}
        for stated, expected in ((True, True), (False, False), (None, None), ("true", None), (1, None)):
            assert nc_nvd_only({**urls, "reference_urls_truncated": stated})["reference_urls_truncated"] is expected
        assert nc_nvd_only({"reference_urls_truncated": True})["reference_urls_truncated"] is None, "no list"

    def test_a_real_otx_item_carries_no_owned_fact(self):
        item = self._live("alienvault_otx", "CVE-2026-105133")
        assert (item["nvd_record"], item["kev_record"], item["cwe_names"]) == (False, False, None)
        assert not (self.NVD_ONLY | self.KEV_ONLY) & set(item)

    def test_real_nvd_and_kev_items(self):
        drift = self._live("nvd", "CVE-2026-64370")
        assert drift["cwe"] == ["NVD-CWE-Other"] and drift["cwe_names"] is None
        assert drift["nvd_vuln_status"] and drift["cvss_scorers"]
        kev = self._live("cisa_kev", "CVE-2026-46300")
        assert kev["kev_record"] is True and kev["cisa_notes_truncated"] is False and len(kev["cisa_notes"]) == 1099


# ------------------------------------------------------------------------------------------ the sync's skip counts
class TestTheSyncCountsWhatABoundLeavesOut:
    """PR13-3.8: a value a bound leaves out is counted per field in ``stats["cve_source_values_skipped"]``, with the
    first attribute per field (``stats["cve_source_values_skipped_first"]``) for the run's one summary line; the log carries
    ids and counts, never the value (C10). Records: the two real NVD attributes of the test MISP whose reference URLs
    exceed 500 characters (1,585 tagged Broken Link, 575 untagged), and a real KEV entry with a constructed
    302-character vendor name, through ``CISACollector`` and ``MISPWriter`` (which keep a name whole)."""

    LONG_VENDOR = "Constructed " + "v" * 290

    @staticmethod
    def _sync():
        from unittest.mock import MagicMock

        from run_misp_to_neo4j import MISPToNeo4jSync

        return MISPToNeo4jSync(neo4j_client=MagicMock())

    @staticmethod
    def _parse_live(sync, source: str, value: str) -> Dict[str, Any]:
        row = next(r for r in LIVE["attributes"] if r["source"] == source and r["attribute"]["value"] == value)
        attribute = dict(row["attribute"])
        event = attribute.pop("Event")
        item = sync.parse_attribute(attribute, {"id": event["id"], "info": event["info"], "Tag": []})
        assert item is not None
        return item

    def _parse_kev_with_long_vendor(self, sync) -> Dict[str, Any]:
        collector = CISACollector.__new__(CISACollector)
        collector.tag = "cisa_kev"
        entry = dict(KEV["CVE-2025-39682"], vendorProject=self.LONG_VENDOR)
        attribute = WRITER.create_vulnerability_attribute(dict(collector._kev_item(entry)))
        assert nvd_meta_of_comment(attribute["comment"])["vendor"] == self.LONG_VENDOR, "MISP holds the name whole"
        attribute.update(uuid=str(uuid.uuid5(uuid.NAMESPACE_URL, "CVE-2025-39682v")), event_id="602", timestamp="1")
        item = sync.parse_attribute(attribute, {"id": "602", "info": "EdgeGuard-cisa_kev-2026-11-07", "Tag": []})
        assert item is not None
        return item

    def test_each_field_is_counted_with_its_first_attribute(self, caplog):
        import logging

        sync = self._sync()
        long_urls = []
        with caplog.at_level(logging.DEBUG):
            attributes = []
            for cve_id in ("CVE-2026-6785", "CVE-2026-6784"):
                meta = _live_meta("nvd", cve_id)
                long_urls += [u for u, _ in facts.references(meta)[0] if len(u) > facts.URL_MAX_CHARS]
                item = self._parse_live(sync, "nvd", cve_id)
                attributes.append(item["misp_attribute_id"])
                assert all(len(url) <= facts.URL_MAX_CHARS for url in item["reference_urls"])
            kev = self._parse_kev_with_long_vendor(sync)
        assert kev["cisa_vendor_project"] is None and kev["cisa_product"]
        assert sync.stats["cve_source_values_skipped"] == {"reference_urls": 2, "cisa_vendor_project": 1}
        assert sync.stats["cve_source_values_skipped_first"] == {
            "reference_urls": attributes[0],
            "cisa_vendor_project": kev["misp_attribute_id"],
        }
        assert len(long_urls) == 2
        messages = [r.getMessage() for r in caplog.records]
        for value in long_urls + [self.LONG_VENDOR]:
            assert not [m for m in messages if value[:80] in m], "a left-out value is never logged (C10)"

    def test_records_within_every_bound_count_nothing(self):
        sync = self._sync()
        for source, value in (
            ("nvd", "CVE-2026-64370"),
            ("cisa_kev", "CVE-2026-46300"),
            ("cisa_ics", "CVE-1999-0524"),
            ("alienvault_otx", "CVE-2026-105133"),
        ):
            self._parse_live(sync, source, value)
        assert sync.stats["cve_source_values_skipped"] == {}
        assert not sync.stats.get("cve_source_values_skipped_first")
