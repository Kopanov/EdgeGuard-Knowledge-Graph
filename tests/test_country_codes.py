"""Country names to ISO 3166-1 codes (``src/country_codes.py``, ``src/reference/country_codes.json``,
``scripts/build_country_codes.py``; 2026-11-28; build spec PR6b-2, B19, test T6-3).

Fixtures: the 23 distinct ``deployment_countries`` values and 49 ``vendor_headquarters`` texts of the 1,030 CISA ICS
records, and the 158 distinct OTX ``targeted_countries`` values, read from the test MISP on 2026-11-27
(``tests/fixtures/report_records_live_2026_11_27``). The table's builder is tested on a small CLDR-shaped input;
the committed table carries the pinned CLDR release's SHA-256 and the Unicode licence.
"""

from __future__ import annotations

import importlib.util
import json
import os
import sys
from pathlib import Path

import pytest

_SRC = os.path.join(os.path.dirname(__file__), "..", "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

import country_codes as cc  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
LIVE = Path(__file__).resolve().parent / "fixtures" / "report_records_live_2026_11_27"


def _builder():
    spec = importlib.util.spec_from_file_location("build_country_codes", REPO / "scripts" / "build_country_codes.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


BUILDER = _builder()
ICS = json.loads((LIVE / "ics_country_strings.json").read_text(encoding="utf-8"))
OTX = json.loads((LIVE / "otx_targeted_countries_distinct.json").read_text(encoding="utf-8"))["values"]
# The codes of the 49 live headquarters notes (the same before and after the 2026-11-28 text rules).
HEADQUARTERS_CODES = {
    "Germany": ["DE"],
    "United States": ["US"],
    "Switzerland": ["CH"],
    "France": ["FR"],
    "Japan": ["JP"],
    "China": ["CN"],
    "Taiwan": ["TW"],
    "Ireland": ["IE"],
    "United Kingdom": ["GB"],
    "Sweden": ["SE"],
    "Canada": ["CA"],
    "Netherlands": ["NL"],
    "South Korea": ["KR"],
    "India": ["IN"],
    "Bulgaria": ["BG"],
    "Finland": ["FI"],
    "Brazil": ["BR"],
    "Austria": ["AT"],
    "Italy": ["IT"],
    "Denmark": ["DK"],
    "Japan, United States": ["JP", "US"],
    "Belgium": ["BE"],
    "Czech Republic": ["CZ"],
    "Australia": ["AU"],
    "Latvia": ["LV"],
    "Cyprus": ["CY"],
    "Joinville-SC, Brazil": ["BR"],
    "United States, Japan": ["US", "JP"],
    "Lithuania": ["LT"],
    "Spain": ["ES"],
    "Czechia": ["CZ"],
    "Romania": ["RO"],
    "Global": [],
    "Poland": ["PL"],
    "United States of America": ["US"],
    "Turkey": ["TR"],
    "PTZOptics - United States; multiCAM Systems - United States; ValueHD - China; SMTAV - China": ["US", "CN"],
    "Voltronic Power - Taiwan, Powershield - Australia": ["TW", "AU"],
    "Slovakia": ["SK"],
    "Slovenia": ["SI"],
    "Taiwan (D-Link), India (Sparsh Securitech and Securus CCTV)": ["TW", "IN"],
    "Russia": ["RU"],
    "Hungary": ["HU"],
    "Israel": ["IL"],
    "Norway": ["NO"],
    "South Africa": ["ZA"],
    "Singapore": ["SG"],
    "Iceland": ["IS"],
    "Windhagen, Germany": ["DE"],
}


# --------------------------------------------------------------------------- T6-3 the live strings


def test_the_fixture_holds_the_measured_strings():
    assert len(ICS["deployment_countries"]) == 23
    assert len(ICS["vendor_headquarters"]) == 49
    assert len(OTX) == 158


@pytest.mark.parametrize("value", [v for v, _n in ICS["deployment_countries"]])
def test_every_deployment_string_resolves(value):
    display, code, kind = cc.normalise_country(value)
    assert kind in (cc.KIND_COUNTRY, cc.KIND_AREA)
    assert (code is not None) is (kind == cc.KIND_COUNTRY)


@pytest.mark.parametrize("value", [v for v, _n in ICS["vendor_headquarters"]])
def test_every_headquarters_string_resolves(value):
    codes = cc.codes_in_text(value)
    if cc.normalise_country(value)[2] == cc.KIND_AREA:
        assert codes == []
    else:
        assert codes, value
        assert all(len(c) == 2 and c.isupper() for c in codes)


@pytest.mark.parametrize("value", [v for v, _n in OTX])
def test_every_otx_country_resolves(value):
    display, code, kind = cc.normalise_country(value)
    assert kind == cc.KIND_COUNTRY and code, value


@pytest.mark.parametrize(
    "text, codes",
    [
        ("PTZOptics - United States; multiCAM Systems - United States; ValueHD - China; SMTAV - China", ["US", "CN"]),
        ("Taiwan (D-Link), India (Sparsh Securitech and Securus CCTV)", ["TW", "IN"]),
        ("Voltronic Power - Taiwan, Powershield - Australia", ["TW", "AU"]),
        ("Joinville-SC, Brazil", ["BR"]),
        ("Windhagen, Germany", ["DE"]),
        ("Japan, United States", ["JP", "US"]),
        ("United States, Japan", ["US", "JP"]),
        ("United States of America", ["US"]),
        ("Czech Republic", ["CZ"]),
        # 2026-11-28: a US state or a company named like a country gives no code of that country
        ("Princeton, New Jersey, USA", ["US"]),
        ("Atlanta, Georgia, United States", ["US"]),
        ("Albuquerque, New Mexico, USA", ["US"]),
        ("Jordan Controls Inc., Milwaukee, USA", ["US"]),
        ("Chad Industries, USA", ["US"]),
        ("Mexico City, Mexico", ["MX"]),
        ("Tbilisi, Georgia", ["GE"]),
        ("Georgia; USA", ["GE", "US"]),
        ("Nouméa, New Caledonia", ["NC"]),
        ("Papua New Guinea and Guinea", ["PG", "GN"]),
        ("South Georgia and the South Sandwich Islands", ["GS"]),
        ("Worldwide", []),
        ("Global", []),
        ("Europe", []),
        ("", []),
        (None, []),
    ],
)
def test_codes_in_text(text, codes):
    assert cc.codes_in_text(text) == codes


@pytest.mark.parametrize(
    "name, expected",
    [
        ("USA", ("United States", "US", "country")),
        ("United States of America", ("United States", "US", "country")),
        ("  united   states ", ("United States", "US", "country")),
        ("The Netherlands", ("Netherlands", "NL", "country")),
        ("Turkey", ("Türkiye", "TR", "country")),
        ("Türkiye", ("Türkiye", "TR", "country")),
        ("Turkiye", ("Türkiye", "TR", "country")),
        ("Kosovo", ("Kosovo", "XK", "country")),
        ("Palestine", ("Palestine", "PS", "country")),
        ("Taiwan", ("Taiwan", "TW", "country")),
        ("Hong Kong", ("Hong Kong", "HK", "country")),
        ("Macao", ("Macao", "MO", "country")),
        ("Czech Republic", ("Czechia", "CZ", "country")),
        ("Czechia", ("Czechia", "CZ", "country")),
        ("British Indian Ocean Territory", ("British Indian Ocean Territory", "IO", "country")),
        ("Russian Federation", ("Russia", "RU", "country")),
        ("Korea, Democratic People’s Republic of", ("North Korea", "KP", "country")),
        ("Cote d'Ivoire", ("Côte d’Ivoire", "CI", "country")),
        ("Bosnia and Herzegovina", ("Bosnia & Herzegovina", "BA", "country")),
        ("Saint Kitts and Nevis", ("St. Kitts & Nevis", "KN", "country")),
        ("Worldwide", ("Worldwide", None, "area")),
        ("EMEA", ("EMEA", None, "area")),
        ("APAC", ("APAC", None, "area")),
        ("Middle East", ("Middle East", None, "area")),
        ("European Union", ("European Union", None, "area")),
        ("Canary Islands", ("Canary Islands", None, "unknown")),  # reserved by ISO, no assigned code
        ("Atlantis", ("Atlantis", None, "unknown")),
        (None, ("", None, "unknown")),
    ],
)
def test_normalise_country(name, expected):
    assert cc.normalise_country(name) == expected


def test_short_names_count_only_in_capitals_and_names_are_word_bounded():
    assert cc.codes_in_text("contact us at the uk office") == []
    assert cc.codes_in_text("offices in the US and the UK") == ["US", "GB"]
    assert cc.codes_in_text("USA") == ["US"]
    assert cc.codes_in_text("Indiana; Niger; Nigeria; Dominican Republic") == ["NE", "NG", "DO"]
    assert cc.codes_in_text("Papua New Guinea and Guinea") == ["PG", "GN"]
    assert cc.codes_in_text("South Georgia and the South Sandwich Islands") == ["GS"]


def test_unmapped_line_names_at_most_fifty_names():
    assert cc.unmapped_line([]) is None
    assert (
        cc.unmapped_line(["Atlantis", "  Atlantis ", "Lemuria"])
        == "[REPORT-COUNTRY-UNMAPPED] 2 distinct: Atlantis; Lemuria"
    )
    line = cc.unmapped_line([f"Place {i:03d}" for i in range(60)])
    assert line.startswith("[REPORT-COUNTRY-UNMAPPED] 60 distinct: Place 000;")
    assert "Place 049" in line and "Place 050" not in line and line.endswith("(+10 more)")


# --------------------------------------------------------------------------- the table


def test_the_committed_table():
    document = json.loads(cc.TABLE_PATH.read_text(encoding="utf-8"))
    assert document["provenance"]["cldr_sha256"] == BUILDER.CLDR_SHA256
    assert document["provenance"]["cldr_version"] == BUILDER.CLDR_VERSION
    assert (
        document["licence"].startswith("UNICODE LICENSE V3")
        and "SPDX-License-Identifier: Unicode-3.0" in document["licence"]
    )
    assert document["version"] == BUILDER.TABLE_VERSION
    codes = document["codes"]
    assert len(codes) == 250  # 249 ISO 3166-1 alpha-2 codes CLDR names, and XK
    assert not set(codes) & BUILDER.EXCLUDED_CODES
    for alias, code in BUILDER.MEASURED_ALIASES.items():
        assert alias in codes[code]
        assert cc.normalise_country(alias)[1] == code
    assert document["measured_aliases"] == dict(sorted(BUILDER.MEASURED_ALIASES.items()))
    for term in BUILDER.REGION_TERMS:
        assert term in document["non_country_areas"]
    assert cc.table_version().startswith(BUILDER.TABLE_VERSION + ":")


def test_the_lookup_keys_of_builder_and_reader_agree():
    for name in ["The Bahamas", "Côte d’Ivoire", "  KOREA,  Republic of ", "Türkiye", "the the Gambia"]:
        assert BUILDER.lookup_key(name) == cc.lookup_key(name)


def _cldr(names):
    return {"main": {"en": {"localeDisplayNames": {"territories": names}}}}


def test_the_builder_on_a_small_cldr_input():
    document = BUILDER.build_table(
        _cldr(
            {
                "150": "Europe",
                "EU": "European Union",
                "IC": "Canary Islands",
                "ZZ": "Unknown Region",
                "KN": "St. Kitts & Nevis",
                "TR": "Türkiye",
                "TR-alt-variant": "Turkey",
                "HK": "Hong Kong SAR China",
                "HK-alt-short": "Hong Kong",
                "US": "United States",
                "US-alt-short": "US",
                "XK": "Kosovo",
            }
        ),
        input_sha256="0" * 64,
        measured={"USA": "US"},
    )
    assert document["codes"] == {
        "HK": ["Hong Kong", "Hong Kong SAR China"],
        "KN": ["St. Kitts & Nevis", "Saint Kitts & Nevis", "St. Kitts and Nevis", "Saint Kitts and Nevis"],
        "TR": ["Türkiye", "Turkiye", "Turkey"],
        "US": ["United States", "US", "USA"],
        "XK": ["Kosovo"],
    }
    assert "European Union" in document["non_country_areas"] and "Europe" in document["non_country_areas"]
    assert "Canary Islands" not in json.dumps(document["codes"])
    assert document["provenance"]["cldr_sha256"] == "0" * 64


@pytest.mark.parametrize(
    "names, measured, message",
    [
        ({"US": "United States"}, {"Atlantis": "AQ"}, "does not hold"),
        ({"US": "United States", "UM": "United States"}, {}, "both"),
        ({"US": "United States", "GE": "Europe"}, {}, "non-country area"),
    ],
)
def test_the_builder_refuses_an_inconsistent_table(names, measured, message):
    with pytest.raises(ValueError, match=message):
        BUILDER.build_table(_cldr(names), input_sha256="0" * 64, measured=measured)


def test_the_builder_refuses_an_input_that_is_not_the_pinned_release(tmp_path):
    path = tmp_path / "territories.json"
    path.write_text(json.dumps(_cldr({"US": "United States"})), encoding="utf-8")
    assert BUILDER.main([str(path), "--output", str(tmp_path / "out.json")]) == 2
    assert not (tmp_path / "out.json").exists()


@pytest.mark.parametrize(
    "document, message",
    [
        ("not json", "cannot be read"),
        ([], "not a JSON object"),
        ({"version": "v", "codes": {}, "non_country_areas": []}, "no version or no codes"),
        ({"version": "v", "codes": {"usa": ["United States"]}, "non_country_areas": []}, "invalid entry"),
        (
            {"version": "v", "codes": {"US": ["United States"], "UM": ["united states"]}, "non_country_areas": []},
            "two codes",
        ),
        ({"version": "v", "codes": {"US": ["United States"]}, "non_country_areas": ["united states"]}, "both"),
        ({"version": "v", "codes": {"US": ["United States"]}}, "non_country_areas"),
    ],
)
def test_a_table_that_cannot_be_read_raises(tmp_path, document, message):
    path = tmp_path / "country_codes.json"
    path.write_text(document if isinstance(document, str) else json.dumps(document), encoding="utf-8")
    with pytest.raises(cc.CountryTableError, match=message):
        cc.load_table(path)


def test_a_missing_table_raises(tmp_path):
    with pytest.raises(cc.CountryTableError):
        cc.load_table(tmp_path / "missing.json")


def test_the_table_version_follows_the_content(tmp_path):
    document = json.loads(cc.TABLE_PATH.read_text(encoding="utf-8"))
    path = tmp_path / "country_codes.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    assert cc.load_table(path).version == cc.table_version()
    document["codes"]["US"].append("Amerika")
    path.write_text(json.dumps(document), encoding="utf-8")
    assert cc.load_table(path).version != cc.table_version()


def test_the_headquarters_codes_of_the_live_strings_are_pinned():
    """The 49 live headquarters notes give these codes; a change to the text rules must leave them as they are."""
    pinned = json.loads((LIVE / "ics_country_strings.json").read_text(encoding="utf-8"))["vendor_headquarters"]
    got = {value: cc.codes_in_text(value) for value, _n in pinned}
    assert got == HEADQUARTERS_CODES


def test_the_text_rules_are_part_of_the_table_version(monkeypatch, tmp_path):
    document = json.loads(cc.TABLE_PATH.read_text(encoding="utf-8"))
    path = tmp_path / "country_codes.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    before = cc.load_table(path).version
    monkeypatch.setattr(cc, "CODELESS_PLACE_NAMES", cc.CODELESS_PLACE_NAMES + ("New South Wales",))
    assert cc.load_table(path).version != before
    monkeypatch.setattr(cc, "CODES_IN_TEXT_RULES", "codes-in-text-v3")
    assert cc.load_table(path).version != before


def test_a_codeless_place_name_that_is_a_country_name_is_refused(monkeypatch, tmp_path):
    document = json.loads(cc.TABLE_PATH.read_text(encoding="utf-8"))
    path = tmp_path / "country_codes.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    monkeypatch.setattr(cc, "CODELESS_PLACE_NAMES", ("Jersey",))
    with pytest.raises(cc.CountryTableError, match="code-less place name"):
        cc.load_table(path)
