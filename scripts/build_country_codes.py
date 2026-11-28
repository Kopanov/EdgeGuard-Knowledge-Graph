#!/usr/bin/env python3
"""Build ``src/reference/country_codes.json``: country and territory names to ISO 3166-1 alpha-2 codes (2026-11-28).

The sources name countries in free text: an OTX pulse's ``targeted_countries`` (ISO 3166-1 forms such as
``"Iran, Islamic Republic of"``), a CISA ICS advisory's "Countries/areas deployed" and "Company headquarters
location" notes (``"USA"``, ``"Joinville-SC, Brazil"``). The sync stores the codes beside the names
(``ThreatReport.targeted_country_codes``, ``VulnerabilityAdvisory.deployment_country_codes`` and
``vendor_headquarters_codes``; ``src/country_codes.py``). The table is pinned, so the codes never depend on a
request at sync time.

Input: the English territory names of Unicode CLDR (``cldr-localenames-full``, ``main/en/territories.json``), the
release pinned below (Unicode License v3; never pycountry or iso-codes, which are LGPL). The input's SHA-256 must
equal ``CLDR_SHA256``. Download it with::

    curl -o territories.json https://unpkg.com/cldr-localenames-full@46.0.0/main/en/territories.json

What the table holds, per code (``codes``; the first name is the display name):

* the CLDR names of every ISO 3166-1 alpha-2 code CLDR names, and Kosovo's user-assigned ``XK``, which CLDR names
  and the sources use. Codes ISO only reserves (``AC``, ``CP``, ``CQ``, ``DG``, ``EA``, ``IC``, ``TA``), groupings
  (``EU``, ``EZ``, ``UN``, ``QO``) and CLDR's pseudo and unknown codes (``XA``, ``XB``, ``ZZ``) give no code. The
  display name is CLDR's name, except for four codes whose CLDR short form is the usual name (``HK`` Hong Kong,
  ``MO`` Macao, ``MM`` Myanmar, ``PS`` Palestine);
* mechanical variants of each CLDR name: accents removed (``Turkiye``, ``Cote d'Ivoire``), ``&`` as ``and``,
  ``St.`` as ``Saint``;
* the measured aliases (``MEASURED_ALIASES``): the names the sources used on 2026-11-27 (158 distinct OTX
  ``targeted_countries``, the 23 deployment and 49 headquarters strings of the 1,030 CISA ICS advisories MISP
  held) that CLDR does not spell that way, each with the code EdgeGuard assigns. ``British Indian Ocean
  Territory`` stays ``IO`` as the source gives it (OTX lists it on 155 pulses).

``non_country_areas``: names that are no country and give no code (``Worldwide``, ``Global``, ``Europe``, the CLDR
regions, ...); the sync neither codes nor reports them. Every other name the table does not hold is reported as
unmapped and counted (``[REPORT-COUNTRY-UNMAPPED]``).

The output also carries the CLDR release, the input's SHA-256, the Unicode licence (its notice must appear with
every copy) and the date the measured aliases were taken. Codes and names are sorted, so the output does not
depend on the input's order. ``--check`` compares a build with the committed file and exits 1 on a difference.

Usage::

    python scripts/build_country_codes.py territories.json
    python scripts/build_country_codes.py territories.json --check

Standard library only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import unicodedata
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set

REPO = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUT = REPO / "src" / "reference" / "country_codes.json"

CLDR_PACKAGE = "cldr-localenames-full"
CLDR_VERSION = "46.0.0"
CLDR_URL = f"https://unpkg.com/{CLDR_PACKAGE}@{CLDR_VERSION}/main/en/territories.json"
CLDR_SHA256 = "1680061bdad3a8a6591550e70f66d5bb375a1d10473236ceeeee5243cb51b028"
ALIASES_TAKEN = "2026-11-27"
TABLE_VERSION = f"cldr-{CLDR_VERSION}+edgeguard-2026-11-28"

# Not an assigned ISO 3166-1 code: exceptionally reserved (AC, CP, CQ, DG, EA, IC, TA), groupings (EU, EZ, UN, QO),
# CLDR's pseudo-locales and its unknown region (XA, XB, ZZ). The groupings' names are non-country areas.
EXCLUDED_CODES = frozenset({"AC", "CP", "CQ", "DG", "EA", "IC", "TA", "EU", "EZ", "UN", "QO", "XA", "XB", "ZZ"})
GROUPING_CODES = frozenset({"EU", "EZ", "UN", "QO"})
DISPLAY_PREFERS_SHORT = frozenset({"HK", "MO", "MM", "PS"})

# Region terms the sources use for no single country (the build spec's list); CLDR's region names are added.
REGION_TERMS = (
    "Worldwide",
    "Global",
    "Europe",
    "Asia",
    "Africa",
    "North America",
    "South America",
    "Central America",
    "Latin America",
    "Middle East",
    "Oceania",
    "EMEA",
    "APAC",
)

# The names the sources used on 2026-11-27 that CLDR (with the variants above) does not hold, and the code each
# names. OTX ``targeted_countries`` use the ISO 3166-1 short names; the CISA ICS notes use everyday names.
MEASURED_ALIASES: Dict[str, str] = {
    # OTX targeted_countries
    "United States of America": "US",
    "Russian Federation": "RU",
    "United Kingdom of Great Britain and Northern Ireland": "GB",
    "Iran, Islamic Republic of": "IR",
    "Korea, Republic of": "KR",
    "Korea, Democratic People's Republic of": "KP",
    "Venezuela, Bolivarian Republic of": "VE",
    "Moldova, Republic of": "MD",
    "Tanzania, United Republic of": "TZ",
    "Bolivia, Plurinational State of": "BO",
    "Syrian Arab Republic": "SY",
    "Brunei Darussalam": "BN",
    "Viet Nam": "VN",
    "Virgin Islands, U.S.": "VI",
    "South Georgia and the South Sandwich Islands": "GS",
    # CISA ICS deployment countries and headquarters
    "USA": "US",
}

UNICODE_LICENSE_V3 = """UNICODE LICENSE V3

COPYRIGHT AND PERMISSION NOTICE

Copyright © 2004-2024 Unicode, Inc.

NOTICE TO USER: Carefully read the following legal agreement. BY DOWNLOADING, INSTALLING, COPYING OR OTHERWISE \
USING DATA FILES, AND/OR SOFTWARE, YOU UNEQUIVOCALLY ACCEPT, AND AGREE TO BE BOUND BY, ALL OF THE TERMS AND \
CONDITIONS OF THIS AGREEMENT. IF YOU DO NOT AGREE, DO NOT DOWNLOAD, INSTALL, COPY, DISTRIBUTE OR USE THE DATA FILES \
OR SOFTWARE.

Permission is hereby granted, free of charge, to any person obtaining a copy of data files and any associated \
documentation (the "Data Files") or software and any associated documentation (the "Software") to deal in the Data \
Files or Software without restriction, including without limitation the rights to use, copy, modify, merge, \
publish, distribute, and/or sell copies of the Data Files or Software, and to permit persons to whom the Data Files \
or Software are furnished to do so, provided that either (a) this copyright and permission notice appear with all \
copies of the Data Files or Software, or (b) this copyright and permission notice appear in associated \
Documentation.

THE DATA FILES AND SOFTWARE ARE PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT \
NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT OF THIRD \
PARTY RIGHTS.

IN NO EVENT SHALL THE COPYRIGHT HOLDER OR HOLDERS INCLUDED IN THIS NOTICE BE LIABLE FOR ANY CLAIM, OR ANY SPECIAL \
INDIRECT OR CONSEQUENTIAL DAMAGES, OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER \
IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR \
PERFORMANCE OF THE DATA FILES OR SOFTWARE.

Except as contained in this notice, the name of a copyright holder shall not be used in advertising or otherwise \
to promote the sale, use or other dealings in these Data Files or Software without prior written authorization of \
the copyright holder.

SPDX-License-Identifier: Unicode-3.0"""


def lookup_key(name: str) -> str:
    """The key a name is looked up by (``country_codes.lookup_key``, which must stay equal): NFC, typographic
    apostrophes as ``'``, case-folded, whitespace runs as one space, one leading ``the `` removed."""
    text = unicodedata.normalize("NFC", name).replace("’", "'").replace("‘", "'")
    text = " ".join(text.casefold().split())
    if text.startswith("the "):
        text = text[4:]
    return text


def _ascii_fold(name: str) -> str:
    decomposed = unicodedata.normalize("NFKD", name.replace("’", "'").replace("‘", "'"))
    return "".join(ch for ch in decomposed if not unicodedata.combining(ch))


def variants(name: str) -> List[str]:
    """*name* and its mechanical variants: accents removed, ``&`` as ``and``, ``St.`` as ``Saint`` (and their
    combinations), each once, *name* first."""
    out: List[str] = []
    for base in (name, _ascii_fold(name)):
        for amp in (base, base.replace(" & ", " and ")):
            for saint in (amp, amp.replace("St. ", "Saint ")):
                if saint not in out:
                    out.append(saint)
    return out


def _territories(document: Mapping[str, Any]) -> Dict[str, str]:
    try:
        names = document["main"]["en"]["localeDisplayNames"]["territories"]
    except (KeyError, TypeError) as exc:
        raise ValueError(f"not a CLDR territories.json: {exc}") from exc
    if not isinstance(names, dict) or not names:
        raise ValueError("not a CLDR territories.json: no territory names")
    return {str(k): str(v) for k, v in names.items()}


def build_table(cldr: Mapping[str, Any], *, input_sha256: str, measured: Optional[Mapping[str, str]] = None) -> dict:
    """The table document from a CLDR ``territories.json`` (parsed). Raises ``ValueError`` when two codes would
    share a lookup key, a measured alias names a code the table does not hold or a name is both a country's and a
    non-country area's."""
    measured = MEASURED_ALIASES if measured is None else measured
    territories = _territories(cldr)
    by_code: Dict[str, List[str]] = {}
    areas: List[str] = list(REGION_TERMS)
    for key in sorted(territories):
        base = key.split("-alt-")[0]
        name = territories[key]
        if base.isdigit() or base in GROUPING_CODES:
            if "-alt-" not in key:
                areas.append(name)
            continue
        if len(base) != 2 or not base.isalpha() or not base.isupper() or base in EXCLUDED_CODES:
            continue
        by_code.setdefault(base, [])
    codes: Dict[str, List[str]] = {}
    for code in sorted(by_code):
        primary = territories[code]
        alts = sorted(v for k, v in territories.items() if k.startswith(f"{code}-alt-"))
        short = territories.get(f"{code}-alt-short")
        display = short if code in DISPLAY_PREFERS_SHORT and short else primary
        names: List[str] = []
        for candidate in (display, primary, *alts):
            for variant in variants(candidate):
                if variant not in names:
                    names.append(variant)
        codes[code] = names
    for alias, code in sorted(measured.items()):
        if code not in codes:
            raise ValueError(f"measured alias {alias!r} names {code!r}, which the table does not hold")
        codes[code].append(alias)
    owner: Dict[str, str] = {}
    for code, names in codes.items():
        kept: List[str] = []
        for name in names:
            key = lookup_key(name)
            if not key:
                continue
            if owner.get(key, code) != code:
                raise ValueError(f"{name!r} would name both {owner[key]} and {code}")
            if key not in owner:
                owner[key] = code
                kept.append(name)
        codes[code] = kept
    area_keys: Set[str] = set()
    kept_areas: List[str] = []
    for area in areas:
        key = lookup_key(area)
        if key in owner:
            raise ValueError(f"{area!r} is both a country name ({owner[key]}) and a non-country area")
        if key not in area_keys:
            area_keys.add(key)
            kept_areas.append(area)
    return {
        "name": "country_codes",
        "version": TABLE_VERSION,
        "description": (
            "Country and territory names to ISO 3166-1 alpha-2 codes (Kosovo XK), the first name of each code its "
            "display name; non_country_areas give no code. src/country_codes.py reads it."
        ),
        "generator": "scripts/build_country_codes.py",
        "provenance": {
            "cldr_package": CLDR_PACKAGE,
            "cldr_version": CLDR_VERSION,
            "cldr_url": CLDR_URL,
            "cldr_sha256": input_sha256,
            "variants": "accents removed; '&' as 'and'; 'St.' as 'Saint'",
            "measured_aliases_taken": ALIASES_TAKEN,
            "measured_aliases_from": (
                "OTX targeted_countries and CISA ICS deployment and headquarters notes of the report records MISP "
                "held on 2026-11-27"
            ),
        },
        "licence": UNICODE_LICENSE_V3,
        "measured_aliases": dict(sorted(measured.items())),
        "codes": codes,
        "non_country_areas": sorted(kept_areas, key=lookup_key),
    }


def _render(document: dict) -> str:
    return json.dumps(document, ensure_ascii=False, indent=1) + "\n"


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("territories", type=Path, help="CLDR main/en/territories.json of the pinned release")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--check", action="store_true", help="compare with --output instead of writing it")
    args = parser.parse_args(argv)
    raw = args.territories.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != CLDR_SHA256:
        print(f"input sha256 {digest} is not the pinned {CLDR_SHA256} (CLDR {CLDR_VERSION})", file=sys.stderr)
        return 2
    document = build_table(json.loads(raw.decode("utf-8")), input_sha256=digest)
    text = _render(document)
    if args.check:
        current = args.output.read_text(encoding="utf-8") if args.output.exists() else ""
        if current != text:
            print(f"{args.output} differs from a build of the pinned input", file=sys.stderr)
            return 1
        print(f"{args.output} matches the pinned input ({len(document['codes'])} codes)")
        return 0
    args.output.write_text(text, encoding="utf-8")
    print(f"wrote {args.output}: {len(document['codes'])} codes, {len(document['non_country_areas'])} areas")
    return 0


if __name__ == "__main__":
    sys.exit(main())
