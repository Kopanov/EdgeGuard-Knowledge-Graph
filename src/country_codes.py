"""Country names to ISO 3166-1 alpha-2 codes, for the report nodes (2026-11-28).

The sources name countries in free text: an OTX pulse's ``targeted_countries`` (``"Russian Federation"``,
``"Korea, Republic of"``), a CISA ICS advisory's "Countries/areas deployed" note (``"USA"``, ``"Worldwide"``) and its
"Company headquarters location" note (``"Joinville-SC, Brazil"``, ``"PTZOptics - United States; ... SMTAV -
China"``). The sync keeps the names as the source gives them and adds the codes:
``ThreatReport.targeted_country_codes``, ``VulnerabilityAdvisory.deployment_countries`` (display names) and
``deployment_country_codes``, ``vendor_headquarters_codes``.

The table is ``src/reference/country_codes.json``, built by ``scripts/build_country_codes.py`` from the English
territory names of Unicode CLDR (pinned release; Unicode License v3, its notice in the file) plus the names the
sources were measured to use. Kosovo is ``XK`` (user-assigned, the code CLDR and the sources use); Turkey and
Türkiye are ``TR``; Taiwan ``TW``, Hong Kong ``HK``, Macao ``MO``, Palestine ``PS``; British Indian Ocean
Territory stays ``IO`` as the source gives it.

* ``normalise_country(name)`` -> ``(display name, code or None, kind)``; *kind* is ``country``, ``area`` (a region
  term such as Worldwide, Global, Europe, EMEA: no code, never reported) or ``unknown`` (reported by the caller,
  ``[REPORT-COUNTRY-UNMAPPED]``). Names are looked up by NFC, typographic apostrophes as ``'``, case-folded,
  whitespace runs as one space, one leading ``the `` removed.
* ``codes_in_text(text)``: the codes of the country names a free text names (the headquarters note), word-bounded,
  the longest name first, in the order the text names them, each once. A name of three characters or fewer
  (``US``, ``UK``, ``USA``) counts only as written, in capitals. A place name that holds a country name gives no
  code (``CODELESS_PLACE_NAMES``: ``"Princeton, New Jersey, USA"`` is ``US`` only); ``Georgia`` gives no code when
  the same ``;`` part of the text names the United States (the US state, ``"Atlanta, Georgia, United States"``);
  and a country name followed by a capitalised word is part of a longer name (``"Jordan Controls Inc."``,
  ``"Mexico City"``) and gives no code.

The table is read once per process (``load_table``). A table that cannot be read raises ``CountryTableError``;
the sync loads it at its start (``MISPToNeo4jSync.run``, through ``report_nodes.node_rules_version``), so a broken
table fails the run before any MISP read or write. ``table_version()`` changes whenever the table or the text rules
here do; it is part of ``report_nodes.NODE_RULES_VERSION``. Standard library only.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import threading
import unicodedata
from pathlib import Path
from typing import Dict, FrozenSet, Iterable, List, NamedTuple, Optional, Pattern, Tuple

logger = logging.getLogger(__name__)

TABLE_PATH = Path(__file__).resolve().parent / "reference" / "country_codes.json"
KIND_COUNTRY = "country"
KIND_AREA = "area"
KIND_UNKNOWN = "unknown"
_SHORT_NAME_MAX = 3
_CODE_RE = re.compile(r"^[A-Z]{2}$")
UNMAPPED_LOG_MAX = 50
# Place names that hold a country name and are no country (2026-11-28): in ``codes_in_text`` such a name takes up
# its text and gives no code, so the country name inside it is never matched (``New Jersey`` is longer than
# ``Jersey``). Each must be longer than the country name it holds.
CODELESS_PLACE_NAMES: Tuple[str, ...] = ("New Jersey", "New Mexico")
# Country names that are also the name of a US state: no code when the same ``;`` part of the text names the
# United States (lookup key -> the country's code).
US_STATE_HOMONYMS: Dict[str, str] = {"georgia": "GE"}
# The version of the text rules of ``codes_in_text``; part of ``table_version``.
CODES_IN_TEXT_RULES = "codes-in-text-v2"
# The word after a name (a country name followed by a capitalised word is part of a longer name: ``Jordan
# Controls``, ``Mexico City``).
_NEXT_WORD = re.compile(r"\s+(\w)")


class CountryTableError(RuntimeError):
    """``src/reference/country_codes.json`` is missing or invalid."""


class CountryTable(NamedTuple):
    version: str
    by_key: Dict[str, str]  # lookup key -> code
    display: Dict[str, str]  # code -> display name
    areas: FrozenSet[str]  # lookup keys of the non-country areas
    long_pattern: Optional[Pattern[str]]  # names longer than _SHORT_NAME_MAX, case-insensitive
    short_pattern: Optional[Pattern[str]]  # the short names, as written
    short_codes: Dict[str, str]  # short name as written -> code
    codeless: FrozenSet[str]  # lookup keys of ``CODELESS_PLACE_NAMES``


_lock = threading.Lock()
_table: Optional[CountryTable] = None


def lookup_key(name: str) -> str:
    """The key a name is looked up by: NFC, typographic apostrophes as ``'``, case-folded, whitespace runs as one
    space, one leading ``the `` removed (``scripts/build_country_codes.lookup_key`` is the same)."""
    text = unicodedata.normalize("NFC", name).replace("’", "'").replace("‘", "'")
    text = " ".join(text.casefold().split())
    if text.startswith("the "):
        text = text[4:]
    return text


def _text_form(text: str) -> str:
    """A text as ``codes_in_text`` scans it: NFC, typographic apostrophes as ``'``, whitespace runs as one space."""
    text = unicodedata.normalize("NFC", text).replace("’", "'").replace("‘", "'")
    return " ".join(text.split())


def _alternation(names: Iterable[str]) -> str:
    ordered = sorted(set(names), key=lambda n: (-len(n), n))
    return "|".join(re.escape(n) for n in ordered)


def _parse(document: object) -> CountryTable:
    if not isinstance(document, dict):
        raise CountryTableError("the country table is not a JSON object")
    version, codes, areas = document.get("version"), document.get("codes"), document.get("non_country_areas")
    if not isinstance(version, str) or not version or not isinstance(codes, dict) or not codes:
        raise CountryTableError("the country table has no version or no codes")
    if not isinstance(areas, list):
        raise CountryTableError("the country table has no non_country_areas list")
    by_key: Dict[str, str] = {}
    display: Dict[str, str] = {}
    long_names: List[str] = []
    short_codes: Dict[str, str] = {}
    for code, names in codes.items():
        if not isinstance(code, str) or not _CODE_RE.match(code) or not isinstance(names, list) or not names:
            raise CountryTableError(f"the country table holds an invalid entry for {code!r}")
        for name in names:
            if not isinstance(name, str) or not name.strip():
                raise CountryTableError(f"the country table holds an invalid name for {code}")
            key = lookup_key(name)
            if by_key.get(key, code) != code:
                raise CountryTableError(f"the country table gives {name!r} two codes ({by_key[key]}, {code})")
            by_key[key] = code
            form = _text_form(name)
            if len(form) <= _SHORT_NAME_MAX:
                short_codes[form] = code
            else:
                long_names.append(form)
        display[code] = names[0].strip()
    area_keys = set()
    for area in areas:
        if not isinstance(area, str) or not area.strip():
            raise CountryTableError("the country table holds an invalid non-country area")
        key = lookup_key(area)
        if key in by_key:
            raise CountryTableError(f"{area!r} is both a country name and a non-country area")
        area_keys.add(key)
    codeless = frozenset(lookup_key(name) for name in CODELESS_PLACE_NAMES)
    if codeless & set(by_key):
        raise CountryTableError("a code-less place name is a country name of the table")
    blob = json.dumps(
        {
            "codes": codes,
            "areas": areas,
            "codeless": list(CODELESS_PLACE_NAMES),
            "us_state_homonyms": US_STATE_HOMONYMS,
            "rules": CODES_IN_TEXT_RULES,
        },
        sort_keys=True,
        ensure_ascii=True,
        separators=(",", ":"),
    )
    full_version = f"{version}:{hashlib.sha256(blob.encode('utf-8')).hexdigest()[:12]}"
    boundary_start, boundary_end = r"(?<![\w])", r"(?![\w])"
    long_names += [_text_form(name) for name in CODELESS_PLACE_NAMES]
    long_pattern = (
        re.compile(boundary_start + "(?:" + _alternation(long_names) + ")" + boundary_end, re.IGNORECASE)
        if long_names
        else None
    )
    short_pattern = (
        re.compile(boundary_start + "(?:" + _alternation(short_codes) + ")" + boundary_end) if short_codes else None
    )
    return CountryTable(
        full_version, by_key, display, frozenset(area_keys), long_pattern, short_pattern, short_codes, codeless
    )


def load_table(path: Optional[Path] = None) -> CountryTable:
    """The table, read once per process from *path* (default ``TABLE_PATH``); raises ``CountryTableError`` when it
    cannot be read. A *path* other than the default is read every time and not kept."""
    global _table
    if path is not None and path != TABLE_PATH:
        return _read(path)
    with _lock:
        if _table is None:
            _table = _read(TABLE_PATH)
        return _table


def _read(path: Path) -> CountryTable:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise CountryTableError(f"the country table {path} cannot be read ({type(exc).__name__})") from exc
    return _parse(document)


def table_version() -> str:
    """The table's version and a digest of its content (``cldr-46.0.0+edgeguard-2026-11-28:<sha12>``)."""
    return load_table().version


def normalise_country(name: object) -> Tuple[str, Optional[str], str]:
    """``(display name, code, kind)`` of a country name as a source gives it.

    A name of the table: its display name (``"USA"`` -> ``"United States"``), its code and ``country``. A region
    term (``non_country_areas``: Worldwide, Global, Europe, ...): the name trimmed, None and ``area``. Any other
    name (and a value that is not a string): the name trimmed (whitespace runs as one space), None and
    ``unknown``."""
    if not isinstance(name, str):
        return "", None, KIND_UNKNOWN
    table = load_table()
    trimmed = " ".join(name.split())
    key = lookup_key(name)
    code = table.by_key.get(key)
    if code is not None:
        return table.display[code], code, KIND_COUNTRY
    if key in table.areas:
        return trimmed, None, KIND_AREA
    return trimmed, None, KIND_UNKNOWN


def codes_in_text(text: object) -> List[str]:
    """The codes of the country names *text* names, in the order it names them, each once (see the module
    docstring). ``[]`` for a text that names none or is not a string."""
    if not isinstance(text, str) or not text.strip():
        return []
    table = load_table()
    form = _text_form(text)
    spans: List[Tuple[int, int, Optional[str]]] = []  # a None code: text taken up by a name that gives none
    homonyms: List[Tuple[int, int, str]] = []
    if table.long_pattern is not None:
        for match in table.long_pattern.finditer(form):
            key = lookup_key(match.group(0))
            after = _NEXT_WORD.match(form, match.end())
            if key in table.codeless or (after is not None and after.group(1).isupper()):
                spans.append((match.start(), match.end(), None))
                continue
            code = table.by_key.get(key)
            if code and key in US_STATE_HOMONYMS:
                homonyms.append((match.start(), match.end(), code))
            elif code:
                spans.append((match.start(), match.end(), code))
    if table.short_pattern is not None:
        for match in table.short_pattern.finditer(form):
            if not any(start <= match.start() < end for start, end, _code in spans):
                spans.append((match.start(), match.end(), table.short_codes[match.group(0)]))
    for start, end, code in homonyms:
        part_start = form.rfind(";", 0, start) + 1
        part_end = form.find(";", end)
        part_end = len(form) if part_end < 0 else part_end
        if not any(c == "US" and part_start <= s < part_end for s, _e, c in spans):
            spans.append((start, end, code))
    codes: List[str] = []
    for _start, _end, found in sorted(spans, key=lambda span: (span[0], span[1])):
        if found is not None and found not in codes:
            codes.append(found)
    return codes


def unmapped_line(names: Iterable[str]) -> Optional[str]:
    """``[REPORT-COUNTRY-UNMAPPED] <n> distinct: <names>`` (at most ``UNMAPPED_LOG_MAX`` names, sorted), or None
    when there is none. The caller logs it once per run, with public names only."""
    distinct = sorted({" ".join(n.split()) for n in names if isinstance(n, str) and n.strip()})
    if not distinct:
        return None
    shown = "; ".join(distinct[:UNMAPPED_LOG_MAX])
    more = f" (+{len(distinct) - UNMAPPED_LOG_MAX} more)" if len(distinct) > UNMAPPED_LOG_MAX else ""
    return f"[REPORT-COUNTRY-UNMAPPED] {len(distinct)} distinct: {shown}{more}"
