"""The record inputs of the link compiler (2026-12-11, build spec 0.2): one encoding for the entries of
``SOURCED_FROM.record_tlps`` and ``SOURCED_FROM.link_facts``, the prefix rule that replaces the entries of one record,
and the parser and entry rules check 18f judges with.

An entry is one JSON object as text, written by ``encode`` (sorted keys, compact separators, ASCII only), so:

* every entry of one record starts with ``record_prefix(a)``, ``{"a":"<record key>",``: the key ``a`` sorts first and
  every entry has more keys than ``a``. The prefix ends with the closing quote and a comma, so the prefix of one
  record never starts an entry of another (``a`` and ``a`` plus a digit included);
* ASCII text sorts the same in Python (``sorted``) and in Neo4j (``apoc.coll.sort``), so a list written by either side
  is in one order.

``encode`` is the one encoder: nothing else builds an entry or a prefix with ``json.dumps`` (a static test pins it).
The record key ``a`` is the MISP attribute uuid in its canonical lower-case form, or ``"<event id>/<attribute id>"``
for an attribute without one (build spec 0.2.1); the whole text must match, a trailing newline included.

Nothing here logs or returns the text of an entry: the rules return defect names and counts, so check 18f prints
counts and node uuids only.

Standard library only (``report_records`` imports the standard library only): the acceptance script imports it
directly, next to ``link_tlp`` (which does not import it).
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from report_records import tlp_level

__all__ = [
    "FACT_OPTIONAL_KEYS",
    "FACT_REQUIRED_KEYS",
    "LARGE_LIST_ENTRIES",
    "LINK_FACTS",
    "LIST_NAMES",
    "MAX_ENTRY_BYTES",
    "MAX_LIST_BYTES",
    "MAX_LIST_ENTRIES",
    "RECORD_OPTIONAL_KEYS",
    "RECORD_REQUIRED_KEYS",
    "RECORD_TLPS",
    "decode",
    "encode",
    "entry_defects",
    "fact_identity",
    "fact_prefix",
    "is_record_key",
    "list_defects",
    "record_prefix",
    "records_on_several_edges",
]

RECORD_TLPS = "record_tlps"
LINK_FACTS = "link_facts"
LIST_NAMES: Tuple[str, ...] = (RECORD_TLPS, LINK_FACTS)

# Build spec 0.2.2: the keys of a ``record_tlps`` entry.
RECORD_REQUIRED_KEYS: Tuple[str, ...] = ("a", "e", "l", "r")
RECORD_OPTIONAL_KEYS: Tuple[str, ...] = ("z", "sz", "sr", "mf", "pf", "pp", "sa", "fs", "ls", "x")
# Build spec 0.2.3: the keys of a ``link_facts`` entry.
FACT_REQUIRED_KEYS: Tuple[str, ...] = ("a", "t", "to", "k", "q", "f", "r", "l", "e")
FACT_OPTIONAL_KEYS: Tuple[str, ...] = ("m", "c", "ci")
_REQUIRED: Dict[str, Tuple[str, ...]] = {RECORD_TLPS: RECORD_REQUIRED_KEYS, LINK_FACTS: FACT_REQUIRED_KEYS}

# Build spec 0.2.4, bounds per edge and per entry. Never cut, never dropped: above ``LARGE_LIST_ENTRIES`` a list is
# counted (``link_inputs_large``); above ``MAX_LIST_ENTRIES`` entries or ``MAX_LIST_BYTES`` of text, or with an entry
# above ``MAX_ENTRY_BYTES``, it is ``oversized`` (a defect of check 18f).
LARGE_LIST_ENTRIES = 512
MAX_LIST_ENTRIES = 4096
MAX_LIST_BYTES = 1024 * 1024
MAX_ENTRY_BYTES = 16 * 1024

# A record key: MISP's canonical uuid (lower-case 8-4-4-4-12 hex, ``report_records``' form) or, for an attribute
# without one, ``"<event id>/<attribute numeric id>"`` (no uuid holds a ``/``). Both are matched with ``fullmatch``:
# ``re.match`` with ``$`` also accepts a trailing newline, which would make ``"<uuid>\n"`` a second key of one record.
_UUID_KEY = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_EVENT_ATTRIBUTE_KEY = re.compile(r"[0-9]+/[0-9]+")


def encode(obj: Mapping[str, Any]) -> str:
    """The one text form of an entry (and of a prefix's object): sorted keys, compact separators, ASCII only. JSON
    escaping encodes every character (``|``, ``:``, quotes, backslashes, control and non-ASCII characters), so nothing
    is rejected and nothing is dropped."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def record_prefix(a: str) -> str:
    """The prefix every entry of record *a* starts with, and no entry of another record: ``{"a":"<a>",``."""
    return encode({"a": a})[:-1] + ","


# A fact's prefix is its attribute's: every fact of one attribute is replaced together (build spec 0.2.3).
fact_prefix = record_prefix


def is_record_key(value: Any) -> bool:
    """Whether *value* is a record key (build spec 0.2.1): a canonical lower-case uuid, or ``"<event>/<id>"``."""
    if not isinstance(value, str):
        return False
    return _UUID_KEY.fullmatch(value) is not None or _EVENT_ATTRIBUTE_KEY.fullmatch(value) is not None


def _pairs(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    """``json.loads`` hook: a duplicate key makes the object fail (a JSON object of the entry form has none)."""
    out: Dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate key")
        out[key] = value
    return out


def _not_json(token: str) -> Any:
    """``json.loads`` hook: ``NaN``, ``Infinity`` and ``-Infinity`` are not JSON (RFC 8259), so an entry holding one
    does not parse (Python's parser accepts them unless told not to)."""
    raise ValueError("not JSON")


def decode(text: Any) -> Optional[Dict[str, Any]]:
    """The object of an entry, or None when *text* is not a string holding one JSON object (with no repeated key, and
    no ``NaN`` or ``Infinity``). Nesting deeper than the parser's recursion limit (about 20,000 levels, so only an
    oversized entry) is unparsable too, so one such entry is a defect of check 18f, not an error that stops it."""
    if not isinstance(text, str):
        return None
    try:
        obj = json.loads(text, object_pairs_hook=_pairs, parse_constant=_not_json)
    except (ValueError, RecursionError):
        return None
    return obj if isinstance(obj, dict) else None


def _first_key(text: str) -> Optional[str]:
    """The first key of the JSON object *text* as written (None for an empty object or text that does not parse)."""
    try:
        keys = json.loads(text, object_pairs_hook=lambda pairs: [k for k, _ in pairs])
    except (ValueError, RecursionError):
        return None
    return keys[0] if isinstance(keys, list) and keys and isinstance(keys[0], str) else None


def fact_identity(fact: Mapping[str, Any]) -> Tuple[Any, ...]:
    """What makes a fact one fact (build spec 0.2.1): its attribute and (type, end label, end key); for a curated claim
    (``q`` = ``"C"``) also its curated source and refs."""
    base: Tuple[Any, ...] = (fact.get("a"), fact.get("t"), fact.get("to"), fact.get("k"))
    if fact.get("q") == "C":
        refs = fact.get("r")
        return base + (fact.get("f"), tuple(refs) if isinstance(refs, list) else refs)
    return base


def entry_defects(text: Any, list_name: str) -> Tuple[Set[str], Optional[Dict[str, Any]]]:
    """The defects of one entry of *list_name* (``RECORD_TLPS`` or ``LINK_FACTS``), and its object when it parses.

    Defects (build spec S1-10): ``unparsable`` (not a JSON object), ``first_key_not_a``, ``bad_record_key`` (``a`` is
    neither a canonical lower-case uuid nor ``"<event>/<id>"``), ``missing_keys`` (a required key absent or null),
    ``not_canonical`` (the text is not ``encode`` of its object), ``bad_x`` (an ``x`` that is not ``true``),
    ``oversized`` (above ``MAX_ENTRY_BYTES``). No other value is judged."""
    if list_name not in _REQUIRED:
        raise ValueError(f"entry_defects: unknown list {list_name!r}")
    defects: Set[str] = set()
    if isinstance(text, str) and _utf8_size(text) > MAX_ENTRY_BYTES:
        defects.add("oversized")
    obj = decode(text)
    if obj is None:
        defects.add("unparsable")
        return defects, None
    assert isinstance(text, str)
    if _first_key(text) != "a":
        defects.add("first_key_not_a")
    if not is_record_key(obj.get("a")):
        defects.add("bad_record_key")
    if any(obj.get(key) is None for key in _REQUIRED[list_name]):
        defects.add("missing_keys")
    try:
        canonical = encode(obj) == text
    except RecursionError:
        # The parser and the encoder have separate nesting limits (on Python 3.12 the encoder still writes the deepest
        # object the parser reads, but that is not promised): an entry the encoder cannot write is not its output.
        canonical = False
    if not canonical:
        defects.add("not_canonical")
    if "x" in obj and obj["x"] is not True:
        defects.add("bad_x")
    return defects, obj


def _utf8_size(text: str) -> int:
    """The UTF-8 size of *text*; a lone surrogate (no valid UTF-8) counts its 3 bytes instead of failing the check."""
    return len(text.encode("utf-8", "surrogatepass"))


def _text_bytes(values: Sequence[Any]) -> int:
    return sum(_utf8_size(v) for v in values if isinstance(v, str))


def list_defects(value: Any, list_name: str) -> Dict[str, Any]:
    """The verdict of one stored list (a ``record_tlps`` or ``link_facts`` value of one edge), as counts.

    ``defects``: the defect names of the list and of its entries (each name once per entry or list) — ``not_a_list``
    (not a list of strings), ``empty_list`` (``[]`` stored: it must be null), ``unsorted``, ``duplicate_entries``,
    ``oversized`` (above ``MAX_LIST_ENTRIES`` entries or ``MAX_LIST_BYTES`` of text), ``duplicate_records`` (two
    ``record_tlps`` entries of one record), ``duplicate_facts`` (two facts with one ``fact_identity``) and the entry
    defects of ``entry_defects``. ``record_keys``: the record keys of a ``record_tlps`` list. ``large``: above
    ``LARGE_LIST_ENTRIES`` entries (counted, not a defect). ``unknown_levels`` (an ``l`` of no known level as
    ``link_tlp.level_of`` reads it, case and a ``tlp:`` prefix ignored: it reads as amber) and ``closed_entries``
    (``x`` true) are counted, not defects."""
    out: Dict[str, Any] = {
        "defects": {},
        "entries": 0,
        "record_keys": [],
        "large": False,
        "unknown_levels": 0,
        "closed_entries": 0,
    }
    defects: Dict[str, int] = out["defects"]

    def add(name: str, n: int = 1) -> None:
        defects[name] = defects.get(name, 0) + n

    if value is None:
        return out
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        add("not_a_list")
        return out
    out["entries"] = len(value)
    if not value:
        add("empty_list")
        return out
    if len(value) > LARGE_LIST_ENTRIES:
        out["large"] = True
    if len(value) > MAX_LIST_ENTRIES or _text_bytes(value) > MAX_LIST_BYTES:
        add("oversized")
    if any(value[i] > value[i + 1] for i in range(len(value) - 1)):
        add("unsorted")
    if len(set(value)) != len(value):
        add("duplicate_entries")
    seen: Dict[Any, int] = {}
    for text in value:
        entry, obj = entry_defects(text, list_name)
        for name in entry:
            add(name)
        if obj is None:
            continue
        level = obj.get("l")
        if level is not None and tlp_level(level) is None:
            out["unknown_levels"] += 1
        if obj.get("x") is True:
            out["closed_entries"] += 1
        key = obj.get("a") if list_name == RECORD_TLPS else fact_identity(obj)
        try:
            seen[key] = seen.get(key, 0) + 1
        except TypeError:  # an unhashable value inside the identity: judged by the entry rules only
            continue
    repeated = sum(n - 1 for n in seen.values() if n > 1)
    if repeated:
        add("duplicate_records" if list_name == RECORD_TLPS else "duplicate_facts", repeated)
    if list_name == RECORD_TLPS:
        out["record_keys"] = sorted(k for k in seen if isinstance(k, str))
    return out


def records_on_several_edges(record_keys_per_edge: Iterable[Sequence[str]]) -> int:
    """How many record keys of one node sit in the ``record_tlps`` of more than one of its item edges (a stale entry a
    feed change left on the old feed's edge, build spec 0.2.2): counted once per key and extra edge."""
    count: Dict[str, int] = {}
    for keys in record_keys_per_edge:
        for key in set(keys):
            count[key] = count.get(key, 0) + 1
    return sum(n - 1 for n in count.values() if n > 1)
