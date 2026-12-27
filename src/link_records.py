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
directly, next to ``link_tlp`` (which imports ``ENTRY_PARAMS`` from it, 2026-12-19, S2c).
"""

from __future__ import annotations

import json
import re
from datetime import date, datetime, timezone
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from report_records import PUBLIC_TLP, REPORT_LABELS, tlp_level

__all__ = [
    "FACT_OPTIONAL_KEYS",
    "FACT_REQUIRED_KEYS",
    "ENTRY_FORMS",
    "ENTRY_LIST_FORMS",
    "ENTRY_PARAMS",
    "ENTRY_SEPARATOR",
    "ENTRY_TEXT",
    "LARGE_LIST_ENTRIES",
    "LINK_FACTS",
    "LIST_NAMES",
    "MAX_ENTRY_BYTES",
    "MAX_ENTRY_TEXT_CHARS",
    "MAX_LIST_BYTES",
    "MAX_LIST_ENTRIES",
    "RECORD_OPTIONAL_KEYS",
    "RECORD_REQUIRED_KEYS",
    "RECORD_TLPS",
    "REPORT_LINK_REMOVED_AT",
    "SETTLE_DUE_SINCE",
    "SETTLE_REFS_DUE",
    "SOURCED_REMOVED_AT",
    "VALUES_LEFT_OUT",
    "VALUES_STALE",
    "decode",
    "encode",
    "entry_defects",
    "fact_entry",
    "fact_identity",
    "fact_inputs",
    "fact_prefix",
    "cypher_closed_from",
    "cypher_edge_closed",
    "cypher_edge_open",
    "cypher_entries_of_form",
    "cypher_entry_closed",
    "cypher_entry_of_form",
    "cypher_fed_by",
    "cypher_feeds",
    "cypher_skipped_entries",
    "has_entry_form",
    "is_closed_entry",
    "is_record_key",
    "is_uuid_key",
    "list_defects",
    "record_date",
    "record_dates",
    "record_entry",
    "record_inputs",
    "record_prefix",
    "records_on_several_edges",
]

RECORD_TLPS = "record_tlps"
LINK_FACTS = "link_facts"
LIST_NAMES: Tuple[str, ...] = (RECORD_TLPS, LINK_FACTS)
# 2026-12-19 (S2c; build spec 0.7.2 "nodes whose edge the run deleted", S4-6): the node property a write sets to
# ``datetime()`` when it deletes one of the node's ``SOURCED_FROM`` edges (an edge its strip left with no entry and no
# fact: a record moved to another feed, a curated claim withdrawn). A deleted edge leaves no ``updated_at`` to read, so
# the settle's touched read (``link_compiler.read_touched``) reads this.
SOURCED_REMOVED_AT = "sourced_removed_at"
# On a node that lost a record entry, or whose values are being rebuilt (2026-12-26): its values may be those of a record that
# no longer states them. The sync rebuilds them from the open records and removes the mark (``node_view.mixed_statement``).
VALUES_STALE = "values_stale"
# On an open node EdgeGuard created, the attributes of its records that are not open, so whose values are not on it
# (2026-12-26): set when its values are rebuilt or merged. When a record's level and this list disagree, the sync rebuilds
# the values (``node_view.mixed_statement``).
VALUES_LEFT_OUT = "values_left_out"
# 2026-12-24 (S5): the same for an ``Indicator`` one of whose ``REPORTS_INDICATOR`` links was deleted (its report no longer
# lists it, or is gone): the node compile then derives its ``attack_ids`` again.
REPORT_LINK_REMOVED_AT = "report_link_removed_at"
# On the ``Source`` node ``misp`` (2026-12-26): since when no settle has succeeded, and the refs of the report nodes deleted
# since then. What a run wrote that was killed or failed before its settle is found by the next one: everything else it
# touched carries a time (``link_compiler.open_settle``, ``link_tlp.REPORTS_DUE_QUERY``).
SETTLE_DUE_SINCE = "settle_due_since"
SETTLE_REFS_DUE = "settle_refs_due"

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
# 2026-12-19 (S1b, the owner's default D2): the type of every key of an entry (build spec 0.2.2, 0.2.3): ``text`` a
# string, ``list`` a list of strings (sorted, distinct; an optional one never empty), ``number`` a JSON number (not a
# boolean). ``x`` is judged by its own rule (``bad_x``), ``a`` by the record-key rule (``bad_record_key``). 2026-12-21
# (owner decision): the entry form reads the same types (``_entry_form``: a text for ``a``, any value for ``x``).
_KEY_TYPES: Dict[str, Dict[str, str]] = {
    RECORD_TLPS: {
        "a": "key",
        "e": "text",
        "l": "text",
        "r": "list",
        "z": "list",
        "sz": "list",
        "sr": "list",
        "mf": "text",
        "pf": "list",
        "pp": "list",
        "sa": "list",
        "fs": "text",
        "ls": "text",
        "x": "x",
    },
    LINK_FACTS: {
        "a": "key",
        "t": "text",
        "to": "text",
        "k": "text",
        "q": "text",
        "f": "text",
        "r": "list",
        "l": "text",
        "e": "text",
        "m": "text",
        "c": "number",
        "ci": "list",
    },
}

_UUID_KEY = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_EVENT_ATTRIBUTE_KEY = re.compile(r"[0-9]+/[0-9]+")


# 2026-12-20 (S2c follow-up): the longest text value of the entry form (a member's value or an item of a list value), in
# characters or escapes: APOC's parser (Jackson) refuses a text longer than 20,000,000 UTF-16 units once decoded; a
# character outside the Basic Multilingual Plane (an emoji) is two units, an escape (``\n``, ``\u0041``) decodes to one,
# so a text of at most 10,000,000 of them always parses, and a longer one is left out of the form (the entry is skipped,
# not a parse error that stops the read). It is the parser's limit, not a bound on an entry: the form bounds no entry's
# length (2026-12-20, owner decision: length alone never makes an entry corrupt), only its texts and its numbers, each at
# what the parser reads; the parser bounds neither a document's length nor its count of tokens. So an entry the writers
# make of long lists (an OTX record whose pulses name thousands of families) is of the form; check 18f counts one above
# ``MAX_ENTRY_BYTES`` as ``oversized``.
MAX_ENTRY_TEXT_CHARS = 10_000_000
# 2026-12-19 (S2c): a JSON text token, as the entry form reads one, of any length (``$entry_text_re``: the readers count
# an entry's keys by removing its text tokens, ``cypher_entry_of_form``, in a text of the form only).
ENTRY_TEXT = r'"[^"\\\x00-\x1f]*+(?:\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4})[^"\\\x00-\x1f]*+)*+"'


def _entry_form(list_name: str) -> str:
    """The pattern of ``ENTRY_FORMS[list_name]``: one JSON object whose keys are those of the list's format, each as the
    writers spell it, and whose values have the type of their key (``_KEY_TYPES``; 2026-12-21, owner decision): a text
    for a text key and for ``a``, a list of texts (or an empty list) for a list key, a number for ``c``, and for ``x``
    any text, number, ``true``, ``false``, ``null`` or list of those (its reading is ``is_closed_entry``'s). The keys
    may come in any order, with JSON white space between the tokens. A text has at most ``MAX_ENTRY_TEXT_CHARS``
    characters or escapes (2026-12-20, S2c follow-up). A number has an integer part of at most 18 digits, a fraction of
    at most 32 and an exponent of at most 3 digits, a positive one at most 290 (2026-12-19, S2c): APOC's parser refuses
    a number of more than 1,000 characters, and every number of the form is finite (an exponent above 290 could read as
    infinity, which JSON cannot write back). No length bounds the entry itself (2026-12-20, owner decision). Every
    quantifier is possessive, so an entry of any length is matched without backtracking and without recursion per
    member, item or character (Java's regex engine, which Cypher's ``=~`` uses, recurses on a greedy group); the
    exponent's longest choices come first for that reason. No token of the form holds ``ENTRY_SEPARATOR``, so the
    pattern reads one entry of a joined list too (``ENTRY_LIST_FORMS``)."""
    ws = r"[ \t\n\r]*+"
    text = rf'"(?:[^"\\\x00-\x1f]|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{{4}})){{0,{MAX_ENTRY_TEXT_CHARS}}}+"'
    exponent = r"[eE](?:-[0-9]{1,3}+|\+?+(?:290|2[0-8][0-9]|[01][0-9]{2}|[0-9]{1,2}+))"
    number = rf"-?+(?:0|[1-9][0-9]{{0,17}}+)(?:\.[0-9]{{1,32}}+)?+(?:{exponent})?+"
    scalar = f"(?:{text}|{number}|true|false|null)"

    def array(item: str) -> str:
        return rf"\[{ws}(?:{item}(?:{ws},{ws}{item})*+)?+{ws}\]"

    values = {"key": text, "text": text, "list": array(text), "number": number, "x": f"(?:{scalar}|{array(scalar)})"}
    types = _KEY_TYPES[list_name]
    members = [
        f'"(?:{"|".join(key for key, of in types.items() if of == kind)})"{ws}:{ws}{value}'
        for kind, value in values.items()
        if kind in types.values()
    ]
    member = f"(?:{'|'.join(members)})"
    return rf"{ws}\{{{ws}{member}(?:{ws},{ws}{member})*+{ws}\}}{ws}"


# 2026-12-19 (S2c, the owner's accepted follow-up b): the form an entry must have for the link compiler to parse it, per
# list (2026-12-21). Each is a regular expression for Cypher's ``=~`` (Java syntax, passed as a parameter, never written
# into a statement) and for Python's ``re`` (3.11 and later read possessive quantifiers): every text it matches is a JSON
# object ``apoc.convert.fromJsonMap`` parses. What a regular expression cannot see, a repeated key (JSON allows it and
# APOC reads its last value) and a required key that is absent, is not of the entry form either (``has_entry_form``,
# ``cypher_entry_of_form``; the readers compare the entry's keys with its members). An entry is corrupt exactly when it
# is not of the entry form of its list, in every reader, every writer's fold and every pass (the levels map, the per-pass
# reads of K5 and K6, the generators, check 13b's marks and check 18f, ``not_entry_form``): the readers parse the entries
# of the form only, so whether an entry is skipped never depends on which other entries a read meets. 2026-12-21 (owner
# decision, fail closed): the form gives each key's value the type the writers give it (``record_entry``,
# ``fact_entry``), so a statement never meets a value it cannot read (a list where it reads a text, a number to sort with
# texts, a ref or a label that is no text); an entry with a value of another type, a required key absent or a key the
# format does not name is skipped as any corrupt entry (such a key may be a statement misspelled). ``record_entry`` and
# ``fact_entry`` write entries of the form whatever their length, as long as each text is within
# ``MAX_ENTRY_TEXT_CHARS`` and each number within the form's bounds (``encode`` escapes every character outside ASCII, so
# a text's steps are its UTF-16 units). A corrupt entry is skipped and counted, and the refs of the edges that hold one
# read red (``link_tlp.MALFORMED_REF_LEVEL``; owner decision 2026-12-19, S2c: a ref without a report node that no such
# edge carries reads as missing, amber).
ENTRY_FORMS: Dict[str, str] = {name: _entry_form(name) for name in LIST_NAMES}
_ENTRY_FORMS = {name: re.compile(form) for name, form in ENTRY_FORMS.items()}
# 2026-12-19 (S2c): Cypher's ``=~`` compiles its pattern at every match, and that, not the text, is most of its cost, so
# a reader matches a whole list once: its entries joined, each followed by ``ENTRY_SEPARATOR``, against the list's
# ``ENTRY_LIST_FORMS``. No entry of the form holds the separator (a control character: no text, number or white space of
# the form holds one), so when the joined text matches and holds exactly one separator per entry, every entry is matched;
# otherwise each entry is matched on its own (``cypher_entries_of_form``). The keys are counted the same way: the members
# of the joined text (its colons outside text tokens) against the keys of its parsed entries. Same verdict per entry, one
# match per list in the common case.
ENTRY_SEPARATOR = "\x1e"
ENTRY_LIST_FORMS: Dict[str, str] = {name: f"(?:{form}\\x1e)*+" for name, form in ENTRY_FORMS.items()}
# The parameters of every statement that reads entries: ``$entry_record_re`` and ``$entry_record_list_re`` for
# ``record_tlps``, ``$entry_fact_re`` and ``$entry_fact_list_re`` for ``link_facts``, ``$entry_sep`` and
# ``$entry_text_re``.
_FORM_PARAMS: Dict[str, str] = {RECORD_TLPS: "entry_record", LINK_FACTS: "entry_fact"}
ENTRY_PARAMS: Dict[str, str] = {
    **{f"{param}_re": ENTRY_FORMS[name] for name, param in _FORM_PARAMS.items()},
    **{f"{param}_list_re": ENTRY_LIST_FORMS[name] for name, param in _FORM_PARAMS.items()},
    "entry_sep": ENTRY_SEPARATOR,
    "entry_text_re": ENTRY_TEXT,
}


def has_entry_form(text: Any, list_name: str) -> bool:
    """Whether *text* is an entry of the entry form of *list_name* (``RECORD_TLPS`` or ``LINK_FACTS``): a string of
    ``ENTRY_FORMS[list_name]`` (the whole text) with every required key and no key repeated (2026-12-19, S2c)."""
    if not isinstance(text, str) or _ENTRY_FORMS[list_name].fullmatch(text) is None:
        return False
    obj = decode(text)  # None for a repeated key
    return obj is not None and all(key in obj for key in _REQUIRED[list_name])


def _cypher_members(text: str, var: str) -> str:
    """Cypher: the members of the JSON text *text* of the entry form (or of such texts joined), counted as its colons
    outside text tokens (``$entry_text_re``)."""
    stripped = f'apoc.text.replace({text}, $entry_text_re, "")'
    return f'[{var} IN [{stripped}] | size({var}) - size(replace({var}, ":", ""))][0]'


def _cypher_keys(text: str, var: str, list_name: str) -> str:
    """Cypher: how many keys the entry *text* (of ``ENTRY_FORMS[list_name]``) holds; -1, which no count of members
    equals, when a required key is absent (2026-12-21)."""
    required = "[" + ", ".join(f'"{key}"' for key in _REQUIRED[list_name]) + "]"
    return (
        f"[{var} IN [keys(apoc.convert.fromJsonMap({text}))] | "
        f"CASE WHEN all({var}q IN {required} WHERE {var}q IN {var}) THEN size({var}) ELSE -1 END][0]"
    )


def cypher_entry_of_form(expr: str, var: str, list_name: str) -> str:
    """Cypher boolean (2026-12-19, S2c): whether the entry *expr* is of the entry form of *list_name*, as
    ``has_entry_form`` says: of its ``ENTRY_FORMS`` pattern, with every required key and as many keys as members (no key
    repeated). It parses the entry only when the pattern matches it. *var* prefixes its variables. Double quotes only;
    the statement takes ``ENTRY_PARAMS``."""
    text = f"toString({expr})"
    return (
        f"CASE WHEN {text} =~ ${_FORM_PARAMS[list_name]}_re THEN {_cypher_keys(text, var + 'h', list_name)} = "
        f"{_cypher_members(text, var + 'd')} ELSE false END"
    )


def cypher_entries_of_form(expr: str, var: str, list_name: str) -> str:
    """Cypher list (2026-12-19, S2c): the entries of the list *expr* that are of the entry form of *list_name*
    (``has_entry_form``), in their order (null for a null list). One match of the ``ENTRY_LIST_FORMS`` pattern over the
    joined list, and one count of its members against the keys of its parsed entries, decide the common case (every
    entry of the form: the list itself); otherwise each entry is judged on its own (``cypher_entry_of_form``). *var*
    names the variables (a prefix no other variable of the statement starts with). Double quotes only; the statement
    takes ``ENTRY_PARAMS``."""
    joined = f'reduce({var}j = "", {var} IN {expr} | {var}j + toString({var}) + $entry_sep)'
    keys = f"reduce({var}n = 0, {var}k IN {expr} | {var}n + {_cypher_keys(f'toString({var}k)', var + 'h', list_name)})"
    each = f"[{var} IN {expr} WHERE {cypher_entry_of_form(var, var, list_name)}]"
    # The inner CASE keeps the parse behind the match (AND gives no order); one CASE around it states *each* once.
    return (
        f"[{var}s IN [{joined}] | CASE WHEN CASE WHEN {var}s =~ ${_FORM_PARAMS[list_name]}_list_re "
        f"AND size(split({var}s, $entry_sep)) = size({expr}) + 1 THEN "
        f"{_cypher_members(var + 's', var + 'w')} = {keys} ELSE false END "
        f"THEN {expr} ELSE {each} END][0]"
    )


def cypher_skipped_entries(rel: str, var: str, lists: Sequence[str] = LIST_NAMES) -> str:
    """Cypher integer (2026-12-21): how many entries of the *lists* of the ``SOURCED_FROM`` edge *rel* are not of the
    entry form of their list, which every reader skips (an absent list has none). *var* as in
    ``cypher_entries_of_form``."""
    counts = []
    for i, name in enumerate(lists):
        prop, v = f"{rel}.{name}", f"{var}{i}"
        as_list = f'CASE WHEN valueType({prop}) STARTS WITH "LIST" THEN {prop} ELSE [{prop}] END'
        counts.append(
            f"CASE WHEN {prop} IS NULL THEN 0 ELSE "
            f"[{v}l IN [{as_list}] | size({v}l) - size({cypher_entries_of_form(v + 'l', v, name)})][0] END"
        )
    return f"({' + '.join(counts)})"


def cypher_skipped_of(prop: str, kept: str) -> str:
    """Cypher integer (2026-12-21): how many entries of the stored list *prop* (a ``SOURCED_FROM`` edge's) are not among
    *kept*, its entries of the entry form (``cypher_entries_of_form``): the count of ``cypher_skipped_entries`` for that
    list, without a second match."""
    size = f'CASE WHEN {prop} IS NULL THEN 0 WHEN valueType({prop}) STARTS WITH "LIST" THEN size({prop}) ELSE 1 END'
    return f"({size} - size(coalesce({kept}, [])))"


def cypher_fed_by(node: str, feed: str) -> str:
    """Cypher boolean (2026-12-24): whether the feed *feed* (a Cypher expression) has a record of the node *node*, at any
    level: its item edge (one with record entries), or the node's own ``source`` for a node without entries. An internal
    step that asks which feed gives a node asks this, never ``source`` alone, which names only the feeds of its open
    records: a restricted MITRE record is still MITRE's. ``[] + source`` reads a single value as a list."""
    return (
        f"({feed} IN coalesce([] + {node}.source, []) OR EXISTS {{ MATCH ({node})-[_fe:SOURCED_FROM]->(_fs:Source) "
        f"WHERE _fs.source_id = {feed} AND _fe.record_tlps IS NOT NULL }})"
    )


def cypher_edge_closed(rel: str) -> str:
    """Cypher boolean (2026-12-26): whether the item edge *rel* has record entries and none is open at its own level, so
    the node takes no value of them (``node_view``, class G). Read from the text of the entries (``encode``). Not the
    opposite of ``cypher_edge_open``, which asks for every record; false without entries."""
    named = " OR ".join(f'_cf_t CONTAINS \'"l":"{level}"\'' for level in sorted(PUBLIC_TLP))
    entries = f"coalesce({rel}.{RECORD_TLPS}, [])"
    return f"(size({entries}) > 0 AND none(_cf_t IN {entries} WHERE {named}))"


def cypher_closed_from(node: str, feed: str) -> str:
    """Cypher boolean (2026-12-26): whether the feed *feed* (a Cypher expression) has records of the node *node* and none
    of them is open (``cypher_edge_closed``). The node then holds none of the values the feed gave it, so a check that
    expects them leaves the node out. Never read from the node's own ``source``: a node that only lost that list is not
    closed."""
    return (
        f"EXISTS {{ MATCH ({node})-[_cf_e:SOURCED_FROM]->(_cf_s:Source) WHERE _cf_s.source_id = {feed} "
        f"AND {cypher_edge_closed('_cf_e')} }}"
    )


def cypher_left_without_source(node: str, enriched: bool = False) -> str:
    """Cypher boolean (2026-12-25): whether EdgeGuard created *node* and its last record was removed
    (``SOURCED_REMOVED_AT``; a curated claim alone is no record). The node stays in the graph, closed; a graph built from
    the records of today does not have it. *enriched*: also a node a partner created and EdgeGuard wrote on
    (``edgeguard_enriched``, true or false), which is the partner's from then on and in such a graph too. A
    ``SOURCED_FROM`` link the partner drew itself is no record (2026-12-27)."""
    owned = f"coalesce({node}.edgeguard_managed, false) = true"
    if enriched:
        owned = f"({owned} OR {node}.edgeguard_enriched IS NOT NULL)"
    return (
        f"({node}.{SOURCED_REMOVED_AT} IS NOT NULL AND {owned} "
        f"AND NOT EXISTS {{ MATCH ({node})-[_ls_e:SOURCED_FROM]->(:Source) "
        f"WHERE _ls_e.{RECORD_TLPS} IS NOT NULL OR (_ls_e.{LINK_FACTS} IS NULL AND _ls_e.edgeguard_managed = true) }})"
    )


# 2026-12-24 (S5): of the names the merge jobs folded into a node, those of nodes no surface served (only restricted
# records reported them). ``merged_from``, which the surfaces show, holds the others; no surface shows this list.
MERGED_FROM_RESTRICTED = "merged_from_restricted"


def cypher_folded_names(node: str) -> str:
    """Cypher list: every name the merge jobs folded into *node* (``merged_from`` and ``merged_from_restricted``), for
    the internal steps that find the node a folded name went to. A list APOC left as one string counts as one name."""
    return f"(coalesce([] + {node}.merged_from, []) + coalesce([] + {node}.{MERGED_FROM_RESTRICTED}, []))"


def cypher_entry_text(entry: str, key: str) -> str:
    """Cypher: the text value of the key *key* of the entry text *entry*, without a parse; null when it has no such key.
    ``encode`` escapes every quote inside a value, so ``"a":"`` and ``"e":"`` occur only as the entry's own keys."""
    return f"""split(split({entry}, '"{key}":"')[1], '"')[0]"""


def cypher_no_seen_dates(edge: str) -> str:
    """``SET`` items (2026-12-26): take the first and last times a source gives off its ``SOURCED_FROM`` *edge*. They are the
    earliest and latest of all its records, so they may be those of a record the edge no longer has."""
    return f"{edge}.source_reported_first_at = null, {edge}.source_reported_last_at = null"


def cypher_feeds(node: str) -> str:
    """Cypher list (2026-12-24): every feed that has a record of the node *node*, at any level (``cypher_fed_by``)."""
    return (
        f"apoc.coll.toSet(coalesce([] + {node}.source, []) + [({node})-[_fe:SOURCED_FROM]->(_fs:Source) "
        "WHERE _fe.record_tlps IS NOT NULL | _fs.source_id])"
    )


def cypher_edge_open(rel: str) -> str:
    """Cypher boolean: whether every record of the item edge *rel* is open at its own level and none is closed
    (2026-12-24, S5), nor cites a report that is not open (or has no node while its feed has report nodes): a reader
    without a date or value per record takes an edge's own only then. Read from the text of
    the entries, whose form is fixed (``encode``: no space, and a quote inside a value is escaped). An edge without
    entries is judged by its ``tlp``; one without either is not open."""
    levels = sorted(PUBLIC_TLP)
    named = " OR ".join(f'_eo_t CONTAINS \'"l":"{level}"\'' for level in levels)
    listed = "[" + ", ".join(f"'{level}'" for level in levels) + "]"
    cited = "".join(
        f" AND (none(_eo_f IN coalesce({rel}.source_refs, []) WHERE _eo_f STARTS WITH '{feed}:' AND NOT EXISTS {{ "
        f"MATCH (_eo_p:{label}) WHERE _eo_p.record_ref = _eo_f AND toLower(toString(_eo_p.tlp)) IN {listed} }}) "
        f"OR NOT EXISTS {{ MATCH (:{label}) }})"
        for feed, label in sorted(REPORT_LABELS.items())
    )
    return (
        f"CASE WHEN {rel}.{RECORD_TLPS} IS NULL THEN coalesce(toLower(toString({rel}.tlp)) IN {listed}, false) "
        f"ELSE all(_eo_t IN {rel}.{RECORD_TLPS} WHERE ({named}) AND NOT _eo_t CONTAINS '\"x\":') END{cited}"
    )


def encode(obj: Mapping[str, Any]) -> str:
    """The one text form of an entry (and of a prefix's object): sorted keys, compact separators, ASCII only. JSON
    escaping encodes every character (``|``, ``:``, quotes, backslashes, control and non-ASCII characters), so nothing
    is rejected and nothing is dropped. ``NaN`` and ``Infinity`` are not JSON (RFC 8259): an object holding one raises
    ``ValueError`` (2026-12-19, S1b), so a writer fails instead of storing an entry no JSON parser reads."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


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


def is_uuid_key(value: Any) -> bool:
    """Whether *value* is a record key of the uuid form: a canonical lower-case uuid, the whole text (a trailing
    newline included, unlike ``report_records.is_canonical_uuid``)."""
    return isinstance(value, str) and _UUID_KEY.fullmatch(value) is not None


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


# 2026-12-20 (owner decision): when a record entry reads as closed. A guard writes ``"x":true`` (build spec 0.2.2), but
# any ``x`` that is present and not the boolean ``false`` reads as closed: ``"true"``, ``1``, ``"false"`` as text, a
# list and ``null`` alike, as a level that is no known level reads as amber. An absent ``x`` and ``"x":false`` read as
# not closed. Every reader applies this one rule (``is_closed_entry`` in Python, ``cypher_entry_closed`` in Cypher:
# the link compiler's records and pair table, check 18f's count of closed entries); check 18f still reports every
# ``x`` that is not ``true`` (``bad_x``).
def is_closed_entry(obj: Mapping[str, Any]) -> bool:
    """Whether the parsed record entry *obj* reads as closed: it holds ``x`` and its value is not ``false``."""
    return "x" in obj and obj["x"] is not False


def cypher_entry_closed(entry: str) -> str:
    """Cypher boolean: whether the parsed record entry *entry* (a map, ``apoc.convert.fromJsonMap``) reads as closed,
    as ``is_closed_entry`` says: it holds ``x`` (a JSON ``null`` included) and its value is not ``false``."""
    return f'("x" IN keys({entry}) AND NOT coalesce({entry}.x = false, false))'


def entry_defects(text: Any, list_name: str) -> Tuple[Set[str], Optional[Dict[str, Any]]]:
    """The defects of one entry of *list_name* (``RECORD_TLPS`` or ``LINK_FACTS``), and its object when it parses.

    Defects (build spec S1-10): ``unparsable`` (not a JSON object), ``first_key_not_a``, ``bad_record_key`` (``a`` is
    neither a canonical lower-case uuid nor ``"<event>/<id>"``), ``missing_keys`` (a required key absent or null),
    ``not_canonical`` (the text is not ``encode`` of its object), ``bad_x`` (an ``x`` that is not ``true``),
    ``oversized`` (above ``MAX_ENTRY_BYTES``). 2026-12-19 (S1b, the owner's default D2): ``unknown_keys`` (a key the
    list's format does not name), ``wrong_type`` (a value of another type than its key's, ``_KEY_TYPES``; a required
    key's null is ``missing_keys``), ``unsorted_inner_list`` and ``duplicate_inner_list`` (a list value not sorted or
    with a repeat), ``empty_optional_list`` (an optional list stored as ``[]``: the writers leave it out). No value is
    judged beyond its type. 2026-12-19 (S2c): ``not_entry_form`` (not of the entry form, ``has_entry_form``: the entry
    every reader of the link compiler skips as corrupt; with ``unparsable`` (a repeated key among others),
    ``missing_keys``, ``unknown_keys`` or ``wrong_type`` (2026-12-21), or alone for a number past the form's bounds:
    more than 18 integer or 32 fraction digits, an exponent above 290; 2026-12-20, S2c follow-up: with ``oversized`` for
    a text past the parser's limit, ``MAX_ENTRY_TEXT_CHARS``, never for an entry's length alone)."""
    if list_name not in _REQUIRED:
        raise ValueError(f"entry_defects: unknown list {list_name!r}")
    defects: Set[str] = set()
    if isinstance(text, str) and _utf8_size(text) > MAX_ENTRY_BYTES:
        defects.add("oversized")
    if not has_entry_form(text, list_name):
        defects.add("not_entry_form")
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
    except (RecursionError, ValueError):
        # The parser and the encoder have separate nesting limits (on Python 3.12 the encoder still writes the deepest
        # object the parser reads, but that is not promised): an entry the encoder cannot write is not its output.
        # 2026-12-19 (S2c): nor is one holding a number the parser reads as infinity (``1e400``), which ``encode``
        # refuses (``ValueError``): a defect of the entry, not an error that stops check 18f.
        canonical = False
    if not canonical:
        defects.add("not_canonical")
    if "x" in obj and obj["x"] is not True:
        defects.add("bad_x")
    defects |= _value_defects(obj, list_name)
    return defects, obj


def _value_defects(obj: Mapping[str, Any], list_name: str) -> Set[str]:
    """The key and value defects of a parsed entry (2026-12-19, S1b, default D2; see ``entry_defects``)."""
    types = _KEY_TYPES[list_name]
    required = set(_REQUIRED[list_name])
    out: Set[str] = set()
    for key, value in obj.items():
        kind = types.get(key)
        if kind is None:
            out.add("unknown_keys")
            continue
        if kind in ("key", "x") or (value is None and key in required):
            continue
        if kind == "text":
            ok = isinstance(value, str)
        elif kind == "number":
            ok = isinstance(value, (int, float)) and not isinstance(value, bool)
        else:
            ok = isinstance(value, list) and all(isinstance(v, str) for v in value)
            if ok:
                if any(value[i] > value[i + 1] for i in range(len(value) - 1)):
                    out.add("unsorted_inner_list")
                if len(set(value)) != len(value):
                    out.add("duplicate_inner_list")
                if not value and key not in required:
                    out.add("empty_optional_list")
        if not ok:
            out.add("wrong_type")
    return out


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
    (an entry that reads as closed, ``is_closed_entry``: an ``x`` present and not ``false``; 2026-12-20) are counted,
    not defects. ``events``: the entries per MISP event (``e``; 2026-12-24)."""
    out: Dict[str, Any] = {
        "defects": {},
        "entries": 0,
        "record_keys": [],
        "large": False,
        "unknown_levels": 0,
        "closed_entries": 0,
        "events": {},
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
        if is_closed_entry(obj):
            out["closed_entries"] += 1
        event = obj.get("e")
        if isinstance(event, str):
            out["events"][event] = out["events"].get(event, 0) + 1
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


# --------------------------------------------------------------------------- the writers' side (S1b, 2026-12-19)

# The optional list keys of a record entry (sorted, distinct; absent when empty) and its optional text keys (absent
# when empty). ``x`` is only ever set by a guard (S4), never by the sync.
_RECORD_LIST_KEYS: Tuple[str, ...] = ("z", "sz", "sr", "pf", "pp", "sa")
_RECORD_TEXT_KEYS: Tuple[str, ...] = ("mf", "fs", "ls")


def _text_list(values: Any) -> List[str]:
    """The sorted distinct non-empty strings of *values* (a string counts as a one-item list; None as none)."""
    if values is None:
        return []
    if isinstance(values, str):
        values = [values]
    return sorted({str(v) for v in values if v is not None and str(v) != ""})


def record_entry(record: Mapping[str, Any]) -> str:
    """The ``record_tlps`` entry of one record map (build spec 0.2.2): ``a``, ``e``, ``l`` and ``r`` always (``r``
    may be ``[]``); every optional list sorted and distinct, and left out when empty; every optional text left out when
    empty; no other key. ``l`` is lower case. Raises ``ValueError`` when ``a`` is not a record key, ``e`` or ``l`` is
    not a string, or a value is not JSON (``encode``)."""
    a = record.get("a")
    if not is_record_key(a):
        raise ValueError("record_entry: the record key is not canonical")
    e, level = record.get("e"), record.get("l")
    if not isinstance(e, str) or not isinstance(level, str) or not level:
        raise ValueError("record_entry: e and l must be strings")
    obj: Dict[str, Any] = {"a": a, "e": e, "l": level.strip().lower(), "r": _text_list(record.get("r"))}
    for key in _RECORD_LIST_KEYS:
        values = _text_list(record.get(key))
        if values:
            obj[key] = values
    for key in _RECORD_TEXT_KEYS:
        value = record.get(key)
        if isinstance(value, str) and value:
            obj[key] = value
    return encode(obj)


def record_inputs(records: Iterable[Mapping[str, Any]]) -> Tuple[List[str], List[str]]:
    """What a writer sends for the records of one item (build spec 0.2.2): ``$recs``, the sorted entries, one per
    record key (the first record of a key is kept), and ``$rec_prefixes``, the sorted prefixes of those keys. Both are
    ``[]`` for no record."""
    by_key: Dict[str, str] = {}
    for record in records or ():
        a = record.get("a")
        if isinstance(a, str) and a not in by_key:
            by_key[a] = record_entry(record)
    return sorted(by_key.values()), sorted(record_prefix(a) for a in by_key)


_FACT_TEXT_KEYS: Tuple[str, ...] = ("t", "to", "k", "f", "e")
_FACT_KINDS: Tuple[str, ...] = ("F", "R", "C")


def fact_entry(fact: Mapping[str, Any]) -> str:
    """The ``link_facts`` entry of one fact map (build spec 0.2.3, 2026-12-19, S1b): ``a``, ``t``, ``to``, ``k``,
    ``q``, ``f``, ``r``, ``l`` and ``e`` always (``r`` sorted and distinct, may be ``[]``; ``l`` lower case); ``m``
    when a non-empty text, ``c`` when a number, ``ci`` when a non-empty list (sorted, distinct); no other key. Raises
    ``ValueError`` when ``a`` is not a record key, a required text is empty or not a string, ``q`` is not ``F``, ``R``
    or ``C``, or a value is not JSON (``encode``: ``NaN`` and ``Infinity`` included)."""
    a = fact.get("a")
    if not is_record_key(a):
        raise ValueError("fact_entry: the record key is not canonical")
    obj: Dict[str, Any] = {"a": a}
    for key in _FACT_TEXT_KEYS:
        value = fact.get(key)
        if not isinstance(value, str) or not value:
            raise ValueError(f"fact_entry: {key} must be a non-empty string")
        obj[key] = value
    kind, level = fact.get("q"), fact.get("l")
    if kind not in _FACT_KINDS:
        raise ValueError("fact_entry: q must be F, R or C")
    if not isinstance(level, str) or not level.strip():
        raise ValueError("fact_entry: l must be a non-empty string")
    obj["q"] = kind
    obj["l"] = level.strip().lower()
    obj["r"] = _text_list(fact.get("r"))
    label = fact.get("m")
    if isinstance(label, str) and label:
        obj["m"] = label
    confidence = fact.get("c")
    if isinstance(confidence, (int, float)) and not isinstance(confidence, bool):
        obj["c"] = confidence
    cited = _text_list(fact.get("ci"))
    if cited:
        obj["ci"] = cited
    return encode(obj)


def fact_inputs(facts: Iterable[Mapping[str, Any]], keys: Iterable[Any]) -> Tuple[List[str], List[str]]:
    """What a writer sends for the facts of the attributes it writes (build spec 0.2.3): ``$facts``, the sorted
    entries, one per ``fact_identity`` (the first fact of an identity is kept), and ``$fact_prefixes``, the sorted
    prefixes of the record keys *keys* (every attribute the row re-reads, with or without a fact: a re-read replaces
    all facts of its attribute, so one left with none loses them). A fact whose attribute is not among *keys* is
    not sent. Both are ``[]`` for no key."""
    wanted = sorted({k for k in keys or () if is_record_key(k)})
    allowed = set(wanted)
    seen: Set[Tuple[Any, ...]] = set()
    out: Set[str] = set()
    for fact in facts or ():
        if fact.get("a") not in allowed:
            continue
        entry = fact_entry(fact)
        identity = fact_identity(json.loads(entry))
        if identity in seen:
            continue
        seen.add(identity)
        out.add(entry)
    return sorted(out), [fact_prefix(a) for a in wanted]


def _as_utc(value: Any) -> Optional[datetime]:
    """The instant *value* names, in UTC: None for no value (None, an empty or blank string); ``ValueError`` for a
    value that names none (a string ``datetime.fromisoformat`` does not read, any other type). A value without a zone
    is UTC, as Neo4j reads a zone-less ``datetime()`` string; a date is its midnight in UTC."""
    if value is None:
        return None
    if isinstance(value, datetime):
        moment = value
    elif isinstance(value, date):
        moment = datetime(value.year, value.month, value.day)
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        moment = datetime.fromisoformat(text)
    else:
        raise ValueError("record date: not a date")
    if moment.tzinfo is None:
        return moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def _iso_second(moment: datetime) -> str:
    """``YYYY-MM-DDTHH:MM:SSZ`` of a UTC instant (fractions cut), so string order is time order."""
    return f"{moment.year:04d}-{moment.month:02d}-{moment.day:02d}T{moment.hour:02d}:{moment.minute:02d}:{moment.second:02d}Z"


def record_date(value: Any) -> Optional[str]:
    """One record date as an entry stores it (build spec 0.2.2, O-D35): *value* in UTC, ``YYYY-MM-DDTHH:MM:SSZ``,
    fractions of a second cut. None for no value; ``ValueError`` for a value that does not parse (the caller leaves it
    out and counts it, ``record_dates_unparsed``)."""
    try:
        moment = _as_utc(value)
    except (TypeError, OverflowError) as exc:  # an instant out of range in UTC
        raise ValueError("record date: out of range") from exc
    return None if moment is None else _iso_second(moment)


def record_dates(first_seen: Any, last_seen: Any, reported: Any, recorded: Any) -> Tuple[Dict[str, str], int]:
    """The ``fs`` and ``ls`` of one record (build spec 0.2.2 "Record dates") from the item's four dates: the source's
    first-seen and last-seen claims (``first_seen_at_source``, ``last_seen_at_source``), its report time
    (``reported_at``) and the MISP record time (``recorded_at``), each read by ``record_date``, composed by the edge
    rules of ``indicator_seen_dates.edge_first`` and ``edge_last`` applied to this one record: ``fs`` = first-seen,
    else the report; ``ls`` = last-seen, else the report when it is earlier than the record time, else first-seen,
    else the report. Returns the keys that have a date (``{}`` for none) and how many of the four dates did not parse
    (each left out, as if absent)."""
    unparsed = 0
    dates: List[Optional[str]] = []
    for value in (first_seen, last_seen, reported, recorded):
        try:
            dates.append(record_date(value))
        except ValueError:
            dates.append(None)
            unparsed += 1
    fsa, lsa, rep, rec = dates
    first = fsa if fsa is not None else rep
    if lsa is not None:
        last: Optional[str] = lsa
    elif rep is not None and rec is not None and rep < rec:
        last = rep
    elif fsa is not None:
        last = fsa
    else:
        last = rep
    out: Dict[str, str] = {}
    if first is not None:
        out["fs"] = first
    if last is not None:
        out["ls"] = last
    return out, unparsed
