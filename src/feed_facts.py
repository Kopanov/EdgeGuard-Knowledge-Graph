"""The list-source facts the MISP -> Neo4j sync lifts out of ``TF_META`` (2026-11-28).

``MISPWriter`` writes the feed metadata of a list-source attribute (ThreatFox, URLhaus, MalwareBazaar,
Feodo Tracker, SSL Blacklist, AbuseIPDB, VirusTotal) as one JSON block in the attribute comment,
``TF_META:{...}``. This module is the single definition of which of its keys reach the graph, where, and
by which rule:

- ``FEED_FACTS``: the registry. Each :class:`FeedFact` names the graph property, the ``TF_META`` key, the
  kind and caps of the value, the place (the source's ``SOURCED_FROM`` edge, or the Indicator node for the
  file facts), the write rule and the sources that give it.
- ``EXISTING_ITEM_KEYS``: the ``TF_META`` keys ``parse_attribute`` copied into the sync item before this
  registry, left as they are.
- ``MISP_ONLY_TF_META_KEYS``: per source, the keys that stay in MISP, each with its reason.

:func:`parse` turns one ``TF_META`` block into the edge facts, the node facts, the ThreatFox record ids
and the values it did not lift (``drops``), and :func:`fold` folds the facts of a same-source duplicate
of an indicator into the item the sync keeps. A value is never cut: a value of the wrong kind, over its
cap, or from a source outside the fact's ``sources`` is left out and counted, and MISP keeps it whole.

Write rules (``Neo4jClient.merge_indicators_batch`` builds its statement from the registry):

- ``set_when_present``: a copy that carries the fact sets it; a copy without it leaves the stored value.
- ``union_when_present``: a copy that carries the list adds its entries to the stored list.
- ``time_variant``: the values the source reported at a time, dated by the copy's ``as_of``
  (``values_as_of``). They are written as one group per edge: a dated copy whose ``as_of`` is newer than or
  equal to the edge's replaces the group (a fact missing in it is removed), an older one leaves the group,
  and an undated copy (written before ``as_of`` existed) only fills an undated edge.

Standard library only, and ``config`` is never imported: the acceptance script reads this module too.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, FrozenSet, List, Mapping, NamedTuple, Optional, Tuple

KIND_STR = "str"
KIND_URL = "url"
KIND_INT = "int"
KIND_STR_LIST = "str_list"
KIND_INT_LIST = "int_list"
KIND_DATETIME = "datetime"
KINDS = (KIND_STR, KIND_URL, KIND_INT, KIND_STR_LIST, KIND_INT_LIST, KIND_DATETIME)
LIST_KINDS = (KIND_STR_LIST, KIND_INT_LIST)

PLACE_EDGE = "edge"
PLACE_NODE = "node"

RULE_SET_WHEN_PRESENT = "set_when_present"
RULE_UNION_WHEN_PRESENT = "union_when_present"
RULE_TIME_VARIANT = "time_variant"

# Reasons of a value that is not lifted (``stats["feed_facts_dropped"]`` and the counter
# ``edgeguard_sync_feed_fact_values_dropped_total``).
DROP_TYPE = "type"  # not of the fact's kind, outside its range, or not matching its pattern
DROP_OVER_CAP = "over_cap"  # a string (or a list entry) longer than the fact's cap: skipped, never cut
DROP_LIST_CAPPED = "list_capped"  # list entries beyond the fact's item cap (the first ones in MISP's order stay)
DROP_UNEXPECTED_SOURCE = "unexpected_source"  # a registry key in a source outside the fact's sources
DROP_INCONSISTENT = "inconsistent"  # VirusTotal: more malicious verdicts than verdicts (both counts left out)
DROP_REASONS = (DROP_TYPE, DROP_OVER_CAP, DROP_LIST_CAPPED, DROP_UNEXPECTED_SOURCE, DROP_INCONSISTENT)

# The ``TF_META`` key that holds the ThreatFox record ids of a merged value; they go to ``source_refs``.
RECORD_IDS_KEY = "ioc_ids"
RECORD_IDS_SOURCE = "threatfox"

# Every list caps at the single-item writer's array cap (``neo4j_client._MAX_ARRAY_ITEMS``).
MAX_LIST_ITEMS = 50

# The canonical ids of the list sources (``source_registry``).
LIST_SOURCES = (
    "threatfox",
    "urlhaus",
    "malwarebazaar",
    "feodo_tracker",
    "ssl_blacklist",
    "abuseipdb",
    "virustotal",
)


@dataclass(frozen=True)
class FeedFact:
    """One property the sync lifts from ``TF_META``.

    ``prop``: the graph property (on the ``SOURCED_FROM`` edge, or on the Indicator node for
    ``place == "node"``); ``key``: the ``TF_META`` key; ``kind``: one of ``KINDS``; ``rule``: one of the
    ``RULE_*`` names; ``sources``: canonical source ids. Caps: ``max_chars`` (each string, or each list
    entry), ``max_items`` (lists), ``int_min`` / ``int_max`` (ints and int list entries, inclusive),
    ``pattern`` (strings, matched whole).
    """

    prop: str
    key: str
    kind: str
    place: str
    rule: str
    sources: Tuple[str, ...]
    max_chars: Optional[int] = None
    max_items: Optional[int] = None
    int_min: Optional[int] = None
    int_max: Optional[int] = None
    pattern: Optional[str] = None


_E, _N = PLACE_EDGE, PLACE_NODE
_SET, _UNION, _TV = RULE_SET_WHEN_PRESENT, RULE_UNION_WHEN_PRESENT, RULE_TIME_VARIANT
_TF = ("threatfox",)

# Caps: every live value of the test instance's MISP fits with room (2026-11-28, 248,512 list-source
# attributes): threat_type 16, threat_types entries 16, malware_family 42, families entries 42,
# malware_malpedia 74, ports 17 entries, ThreatFox tags 9 entries of up to 34 characters, URLhaus tag
# strings of up to 70 characters, reference 169, reporter 16, listing_reason 35, listing_family 22,
# file_type 28, threat_category 10 characters.
FEED_FACTS: Tuple[FeedFact, ...] = (
    FeedFact(
        "threat_type",
        "threat_type",
        KIND_STR,
        _E,
        _SET,
        ("threatfox", "urlhaus", "feodo_tracker", "ssl_blacklist"),
        max_chars=32,
    ),
    FeedFact("threat_types", "threat_types", KIND_STR_LIST, _E, _UNION, _TF, max_chars=32, max_items=MAX_LIST_ITEMS),
    FeedFact(
        "malware_family",
        "malware_family",
        KIND_STR,
        _E,
        _SET,
        ("threatfox", "malwarebazaar", "feodo_tracker"),
        max_chars=100,
    ),
    FeedFact(
        "malware_families",
        "families",
        KIND_STR_LIST,
        _E,
        _UNION,
        ("threatfox", "feodo_tracker"),
        max_chars=100,
        max_items=MAX_LIST_ITEMS,
    ),
    FeedFact("malware_malpedia", "malware_malpedia", KIND_URL, _E, _SET, _TF, max_chars=200),
    FeedFact(
        "ports",
        "ports",
        KIND_INT_LIST,
        _E,
        _UNION,
        ("threatfox", "feodo_tracker"),
        max_items=MAX_LIST_ITEMS,
        int_min=1,
        int_max=65535,
    ),
    # URLhaus gives its tags as the CSV's comma string (split on ``,``, stripped, blanks dropped);
    # ThreatFox as a list.
    FeedFact(
        "feed_tags", "tags", KIND_STR_LIST, _E, _UNION, ("threatfox", "urlhaus"), max_chars=64, max_items=MAX_LIST_ITEMS
    ),
    FeedFact(
        "reference",
        "reference",
        KIND_URL,
        _E,
        _SET,
        ("threatfox", "urlhaus", "malwarebazaar", "feodo_tracker", "ssl_blacklist"),
        max_chars=500,
    ),
    FeedFact("reporter", "reporter", KIND_STR, _E, _SET, ("threatfox", "urlhaus", "malwarebazaar"), max_chars=64),
    FeedFact("confidence_level", "confidence_level", KIND_INT, _E, _SET, _TF, int_min=0, int_max=100),
    FeedFact("listing_reason", "listing_reason", KIND_STR, _E, _SET, ("ssl_blacklist",), max_chars=100),
    FeedFact("listing_family", "listing_family", KIND_STR, _E, _SET, ("ssl_blacklist",), max_chars=100),
    FeedFact("ip_country_code", "ip_country_code", KIND_STR, _E, _SET, ("abuseipdb",), pattern=r"[A-Z]{2}"),
    FeedFact("file_type", "file_type", KIND_STR, _E, _SET, ("malwarebazaar", "virustotal"), max_chars=64),
    # Time-variant: the values of the first report, as of ``values_as_of`` (MISP never re-comments a
    # stored attribute). The Indicator's ``url_status`` follows the URLhaus edge.
    FeedFact("url_status", "url_status", KIND_STR, _E, _TV, ("urlhaus",), max_chars=32),
    FeedFact("c2_status", "c2_status", KIND_STR, _E, _TV, ("feodo_tracker",), max_chars=32),
    FeedFact(
        "abuse_confidence_score", "abuse_confidence_score", KIND_INT, _E, _TV, ("abuseipdb",), int_min=0, int_max=100
    ),
    FeedFact("detection_malicious", "detection_malicious", KIND_INT, _E, _TV, ("virustotal",), int_min=0),
    FeedFact("detection_total", "detection_total", KIND_INT, _E, _TV, ("virustotal",), int_min=0),
    FeedFact(
        "values_as_of",
        "as_of",
        KIND_DATETIME,
        _E,
        _TV,
        ("urlhaus", "feodo_tracker", "abuseipdb", "virustotal"),
    ),
    # The file facts of a hash Indicator (node properties).
    FeedFact("file_md5", "file_md5", KIND_STR, _N, _SET, ("malwarebazaar", "virustotal"), pattern=r"[0-9a-f]{32}"),
    FeedFact("file_sha1", "file_sha1", KIND_STR, _N, _SET, ("malwarebazaar", "virustotal"), pattern=r"[0-9a-f]{40}"),
    FeedFact("file_size", "file_size", KIND_INT, _N, _SET, ("virustotal",), int_min=0),
    FeedFact("threat_category", "threat_category", KIND_STR, _N, _SET, ("virustotal",), max_chars=64),
)

# The edge property that dates a copy's time-variant group.
VALUES_AS_OF = "values_as_of"
# Time-variant edge facts the Indicator node follows: after the edge's group decision the node takes the
# edge's value, so the node and the edge hold one value, dated by the edge's ``values_as_of``.
NODE_FOLLOWS_EDGE: Tuple[str, ...] = ("url_status",)
# 2026-12-24 (S5): the node property that holds the date (``VALUES_AS_OF``) of the row those facts came from.
NODE_VALUES_AS_OF = "url_status_as_of"
# URLhaus gives ``tags`` as one comma string, the other sources as a list.
_COMMA_STRING_LISTS: FrozenSet[Tuple[str, str]] = frozenset({("urlhaus", "tags")})

# The ``TF_META`` keys ``parse_attribute`` copied into the sync item before the registry (``tags`` becomes
# ``tf_tags``). Seven of them are registry keys too (``threat_type``, ``malware_family``,
# ``malware_malpedia``, ``reference``, ``reporter``, ``tags``, ``url_status``): :func:`parse` lifts them for
# the sources of their fact and ignores them, uncounted, for any other source.
EXISTING_ITEM_KEYS: Tuple[str, ...] = (
    "malware_malpedia",
    "reference",
    "tags",
    "last_seen",
    "threat_type_desc",
    "malware_family",
    "reporter",
    "attributed_to",
    "threat_type",
    "ioc_id",
    "malware_alias",
    "url_status",
    "last_online",
    "threat_label",
    "yara_rules",
    "sigma_rules",
)

# Keys that stay in MISP for every list source, with the reason.
_MISP_ONLY_EVERY_SOURCE: Dict[str, str] = {
    "threat_type_desc": "a fixed text per source: the meaning of threat_type",
    "malware_alias": "other names of the family; family names are matched against the Malware nodes",
    "attributed_to": "an attribution hint; actors come from the attribution steps",
    "ioc_id": "a record id: it goes to source_refs",
    "ioc_ids": "the record ids of a merged ThreatFox value: they go to source_refs",
    "last_seen": "the source's last report: it goes to the edge's source_reported_last_at",
    "last_online": "a date itself, kept as the node property last_online",
    "threat_label": "a node property (threat_label)",
    "yara_rules": "a node property (yara_rules)",
    "sigma_rules": "a node property (sigma_rules)",
}
MISP_ONLY_TF_META_KEYS: Dict[str, Dict[str, str]] = {source: dict(_MISP_ONLY_EVERY_SOURCE) for source in LIST_SOURCES}
# Lure file names may name a person; they stay out of the graph and of the training samples.
MISP_ONLY_TF_META_KEYS["malwarebazaar"]["file_name"] = "a lure file name, kept out of the graph"
MISP_ONLY_TF_META_KEYS["virustotal"]["meaningful_name"] = "a lure file name, kept out of the graph"
# Tags EdgeGuard builds from structured facts the registry lifts already, never the feed's own tags.
MISP_ONLY_TF_META_KEYS["feodo_tracker"]["tags"] = "labels EdgeGuard builds (c2_status:, port:, family:)"
MISP_ONLY_TF_META_KEYS["malwarebazaar"]["tags"] = "the file type EdgeGuard copies into tags (lifted as file_type)"

_BY_KEY: Dict[str, FeedFact] = {f.key: f for f in FEED_FACTS}
_BY_PROP: Dict[str, FeedFact] = {f.prop: f for f in FEED_FACTS}
_PATTERNS: Dict[str, "re.Pattern[str]"] = {f.prop: re.compile(f.pattern) for f in FEED_FACTS if f.pattern}


class ParsedFacts(NamedTuple):
    """What :func:`parse` lifts from one ``TF_META`` block."""

    edge: Dict[str, Any]
    node: Dict[str, Any]
    record_ids: List[str]
    drops: List[Tuple[str, str]]  # (graph property, reason) per value not lifted


def facts_for(source_id: str, place: Optional[str] = None) -> Tuple[FeedFact, ...]:
    """The registry entries of ``source_id`` (canonical id), in registry order; only those of ``place``
    when given."""
    return tuple(f for f in FEED_FACTS if source_id in f.sources and (place is None or f.place == place))


def fact_by_prop(prop: str) -> Optional[FeedFact]:
    """The registry entry of the graph property ``prop``."""
    return _BY_PROP.get(prop)


def edge_props() -> Tuple[str, ...]:
    """Every edge property of the registry."""
    return tuple(f.prop for f in FEED_FACTS if f.place == PLACE_EDGE)


def node_props() -> Tuple[str, ...]:
    """Every node property of the registry."""
    return tuple(f.prop for f in FEED_FACTS if f.place == PLACE_NODE)


def time_variant_props(source_id: str) -> Tuple[str, ...]:
    """The time-variant edge properties of ``source_id``, ``values_as_of`` last (empty without any)."""
    props = [f.prop for f in facts_for(source_id, PLACE_EDGE) if f.rule == RULE_TIME_VARIANT and f.prop != VALUES_AS_OF]
    return tuple(props + [VALUES_AS_OF]) if props else ()


def _is_empty(value: Any) -> bool:
    if value is None:
        return True
    if isinstance(value, str):
        return not value.strip()
    if isinstance(value, (list, tuple, dict)):
        return len(value) == 0
    return False


def _is_int(value: Any) -> bool:
    # Bools are never ints here, and floats are refused (``443.0`` is no port).
    return type(value) is int


def _int_in_range(fact: FeedFact, value: int) -> bool:
    if fact.int_min is not None and value < fact.int_min:
        return False
    return fact.int_max is None or value <= fact.int_max


def _utc_seconds(value: Any) -> Optional[str]:
    """``YYYY-MM-DDTHH:MM:SS+00:00`` for an ISO 8601 time that states its offset, else None."""
    if not isinstance(value, str):
        return None
    try:
        stamp = datetime.fromisoformat(value.strip())
    except ValueError:
        return None
    if stamp.tzinfo is None or stamp.utcoffset() is None:
        return None
    return stamp.astimezone(timezone.utc).replace(microsecond=0).isoformat()


def _typed_scalar(fact: FeedFact, value: Any, drops: List[Tuple[str, str]]) -> Optional[Any]:
    """The value of a scalar fact, or None after counting why it is not lifted."""
    if fact.kind == KIND_INT:
        if not _is_int(value) or not _int_in_range(fact, value):
            drops.append((fact.prop, DROP_TYPE))
            return None
        return value
    if fact.kind == KIND_DATETIME:
        stamp = _utc_seconds(value)
        if stamp is None:
            drops.append((fact.prop, DROP_TYPE))
        return stamp
    # str and url
    if not isinstance(value, str):
        drops.append((fact.prop, DROP_TYPE))
        return None
    if fact.kind == KIND_URL and not value.startswith(("http://", "https://")):
        drops.append((fact.prop, DROP_TYPE))
        return None
    pattern = _PATTERNS.get(fact.prop)
    if pattern is not None and not pattern.fullmatch(value):
        drops.append((fact.prop, DROP_TYPE))
        return None
    if fact.max_chars is not None and len(value) > fact.max_chars:
        drops.append((fact.prop, DROP_OVER_CAP))
        return None
    return value


def _typed_list(fact: FeedFact, value: Any, source_id: str, drops: List[Tuple[str, str]]) -> Optional[List[Any]]:
    """The entries of a list fact, distinct and in MISP's order, or None when none is lifted."""
    if (source_id, fact.key) in _COMMA_STRING_LISTS:
        if not isinstance(value, str):
            drops.append((fact.prop, DROP_TYPE))
            return None
        entries: List[Any] = [part.strip() for part in value.split(",")]
        entries = [part for part in entries if part]
    elif isinstance(value, list):
        entries = list(value)
    else:
        drops.append((fact.prop, DROP_TYPE))
        return None
    kept: List[Any] = []
    for entry in entries:
        if fact.kind == KIND_INT_LIST:
            if not _is_int(entry) or not _int_in_range(fact, entry):
                drops.append((fact.prop, DROP_TYPE))
                continue
        else:
            if not isinstance(entry, str):
                drops.append((fact.prop, DROP_TYPE))
                continue
            if not entry.strip():
                continue
            if fact.max_chars is not None and len(entry) > fact.max_chars:
                drops.append((fact.prop, DROP_OVER_CAP))
                continue
        if entry not in kept:
            kept.append(entry)
    if fact.max_items is not None and len(kept) > fact.max_items:
        drops.extend([(fact.prop, DROP_LIST_CAPPED)] * (len(kept) - fact.max_items))
        kept = kept[: fact.max_items]
    return kept or None


def parse(tf_meta: Mapping[str, Any], source_id: str) -> ParsedFacts:
    """Lift the registry facts of ``source_id`` (the canonical id of the attribute's ``source:`` tag) from
    one ``TF_META`` block.

    Each key goes through these steps, and the first that applies decides:

    1. An empty value (``""``, ``[]``, ``None``, whitespace) is absent and not counted.
    2. ThreatFox ``ioc_ids`` become ``record_ids`` (string entries; any other entry is a ``type`` drop).
    3. A registry key whose fact names ``source_id`` is typed by the fact's kind (never by its content),
       checked against its caps and lifted.
    4. A key of ``MISP_ONLY_TF_META_KEYS[source_id]`` or of ``EXISTING_ITEM_KEYS`` is ignored, uncounted.
    5. Another registry key is an ``unexpected_source`` drop; a key in no group (one an older writer
       wrote) is ignored, uncounted.

    ``as_of`` becomes ``values_as_of`` (UTC, to the second) only when it states its offset and no
    time-variant value of the copy was dropped; otherwise the copy is undated, so it never replaces a
    stored group. VirusTotal's two detection counts are both left out when ``detection_malicious`` exceeds
    ``detection_total``. Nothing raises: ``drops`` lists the (property, reason) of every value not lifted.
    """
    edge: Dict[str, Any] = {}
    node: Dict[str, Any] = {}
    record_ids: List[str] = []
    drops: List[Tuple[str, str]] = []
    as_of: Optional[str] = None
    time_variant_dropped = False
    for key, value in tf_meta.items():
        if _is_empty(value):
            continue
        if key == RECORD_IDS_KEY and source_id == RECORD_IDS_SOURCE:
            if not isinstance(value, list):
                drops.append((RECORD_IDS_KEY, DROP_TYPE))
                continue
            for entry in value:
                if not isinstance(entry, str):
                    drops.append((RECORD_IDS_KEY, DROP_TYPE))
                elif entry.strip() and entry.strip() not in record_ids:
                    record_ids.append(entry.strip())
            continue
        fact = _BY_KEY.get(key)
        if fact is None or source_id not in fact.sources:
            if key in MISP_ONLY_TF_META_KEYS.get(source_id, {}) or key in EXISTING_ITEM_KEYS:
                continue
            if fact is not None:
                drops.append((fact.prop, DROP_UNEXPECTED_SOURCE))
            continue
        before = len(drops)
        lifted: Any
        if fact.kind in LIST_KINDS:
            lifted = _typed_list(fact, value, source_id, drops)
        else:
            lifted = _typed_scalar(fact, value, drops)
        if fact.rule == RULE_TIME_VARIANT and fact.prop != VALUES_AS_OF and len(drops) > before:
            time_variant_dropped = True
        if lifted is None:
            continue
        if fact.prop == VALUES_AS_OF:
            as_of = lifted
        elif fact.place == PLACE_NODE:
            node[fact.prop] = lifted
        else:
            edge[fact.prop] = lifted
    malicious, total = edge.get("detection_malicious"), edge.get("detection_total")
    if malicious is not None and total is not None and malicious > total:
        edge.pop("detection_malicious")
        edge.pop("detection_total")
        drops.extend([("detection_malicious", DROP_INCONSISTENT), ("detection_total", DROP_INCONSISTENT)])
        time_variant_dropped = True
    if as_of is not None and not time_variant_dropped:
        edge[VALUES_AS_OF] = as_of
    return ParsedFacts(edge, node, record_ids, drops)


def fold(kept: Dict[str, Any], dup: Dict[str, Any], source_id: str) -> None:
    """Fold the facts of ``dup``, a same-source duplicate of ``kept`` in one event, into ``kept``.

    Static facts and file facts: the kept value, else the duplicate's. Lists: the union, the kept entries
    first. The time-variant group: the newer dated group wins and a dated group beats an undated one; on
    equal dates the kept group stays; two undated groups fill each other per fact, as the writer fills an
    undated edge. ``ioc_ids``: the union. A key is set only with a value, never ``[]`` or ``""``.
    """
    kept_edge = dict(kept.get("feed_facts") or {})
    dup_edge = dup.get("feed_facts") or {}
    group = time_variant_props(source_id)
    if group:
        kept_date, dup_date = kept_edge.get(VALUES_AS_OF), dup_edge.get(VALUES_AS_OF)
        if dup_date is not None and (kept_date is None or dup_date > kept_date):
            for prop in group:
                kept_edge.pop(prop, None)
                if prop in dup_edge:
                    kept_edge[prop] = dup_edge[prop]
        elif dup_date is None and kept_date is None:
            for prop in group:
                if prop not in kept_edge and prop in dup_edge:
                    kept_edge[prop] = dup_edge[prop]
    for fact in facts_for(source_id, PLACE_EDGE):
        if fact.rule == RULE_TIME_VARIANT or fact.prop not in dup_edge:
            continue
        if fact.rule == RULE_UNION_WHEN_PRESENT:
            merged = list(kept_edge.get(fact.prop) or [])
            merged.extend(x for x in dup_edge[fact.prop] if x not in merged)
            kept_edge[fact.prop] = merged
        elif fact.prop not in kept_edge:
            kept_edge[fact.prop] = dup_edge[fact.prop]
    if kept_edge:
        kept["feed_facts"] = kept_edge
    kept_node = dict(kept.get("file_facts") or {})
    for prop, value in (dup.get("file_facts") or {}).items():
        kept_node.setdefault(prop, value)
    if kept_node:
        kept["file_facts"] = kept_node
    ids = list(kept.get(RECORD_IDS_KEY) or [])
    ids.extend(x for x in (dup.get(RECORD_IDS_KEY) or []) if x not in ids)
    if ids:
        kept[RECORD_IDS_KEY] = ids
