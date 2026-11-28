"""The graph key of a MISP attribute value (2026-11-28).

The MISP -> Neo4j sync makes an ``Indicator`` node of a MISP attribute (``MISPToNeo4jSync.parse_attribute``, then
``Neo4jClient.merge_indicators_batch``), keyed by ``(indicator_type, value)``. A report record lists the pulse's
indicators as the ``(MISP type, value)`` pairs the collector sent to MISP, and links the report to those Indicators,
so the sync needs the key of the node MISP's copy of a sent value became. This module holds that key, in one place:

* ``MISP_TO_GRAPH_TYPE``: the graph ``indicator_type`` of a MISP type (``MISPToNeo4jSync.TYPE_MAPPING`` is this
  dict); ``indicator_graph_type`` adds the address rule of ``ip-src`` / ``ip-dst``, which hold IPv4 and IPv6
  addresses alike (``ioc_normalize.ip_address_type``; a value that is no address keeps the mapped ``ipv4``);
* ``indicator_graph_key(misp_type, stored_value)``: the key of the Indicator the sync makes of a value as MISP stores
  it, or None when the sync makes no Indicator of it: an empty value, one over ``EDGEGUARD_MISP_MAX_ATTR_VALUE_BYTES``
  UTF-8 bytes, the types the sync makes other nodes of (``vulnerability``, ``threat-actor``, ``malware-type``) and a
  ``text`` value that starts like an ATT&CK id (``attack_values.looks_like_attack_value``). The value is keyed by the
  graph's own rules (``node_identity.canonicalize_merge_key``): NFC and trimmed, lower case for the case-insensitive
  types (addresses, domains, hashes, ...), a URL's scheme and host in lower case;
* ``record_pair_key(misp_type, sent_value)``: the key of a value as the collector sent it. MISP's rules on save are
  applied first, as MISP applies them (``misp_value_rules``): the value trimmed, refanged (``refang_as_misp``), put in
  the case MISP stores the type in (``misp_case_on_save``) and, for ``ip-src`` / ``ip-dst``, normalised
  (``misp_ip_on_save``: ``/32`` and ``/128`` dropped, IPv6 compressed); then ``indicator_graph_key``. A record written
  before the collector sent MISP's own spelling (a defanged URL, a URL listed twice with its host in two cases) keys
  to the same Indicator as one written after;
* ``record_cve_key(value)``: a CVE id as the graph keys it (trimmed, upper case: ``normalize_cve_id_for_graph``).

Not emulated, so such a member stays unresolved (and is counted) rather than linked to a node MISP did not make of
it: a domain's trailing dot and an internationalised domain stored in punycode (MISP rewrites both), MISP's rewrites
of types the collector never sends, and MISP's drop of an attribute whose type and value equal, ignoring case, one the
event already holds (a URL or file name a later pulse lists in another case is stored once, in the first spelling).
Never ``ioc_normalize.canonicalize_lookup`` or ``ioc_normalize.refang``: those widen an analyst's lookup and would key
a value MISP stores as given (``evil(.)example``) as one it does not.

Standard library, ``node_identity``, ``ioc_normalize``, ``attack_values`` and ``misp_value_rules`` only.
"""

from __future__ import annotations

import logging
import os
from typing import Any, Dict, Optional, Set, Tuple

from attack_values import looks_like_attack_value
from ioc_normalize import MISP_IP_ATTRIBUTE_TYPES, ip_address_type
from misp_value_rules import misp_case_on_save, misp_ip_on_save, refang_as_misp
from node_identity import canonicalize_merge_key

logger = logging.getLogger(__name__)

# MISP attribute type to EdgeGuard type mapping. ``ip-dst`` / ``ip-src`` hold IPv4 and IPv6
# addresses alike: ``indicator_graph_type`` decides by the value (``ioc_normalize.ip_address_type``),
# and the ``ipv4`` here applies only to a value that is not an address. Any other type is ``unknown``.
MISP_TO_GRAPH_TYPE: Dict[str, str] = {
    "ip-dst": "ipv4",
    "ip-src": "ipv4",
    "ipv4": "ipv4",
    "ipv6": "ipv6",
    "domain": "domain",
    "hostname": "domain",
    "url": "url",
    "md5": "hash",
    "sha1": "hash",
    "sha256": "hash",
    "sha512": "hash",
    # SHA-1 fingerprint of a TLS certificate (SSL Blacklist), not a file hash (2026-10).
    "x509-fingerprint-sha1": "x509-fingerprint-sha1",
    "email-src": "email",
    "email-dst": "email",
    "vulnerability": "cve",
    "filename": "filename",
    "regkey": "registry",
    "mutex": "mutex",
    "yara": "yara",
    "sigma": "sigma",
    "snort": "snort",
    "btc": "bitcoin",
    "text": "unknown",
}

# The MISP types the sync makes another node of than an Indicator: a CVE, a ThreatActor, a Malware.
NON_INDICATOR_MISP_TYPES = frozenset({"vulnerability", "threat-actor", "malware-type"})

_MAX_ATTR_VALUE_BYTES_ENV = "EDGEGUARD_MISP_MAX_ATTR_VALUE_BYTES"
_MAX_ATTR_VALUE_BYTES_DEFAULT = 4096
_MAX_ATTR_VALUE_BYTES_FLOOR = 64
# The setting values already warned about, so a process that reads the setting in two modules warns once.
_warned_settings: Set[str] = set()


def read_max_attr_value_bytes() -> int:
    """``EDGEGUARD_MISP_MAX_ATTR_VALUE_BYTES``: the largest attribute value (UTF-8 bytes) the sync makes a node of.

    Read once per module at load (``MAX_ATTR_VALUE_BYTES``; the sync's ``_MAX_ATTR_VALUE_BYTES``), never per
    attribute (millions per baseline). A value that is no whole number is the default 4096, one below 64 is 64
    (it would refuse most legitimate values); each logs one WARNING per process.
    """
    raw = os.getenv(_MAX_ATTR_VALUE_BYTES_ENV, str(_MAX_ATTR_VALUE_BYTES_DEFAULT)).strip()
    try:
        parsed = int(raw)
    except (TypeError, ValueError):
        if raw not in _warned_settings:
            _warned_settings.add(raw)
            logger.warning(
                "EDGEGUARD_MISP_MAX_ATTR_VALUE_BYTES=%r is not an integer; using default 4096",
                raw,
            )
        return _MAX_ATTR_VALUE_BYTES_DEFAULT
    if parsed < _MAX_ATTR_VALUE_BYTES_FLOOR:
        if raw not in _warned_settings:
            _warned_settings.add(raw)
            logger.warning(
                "EDGEGUARD_MISP_MAX_ATTR_VALUE_BYTES=%d is below 64 (would refuse most legitimate values); using 64 floor",
                parsed,
            )
        return _MAX_ATTR_VALUE_BYTES_FLOOR
    return parsed


MAX_ATTR_VALUE_BYTES = read_max_attr_value_bytes()


def indicator_graph_type(misp_type: Any, value: Any) -> str:
    """The graph ``indicator_type`` of an attribute of MISP type *misp_type* (as given) and value *value*:
    ``MISP_TO_GRAPH_TYPE`` (``unknown`` for any other type); for ``ip-src`` / ``ip-dst`` the address family of the
    value (``ioc_normalize.ip_address_type``: a CIDR block or ``address|port`` counts by its address), else the
    mapped ``ipv4``."""
    if not isinstance(misp_type, str):
        return "unknown"
    graph_type = MISP_TO_GRAPH_TYPE.get(misp_type, "unknown")
    if misp_type in MISP_IP_ATTRIBUTE_TYPES:
        # 2026-10: MISP sends IPv4 and IPv6 addresses as ``ip-dst`` / ``ip-src``, so the
        # address decides; before, every IPv6 IOC was stored and exported as ``ipv4``.
        graph_type = ip_address_type(value) or graph_type
    return graph_type


def indicator_graph_key(
    misp_type: Any, stored_value: Any, *, max_value_bytes: Optional[int] = None
) -> Optional[Tuple[str, str]]:
    """``(indicator_type, value)`` of the Indicator the sync makes of a MISP attribute of type *misp_type* whose
    stored value is *stored_value*, or None when it makes none (see the module docstring). *max_value_bytes* is the
    sync's value cap (default ``MAX_ATTR_VALUE_BYTES``)."""
    if stored_value is None:
        return None
    value = str(stored_value).strip()
    if not value:
        return None
    limit = MAX_ATTR_VALUE_BYTES if max_value_bytes is None else max_value_bytes
    if len(value.encode("utf-8")) > limit:
        return None
    if isinstance(misp_type, str) and misp_type in NON_INDICATOR_MISP_TYPES:
        return None
    if misp_type == "text" and looks_like_attack_value(value):
        return None
    graph_type = indicator_graph_type(misp_type, value)
    key = canonicalize_merge_key("Indicator", {"indicator_type": graph_type, "value": value})
    graph_value = key.get("value")
    if not isinstance(graph_value, str) or not graph_value:
        return None
    return graph_type, graph_value


def misp_value_on_save(misp_type: Any, sent_value: Any) -> Any:
    """*sent_value* as MISP stores a value of MISP type *misp_type* sent so (``misp_value_rules``): trimmed,
    refanged, in the type's case and, for ``ip-src`` / ``ip-dst``, normalised. A value that is not a string is
    returned as given."""
    if not isinstance(sent_value, str):
        return sent_value
    value = refang_as_misp(misp_type, sent_value.strip())
    return misp_ip_on_save(misp_type, misp_case_on_save(misp_type, value))


def record_pair_key(
    misp_type: Any, sent_value: Any, *, max_value_bytes: Optional[int] = None
) -> Optional[Tuple[str, str]]:
    """``(indicator_type, value)`` of the Indicator a report record's pair ``[misp_type, sent_value]`` names: the key
    of the value MISP stores for it (``misp_value_on_save``, then ``indicator_graph_key``), or None when the sync
    makes no Indicator of that value (a ``vulnerability`` pair among them: it is a CVE). A value that is not a string
    has no key."""
    if not isinstance(sent_value, str):
        return None
    return indicator_graph_key(misp_type, misp_value_on_save(misp_type, sent_value), max_value_bytes=max_value_bytes)


def record_cve_key(value: Any) -> Optional[str]:
    """A CVE id as the graph keys ``CVE.cve_id``: trimmed and upper case (``normalize_cve_id_for_graph``), or None
    for no id (None, empty or whitespace only)."""
    if value is None:
        return None
    text = str(value).strip()
    return text.upper() if text else None


__all__ = [
    "MAX_ATTR_VALUE_BYTES",
    "MISP_TO_GRAPH_TYPE",
    "NON_INDICATOR_MISP_TYPES",
    "indicator_graph_key",
    "indicator_graph_type",
    "misp_value_on_save",
    "read_max_attr_value_bytes",
    "record_cve_key",
    "record_pair_key",
]
