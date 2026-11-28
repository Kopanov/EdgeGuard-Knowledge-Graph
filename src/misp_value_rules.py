"""What MISP does to an attribute value when it stores it (2026-11-28).

MISP 2.5 rewrites a value on every attribute save, before validation, in this order:

1. trims the surrounding whitespace;
2. refangs it (``ComplexTypeTool::refangValue``, the rules of ``MISP_REFANG_RULES``) for the network and e-mail
   types: ``refang_as_misp``;
3. changes its case for the types of ``CASE_NORMALISED_TYPES`` (``AttributeValidationTool::modifyBeforeValidation``):
   upper case for ``UPPER_CASED_TYPES`` (CVE ids, weaknesses, ...), lower case for the others (hashes, host names,
   domains, e-mail and IP addresses, ...), of a ``filename|<hash>`` value the hash part only: ``misp_case_on_save``;
4. normalises an ``ip-src`` / ``ip-dst`` address (the same function): a ``/32`` IPv4 or ``/128`` IPv6 block is
   stored as the bare address, and an IPv6 address is compressed, inside a CIDR block too: ``misp_ip_on_save``.

The collectors use these rules to send, compare and record a value the way MISP holds it (``collectors.misp_writer``,
``collectors.otx_collector``), and the sync to key a value a report record lists the way the graph keys the attribute
MISP made of it (``graph_member_keys.record_pair_key``). MISP's other rewrites in step 3 are not emulated: a
domain's trailing dot, an internationalised domain stored in punycode, and the rewrites of types the writer never
sends. A value those rules change shows up as an unresolved report member (``graph_member_keys``).

Standard library only.
"""

from __future__ import annotations

import ipaddress
import re
import string
from typing import Any, Tuple

# How MISP refangs a value before it stores it (MISP 2.5, ``ComplexTypeTool::REFANG_REGEX_TABLE``, applied by
# ``refangValue`` to the trimmed value on every attribute save): each rule rewrites a value of the listed types, in
# this order. The patterns are MISP's: the scheme rule only at the start of the value and ignoring case, the others
# exactly as written. Other defang forms (``(.)``, ``{.}``, ``(at)``) MISP stores as given.
MISP_REFANG_RULES: Tuple[Tuple["re.Pattern[str]", str, frozenset], ...] = (
    (re.compile(r"^(hxxp|hxtp|htxp|meow|h\[tt\]p)", re.IGNORECASE), "http", frozenset({"link", "url"})),
    (
        re.compile(r"(\[\.\]|\[dot\]|\(dot\))"),
        ".",
        frozenset(
            {"link", "url", "ip-dst", "ip-src", "domain|ip", "domain", "hostname", "email", "email-src", "email-dst"}
        ),
    ),
    (re.compile(r"\[hxxp://\]"), "http://", frozenset({"link", "url"})),
    (re.compile(r"\[@\]|\[at\]"), "@", frozenset({"email", "email-src", "email-dst"})),
    (re.compile(r"\[:\]"), ":", frozenset({"url", "link"})),
)


def refang_as_misp(misp_type: Any, value: Any) -> Any:
    """*value* refanged as MISP refangs a value of MISP type *misp_type* on save (``MISP_REFANG_RULES``):
    ``https://bashupload.com/uCiPm/SENT_Kill[.]zip`` as ``url`` is ``https://bashupload.com/uCiPm/SENT_Kill.zip``,
    the value MISP stores. A type the rules do not name, and a value that is not a string, are returned unchanged.
    MISP refangs the trimmed value; a caller passes the value it sends, trimmed."""
    if not isinstance(value, str):
        return value
    for pattern, replacement, types in MISP_REFANG_RULES:
        if misp_type in types:
            value = pattern.sub(replacement, value)
    return value


# 2026-11: the attribute types whose value MISP changes in case on save (MISP 2.5,
# ``AttributeValidationTool::modifyBeforeValidation``): hashes and other fingerprints, host names,
# domains, e-mail addresses, IP addresses (an IPv6 address is written in lower case), MAC addresses,
# UUIDs and booleans are lower-cased (of a ``filename|<hash>`` value, the hash part); CVE ids,
# weaknesses, HTTP methods, hex, IBAN / BIC and AS numbers upper-cased. MISP stores every other value
# (text, malware and threat-actor names, URLs, file names, registry keys, ...) in the case given. A
# case-insensitive comparison of every type confirmed the active ATT&CK for ICS malware "Triton" because
# the event held the deprecated "TRITON": MISP had not stored "Triton", and the loss went unreported.
# The type names are lower-cased ("as" for MISP's "AS"): the comparison reads the type case-insensitively.
CASE_NORMALISED_TYPES = frozenset(
    {
        "md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha512/224", "sha512/256",
        "sha3-224", "sha3-256", "sha3-384", "sha3-512", "ja3-fingerprint-md5", "jarm-fingerprint",
        "hassh-md5", "hasshserver-md5", "pehash", "authentihash", "vhash", "imphash", "telfhash", "tlsh",
        "cdhash", "dom-hash", "anonymised", "uuid", "boolean",
        "x509-fingerprint-md5", "x509-fingerprint-sha1", "x509-fingerprint-sha256",
        "hostname", "hostname|port", "domain", "domain|ip", "onion-address",
        "email", "email-src", "email-dst", "target-email", "whois-registrant-email",
        "ip-src", "ip-dst", "ip-src|port", "ip-dst|port", "mac-address", "mac-eui-64",
        "filename|md5", "filename|sha1", "filename|imphash", "filename|sha224", "filename|sha256",
        "filename|sha384", "filename|sha512", "filename|sha512/224", "filename|sha512/256",
        "filename|sha3-224", "filename|sha3-256", "filename|sha3-384", "filename|sha3-512",
        "filename|authentihash", "filename|vhash", "filename|pehash", "filename|tlsh",
        "vulnerability", "weakness", "http-method", "hex", "iban", "bic", "as",
    }
)  # fmt: skip

# The types of ``CASE_NORMALISED_TYPES`` that MISP upper-cases on save (CVE ids, weaknesses, ...); it
# lower-cases the others.
UPPER_CASED_TYPES = frozenset({"vulnerability", "weakness", "http-method", "hex", "iban", "bic", "as"})
assert UPPER_CASED_TYPES <= CASE_NORMALISED_TYPES

# PHP's ``strtolower`` / ``strtoupper`` change the ASCII letters only (PHP 8.2 and later; earlier PHP in the default
# C locale): a non-ASCII letter keeps its case.
_ASCII_LOWER = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)
_ASCII_UPPER = str.maketrans(string.ascii_lowercase, string.ascii_uppercase)

# MISP types whose value is ``<file name>|<hash>``: MISP lower-cases the hash part only, and only of a value with
# exactly one ``|``.
_FILENAME_HASH_PREFIX = "filename|"

# MISP's IP address types that ``misp_ip_on_save`` normalises (``AttributeValidationTool::normalizeIp``).
MISP_IP_TYPES = frozenset({"ip-src", "ip-dst"})


def _type_name(misp_type: Any) -> str:
    return misp_type.strip().lower() if isinstance(misp_type, str) else ""


def misp_case_on_save(misp_type: Any, value: Any) -> Any:
    """*value* in the case MISP stores a value of MISP type *misp_type* in (the type read case-insensitively): upper
    case for ``UPPER_CASED_TYPES``, lower case for the other ``CASE_NORMALISED_TYPES`` (of a ``filename|<hash>`` value
    with one ``|``, the hash part), ASCII letters only, as PHP changes them; any other type, and a value that is not a
    string, unchanged. MISP changes the case of the trimmed, refanged value."""
    if not isinstance(value, str):
        return value
    name = _type_name(misp_type)
    if name not in CASE_NORMALISED_TYPES:
        return value
    if name in UPPER_CASED_TYPES:
        return value.translate(_ASCII_UPPER)
    if name.startswith(_FILENAME_HASH_PREFIX):
        parts = value.split("|")
        return f"{parts[0]}|{parts[1].translate(_ASCII_LOWER)}" if len(parts) == 2 else value
    return value.translate(_ASCII_LOWER)


def _compressed_ipv6(text: str) -> str:
    """*text* as MISP writes an IPv6 address it parses (``inet_ntop``: compressed, lower case), or *text* unchanged
    when it is no IPv6 address (an IPv4 address, a value with a zone id, anything MISP's parser rejects)."""
    if ":" not in text or "%" in text:
        return text
    try:
        return ipaddress.IPv6Address(text).compressed
    except ValueError:
        return text


def misp_ip_on_save(misp_type: Any, value: Any) -> Any:
    """*value* as MISP stores an ``ip-src`` / ``ip-dst`` value (``AttributeValidationTool::normalizeIp``): an IPv6
    address compressed (``2001:DB8:0:0::1`` is ``2001:db8::1``), in a CIDR block too; a ``/32`` block of an IPv4
    address and a ``/128`` block of an IPv6 address as the bare address; an IPv4 address and any other range as
    given. Any other type, and a value that is not a string, unchanged. MISP normalises the trimmed value."""
    if not isinstance(value, str) or _type_name(misp_type) not in MISP_IP_TYPES:
        return value
    if value.find("/") > 0:
        address, prefix = value.split("/", 1)
        address = _compressed_ipv6(address)
        if (prefix == "32" and "." in value) or (prefix == "128" and ":" in value):
            return address
        return f"{address}/{prefix}"
    return _compressed_ipv6(value)


__all__ = [
    "CASE_NORMALISED_TYPES",
    "MISP_IP_TYPES",
    "MISP_REFANG_RULES",
    "UPPER_CASED_TYPES",
    "misp_case_on_save",
    "misp_ip_on_save",
    "refang_as_misp",
]
