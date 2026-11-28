"""MISP's rules on save in one light module (2026-11-28; build spec PR5-1).

``misp_value_rules`` holds what MISP 2.5 does to an attribute value when it stores it: the refang table
(``ComplexTypeTool::refangValue``), the types whose case it changes and which of them it upper-cases, and the IP
normalisation of ``ip-src`` / ``ip-dst`` (``AttributeValidationTool::modifyBeforeValidation`` / ``normalizeIp``). The
MISP writer and the OTX collector used to define the first three themselves; they now re-export the module's objects
under their old names, so a rule has one definition.

MISP's case and IP rules cannot be captured read-only on recorded data (no live record pair has a mixed-case hash,
domain or e-mail address, an IPv6 address or a CIDR block; build notes of 2026-11-28), so the values below are
constructed: documentation addresses (RFC 5737, RFC 3849) and invented names.
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path

import pytest

TESTS = Path(__file__).resolve().parent
SRC = TESTS.parent / "src"
for _p in (SRC, TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import misp_value_rules as mvr  # noqa: E402
from collectors import misp_writer as mw  # noqa: E402
from collectors import otx_collector as oc  # noqa: E402

# --------------------------------------------------------------------------- one definition, old names kept


def test_the_old_names_are_the_module_s_objects():
    assert mw._MISP_REFANG_RULES is mvr.MISP_REFANG_RULES
    assert mw.refang_as_misp is mvr.refang_as_misp
    assert mw._CASE_NORMALISED_TYPES is mvr.CASE_NORMALISED_TYPES
    assert oc._CASE_NORMALISED_TYPES is mvr.CASE_NORMALISED_TYPES
    assert oc._UPPER_CASED_TYPES is mvr.UPPER_CASED_TYPES
    assert oc.refang_as_misp is mvr.refang_as_misp


def test_the_upper_cased_types_are_case_normalised_types():
    assert mvr.UPPER_CASED_TYPES <= mvr.CASE_NORMALISED_TYPES
    assert {"vulnerability", "weakness"} <= mvr.UPPER_CASED_TYPES
    assert {"md5", "sha256", "domain", "hostname", "email-src", "ip-dst"} <= mvr.CASE_NORMALISED_TYPES - (
        mvr.UPPER_CASED_TYPES
    )


def _assigned_names(path: Path) -> set:
    tree = ast.parse(path.read_text("utf-8"))
    names = set()
    for node in tree.body:
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if isinstance(target, ast.Name) and not isinstance(node.value, ast.Name):
                    names.add(target.id)
        elif isinstance(node, ast.FunctionDef):
            names.add(node.name)
    return names


@pytest.mark.parametrize(
    "path", [SRC / "collectors" / "misp_writer.py", SRC / "collectors" / "otx_collector.py"], ids=lambda p: p.name
)
def test_the_rules_are_defined_only_in_misp_value_rules(path):
    """The writer and the collector bind the old names to the module's objects (a plain name on the right-hand
    side); none of them defines a table or the refang function again."""
    defined = _assigned_names(path)
    assert not defined & {"_MISP_REFANG_RULES", "_CASE_NORMALISED_TYPES", "_UPPER_CASED_TYPES", "refang_as_misp"}


# --------------------------------------------------------------------------- the case MISP stores a value in


@pytest.mark.parametrize(
    "misp_type, value, stored",
    [
        ("md5", "E55ADC77DA695DF375AB985469B5E5E4", "e55adc77da695df375ab985469b5e5e4"),
        ("sha256", "AB" * 32, "ab" * 32),
        ("domain", "EVIL.Example", "evil.example"),
        ("hostname", "WWW.Evil.Example", "www.evil.example"),
        ("email-src", "Ops@Evil.Example", "ops@evil.example"),
        ("ip-dst", "2001:DB8::1", "2001:db8::1"),
        ("vulnerability", "cve-2026-0001", "CVE-2026-0001"),
        ("weakness", "cwe-79", "CWE-79"),
        ("http-method", "get", "GET"),
        # The type is read case-insensitively (MISP's ``AS`` is ``as`` in the table).
        ("Vulnerability", "cve-2026-0001", "CVE-2026-0001"),
        ("Domain", "EVIL.example", "evil.example"),
        # Of a ``filename|<hash>`` value, the hash part only.
        (
            "filename|md5",
            "Invoice.PDF.exe|E55ADC77DA695DF375AB985469B5E5E4",
            "Invoice.PDF.exe|e55adc77da695df375ab985469b5e5e4",
        ),
        ("filename|sha256", "a|b|C", "a|b|C"),
        # PHP changes ASCII letters only.
        ("email-src", "Ärger@Evil.Example", "Ärger@evil.example"),
    ],
)
def test_a_value_is_put_in_the_case_misp_stores_it_in(misp_type, value, stored):
    assert mvr.misp_case_on_save(misp_type, value) == stored


@pytest.mark.parametrize(
    "misp_type, value",
    [
        ("url", "HTTP://Evil.Example/Path"),
        ("text", "Global\\MuTeX"),
        ("filename", "Invoice.PDF.exe"),
        ("threat-actor", "APT28"),
        ("regkey", "HKLM\\Software\\X"),
        ("btc", "1BoatSLRHtKNngkdXEeobR76b53LETtpyT"),
        (None, "ABC"),
    ],
)
def test_a_value_of_a_type_misp_keeps_in_its_case_is_unchanged(misp_type, value):
    assert mvr.misp_case_on_save(misp_type, value) == value


def test_a_value_that_is_not_a_string_is_returned_as_given_by_the_case_rule():
    assert mvr.misp_case_on_save("md5", None) is None and mvr.misp_case_on_save("md5", 5) == 5


# --------------------------------------------------------------------------- the IP normalisation


@pytest.mark.parametrize(
    "misp_type, value, stored",
    [
        ("ip-dst", "2001:0DB8:0000:0000:0000:0000:0000:0001", "2001:db8::1"),
        ("ip-src", "2001:db8:0:0:0:0:0:1", "2001:db8::1"),
        ("ip-dst", "2001:0db8:0000::/48", "2001:db8::/48"),
        ("ip-dst", "2001:DB8::1/128", "2001:db8::1"),
        ("ip-dst", "198.51.100.7/32", "198.51.100.7"),
        ("ip-src", "198.51.100.0/24", "198.51.100.0/24"),
        # A /32 block of an IPv6 address is a network; a /128 of an IPv4 address MISP keeps as given.
        ("ip-dst", "2001:db8::/32", "2001:db8::/32"),
        ("ip-dst", "198.51.100.7/128", "198.51.100.7/128"),
        ("ip-dst", "198.51.100.7", "198.51.100.7"),
        ("ip-dst", "::ffff:198.51.100.7", "::ffff:198.51.100.7"),
        # Values MISP's IPv6 parser does not take are kept as given.
        ("ip-dst", "fe80::1%eth0", "fe80::1%eth0"),
        ("ip-dst", "dead:beef", "dead:beef"),
        ("ip-dst", "not-an-address", "not-an-address"),
    ],
)
def test_an_address_is_normalised_as_misp_stores_it(misp_type, value, stored):
    assert mvr.misp_ip_on_save(misp_type, value) == stored


@pytest.mark.parametrize("misp_type", ["domain", "url", "ip-dst|port", "text", None])
def test_only_ip_src_and_ip_dst_are_normalised(misp_type):
    assert mvr.misp_ip_on_save(misp_type, "2001:DB8:0:0::1/128") == "2001:DB8:0:0::1/128"


def test_a_value_that_is_not_a_string_is_returned_as_given_by_the_ip_rule():
    assert mvr.misp_ip_on_save("ip-dst", None) is None and mvr.misp_ip_on_save("ip-dst", 5) == 5
