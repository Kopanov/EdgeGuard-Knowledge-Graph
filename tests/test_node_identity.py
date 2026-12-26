"""Unit tests for src/node_identity.py — deterministic per-node UUIDs.

Three things this module guarantees, all asserted here:

1. **Determinism** — same (label, natural_key) → same UUID across runs.
2. **Cross-system parity** — the UUID returned by ``compute_node_uuid`` is
   exactly the suffix of the STIX SDO id produced by
   ``stix_exporter._deterministic_id`` for the same logical entity. This is
   what makes the local-Neo4j ↔ STIX-bundle round-trip work without joins.
3. **Sensible canonicalization rules** — label case and the case of a
   natural-key value do not matter, missing-key fallback is stable.
"""

from __future__ import annotations

import os
import re
import sys
from unittest.mock import MagicMock

import pytest

_SRC = os.path.join(os.path.dirname(__file__), "..", "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from stub_cleanup import drop_modules_for_test  # noqa: E402

from node_identity import (  # noqa: E402
    EDGEGUARD_NODE_UUID_NAMESPACE,
    NEO4J_TO_STIX_TYPE,
    canonical_node_key,
    compute_node_uuid,
    edge_endpoint_uuids,
    natural_key_props,
    supported_labels,
)

# ---------------------------------------------------------------------------
# Determinism
# ---------------------------------------------------------------------------


def test_compute_node_uuid_is_deterministic_across_calls():
    u1 = compute_node_uuid("Indicator", {"indicator_type": "ipv4", "value": "1.2.3.4"})
    u2 = compute_node_uuid("Indicator", {"indicator_type": "ipv4", "value": "1.2.3.4"})
    assert u1 == u2


def test_compute_node_uuid_differs_for_different_labels():
    same_key = {"name": "Emotet"}
    u_mal = compute_node_uuid("Malware", same_key)
    u_act = compute_node_uuid("ThreatActor", same_key)
    assert u_mal != u_act, "different labels must produce different uuids"


def test_compute_node_uuid_differs_for_different_natural_keys():
    u1 = compute_node_uuid("Indicator", {"indicator_type": "ipv4", "value": "1.2.3.4"})
    u2 = compute_node_uuid("Indicator", {"indicator_type": "domain", "value": "1.2.3.4"})
    assert u1 != u2, "different indicator_type must produce different uuid"


# ---------------------------------------------------------------------------
# Canonicalization rules
# ---------------------------------------------------------------------------


def test_label_case_and_whitespace_tolerated():
    """Defensive: callers passing 'Indicator' / 'indicator' / ' Indicator '
    should all produce the same uuid (the natural-key UNIQUE constraint
    is case-insensitive on the label side anyway)."""
    canonical = compute_node_uuid("Indicator", {"indicator_type": "ipv4", "value": "1.2.3.4"})
    assert compute_node_uuid("indicator", {"indicator_type": "ipv4", "value": "1.2.3.4"}) == canonical
    assert compute_node_uuid(" Indicator ", {"indicator_type": "ipv4", "value": "1.2.3.4"}) == canonical


def test_the_case_of_a_natural_key_value_does_not_change_the_uuid():
    """As in the STIX export, whose ids hash the key in lower case: a node and its STIX object share one uuid."""
    assert compute_node_uuid("Malware", {"name": "emotet"}) == compute_node_uuid("Malware", {"name": "Emotet"})


def test_missing_key_falls_back_deterministically():
    """A node MERGE with an empty natural-key dict shouldn't crash; it should
    produce a stable uuid via the __missing__ fallback (same logic as
    _deterministic_id in stix_exporter.py)."""
    u1 = compute_node_uuid("Indicator", {})
    u2 = compute_node_uuid("Indicator", {})
    assert u1 == u2
    # And the missing-fallback uuid must NOT equal any populated-key uuid.
    assert u1 != compute_node_uuid("Indicator", {"indicator_type": "ipv4", "value": "1.2.3.4"})


def test_canonical_node_key_format_is_lowercased_and_typed():
    """Frozen contract — DO NOT change without a graph-wide migration."""
    assert canonical_node_key("Indicator", {"indicator_type": "ipv4", "value": "203.0.113.5"}) == (
        "indicator:ipv4|203.0.113.5"
    )
    # An Indicator's value as its node stores it: the host of a URL lowercased, its path as given.
    url = {"indicator_type": "URL", "value": " HTTP://Example.COM/Set.exe?a|b%7C "}
    assert canonical_node_key("Indicator", url) == "indicator:url|http://example.com/Set.exe?a|b%7C"
    assert canonical_node_key("Indicator", {"indicator_type": "sha256", "value": "AB12"}) == "indicator:sha256|ab12"
    assert canonical_node_key("Indicator", {"indicator_type": "url"}) == "indicator:url|"
    # ThreatActor → STIX intrusion-set (MITRE convention).
    assert canonical_node_key("ThreatActor", {"name": "APT28"}) == "intrusion-set:apt28"
    # Technique → STIX attack-pattern.
    assert canonical_node_key("Technique", {"mitre_id": "T1059"}) == "attack-pattern:t1059"
    # Vulnerability + CVE share the same STIX type → same canonical.
    assert canonical_node_key("Vulnerability", {"cve_id": "CVE-2024-1234"}) == "vulnerability:cve-2024-1234"
    assert canonical_node_key("CVE", {"cve_id": "CVE-2024-1234"}) == "vulnerability:cve-2024-1234"


# ---------------------------------------------------------------------------
# Cross-system parity with STIX exporter (the load-bearing claim)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "label,key_dict,stix_type,stix_natural_key_string",
    [
        ("Indicator", {"indicator_type": "ipv4", "value": "203.0.113.5"}, "indicator", "ipv4|203.0.113.5"),
        ("Malware", {"name": "Emotet"}, "malware", "Emotet"),
        ("ThreatActor", {"name": "APT28"}, "intrusion-set", "APT28"),
        ("Technique", {"mitre_id": "T1059"}, "attack-pattern", "T1059"),
        ("Vulnerability", {"cve_id": "CVE-2024-1234"}, "vulnerability", "CVE-2024-1234"),
        # CVE + Vulnerability map to the same STIX type → same UUID.
        ("CVE", {"cve_id": "CVE-2024-1234"}, "vulnerability", "CVE-2024-1234"),
        ("Sector", {"name": "healthcare"}, "identity", "healthcare"),
        ("Campaign", {"name": "OperationPawnStorm"}, "campaign", "OperationPawnStorm"),
        # 2026-11-07: both report labels map to STIX ``report``; the key is the record's source_refs string.
        (
            "ThreatReport",
            {"record_ref": "alienvault_otx:6abf0b86fb14812f2dc84fb2"},
            "report",
            "alienvault_otx:6abf0b86fb14812f2dc84fb2",
        ),
        ("VulnerabilityAdvisory", {"record_ref": "cisa_ics:ICSA-26-281-01"}, "report", "cisa_ics:ICSA-26-281-01"),
        # NOTE: Tool is intentionally absent. stix_exporter._deterministic_id
        # uses Tool.name for the STIX SDO id, but Neo4j keys Tool by mitre_id
        # (UNIQUE constraint). UUID parity for Tool requires a follow-up to
        # reconcile the natural-key choice — documented in node_identity.py
        # (_LABEL_NATURAL_KEY_FIELDS) and MIGRATIONS.md.
    ],
)
def test_neo4j_uuid_equals_stix_sdo_id_uuid_portion(label, key_dict, stix_type, stix_natural_key_string):
    """The UUID portion of a STIX SDO id MUST equal the corresponding Neo4j
    n.uuid for the same logical entity. This is the cross-system traceability
    contract — a STIX bundle leaving EdgeGuard for ResilMesh and the source
    Neo4j node share an identifier."""
    from stix_exporter import _deterministic_id

    neo4j_uuid = compute_node_uuid(label, key_dict)
    stix_id = _deterministic_id(stix_type, stix_natural_key_string)
    assert stix_id == f"{stix_type}--{neo4j_uuid}", (
        f"parity break for {label}/{key_dict}: neo4j_uuid={neo4j_uuid} stix_id={stix_id}"
    )


def test_sector_stix_parity_end_to_end(monkeypatch):
    """PR #34 round 22 (multi-agent UUID audit, HIGH): the parametrized
    parity test above only exercises ``_deterministic_id`` directly with a
    hand-crafted ``stix_natural_key_string``. It does NOT drive the actual
    production helper ``_sector_sdo`` — which previously prepended
    ``sector|`` to the natural key, breaking parity while the parametrized
    test still passed (it was passing the WITHOUT-prefix form to
    _deterministic_id, masking the production divergence).

    This test closes the gap by driving ``_sector_sdo`` end-to-end: it
    builds the actual STIX SDO that the exporter would emit, extracts the
    UUID portion of the SDO's ``id``, and asserts it equals
    ``compute_node_uuid("Sector", {"name": ...})``. A future regression
    that re-adds a prefix anywhere along the path will fail this test."""
    import importlib

    drop_modules_for_test(monkeypatch, "stix_exporter")
    stix_exporter = importlib.import_module("stix_exporter")

    # Bypass the heavy __init__ — _sector_sdo is a pure function on props.
    exporter = stix_exporter.StixExporter.__new__(stix_exporter.StixExporter)

    for sector_name in ("healthcare", "energy", "finance", "global"):
        sdo = exporter._sector_sdo({"name": sector_name})
        # SDO id form: ``identity--<uuid>``.
        sdo_id = sdo["id"]
        assert sdo_id.startswith("identity--"), f"expected identity-- prefix, got {sdo_id!r}"
        sdo_uuid = sdo_id.split("--", 1)[1]

        neo4j_uuid = compute_node_uuid("Sector", {"name": sector_name})
        assert sdo_uuid == neo4j_uuid, (
            f"Sector parity break for {sector_name!r}: "
            f"_sector_sdo emitted UUID {sdo_uuid}, but compute_node_uuid returned {neo4j_uuid}. "
            "Likely cause: _sector_sdo is wrapping the name in a prefix (e.g. 'sector|') again."
        )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def test_uuid_for_helper_was_removed():
    """PR #33 round 16 (bugbot LOW): the ``uuid_for`` convenience wrapper
    had ZERO production callers — every merger constructs the natural-key
    dict explicitly and calls ``compute_node_uuid`` directly. The wrapper
    only added public-API surface. This test pins the deletion so a future
    contributor doesn't reintroduce dead code."""
    import node_identity as _ni

    assert not hasattr(_ni, "uuid_for"), (
        "uuid_for was deleted in round 16 — call compute_node_uuid(label, key_dict) directly. "
        "If this assertion fires, the dead helper has been re-added."
    )


def test_edge_endpoint_uuids_returns_pair():
    """Sanity check on the convenience helper that powers every edge MERGE
    in neo4j_client.py — must produce stable, label-aware uuids for both
    endpoints."""
    src, trg = edge_endpoint_uuids(
        "Indicator",
        {"indicator_type": "ipv4", "value": "1.2.3.4"},
        "Malware",
        {"name": "Emotet"},
    )
    assert src == compute_node_uuid("Indicator", {"indicator_type": "ipv4", "value": "1.2.3.4"})
    assert trg == compute_node_uuid("Malware", {"name": "Emotet"})


def test_natural_key_props_returns_documented_tuple():
    assert natural_key_props("Indicator") == ("indicator_type", "value")
    assert natural_key_props("Malware") == ("name",)
    assert natural_key_props("CVE") == ("cve_id",)
    assert natural_key_props("ThreatReport") == natural_key_props("VulnerabilityAdvisory") == ("record_ref",)
    with pytest.raises(KeyError):
        natural_key_props("UnknownLabel")


def test_supported_labels_covers_all_uniques():
    """Every label the schema setup makes unique has a natural key, the same properties: without one its nodes get no
    uuid, and with another key two of them could get the same."""
    from neo4j_client import Neo4jClient

    client = Neo4jClient.__new__(Neo4jClient)
    client.driver = MagicMock()
    created, errors = client.create_constraints()
    session = client.driver.session.return_value.__enter__.return_value
    statements = [str(call.args[0]) for call in session.run.call_args_list if "CREATE CONSTRAINT" in str(call.args[0])]
    unique = re.compile(r"FOR \((\w+):(\w+)\) REQUIRE \((.+)\) IS UNIQUE$")
    found = [unique.search(statement) for statement in statements]
    assert errors == 0 and created == len(found) > 15 and all(found)
    keys = {m[2]: {prop.strip().removeprefix(f"{m[1]}.") for prop in m[3].split(",")} for m in found if m}
    assert {label: set(natural_key_props(label)) if label in supported_labels() else None for label in keys} == keys
    assert "Vulnerability" in supported_labels(), "no key in the graph, but the STIX object of a CVE is keyed by it"


# ---------------------------------------------------------------------------
# Frozen namespace (do NOT change)
# ---------------------------------------------------------------------------


def test_namespace_is_frozen():
    """Changing this namespace would invalidate every uuid in every running
    Neo4j and every STIX bundle ever shipped to ResilMesh — fail loudly if
    someone tries."""
    assert str(EDGEGUARD_NODE_UUID_NAMESPACE) == "5f2e1f9a-6a1b-5e0f-9b25-ed9ea2d574cb"


def test_report_uuids_are_pinned():
    """2026-11-07: the uuid of a report record is its MISP Event Report's uuid, its graph node's uuid and the uuid of
    its STIX ``report--<uuid>``. MISP keeps the uuid of every report written, so a change of these values would
    orphan every stored report (each would be written again under a new uuid). Frozen: one OTX and one CISA ICS
    reference."""
    assert NEO4J_TO_STIX_TYPE["ThreatReport"] == NEO4J_TO_STIX_TYPE["VulnerabilityAdvisory"] == "report"
    otx = compute_node_uuid("ThreatReport", {"record_ref": "alienvault_otx:6abf0b86fb14812f2dc84fb2"})
    ics = compute_node_uuid("VulnerabilityAdvisory", {"record_ref": "cisa_ics:ICSA-26-281-01"})
    assert otx == "41646198-5449-5283-bf27-6f3813e5f708"
    assert ics == "17ff328c-07c3-5786-9cac-e09357433faa"
    assert canonical_node_key("VulnerabilityAdvisory", {"record_ref": "cisa_ics:ICSA-26-281-01"}) == (
        "report:cisa_ics:icsa-26-281-01"
    )
    # the label does not enter the uuid: a rename of either label leaves MISP untouched
    assert compute_node_uuid("VulnerabilityAdvisory", {"record_ref": "alienvault_otx:6abf0b86fb14812f2dc84fb2"}) == otx


def test_neo4j_to_stix_type_map_is_frozen_for_threat_intel_core():
    """Changing these mappings would break the STIX-side cross-system parity.
    Frozen for the threat-intel core; topology labels are allowed to evolve."""
    assert NEO4J_TO_STIX_TYPE["Indicator"] == "indicator"
    assert NEO4J_TO_STIX_TYPE["Malware"] == "malware"
    assert NEO4J_TO_STIX_TYPE["ThreatActor"] == "intrusion-set"
    assert NEO4J_TO_STIX_TYPE["Technique"] == "attack-pattern"
    assert NEO4J_TO_STIX_TYPE["Vulnerability"] == "vulnerability"
    assert NEO4J_TO_STIX_TYPE["CVE"] == "vulnerability"  # same SDO type
    assert NEO4J_TO_STIX_TYPE["Tool"] == "tool"
    assert NEO4J_TO_STIX_TYPE["Sector"] == "identity"
    assert NEO4J_TO_STIX_TYPE["Campaign"] == "campaign"


# ---------------------------------------------------------------------------
# Round 25 — red-team adversarial canonicalization fixes
# ---------------------------------------------------------------------------


def test_pipe_separator_escape_eliminates_collision():
    """PR #34 round 25 (red-team, HIGH): the Indicator canonical string uses
    ``|`` as the field separator. Before round 25,
    ``Indicator(type="ipv4|x", value="y")`` and
    ``Indicator(type="ipv4", value="x|y")`` BOTH rendered as ``"ipv4|x|y"``
    → identical canonical → identical uuid → silent collision of two
    logically distinct entities.

    Fix: ``canonicalize_field_value`` replaces ``|`` with ``%7C`` in the
    type BEFORE joining, so the first ``|`` ends it and the joined form is
    unambiguous. The value stays as it is (2026-12-26), so a URL with
    ``|`` and one with ``%7C`` are two ids as they are two nodes."""
    from node_identity import compute_node_uuid

    u1 = compute_node_uuid("Indicator", {"indicator_type": "ipv4|x", "value": "y"})
    u2 = compute_node_uuid("Indicator", {"indicator_type": "ipv4", "value": "x|y"})
    assert u1 != u2, (
        "pipe-separator collision not eliminated — Indicator canonical must escape '|' in the type "
        "so distinct (type, value) pairs produce distinct uuids"
    )
    piped, encoded = (
        compute_node_uuid("Indicator", {"indicator_type": "url", "value": f"http://a.example/{v}"})
        for v in ("a|b", "a%7Cb")
    )
    assert piped != encoded

    # Common-case (no pipe) uuids must be UNCHANGED by the escape — this is
    # a backward-compatibility contract. If this fails, every existing
    # Indicator in production gets a new uuid at next MERGE.
    u_common = compute_node_uuid("Indicator", {"indicator_type": "ipv4", "value": "203.0.113.5"})
    # Frozen uuid from PR #33 round 10 era — must not change across round 25.
    assert u_common == "6ca3af4a-4bf1-57c9-846d-ec8f80861fd0", (
        "common-case Indicator uuid diverged — round-25 escape must be backward-compatible for values without '|'"
    )


def test_whitespace_is_stripped_in_canonical():
    """PR #34 round 25 (red-team, MEDIUM): upstream feeds occasionally
    deliver values with trailing/leading whitespace (``"APT 28 "`` vs
    ``"APT 28"``). Before round 25 these produced DIFFERENT uuids,
    creating duplicate-but-divergent-uuid nodes for the same logical
    entity.

    Fix: ``canonicalize_field_value`` calls ``.strip()`` before hashing."""
    from node_identity import compute_node_uuid

    u1 = compute_node_uuid("Malware", {"name": "APT 28"})
    u2 = compute_node_uuid("Malware", {"name": "APT 28 "})
    u3 = compute_node_uuid("Malware", {"name": "  APT 28"})
    u4 = compute_node_uuid("Malware", {"name": "\tAPT 28\n"})
    assert u1 == u2 == u3 == u4, (
        "whitespace-different inputs must produce the same uuid after strip — "
        f"got {u1[:8]} / {u2[:8]} / {u3[:8]} / {u4[:8]}"
    )
    # Internal whitespace must be preserved (only leading/trailing trimmed).
    u_no_space = compute_node_uuid("Malware", {"name": "APT28"})
    assert u1 != u_no_space, "internal whitespace is semantic — strip must only trim edges"


def test_unicode_nfc_normalization():
    """PR #34 round 25 (red-team, MEDIUM): Unicode has multiple visually-
    identical byte sequences (NFC vs NFD). ``"Café"`` can be 4 codepoints
    (NFC: C-a-f-é) or 5 (NFD: C-a-f-e-´ with combining accent). Same
    glyphs, different bytes, different uuids under naive hashing.

    Fix: ``canonicalize_field_value`` applies ``unicodedata.normalize("NFC", ...)``
    so both forms collapse to the same uuid."""
    import unicodedata

    from node_identity import compute_node_uuid

    nfc = "Café"  # single é codepoint
    nfd = unicodedata.normalize("NFD", nfc)
    assert nfc != nfd, "precondition: NFC and NFD forms must differ at the byte level"
    u_nfc = compute_node_uuid("Malware", {"name": nfc})
    u_nfd = compute_node_uuid("Malware", {"name": nfd})
    assert u_nfc == u_nfd, (
        f"NFC/NFD forms of visually-identical '{nfc}' must produce same uuid; got {u_nfc[:8]} vs {u_nfd[:8]}"
    )


def test_canonicalize_field_value_handles_none_preserves_falsy():
    """Regression pin for PR #33 round 4: ``canonicalize_field_value``
    must treat only ``None`` as "missing" — falsy values like 0, False,
    0.0 are legitimate (port=0 is a valid NetworkService) and must NOT
    collapse to empty string."""
    from node_identity import canonicalize_field_value

    assert canonicalize_field_value(None) == "", "None must collapse to empty string"
    assert canonicalize_field_value(0) == "0", "port=0 (int) must NOT collapse to empty"
    assert canonicalize_field_value(False) == "False", "False must NOT collapse to empty"
    assert canonicalize_field_value(0.0) == "0.0", "0.0 must NOT collapse to empty"
    assert canonicalize_field_value("") == "", "explicit empty string stays empty"


def test_stix_parity_holds_for_edge_case_inputs():
    """Round 25 adversarial inputs must preserve STIX↔Neo4j parity.
    The ``_deterministic_id`` helper in stix_exporter.py applies the same
    NFC+strip normalization as ``canonicalize_field_value`` so uuids
    converge for edge-case inputs."""
    from node_identity import compute_node_uuid
    from stix_exporter import _deterministic_id, _stix_ref_for

    # Edge case 1: pipe or upper case in an indicator's value
    for key in (
        {"indicator_type": "ipv4", "value": "x|y"},
        {"indicator_type": "url", "value": "http://Twizt.net/Installed"},
    ):
        n1 = compute_node_uuid("Indicator", key)
        assert _stix_ref_for("Indicator", key) == f"indicator--{n1}", "STIX parity broken for an Indicator"

    # Edge case 2: whitespace in malware name
    n2 = compute_node_uuid("Malware", {"name": "APT 28 "})
    s2 = _deterministic_id("malware", "APT 28 ")
    assert n2 == s2.split("--", 1)[1], "STIX parity broken for whitespace malware name"

    # Edge case 3: NFD unicode
    import unicodedata

    nfd = unicodedata.normalize("NFD", "Café")
    n3 = compute_node_uuid("Malware", {"name": nfd})
    s3 = _deterministic_id("malware", nfd)
    assert n3 == s3.split("--", 1)[1], "STIX parity broken for NFD unicode malware name"
