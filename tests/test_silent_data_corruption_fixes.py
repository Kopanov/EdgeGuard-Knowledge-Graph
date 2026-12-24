"""PR #37 regression pins for the silent-data-corruption fixes batch.

This file groups the structural pins for four independent fixes that
landed together in PR #37 because they share a theme: "graph state
silently drifts from reality, no errors, no logs". Each pin would
catch a future refactor that re-introduced the bug.

Fixes pinned here:

1. **STIX bundle determinism** (Devil's Advocate + Logic Tracker
   Tier S, both flagged independently): bundle.id must be a stable
   uuid5 of the sorted-id content hash; objects[] must be sorted;
   the producer identity carries no wall-clock timestamp.

2. **Sector edgeguard_managed=true stamp** (Devil's Advocate Tier S):
   build_relationships 7a/7b auto-create Sector nodes; without the
   stamp, STIX exporter's WHERE filter drops them silently from
   every bundle.

3. **Indicator/Malware/ThreatActor case canonicalization** (Logic
   Tracker Tier S): MERGE keys must be lowercased + NFC-normalized
   for case-insensitive types so "TrickBot"/"trickbot"/"Trickbot"
   merge into a single node instead of three nodes-sharing-one-uuid.

4. **Null-key MERGE refusal** (Bug Hunter Tier S A3):
   merge_ip(None) / merge_host(None) must REFUSE rather
   than collapse all unknown rows onto one sentinel node (2026-11-28:
   merge_resilmesh_vulnerability, the third, is gone; EdgeGuard writes
   no Vulnerability finding).
"""

from __future__ import annotations

import os
import sys

_SRC = os.path.join(os.path.dirname(__file__), "..", "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)


# ---------------------------------------------------------------------------
# 1. STIX bundle determinism
# ---------------------------------------------------------------------------


def test_stix_bundle_id_is_deterministic_for_same_object_ids():
    """Two _bundle() calls with the same object IDs (in any order) must
    produce the same bundle.id. Pins the contract so a future refactor
    can't silently re-introduce uuid.uuid4() (which would defeat
    ResilMesh's bundle-diff workflow)."""
    from stix_exporter import StixExporter

    # Bare instance — _bundle is a method but we don't need a real Neo4j client
    exporter = StixExporter(neo4j_client=None)

    objs_a = [
        {"id": "indicator--abc-123", "type": "indicator"},
        {"id": "malware--def-456", "type": "malware"},
    ]
    # Same set, opposite order
    objs_b = [
        {"id": "malware--def-456", "type": "malware"},
        {"id": "indicator--abc-123", "type": "indicator"},
    ]
    bundle_a = exporter._bundle(objs_a)
    bundle_b = exporter._bundle(objs_b)
    assert bundle_a["id"] == bundle_b["id"], (
        "bundle.id must be deterministic given the same object id set, regardless of order. "
        "If this fails, ResilMesh diff alarms fire on every poll."
    )


def test_stix_bundle_objects_are_sorted_by_id():
    """objects[] must be sorted by 'id' so byte-stable comparison works
    across Cypher row-order variations (Neo4j does NOT guarantee row
    order absent ORDER BY)."""
    from stix_exporter import StixExporter

    exporter = StixExporter(neo4j_client=None)
    objs = [
        {"id": "z--last", "type": "x"},
        {"id": "a--first", "type": "x"},
        {"id": "m--middle", "type": "x"},
    ]
    bundle = exporter._bundle(objs)
    ids = [o["id"] for o in bundle["objects"]]
    assert ids == sorted(ids), "bundle.objects must be sorted by id"


def _producer_identity(bundle: dict) -> dict:
    """The EdgeGuard producer ``identity`` object that carries the bundle provenance."""
    from stix_exporter import EDGEGUARD_IDENTITY_ID

    return next(o for o in bundle["objects"] if o["id"] == EDGEGUARD_IDENTITY_ID)


def test_stix_bundle_carries_no_wall_clock_and_no_env_switch(monkeypatch):
    """The producer identity carries no ``x_edgeguard_generated_at`` whatever the environment, so
    two bundles with the same content are byte-stable; the former opt-in switch
    ``EDGEGUARD_DETERMINISTIC_BUNDLE`` has no effect (output is always deterministic)."""
    from stix_exporter import StixExporter

    exporter = StixExporter(neo4j_client=None)
    bundles = []
    for value in (None, "1"):
        if value is None:
            monkeypatch.delenv("EDGEGUARD_DETERMINISTIC_BUNDLE", raising=False)
        else:
            monkeypatch.setenv("EDGEGUARD_DETERMINISTIC_BUNDLE", value)
        bundle = exporter._bundle([{"id": "indicator--x", "type": "indicator"}])
        assert "x_edgeguard_generated_at" not in _producer_identity(bundle)
        bundles.append(bundle)
    assert bundles[0] == bundles[1]


# ---------------------------------------------------------------------------
# 2. Sector edgeguard_managed=true stamp
# ---------------------------------------------------------------------------


def test_the_sector_merge_stamps_edgeguard_managed():
    """Pin: the one statement that creates a Sector node (2026-12-23: the link compiler's, for the TARGETS and AFFECTS
    links) MUST set ``edgeguard_managed = true`` and the uuid when it creates it. Without the marker, every STIX bundle
    silently drops the Sector SDO + the relationships to it (the exporter filters with WHERE s.edgeguard_managed = true).
    On create only: a partner's Sector node of that name stays the partner's."""
    import link_compiler
    import link_tlp

    merge = link_compiler._sector_merge("_lc_z")
    assert merge.startswith("MERGE (e:Sector {name: _lc_z}) ")
    on_create = merge.split("ON CREATE SET", 1)[1].split("ON MATCH", 1)[0]
    assert "e.edgeguard_managed = true" in on_create and "e.uuid = " in on_create
    kinds = [kind for kind in link_tlp.COMPILED_KINDS if kind[2] == "Sector"]
    assert len(kinds) == 5
    for kind in kinds:
        assert merge.strip() in link_compiler.compile_statement(link_compiler.get_kind(kind)), kind


def test_no_other_writer_merges_a_sector_for_a_link():
    """The build and the batch writer merge no Sector node (the alert path keeps its own, with the same marker)."""
    import build_relationships

    with open(build_relationships.__file__) as fh:
        assert "MERGE (sec:Sector" not in (text := fh.read()) and ":Sector {name" not in text


# ---------------------------------------------------------------------------
# 3. Indicator/Malware/ThreatActor case canonicalization
# ---------------------------------------------------------------------------


def test_canonicalize_merge_key_lowercases_malware_name():
    """Pure-function pin: ``Malware{name:"TrickBot"}`` must canonicalize
    to ``{"name": "trickbot"}``."""
    from node_identity import canonicalize_merge_key

    out = canonicalize_merge_key("Malware", {"name": "TrickBot"})
    assert out["name"] == "trickbot"


def test_canonicalize_merge_key_lowercases_threat_actor_name():
    from node_identity import canonicalize_merge_key

    out = canonicalize_merge_key("ThreatActor", {"name": "APT29"})
    assert out["name"] == "apt29"


def test_canonicalize_merge_key_lowercases_ipv4_value():
    """IPv4 — case-insensitive (well, IPv4 is digits only but canonicalize
    anyway for consistency)."""
    from node_identity import canonicalize_merge_key

    out = canonicalize_merge_key("Indicator", {"indicator_type": "ipv4", "value": "203.0.113.5"})
    assert out["value"] == "203.0.113.5"


def test_canonicalize_merge_key_lowercases_hash_value():
    """SHA256: case-insensitive per RFC + de-facto convention."""
    from node_identity import canonicalize_merge_key

    out = canonicalize_merge_key(
        "Indicator",
        {"indicator_type": "sha256", "value": "ABC123DEF456"},
    )
    assert out["value"] == "abc123def456"


def test_canonicalize_merge_key_lowercases_domain():
    from node_identity import canonicalize_merge_key

    out = canonicalize_merge_key(
        "Indicator",
        {"indicator_type": "domain", "value": "Example.COM"},
    )
    assert out["value"] == "example.com"


def test_canonicalize_merge_key_preserves_url_case():
    """URLs: PATH is case-sensitive on most servers — must NOT lowercase."""
    from node_identity import canonicalize_merge_key

    out = canonicalize_merge_key(
        "Indicator",
        {"indicator_type": "url", "value": "https://Example.com/Path/CASE_SENSITIVE"},
    )
    # Only NFC + strip applied; case preserved
    assert "CASE_SENSITIVE" in out["value"]


def test_canonicalize_merge_key_preserves_email_case():
    """Email local-part is technically case-sensitive per RFC 5321."""
    from node_identity import canonicalize_merge_key

    out = canonicalize_merge_key(
        "Indicator",
        {"indicator_type": "email", "value": "Alice@Example.com"},
    )
    assert "Alice" in out["value"]


def test_canonicalize_merge_key_strips_whitespace():
    """Trailing/leading whitespace duplicates collapse even for case-
    sensitive types (NFC + strip applied universally for indicator
    values)."""
    from node_identity import canonicalize_merge_key

    out = canonicalize_merge_key(
        "Indicator",
        {"indicator_type": "url", "value": "  https://example.com  "},
    )
    assert out["value"] == "https://example.com"


def test_canonicalize_merge_key_handles_none_value_gracefully():
    """Defensive: a None value must not crash — the dict is returned
    essentially unchanged so the downstream null-key validator can
    refuse the merge cleanly."""
    from node_identity import canonicalize_merge_key

    out = canonicalize_merge_key("Malware", {"name": None})
    # name stays None (or is absent); no exception raised
    assert "name" in out


def test_merge_malware_routes_through_canonicalize():
    """Source-grep pin: merge_malware must call canonicalize_merge_key
    BEFORE building the natural-key dict for the MERGE."""
    path = os.path.join(_SRC, "neo4j_client.py")
    with open(path) as fh:
        src = fh.read()
    start = src.find("def merge_malware")
    end = src.find("\n    def ", start + 1)
    body = src[start:end]
    assert "canonicalize_merge_key" in body, (
        "merge_malware MUST call canonicalize_merge_key — without it, "
        "TrickBot/trickbot become two nodes sharing one uuid"
    )


def test_merge_actor_routes_through_canonicalize():
    """Same contract for merge_actor."""
    path = os.path.join(_SRC, "neo4j_client.py")
    with open(path) as fh:
        src = fh.read()
    start = src.find("def merge_actor")
    end = src.find("\n    def ", start + 1)
    body = src[start:end]
    assert "canonicalize_merge_key" in body, "merge_actor MUST call canonicalize_merge_key"


def test_merge_indicator_single_item_routes_through_canonicalize():
    """PR #37 commit X (bugbot HIGH) regression pin.

    The single-item ``merge_indicator`` path was missed in the original
    PR #37 sweep — only the batch ``merge_indicators_batch`` was patched.
    No sync path reaches ``merge_indicator`` (2026-11-28: it writes through
    the batch, with a copy of the item keyed by the canonical value); its
    other callers get the canonical key as well. Without canonicalization
    there, the same case-duplicate-with-shared-uuid bug returns for them.
    """
    path = os.path.join(_SRC, "neo4j_client.py")
    with open(path) as fh:
        src = fh.read()
    start = src.find("def merge_indicator(self")
    end = src.find("\n    def ", start + 1)
    body = src[start:end]
    assert "canonicalize_merge_key" in body, (
        "merge_indicator (single-item path) MUST call canonicalize_merge_key — "
        "no sync path reaches it, but without canonicalization its callers "
        "re-introduce the same TrickBot/trickbot bug fixed in the batch path"
    )


# ---------------------------------------------------------------------------
# 4. Null-key MERGE refusal
# ---------------------------------------------------------------------------


def test_merge_ip_refuses_null_address():
    """merge_ip(address=None) must return False without touching Neo4j —
    otherwise all unknown-IP rows fold onto a single sentinel node."""
    from unittest.mock import MagicMock

    from neo4j_client import Neo4jClient

    client = Neo4jClient.__new__(Neo4jClient)  # bypass __init__
    client.driver = MagicMock()
    # Should NOT call session.run; should return False
    result = client.merge_ip({"address": None})
    assert result is False
    client.driver.session.assert_not_called()


def test_merge_ip_refuses_empty_address():
    """Whitespace-only is also a refusal case."""
    from unittest.mock import MagicMock

    from neo4j_client import Neo4jClient

    client = Neo4jClient.__new__(Neo4jClient)
    client.driver = MagicMock()
    result = client.merge_ip({"address": "   "})
    assert result is False
    client.driver.session.assert_not_called()


def test_merge_host_refuses_null_hostname():
    from unittest.mock import MagicMock

    from neo4j_client import Neo4jClient

    client = Neo4jClient.__new__(Neo4jClient)
    client.driver = MagicMock()
    result = client.merge_host({"hostname": None})
    assert result is False
    client.driver.session.assert_not_called()
