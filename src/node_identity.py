"""Deterministic per-node UUID computation for cross-environment traceability.

Why this module exists
----------------------
EdgeGuard MERGEs nodes by stable natural keys (Indicator by ``(indicator_type,
value)``, Malware by ``name``, CVE by ``cve_id``, etc. — see
``Neo4jClient.create_constraints``). Natural keys work for **idempotent ingest**
on a single Neo4j, but they fall short for two adjacent workflows the user
needs:

1. **Custom incremental delta sync (local Neo4j → cloud Neo4j).** Pushing
   deltas keyed only on natural keys forces the cloud consumer to re-resolve
   every node before it can re-attach edges. Slow on large graphs and brittle
   to natural-key changes (e.g. CVE re-canonicalization).
2. **Self-describing edge serialization** for LLM/RAG consumers that operate
   on edge documents without joining back to the connected nodes.

Both are solved by a **deterministic UUIDv5** computed from
``(label, natural_key)``. UUIDv5 is reproducible — given the same inputs, every
process anywhere produces the same UUID — so a node's ``uuid`` is identical on
local and cloud, and edges can carry ``src_uuid`` / ``trg_uuid`` properties
that resolve correctly across environments.

Namespace reuse
---------------
We deliberately reuse ``EDGEGUARD_STIX_NAMESPACE`` (defined in
``src/stix_exporter.py``) so that:

  Neo4j Indicator (indicator_type=ipv4, value=203.0.113.5)  →  n.uuid = "abc-123-..."
  STIX SDO id for the same indicator                         →  "indicator--abc-123-..."

The UUID portion is identical, providing **cross-system traceability** between
EdgeGuard's Neo4j and the STIX bundles it ships to ResilMesh.

Canonicalization rules
----------------------
The same ``(label, natural_key)`` MUST yield the same UUID on every machine
and in every Python version. To guarantee that — AND to deliver UUID parity
with the STIX exporter's `_deterministic_id` — we use a fixed per-label
natural-key serialization scheme that exactly matches the strings that the
existing STIX SDO ID generator produces:

  Neo4j  Indicator(indicator_type="ipv4", value="203.0.113.5")
    → canonical:  ``"indicator:ipv4|203.0.113.5"``  (lowercased)
    → uuid5(NS, canonical)                         = "abc-123-..."

  STIX   _deterministic_id("indicator", "ipv4|203.0.113.5")
    → canonical:  ``"indicator:ipv4|203.0.113.5"``  (lowercased)
    → uuid5(NS, canonical)                         = "abc-123-..."

Same UUID → cross-system traceability. The STIX exporter wraps it in
``indicator--<uuid>``; Neo4j stores it as ``n.uuid``.

An Indicator's string is its lowercased type, ``|`` and its value exactly as its
node stores it (``canonicalize_merge_key``, 2026-12-26), so two nodes never share
an id (``http://twizt.net/Installed`` and ``http://twizt.net/installed`` are two
URLs) and any spelling of one key gives one id. Every other label's string is
lowercased.

If you change ANY of these rules you break every existing UUID — never
modify them without a coordinated migration of the entire graph.
"""

from __future__ import annotations

import re
import unicodedata
import uuid as _uuid_mod
from typing import Any, Dict, Tuple

# --------------------------------------------------------------------------- #
# Namespace — MUST match src/stix_exporter.py:EDGEGUARD_STIX_NAMESPACE
# --------------------------------------------------------------------------- #
#
# ╔══════════════════════════════════════════════════════════════════════════╗
# ║                            FROZEN — DO NOT CHANGE                          ║
# ╠══════════════════════════════════════════════════════════════════════════╣
# ║ This UUID is the deterministic-uuid namespace for EVERY Neo4j n.uuid     ║
# ║ and EVERY STIX SDO id ever produced by EdgeGuard. Changing it:           ║
# ║                                                                            ║
# ║ • Invalidates every node uuid in every running Neo4j (local + cloud)     ║
# ║ • Invalidates every edge's r.src_uuid / r.trg_uuid                       ║
# ║ • Invalidates every STIX SDO id in every bundle ever shipped to          ║
# ║   ResilMesh (cached IDs become unmappable)                                ║
# ║ • Forces a graph-wide migration: re-stamp every node + edge + re-export  ║
# ║   every STIX bundle on every consumer                                      ║
# ║                                                                            ║
# ║ The same value is reused in src/stix_exporter.py:EDGEGUARD_STIX_NAMESPACE ║
# ║ — that's intentional, NOT redundant. The reuse is what makes              ║
# ║ ``compute_node_uuid("Indicator", {...})`` and                             ║
# ║ ``stix_exporter._deterministic_id("indicator", "...")`` produce the same ║
# ║ UUID for the same logical entity (cross-system traceability).             ║
# ║                                                                            ║
# ║ PR-N2 §9-B1: ``stix_exporter`` enforces parity at module-load time via   ║
# ║ a ``RuntimeError`` raise — if you edit either literal without the other, ║
# ║ importing ``stix_exporter`` will fail loudly with the divergent UUIDs.   ║
# ║ See the comment block immediately above ``EDGEGUARD_STIX_NAMESPACE`` in  ║
# ║ src/stix_exporter.py for the rationale + the migration playbook.         ║
# ║                                                                            ║
# ║ If you genuinely need to migrate to a new namespace (e.g. for tenant      ║
# ║ isolation), do it via a coordinated migration:                             ║
# ║   1. Add a new constant ``EDGEGUARD_NODE_UUID_NAMESPACE_V2``               ║
# ║   2. Stamp BOTH old + new uuids on nodes during a transition window      ║
# ║   3. Migrate consumers to read the new uuid                                 ║
# ║   4. Drop the old uuid in a follow-up                                       ║
# ║ Never just edit this constant in place.                                     ║
# ╚══════════════════════════════════════════════════════════════════════════╝
EDGEGUARD_NODE_UUID_NAMESPACE = _uuid_mod.UUID("5f2e1f9a-6a1b-5e0f-9b25-ed9ea2d574cb")


# --------------------------------------------------------------------------- #
# Per-label natural-key map — single source of truth
# --------------------------------------------------------------------------- #
#
# Maps Neo4j node label → tuple of property names that uniquely identify a
# node under that label. Mirrors the UNIQUE constraints declared in
# Neo4jClient.create_constraints, except for the partner-owned labels of
# neo4j_client.SHARED_LABELS_WITHOUT_UNIQUE_CONSTRAINT, whose keys recur in the
# partner's data. If you add a new node label there, add it
# here too — otherwise compute_node_uuid_for_label() will raise KeyError on
# the first MERGE for that label.
_NATURAL_KEYS: Dict[str, Tuple[str, ...]] = {
    # MISP / threat-intel core
    "Indicator": ("indicator_type", "value"),
    "Malware": ("name",),
    "ThreatActor": ("name",),
    "Technique": ("mitre_id",),
    "Tactic": ("mitre_id",),
    "Tool": ("mitre_id",),
    "CVE": ("cve_id",),
    # 2026-11-28: ``Vulnerability`` is the ResilMesh scanner finding; several findings share one cve_id and
    # EdgeGuard declares no constraint on the label. The entry is the identity of a CVE record's STIX
    # ``vulnerability`` object (one per CVE): ``stix_exporter`` builds CVE records under this label and reads
    # their source dates by this key (``_aggregate_cache_key``), so without it the dates would drop silently.
    "Vulnerability": ("cve_id",),
    "Sector": ("name",),
    "Source": ("source_id",),
    # CVSS sub-nodes — one per CVE per version
    "CVSSv2": ("cve_id",),
    "CVSSv30": ("cve_id",),
    "CVSSv31": ("cve_id",),
    "CVSSv40": ("cve_id",),
    # Enrichment-derived
    "Campaign": ("name",),
    # ResilMesh / topology
    "IP": ("address",),
    "Host": ("hostname",),
    "Device": ("device_id",),
    "Subnet": ("range",),
    "NetworkService": ("port", "protocol"),
    "SoftwareVersion": ("version",),
    "Application": ("name",),
    "Role": ("permission",),
    # PR #34 round 23: extend coverage so local→cloud delta-sync works for
    # User identities + processed Alerts. Both have well-defined UNIQUE
    # constraints already (see Neo4jClient.create_constraints).
    "User": ("username", "domain"),
    "Alert": ("alert_id",),
    # 2026-11-07, report records (``src/report_records.py``): one node per source record, keyed by the exact
    # ``source_refs`` string of the record (``alienvault_otx:<pulse id>``, ``cisa_ics:<tracking id>``). The
    # MISP Event Report of the record carries this uuid, so MISP, the graph and STIX share one id.
    "ThreatReport": ("record_ref",),
    "VulnerabilityAdvisory": ("record_ref",),
}


def supported_labels() -> Tuple[str, ...]:
    """Return the set of node labels for which a deterministic uuid is defined."""
    return tuple(_NATURAL_KEYS.keys())


def natural_key_props(label: str) -> Tuple[str, ...]:
    """Return the natural-key property names for a label.

    Raises ``KeyError`` for unknown labels — fail loudly so a missing label
    surfaces in the calling MERGE rather than silently producing a wrong uuid
    from an empty key dict.
    """
    return _NATURAL_KEYS[label]


# --------------------------------------------------------------------------- #
# Neo4j label → STIX type translation (for cross-system uuid parity)
# --------------------------------------------------------------------------- #
#
# Maps the Neo4j label to the STIX 2.1 SDO type used by ``stix_exporter``.
# The canonical string fed into ``uuid5`` uses the STIX type, not the Neo4j
# label, so the resulting UUID is identical to the suffix of the STIX SDO id
# produced by ``_deterministic_id`` for the same logical entity.
#
# Labels not in this map fall back to the lowercased label name (stable but
# without STIX parity — appropriate for topology / ResilMesh-owned nodes that
# are not exported via STIX anyway).
NEO4J_TO_STIX_TYPE: Dict[str, str] = {
    "Indicator": "indicator",
    "Malware": "malware",
    "ThreatActor": "intrusion-set",  # MITRE ATT&CK convention
    "Technique": "attack-pattern",
    "Tool": "tool",
    "Tactic": "x-mitre-tactic",
    # CVE and Vulnerability BOTH map to STIX type "vulnerability". ``CVE`` is the
    # CVE record EdgeGuard writes; STIX has ONE vulnerability SDO per CVE, which
    # the exporter builds from it under the label ``Vulnerability``. Since
    # 2026-11-28 a ``Vulnerability`` node is only ResilMesh's scanner finding,
    # linked to its CVE by REFERS_TO (several findings per CVE); EdgeGuard writes
    # none and stamps no uuid on one. Any cloud-sync / delta-sync recipe still scopes
    # MATCH-by-uuid to the label (``MATCH (c:CVE {uuid: $u})``, never bare
    # ``MATCH (n {uuid: $u})``) — see docs/CLOUD_SYNC.md "CVE and Vulnerability
    # nodes". Bugbot caught the unscoped form on PR #33 round 5.
    "CVE": "vulnerability",
    "Vulnerability": "vulnerability",
    "Sector": "identity",
    "Campaign": "campaign",
    # CVSS sub-nodes don't map to a STIX SDO; use a custom prefix that's
    # still deterministic and never collides with real STIX types.
    "CVSSv2": "x-edgeguard-cvssv2",
    "CVSSv30": "x-edgeguard-cvssv30",
    "CVSSv31": "x-edgeguard-cvssv31",
    "CVSSv40": "x-edgeguard-cvssv40",
    # Source nodes are EdgeGuard-internal — also custom prefix.
    "Source": "x-edgeguard-source",
    # PR #34 round 23: User and Alert get custom EdgeGuard prefixes (we don't
    # STIX-export either today). User could in principle map to STIX
    # ``identity`` (identity_class="individual"), but Sector ALSO maps to
    # ``identity`` and shares the ``|`` separator in its natural-key form —
    # in the (astronomically unlikely) case of a Sector named ``alice|corp``
    # vs a User ``(alice, corp)``, the two would canonicalize identically
    # and collide on uuid. Custom prefixes are collision-free by construction.
    # If we ever STIX-export Users, switch to ``identity`` and add a User-
    # side natural-key disambiguator at the same time (do NOT just flip the
    # prefix without auditing the Sector overlap).
    "User": "x-edgeguard-user",
    "Alert": "x-edgeguard-alert",
    # 2026-11-07: both report labels map to the STIX ``report`` SDO (``report_types`` threat-report and
    # vulnerability), so a report's uuid depends on its ``record_ref`` only and a later rename of either
    # label leaves every uuid, and with it every MISP Event Report, as it is. The ``record_ref`` starts
    # with the source id, so an OTX and a CISA ICS record never share a canonical string.
    "ThreatReport": "report",
    "VulnerabilityAdvisory": "report",
}

# Lowercase-keyed mirror — derived from NEO4J_TO_STIX_TYPE so the two cannot
# drift. Used by canonical_node_key for case-insensitive label lookup. The
# original case-tolerance pattern (try original, try stripped, then a
# guarded reverse-lookup loop) had a bug: when the input label was already
# lowercase the guard was False and the loop was skipped, returning the
# lowercased Neo4j label instead of the proper STIX type for any label
# where the two differ (ThreatActor → intrusion-set, Technique →
# attack-pattern, CVE/Vulnerability → vulnerability, Sector → identity,
# Tactic → x-mitre-tactic). Bugbot caught this on PR #33; the simpler
# single-lookup form below cannot exhibit the same bug.
_STIX_TYPE_BY_LC_LABEL: Dict[str, str] = {k.lower(): v for k, v in NEO4J_TO_STIX_TYPE.items()}


# --------------------------------------------------------------------------- #
# Canonicalization + uuid computation
# --------------------------------------------------------------------------- #


# Lowercased-key view of ``_NATURAL_KEYS`` — DERIVED from the single source
# of truth so the two maps cannot drift out of sync. ``canonical_node_key``
# normalizes the label to lowercase before lookup; the lowercase keys here
# match. Use ``_NATURAL_KEYS`` from the public ``natural_key_props`` helper;
# use ``_LABEL_NATURAL_KEY_FIELDS`` only in the canonicalization inner loop.
#
# Note on Tool: the natural key is ``mitre_id`` (Neo4j's UNIQUE constraint on
# Tool is on ``mitre_id``). The STIX exporter's ``_deterministic_id("tool", …)``
# happens to be called with ``name`` for the SDO id, so Tool SDO IDs do NOT
# have UUID parity with Neo4j ``n.uuid``. Documented in CLOUD_SYNC.md and
# MIGRATIONS.md. Reconciliation deferred (would break cached STIX IDs).
_LABEL_NATURAL_KEY_FIELDS: Dict[str, Tuple[str, ...]] = {
    label.lower(): fields for label, fields in _NATURAL_KEYS.items()
}


def canonicalize_field_value(v: Any) -> str:
    """Render a single natural-key field value to its canonical-string form.

    Applied identically on both the Neo4j side (``compute_node_uuid``) and
    the STIX side (``stix_exporter._deterministic_id``) — exported as a
    public helper so the two paths stay in lockstep. Every edit here MUST
    be mirrored in the STIX exporter's call sites (enforced by
    ``tests/test_node_identity.py::test_neo4j_uuid_equals_stix_sdo_id_uuid_portion``).

    Transformations applied, in order:

    1. ``None`` → empty string ``""`` (explicit check — NEVER use ``v or ""``
       which would also collapse 0, False, 0.0 and silently produce uuid
       collisions with missing-key form; see PR #33 round 4).
    2. ``unicodedata.normalize("NFC", ...)`` — canonicalize Unicode composition
       so the visually-identical NFC ``"Café"`` (1 char é) and NFD
       ``"Café"`` (combining grave + e) produce the same uuid. (PR #34
       round 25: red-team audit surfaced that visually-same strings with
       different byte sequences were producing divergent uuids.)
    3. ``.strip()`` — trim leading/trailing whitespace. ``Malware("APT 28 ")``
       and ``Malware("APT 28")`` are treated as the same logical entity.
       (PR #34 round 25: trailing-space in upstream feed data was
       producing duplicate-but-divergent-uuid Malware nodes.)
    4. Replace ``|`` with ``%7C`` — the pipe character is the natural-key
       field SEPARATOR when joining multi-field keys (e.g. Indicator's
       ``type|value``). If a field before the last contains ``|``, the
       joined form becomes ambiguous: ``Indicator(type="ipv4|x", value="y")``
       and ``Indicator(type="ipv4", value="x|y")`` would both render as
       ``"ipv4|x|y"`` and collide on uuid. Escaping eliminates the
       ambiguity. (PR #34 round 25: red-team audit.) An Indicator's value,
       the last field, is joined as it is (``canonical_node_key``).
    """
    if v is None:
        return ""
    s = unicodedata.normalize("NFC", str(v)).strip()
    # ``%7C`` is the URL-encoding for ``|`` — visually distinct, safe for
    # Cypher (no reserved chars), preserves canonical-string printability.
    return s.replace("|", "%7C")


def _natural_key_string(canonical_label: str, key_dict: Dict[str, Any]) -> str:
    """Per-label natural-key string serialization.

    Matches the strings that ``stix_exporter._deterministic_id`` is called
    with so the resulting UUID is identical across systems (an Indicator's
    string is ``canonical_node_key``'s own). Labels not handled explicitly fall back
    to a sorted ``key=value|...`` form (deterministic but no STIX parity).

    ``canonical_label`` MUST be already lowercased + stripped — caller's job.

    PR #34 round 25: individual field values are routed through
    ``canonicalize_field_value`` for NFC-normalize + strip + pipe-escape.
    The same helper is called on the STIX side at every multi-field call
    site so parity holds even for edge-case inputs.
    """
    fields = _LABEL_NATURAL_KEY_FIELDS.get(canonical_label)
    if fields is not None:
        return "|".join(canonicalize_field_value(key_dict.get(f)) for f in fields)
    # Generic fallback — topology / unknown labels. Deterministic but no
    # STIX-side counterpart, so parity isn't relevant.
    parts = [f"{k}={canonicalize_field_value(v)}" for k, v in sorted(key_dict.items())]
    return "|".join(parts)


def canonical_node_key(label: str, key_dict: Dict[str, Any]) -> str:
    """Stable string serialization of (label, natural_key) for UUID hashing.

    Form: ``f"{stix_or_label_type}:{natural_key_string}".lower()`` —
    matches ``_deterministic_id`` exactly so ``compute_node_uuid`` and that
    helper produce the same UUID for the same logical entity. An Indicator's
    value is taken exactly as its node stores it (``canonicalize_merge_key``:
    lowercased where case has no meaning, a URL's path as given), neither
    lowercased nor escaped after that; the STIX id of an indicator is made of
    ``compute_node_uuid`` itself.

    Examples (frozen — do NOT change without a graph-wide migration):

        canonical_node_key("Indicator", {"indicator_type": "ipv4", "value": "203.0.113.5"})
        → "indicator:ipv4|203.0.113.5"

        canonical_node_key("Indicator", {"indicator_type": "url", "value": "HTTP://Example.COM/Set.exe"})
        → "indicator:url|http://example.com/Set.exe"

        canonical_node_key("ThreatActor", {"name": "APT28"})
        → "intrusion-set:apt28"   (note: STIX type, lowercased)

        canonical_node_key("Vulnerability", {"cve_id": "CVE-2024-1234"})
        → "vulnerability:cve-2024-1234"
    """
    canonical_label = (label or "").lower().strip()
    # Single lookup against the lowercase-keyed mirror — case-tolerant by
    # construction. Falls through to the lowercased label name itself for
    # topology / unknown labels (no STIX parity, but still deterministic).
    obj_type = _STIX_TYPE_BY_LC_LABEL.get(canonical_label, canonical_label)
    if canonical_label == "indicator":
        # 2026-12-26: the value as the node holds it. Lowercased, two URLs whose paths differ only in case were two
        # nodes with one uuid and one STIX id. The escaped type holds no "|", so the first one ends it and a value needs
        # no escape ("a|b" and "a%7Cb" are two values).
        value = canonicalize_merge_key("Indicator", key_dict).get("value")
        indicator_type = canonicalize_field_value(key_dict.get("indicator_type")).lower()
        return f"{obj_type}:{indicator_type}|{'' if value is None else value}"
    nks = _natural_key_string(canonical_label, key_dict)
    if not nks:
        # Mirror _deterministic_id's defensive fallback so the namespace stays
        # within a single deterministic family — a missing key still produces
        # a stable uuid rather than crashing.
        nks = f"__missing__:{obj_type}"
    return f"{obj_type}:{nks}".lower()


def compute_node_uuid(label: str, key_dict: Dict[str, Any]) -> str:
    """Compute the deterministic UUIDv5 for a node from (label, natural_key).

    Returns a plain UUID string (no ``label--`` prefix). The STIX exporter
    wraps the same UUID with ``f"{stix_type}--{uuid}"`` to form an SDO id —
    so for any label in NEO4J_TO_STIX_TYPE, the SDO id's UUID portion
    equals this function's return value.
    """
    canonical = canonical_node_key(label, key_dict)
    return str(_uuid_mod.uuid5(EDGEGUARD_NODE_UUID_NAMESPACE, canonical))


# PR #33 round 16: deleted ``uuid_for`` (a convenience wrapper that
# extracted natural-key fields from a full props dict before delegating to
# ``compute_node_uuid``). Zero production callers — every merger already
# constructs the natural-key dict explicitly when it needs an uuid. The
# function only added public-API surface and a maintenance burden.


# ---------------------------------------------------------------------------
# PR #37 — case-insensitive MERGE-key canonicalization
# ---------------------------------------------------------------------------
#
# The audit (Logic Tracker Tier S) caught that ``compute_node_uuid``
# lowercases its hash input (``canonical_node_key``; an Indicator's is its
# merge key since 2026-12-26) but Cypher MERGE patterns like
# ``MERGE (n:Malware {name: $name})`` match case-SENSITIVELY. Result: ``Malware{name:"TrickBot"}`` (OTX) and
# ``Malware{name:"trickbot"}`` (ThreatFox) become two distinct Neo4j
# nodes that share the SAME ``n.uuid`` (because UUID is computed
# case-insensitively). Two physically-different nodes claiming the
# same uuid violates the uuid uniqueness intent and silently inflates
# counts everywhere.
#
# Fix
# ---
# Lowercase + NFC-normalize + strip the natural-key VALUE in Python
# BEFORE handing it to Cypher, for the labels/types where case
# semantically does NOT matter. The original-case value is dropped at
# the merge key (``Malware{name:"trickbot"}``); UI consumers wanting
# the original-case display can use ``aliases[]`` which already stores
# every observed variant.
#
# Per-type rules
# --------------
# * Malware/ThreatActor/Campaign name: lowercase (case never matters
#   for identity)
# * Indicator value with type in
#   {ipv4, ipv6, domain, hostname, md5, sha1, sha256, sha512, hash,
#    x509-fingerprint-sha1, ssdeep, imphash, ja3, ja3s, jarm, mutex}:
#   lowercase (RFC + standard convention says these are case-insensitive;
#   the cryptocurrency types are excluded, see the set below)
# * Indicator value with type url: the scheme and the host lowercased, the
#   rest (path, query, fragment, user information) left as given
#   (``fold_url_scheme_and_host``; RFC 3986 makes the scheme and the host
#   case-insensitive, a server may treat the path's case as meaningful)
# * Indicator value with type in {email, filename, regkey, cmdline}:
#   LEFT AS-IS — case is meaningful (file path, regkey path are
#   case-sensitive on most systems; email local-part is technically
#   case-sensitive per RFC even though usually treated case-insensitively)
#
# Pre-release framework — no production graph carries case-duplicate
# nodes. The write-time canonicalization below prevents case-duplicates
# from forming in the first place; if any dev/test graph ever did
# accumulate them, a fresh baseline rerun (drop + re-ingest) heals.

# Neo4j node labels whose natural-key field is a free-text NAME — case
# never matters for identity.
_CASE_INSENSITIVE_NAME_LABELS = frozenset({"malware", "threatactor", "campaign"})

# Indicator types where case is semantically irrelevant (RFC + de-facto
# convention). Lowercase the ``value`` for these. Excluded explicitly:
# ``url`` (the path is case-sensitive; only the scheme and the host are
# lowercased, ``fold_url_scheme_and_host``), ``email`` (local-part technically is),
# ``filename``, ``filepath``, ``regkey``, ``cmdline`` (file/registry/CLI
# paths are case-sensitive on most systems).
_CASE_INSENSITIVE_INDICATOR_TYPES = frozenset(
    {
        "ipv4",
        "ipv6",
        "domain",
        "hostname",
        "md5",
        "sha1",
        "sha256",
        "sha512",
        # The sync pipeline's TYPE_MAPPING (run_misp_to_neo4j.py) collapses
        # md5/sha1/sha256/sha512 → "hash" BEFORE merge, so the granular
        # names above never reach the graph as indicator_type — only the
        # collapsed "hash" does. Without it here (2026-06 fix), file hashes
        # were stored with whatever case the source emitted and an
        # uppercase-pasted SHA256 lookup missed. Hex digests are genuinely
        # case-insensitive, so folding is safe.
        # NOTE: btc → "bitcoin" is also collapsed by TYPE_MAPPING but is
        # DELIBERATELY excluded — legacy Base58 BTC addresses are
        # case-sensitive (lowercasing breaks the Base58 checksum and the
        # value no longer identifies any on-chain address). The legacy
        # raw-vocab entries "btc"/"xmr"/"eth" were REMOVED (2026-06,
        # post-#126 hardening): dormant in every current path (callers
        # collapse btc→bitcoin via TYPE_MAPPING / _GRAPH_TYPE_MAP first),
        # but a future direct caller passing the raw type would have
        # lowercase-corrupted the address on write. Cryptocurrency
        # addresses are case-sensitive across the board (Base58 BTC/XMR,
        # EIP-55 checksummed ETH) — no crypto-address type belongs here.
        "hash",
        # TLS certificate fingerprint (SSL Blacklist, 2026-10): a hex digest like the file
        # hashes above, so case never matters.
        "x509-fingerprint-sha1",
        "ssdeep",
        "imphash",
        "ja3",
        "ja3s",
        "jarm",
        "mutex",
    }
)


# 2026-11: the identity of a ``url`` value. RFC 3986 makes a URL's scheme and host case-insensitive
# (§3.1, §3.2.2; §6.2.2.1 normalises both to lower case) and leaves the case of the rest to the
# server, so ``http://Setseta.com/set.exe`` and ``http://setseta.com/set.exe`` are one URL while
# ``http://twizt.net/Installed`` and ``http://twizt.net/installed`` may not be. A value is folded
# only when it reads as ``scheme://authority`` followed by the path, query and fragment, the host
# being a host name or IPv4 address (letters, digits, ``-._~!$&'*+,;=``) or an IPv6 address in
# brackets, with an optional ``:port`` of digits. Anything else stays as given: a value without
# ``scheme://``, a defanged scheme (``hxxp``, ``hxxps``) or host (``evil[.]com``, ``evil(.)com``),
# a host with percent-encoding or a zone id, a port that is not a number. The user information
# before an ``@`` keeps its case.
_URL_SPLIT_RE = re.compile(r"(?P<scheme>[A-Za-z][A-Za-z0-9+.\-]*)://(?P<authority>[^/?#]*)(?P<rest>.*)", re.DOTALL)
_URL_HOST_RE = re.compile(r"(?:[\w\-.~!$&'*+,;=]*|\[[0-9A-Fa-f:.]+\])(?::[0-9]*)?")
_DEFANGED_URL_SCHEMES = frozenset({"hxxp", "hxxps"})


def fold_url_scheme_and_host(value: Any) -> Any:
    """``value`` with its URL scheme and host lower-cased, the rest as given (see ``_URL_SPLIT_RE``).

    ``"HTTP://Setseta.COM:8080/Set.exe?A=B#C"`` → ``"http://setseta.com:8080/Set.exe?A=B#C"``. A value
    that does not read as ``scheme://host...`` (no scheme, a defanged form, a host that is not a plain
    host name or address) is returned unchanged, and so is any non-string. Never raises. The caller
    strips and NFC-normalises first (``canonicalize_merge_key``, ``ioc_normalize``).
    """
    if not isinstance(value, str):
        return value
    match = _URL_SPLIT_RE.fullmatch(value)
    if match is None:
        return value
    scheme = match.group("scheme").lower()
    if scheme in _DEFANGED_URL_SCHEMES:
        return value
    userinfo, at, host = match.group("authority").rpartition("@")
    if _URL_HOST_RE.fullmatch(host) is None:
        return value
    return f"{scheme}://{userinfo}{at}{host.lower()}{match.group('rest')}"


# PR-N10 (2026-04-21 7-agent pre-baseline audit): placeholder strings
# that a threat-intel feed might emit as a "no value" sentinel. If any
# of these reach a Neo4j MERGE key, two failure modes follow:
#   (1) Every item whose natural key canonicalizes to a placeholder
#       cross-joins the single node with that placeholder name, creating
#       spurious relationships (Bug Hunter P1/P3: an attacker who posts a
#       Malware{name:"unknown", attributed_to:"APT29"} to MISP gets every
#       "unknown"-family Indicator attributed to APT29 via Q9 + Q2).
#   (2) Legitimate feeds producing "unknown" as a default (e.g. OTX
#       ingest fallback paths at ``run_misp_to_neo4j.py:3107,3128``,
#       ``neo4j_client.py:4098``) create garbage nodes that pollute the
#       graph with no provenance.
#
# Canonical values (after NFC+strip+lower) that are rejected as identity-
# carrying names. Kept intentionally small and uncontroversial — everything
# here is a *structural* no-op, never a meaningful malware/actor name.
# Additions should be justified by a specific producer site emitting that
# literal as a placeholder.
_REJECTED_PLACEHOLDER_NAMES: frozenset = frozenset(
    {
        # Generic unknowns (canonicalized: lower + strip)
        "",  # empty-string already caught by existing filters; included for completeness
        "unknown",
        "unknown malware",
        # ThreatFox's generic family labels (``malware_printable``, stored as
        # ``Indicator.malware_family``): their Malpedia ids ``unknown_loader``, ``unknown_rat``
        # and ``unknown_stealer`` (``malware_malpedia``) name no family, like ``unknown`` for
        # "Unknown malware" (2026-11-02).
        "unknown loader",
        "unknown rat",
        "unknown stealer",
        "unspecified",
        "undefined",
        "null",
        "none",
        # Format variations
        "n/a",
        "na",
        "not applicable",
        "not available",
        "not specified",
        # Work-in-progress markers from hand-curated feeds
        "tbd",
        "tbc",
        "todo",
        "fixme",
        # Symbol-placeholders
        "-",
        "--",
        "---",
        "..",
        "...",
        "?",
        "??",
        # Threat-intel-specific catch-alls
        "generic",
        "test",
        "example",
        # Generic category names (PR-N10 follow-up, cursor-bugbot 2026-04-21).
        # Feeds commonly emit the category label itself as a fallback when
        # a specific family/actor name is unavailable (e.g. OTX pulse tagged
        # only with "malware", NVD description containing "ransomware" with
        # no specific family). A Malware{name:"malware"} / ThreatActor{name:
        # "apt"} node becomes the same false-hub Red Team #1 flagged for
        # "unknown" — every category-default Indicator attributes to it via
        # Q9 + Q2. The entries below are the generic-category strings that
        # must never survive as an identity-carrying name.
        "malware",
        "trojan",
        "backdoor",
        "virus",
        "worm",
        "ransomware",
        "spyware",
        "adware",
        "rootkit",
        "actor",
        "threat",
        "threat actor",
        "attack",
        "attacker",
        "hacker",
        "apt",
        "apt group",
        "adversary",
    }
)


_ZERO_WIDTH_AND_BIDI_CHARS = (
    "\u200b"  # ZERO WIDTH SPACE
    "\u200c"  # ZERO WIDTH NON-JOINER
    "\u200d"  # ZERO WIDTH JOINER
    # PR-N29 Bugbot round 1 (2026-04-24, MED): U+200E + U+200F are
    # zero-width directional marks in the same Unicode block as
    # U+200B–U+200D. NFKC + str.strip() do NOT remove them, so an
    # attacker could bypass ``is_placeholder_name`` with
    # ``"unknown\u200e"`` (LRM) or ``"unknown\u200f"`` (RLM). GitHub
    # patched a similar @-mention bypass against the same vector.
    "\u200e"  # LEFT-TO-RIGHT MARK (LRM)
    "\u200f"  # RIGHT-TO-LEFT MARK (RLM)
    "\u2060"  # WORD JOINER
    "\ufeff"  # ZERO WIDTH NO-BREAK SPACE / BOM
    # PR-N29 Bugbot round 2 (2026-04-24, LOW): non-standard whitespace/
    # separator chars that ``str.strip()`` does NOT remove and that NFKC
    # does NOT fold to a regular space. Without these in the translate
    # table, an attacker can bypass the filter with e.g.
    # ``"unknown\u180e"`` or ``"unknown\u2028"``. (NBSP U+00A0 is already
    # handled because NFKC folds it to a regular space, then strip()
    # removes it — but ONLY thanks to the translate→NFKC→strip ordering.)
    "\u180e"  # MONGOLIAN VOWEL SEPARATOR (zero-width; not folded by NFKC)
    "\u2028"  # LINE SEPARATOR (not stripped by str.strip on all platforms)
    "\u2029"  # PARAGRAPH SEPARATOR (same)
    "\u202a"  # LEFT-TO-RIGHT EMBEDDING
    "\u202b"  # RIGHT-TO-LEFT EMBEDDING
    "\u202c"  # POP DIRECTIONAL FORMATTING
    "\u202d"  # LEFT-TO-RIGHT OVERRIDE
    "\u202e"  # RIGHT-TO-LEFT OVERRIDE
    "\u2066"  # LEFT-TO-RIGHT ISOLATE
    "\u2067"  # RIGHT-TO-LEFT ISOLATE
    "\u2068"  # FIRST STRONG ISOLATE
    "\u2069"  # POP DIRECTIONAL ISOLATE
    # PR-N31 (post-PR-N29 follow-up, 2026-04-25): defense-in-depth additions
    # for invisible / variation-modifying characters that NFKC does NOT
    # fold and ``str.strip()`` does NOT remove. Each is a documented
    # confusable-class bypass vector that doesn't yet have a real exploit
    # but follows the same shape as the U+200E/U+200F gap Bugbot caught
    # in PR-N29 round 1 — closing them now is cheaper than waiting for
    # an in-the-wild bypass.
    "\u034f"  # COMBINING GRAPHEME JOINER (CGJ): zero-width grapheme glue.
    # Variation Selectors VS1–VS16 (U+FE00..U+FE0F): not folded by NFKC
    # (they're meaningful for emoji + CJK variants, but harmless on Latin
    # — and an attacker can stack them onto "unknown" to bypass equality).
    "\ufe00\ufe01\ufe02\ufe03\ufe04\ufe05\ufe06\ufe07"
    "\ufe08\ufe09\ufe0a\ufe0b\ufe0c\ufe0d\ufe0e\ufe0f"
    # NOTE: Variation Selectors Supplement (U+E0100..U+E01EF, 240 chars)
    # is NOT included here — they're outside the BMP and rare in practice;
    # adding them would balloon the translate table 16× for marginal gain.
    # If a real bypass shows up, switch to the Cf-category strip approach
    # Bugbot autofix #2 suggested in round 2 (universal Unicode format-
    # control filter via ``unicodedata.category(c) == "Cf"``).
    "\u061c"  # ARABIC LETTER MARK (bidi-influencer; siblings of LRM/RLM)
)
_ZERO_WIDTH_AND_BIDI_TRANSLATE = {ord(c): None for c in _ZERO_WIDTH_AND_BIDI_CHARS}


def is_placeholder_name(value: Any) -> bool:
    """Return True if ``value`` canonicalizes to a known placeholder
    string. Used by merge_malware / merge_actor / merge_tool to reject
    MERGE on placeholder natural keys (PR-N10).

    Canonicalization steps (in order):
      1. Strip zero-width + bidirectional-control characters (PR-N29 L1).
         These are invisible but distinct under NFC — e.g.
         ``"unknown\\u200b"`` would pass the pre-N29 check even though
         it's visually identical to the rejected ``"unknown"``.
      2. NFKC normalize (PR-N29 L1, upgrade from NFC). NFKC folds
         compatibility characters (full-width Latin → half-width, ligatures,
         etc.). Does NOT fold cross-script confusables (Cyrillic 'а' stays
         distinct from Latin 'a') — those require a confusables library
         and we accept the residual risk as LOW (no in-the-wild exploit).
      3. Strip whitespace.
      4. Lowercase.
      5. Exact match against ``_REJECTED_PLACEHOLDER_NAMES``.

    Non-string inputs (None, int, etc.) return True — a non-string is
    definitionally not a meaningful name, and returning True means
    "reject the MERGE" — the caller treats the item as having no valid
    identity.

    PR-N29 (Holistic L1, pre-baseline audit 2026-04-23): upgraded from
    bare NFC to NFKC + zero-width/bidi strip. Pre-N29 an attacker with
    MISP write access could craft ``Malware{name:"unknown\\u200b"}`` or
    ``Malware{name:"unknоwn"}`` (Cyrillic 'о') to bypass the filter.
    Cyrillic confusables still bypass — tracked but not exploited today.
    """
    if not isinstance(value, str):
        return True
    # Step 1: strip zero-width and bidi-control characters.
    stripped_controls = value.translate(_ZERO_WIDTH_AND_BIDI_TRANSLATE)
    # Steps 2-4: NFKC normalize, whitespace-strip, lowercase.
    canonical = unicodedata.normalize("NFKC", stripped_controls).strip().lower()
    return canonical in _REJECTED_PLACEHOLDER_NAMES


def canonicalize_merge_key(label: str, key_dict: Dict[str, Any]) -> Dict[str, Any]:
    """Return a copy of ``key_dict`` with the natural-key field lowercased
    + NFC-normalized + stripped, IF the (label, indicator_type) pair is
    case-insensitive per the project rules above.

    Pure function — never raises. If the (label, type) is NOT in the
    case-insensitive set, the dict is returned essentially unchanged
    (still NFC + strip applied so trailing-whitespace duplicates collapse,
    matching what ``compute_node_uuid`` does on its hash input). A ``url``
    value has its scheme and host lowercased and keeps the case of its path
    (``fold_url_scheme_and_host``).

    Returns a NEW dict — caller's dict is never mutated.

    **Note**: this function does NOT reject placeholder names — that's
    ``is_placeholder_name``'s job, called separately by merge callers.
    Keeping the canonicalize/reject responsibilities split lets tests
    distinguish "key was malformed" from "key was a valid-looking
    placeholder."
    """
    out: Dict[str, Any] = dict(key_dict)
    canonical_label = (label or "").lower().strip()

    if canonical_label in _CASE_INSENSITIVE_NAME_LABELS:
        name = key_dict.get("name")
        if isinstance(name, str):
            out["name"] = unicodedata.normalize("NFC", name).strip().lower()
    elif canonical_label == "indicator":
        indicator_type = key_dict.get("indicator_type")
        value = key_dict.get("value")
        if isinstance(value, str):
            normalized = unicodedata.normalize("NFC", value).strip()
            if isinstance(indicator_type, str) and indicator_type.lower() in _CASE_INSENSITIVE_INDICATOR_TYPES:
                out["value"] = normalized.lower()
            elif isinstance(indicator_type, str) and indicator_type.lower() == "url":
                # 2026-11: the scheme and the host lower-cased, the path as given.
                out["value"] = fold_url_scheme_and_host(normalized)
            else:
                # Still strip + NFC even when not lowercased — at minimum
                # collapses trailing-whitespace duplicates.
                out["value"] = normalized
    # Other labels: caller can pass them through; we don't second-guess
    # what's case-sensitive for unknown label types.
    return out


def edge_endpoint_uuids(
    from_label: str,
    from_key: Dict[str, Any],
    to_label: str,
    to_key: Dict[str, Any],
) -> Tuple[str, str]:
    """Compute (src_uuid, trg_uuid) for an edge whose endpoints are described
    by their labels + natural keys.

    Used by every edge MERGE site to stamp ``r.src_uuid`` and ``r.trg_uuid``
    so edges become self-describing across environments.
    """
    return compute_node_uuid(from_label, from_key), compute_node_uuid(to_label, to_key)
