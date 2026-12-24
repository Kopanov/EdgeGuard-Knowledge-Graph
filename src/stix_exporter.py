"""Graph → STIX 2.1 exporter.

Builds STIX 2.1 bundles centred on a single seed object (indicator /
threat actor / technique / CVE / report record) plus the immediate threat-intel
neighbourhood, so a STIX consumer (a threat-intelligence platform, a
SIEM, ResilMesh) can enrich an asset with "what do we know about this
indicator/actor/etc." without pulling the whole graph. The consumer
guide, the design decisions and the open points are in
``docs/RESILMESH_QUICKSTART_STIX.md``.

Key design decisions:
- Uses the ``stix2`` SDK (already pinned in ``pyproject.toml``) for object
  construction so we get ID generation, timestamp formatting and schema
  validation for free.
- STIX IDs are **deterministic** (UUIDv5 over the node's natural key) and
  every timestamp comes from the graph, never from the clock, so
  re-exports of the same graph state produce byte-identical bundles, so
  consumers can diff bundles safely. ``modified`` follows the documented
  sources; an indicator does not carry ``x_edgeguard_last_updated``, which
  every full sync moves (docs/RESILMESH_QUICKSTART_STIX.md § 4 lists the few
  changes that leave ``modified`` as it is).
- All Cypher queries filter on ``x.edgeguard_managed = true OR x.edgeguard_enriched = true`` — nodes EdgeGuard created or enriched — (strict
  equality — null fails) so we never leak ResilMesh-owned
  asset/vulnerability nodes into an outbound bundle. Originally written
  as ``coalesce(x.edgeguard_managed, true) = true``, which defaulted
  missing properties to ``true`` and let ResilMesh-owned nodes pass the
  filter — fixed in the bugbot pass on PR #25.
- ``EMPLOYS_TECHNIQUE`` (attribution: ThreatActor/Campaign → Technique)
  and ``IMPLEMENTS_TECHNIQUE`` (capability: Malware/Tool → Technique)
  become STIX 2.1 ``relationship_type: "uses"`` on export;
  ``USES_TECHNIQUE`` (report-level: the indicator's OTX report lists the technique) becomes
  ``"indicates"``, the only relationship STIX 2.1 defines from an
  indicator to an attack-pattern (``_SRO_BY_EDGE``). The read paths match
  only these specialised edge types; the graph holds no generic ``USES``
  edges.
- ATT&CK tactics are emitted as ``kill_chain_phases`` on the
  ``attack-pattern`` SDO, not as standalone objects (per STIX 2.1 ATT&CK
  convention).

Export hardening (2026-10):

- **Bounded exports.** Every ``export_*`` method takes a ``limit``
  argument (default ``_DEFAULT_LIMIT``, hard maximum ``_MAX_LIMIT``) that
  is applied per related-node collection inside the Cypher
  (``ORDER BY <natural key> LIMIT $limit`` before each ``collect``), so a
  highly connected seed such as T1059 cannot produce an unbounded bundle.
  The seed match is itself reduced to one deterministic row so the
  per-collection limits are well defined. The REST layer exposes the same
  bound as a validated ``?limit=`` query parameter.
- **Batched source aggregates.** The per-source MIN/MAX timestamps on the
  ``SOURCED_FROM`` edges are fetched with one ``UNWIND`` query per node
  label and bundle (``_prefetch_source_aggregates``) instead of one query
  per node.
- **Provenance and custom properties (strict-parser compliance).** STIX
  2.1 permits only ``type``, ``id`` and ``objects`` on a Bundle, and
  ``stix2.parse`` with the default ``allow_custom=False`` rejects both
  bundle-level custom properties and undeclared ``x_`` properties on
  objects (``ExtraPropertiesError``). Verified against stix2 3.0.2: an
  object whose ``extensions`` map declares an
  ``extension-definition--*`` entry with
  ``extension_type: "toplevel-property-extension"`` is accepted with its
  top-level extension properties intact, and ``extension-definition``
  objects parse natively. The exporter therefore emits (a) an EdgeGuard
  producer ``identity`` object, referenced by ``created_by_ref`` from
  every SDO/SRO, that names the exporter (``x_edgeguard_exporter``) as a
  top-level extension property, and (b) a single ``extension-definition`` object
  (``EDGEGUARD_EXTENSION_ID``) declaring every ``x_edgeguard_*``
  property name (``EDGEGUARD_EXTENSION_PROPERTIES``). Each object that
  carries at least one ``x_edgeguard_*`` property declares the extension
  in its ``extensions`` map. The property-extension (nested) form was
  also accepted by stix2 but was rejected here because it would move the
  properties that ResilMesh already reads at the top level. ``Tactic``
  nodes are not reachable from any ``export_*`` path; the
  ``x-mitre-tactic`` custom type they map to is not strictly parseable
  and is retained only for MITRE convention.
- **TLP markings.** The four STIX 2.1 TLP ``marking-definition`` objects
  (the fixed identifiers from the specification, as shipped in
  ``stix2.TLP_*``) are included when referenced, and every SDO carries
  ``object_marking_refs`` derived from the node's ``tlp`` property; SROs
  carry the most restrictive marking of their two endpoints and of the
  relationship's own ``tlp`` (the least restrictive level of the records
  that state it; on a campaign link the most restrictive of its evidence).
  Several graph edges that express one STIX relationship are one SRO, of
  the open ones when there are any (``_stating_edges``, 2026-12-24).
- **Patterns.** Indicator patterns are built in this module from the
  STIX 2.1 patterning grammar: ``email-addr``, ``file:hashes`` keyed by
  the detected algorithm, ``x509-certificate:hashes`` for TLS certificate
  fingerprints, ``file:name``, ``url``, ``domain-name``, ``ipv4-addr`` /
  ``ipv6-addr`` (chosen by the address, 2026-10); values are escaped.
- **Relationships and vocabularies.** ``_edge_to_sro`` maps each graph
  edge type to the ``relationship_type`` permitted by the STIX 2.1
  relationship summary table for the (source, target) SDO pair, reversing
  direction where the specification models the pair the other way round;
  unknown pairs fall back to ``related-to``. Sector identities use the
  ``industry-sector-ov`` vocabulary. ``stix_relationship_mappings`` lists
  the table for ``GET /stix/types``.
- **Timestamps.** Node timestamps written with Cypher ``datetime()`` reach
  the exporter as ``neo4j.time.DateTime``; ``_iso_str`` converts them to
  Python values and ``_stix_ts`` cuts any fraction beyond six digits, the
  most ``stix2`` accepts (nine digits made every such export fail).
- **Versions from the data.** STIX 2.1 (sections 3.2 and 3.6) identifies a
  version of an object by ``id`` and ``modified``, and ``created`` never
  changes between versions; ``modified`` is never before ``created``. An
  SDO's ``created`` is the node's ``first_imported_at`` (else
  ``created_at``), its ``modified`` the later of ``created`` and
  ``last_updated`` (``_producer_created_modified``; the indicator's own
  rule is ``_indicator_created_modified``); an SRO's ``created`` is the
  edge's ``created_at`` (else ``imported_at``), its ``modified`` the later
  of ``created`` and ``updated_at`` (``_relationship_created_modified``),
  and an SRO built from several edges (``_merge_rel_props``) takes their
  earliest ``created`` and latest ``modified``. Only an object without any such time takes the
  fixed ``_PROVENANCE_OBJECTS_CREATED``. No value comes from the clock, so
  ``stix2`` never stamps one.
- **Report records (2026-11-28).** A ``ThreatReport`` (OTX pulse) or
  ``VulnerabilityAdvisory`` (CISA ICS advisory) node is a STIX ``report``
  (``_report_sdo``, ``export_report``) whose ``object_refs`` name the
  EdgeGuard targets of its links, read from the graph with the fixed caps
  of ``_REPORT_LINKS`` (never bounded by ``limit`` or ``depth``), so one
  version (id, ``modified``) has one list; its links never become SROs.
  Text leaves only through ``report_nodes.api_projection`` (none below
  green), the marking is the report's level with a missing one AMBER, and
  ``modified`` follows ``links_updated_at``. A report without a linked
  object is not exported (empty bundle, ``ReportExport.unlinked``); a CVE
  bundle holds the advisories on the CVE at depth 2.
- **Indicator confidence and expiry.** ``confidence`` is the aged
  ``confidence_score`` on the 0–100 scale (else ``source_confidence``);
  ``valid_until`` is ``retired_at``, else the time the aging rule retires
  the indicator (``indicator_aging.retirement_time``), on nodes the aging
  rule has evaluated (``aging_basis`` or ``retired_at``).
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import logging
import re
import unicodedata
import uuid
from typing import Any, Dict, Iterable, List, Mapping, NamedTuple, Optional, Tuple
from urllib.parse import quote

import stix2

import link_records
import link_tlp
import report_links
import report_nodes
import report_queries
import report_records
from attack_revoked import load_revoked_ids
from attack_urls import attack_page_url

logger = logging.getLogger(__name__)

# Per-collection bound on related nodes in an export (see the module
# docstring). The default and maximum follow the REST read clamps in
# ``query_api.py`` (``Query(..., ge=1, le=500)``); the route declares the
# same two values on its ``?limit=`` parameter.
_DEFAULT_LIMIT = 100
_MAX_LIMIT = 500


def _clamp_limit(limit: Any) -> int:
    """Coerce ``limit`` into ``[1, _MAX_LIMIT]``; non-integers fall back to the default."""
    try:
        value = int(limit)
    except (TypeError, ValueError):
        return _DEFAULT_LIMIT
    return max(1, min(value, _MAX_LIMIT))


# Per-query timeout (seconds). Matches ``_NEO4J_QUERY_TIMEOUT`` in
# ``query_api.py`` so a pathological export can't tie up the request
# handler indefinitely — the driver aborts the query on timeout and the
# caller surfaces the usual Neo4j timeout error.
_STIX_QUERY_TIMEOUT = 300

# Default traversal depth for export_* methods. depth=2 matches the
# behavior shipped before the knob existed — full 1-hop neighborhood
# plus any documented second-level expansion (e.g. actor→malware→
# technique). depth=1 returns only the seed plus its primary relation
# type (the first group each exporter processes) and is intended for
# ResilMesh smoke tests that want a minimal bundle.
_DEFAULT_DEPTH = 2

# PR (S5) (bugbot LOW): the previously-defined ``_EMIT_SIGHTINGS``
# env-var hook for opt-in Sighting SRO emission was removed — it was
# evaluated on import but never read by any function (no consumer
# existed; the implementation was deferred to a follow-up PR). Will
# be reintroduced together with the actual per-source aggregation
# Cypher when that follow-up lands. The env var name
# ``EDGEGUARD_STIX_EMIT_SIGHTINGS`` is reserved for that future use
# but has no effect today.


# 2026-10-16: the cisa.gov page of a CISA ICS advisory, for ``cisa_ics:<advisory id>`` record links.
from source_registry import cisa_ics_advisory_url  # noqa: E402

# PR (S5) (bugbot LOW): consolidated to a shared module to
# kill the duplication with ``alert_processor._iso_str``. Single source
# of truth — bug fix in one place propagates to all callers.
from source_truthful_timestamps import iso_str as _iso_str  # noqa: E402

# 2026-10: the digits after the sixth fractional digit of an ISO-8601 time of day (``_stix_ts``).
_STIX_EXCESS_FRACTION_RE = re.compile(r"(T\d{2}:\d{2}:\d{2}\.\d{6})\d+")


def _time_of(value: Any) -> Optional[str]:
    """A graph time as a ``_stix_ts`` string; ``None`` when absent or unparsable."""
    ts = _stix_ts(_iso_str(value))
    return ts if ts and _parse_stix_ts(ts) is not None else None


def _later(ts: str, other: Optional[str]) -> str:
    """The later of two ``_stix_ts`` strings (``ts`` when ``other`` is absent or not later)."""
    if other is None:
        return ts
    at, other_at = _parse_stix_ts(ts), _parse_stix_ts(other)
    return other if at is not None and other_at is not None and other_at > at else ts


def _first_time(props: Dict[str, Any], keys: Tuple[str, ...]) -> Optional[str]:
    """The first usable time among ``keys`` of a node or relationship (``_time_of``)."""
    return next((ts for ts in (_time_of(props.get(key)) for key in keys) if ts), None)


def _graph_created_modified(props: Dict[str, Any], created_keys: Tuple[str, ...], modified_key: str) -> Dict[str, str]:
    """``{created, modified}`` of an object from graph times: ``created`` is the first usable value
    of ``created_keys``, ``modified`` the later of ``created`` and ``modified_key``. An object
    without any ``created_keys`` value takes the fixed ``_PROVENANCE_OBJECTS_CREATED``, so no
    timestamp comes from the clock (STIX 2.1 sections 3.2 and 3.6: ``created`` / ``modified``
    identify a version, and ``modified`` is never before ``created``)."""
    created = _first_time(props, created_keys) or _PROVENANCE_OBJECTS_CREATED
    return {"created": created, "modified": _later(created, _time_of(props.get(modified_key)))}


# The times of a graph node / relationship that date an object's ``created``, in order of preference.
_NODE_CREATED_KEYS: Tuple[str, ...] = ("first_imported_at", "created_at")
_RELATIONSHIP_CREATED_KEYS: Tuple[str, ...] = ("created_at", "imported_at")


def _producer_created_modified(props: Dict[str, Any]) -> Dict[str, str]:
    """Return ``{created, modified}`` kwargs for an SDO, from the node's own times.

    STIX 2.1 §3.2 says ``created`` = "when the producer created this version of the object". For
    EdgeGuard re-exporting threat-intel data, the closest analogue is ``n.first_imported_at``
    (when EdgeGuard first MERGEd the node), else ``n.created_at`` (a Campaign; a Sector created by
    the sync's sector links; the relationship build stamps ``first_imported_at`` on the Sectors it
    creates). ``modified`` is the later of ``created`` and ``n.last_updated``. Every SDO builder
    uses it (``_indicator_created_modified`` builds on it); passing both values keeps stix2 from
    stamping the wall clock.
    """
    return _graph_created_modified(props, _NODE_CREATED_KEYS, "last_updated")


def _relationship_created_modified(rel: Optional[Dict[str, Any]]) -> Dict[str, str]:
    """Return ``{created, modified}`` kwargs for an SRO, from its graph relationship's times:
    ``created`` is ``r.created_at`` (else ``r.imported_at``), ``modified`` the later of ``created``
    and ``r.updated_at``; a relationship without them takes the fixed constant
    (``_graph_created_modified``). Several edges behind one SRO are merged first (``_merge_rel_props``):
    the earliest ``created`` and the latest ``modified`` of those the object is built from."""
    return _graph_created_modified(rel or {}, _RELATIONSHIP_CREATED_KEYS, "updated_at")


def _indicator_created_modified(props: Dict[str, Any]) -> Dict[str, str]:
    """``{created, modified}`` of an indicator SDO (``indicator_aging``).

    ``created`` follows ``_producer_created_modified`` as for every SDO. ``modified`` is the latest
    of ``created``, ``last_recorded_at`` (the latest MISP record of a report) and ``aging_since``
    (when the indicator's aging state last changed), so it moves when a source reports the
    indicator again or its confidence or lifecycle changes, and not when a full sync merely
    writes the node again (``last_updated``, which it does not read).
    """
    created = _producer_created_modified(props)["created"]
    latest = created
    for key in ("last_recorded_at", "aging_since"):
        latest = _later(latest, _time_of(props.get(key)))
    return {"created": created, "modified": latest}


def _indicator_confidence(props: Dict[str, Any]) -> Optional[int]:
    """The indicator's STIX ``confidence`` (0–100): ``confidence_score`` (the aged value), else
    ``source_confidence``, each only when it is a number in [0, 1] (a boolean is not)."""
    for key in ("confidence_score", "source_confidence"):
        value = _unit_confidence(props.get(key))
        if value >= 0:
            return int(round(value * 100))
    return None


# Set once a wrong aging setting has been logged by ``_indicator_valid_until``, so a misconfigured
# deployment produces one warning per process rather than one per exported indicator.
_AGING_POLICY_WARNED = False


def _indicator_valid_until(props: Dict[str, Any], valid_from: Optional[str]) -> Optional[str]:
    """The indicator's STIX ``valid_until``: ``retired_at`` when set (a decay or a manual
    retirement), otherwise the time the aging rule will retire it (``indicator_aging.retirement_time``:
    the basis plus ``EDGEGUARD_AGING_RETIRE_DAYS``), the value the aging job then writes as
    ``retired_at``.

    Emitted only on a node the aging rule has evaluated (``aging_basis`` or ``retired_at``), so a node
    written before the rule existed gets no date the rule did not set, and only when strictly later
    than ``valid_from`` (``stix2`` rejects any other value). A wrong aging setting
    (``load_aging_policy`` raises ``ValueError``) is logged once and the value omitted: the export
    stays available.
    """
    global _AGING_POLICY_WARNED
    if not props.get("aging_basis") and not props.get("retired_at"):
        return None
    until = _time_of(props.get("retired_at"))
    if until is None:
        from indicator_aging import load_aging_policy, retirement_time

        try:
            policy = load_aging_policy()
        except ValueError as exc:
            if not _AGING_POLICY_WARNED:
                _AGING_POLICY_WARNED = True
                logger.warning(
                    "[stix-export] Aging policy unavailable (%s); indicators exported without valid_until", exc
                )
            return None
        reported, imported = (_time_of(props.get(key)) for key in ("last_reported_at", "first_imported_at"))
        when = retirement_time(
            _parse_stix_ts(reported) if reported else None, _parse_stix_ts(imported) if imported else None, policy
        )
        until = _stix_ts(when.isoformat()) if when is not None else None
    if until is None or valid_from is None:
        return None
    until_at, from_at = _parse_stix_ts(until), _parse_stix_ts(valid_from)
    if until_at is None or from_at is None or until_at <= from_at:
        return None
    return until


def _parse_stix_ts(ts: str) -> Optional[_dt.datetime]:
    """A ``_stix_ts`` string as an aware datetime (None when unparsable)."""
    try:
        return _dt.datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return None


def _attach_indicator_aging(sdo: Dict[str, Any], props: Dict[str, Any]) -> None:
    """The indicator's aging as ``x_edgeguard_*`` properties (``_INDICATOR_AGING_FIELDS``),
    each when the node has it; ``source_confidence`` falls back to ``confidence_score``."""
    values = dict(props)
    if values.get("source_confidence") is None and values.get("confidence_score") is not None:
        values["source_confidence"] = values["confidence_score"]
    for neo_key, stix_key in _INDICATOR_AGING_FIELDS:
        value = values.get(neo_key)
        if value is None:
            continue
        if neo_key.endswith("_at"):
            value = _iso_str(value)
        sdo[stix_key] = value


def _stix_ts(s: Optional[str]) -> Optional[str]:
    """Normalize an ISO-8601 timestamp string for stix2 SDK acceptance.

    PR (S5) (post-redesign): stix2's `valid_from` validator
    rejects the ``+00:00`` UTC offset form ("not in a recognizable
    format"); it requires the ``Z`` short form. Both ``coerce_iso``
    output and Python's ``datetime.isoformat()`` produce ``+00:00`` —
    we normalize at the stix2 boundary instead of mutating those
    helpers (Neo4j and OpenCTI both accept either form, so the rest
    of the codebase stays in the more-explicit ``+00:00`` form).

    PR (S5) (Bug Hunter v2 #5 MED): also handle non-UTC
    offsets. A future collector that emits an Eastern-time-stamped
    value like ``"2024-03-15T14:00:00-04:00"`` would have previously
    flowed through unchanged → stix2 rejects it ("not a recognizable
    format") → the entire SDO build crashes → the indicator silently
    disappears from the bundle. Fix: parse and normalize to UTC ``Z``
    form. If parsing fails, fall back to passthrough so the existing
    error surfaces at the stix2 layer rather than swallowing here.

    2026-10: fractional seconds beyond six digits are cut to six (stix2
    3.0.2 accepts at most six). ``_iso_str`` already converts driver
    temporals to Python values, which print at most six; the cut keeps a
    nanosecond string from any other path (a stored ISO string, a driver
    value outside Python's range) from failing the whole export.
    """
    if not s:
        return s
    s = _STIX_EXCESS_FRACTION_RE.sub(r"\1", s, count=1)
    if s.endswith("+00:00"):
        return s[:-6] + "Z"
    if s.endswith("Z"):
        return s
    # Possibly a non-UTC offset — try to parse and normalize to Z.
    # Anything Python's fromisoformat accepts is good; anything else
    # passes through and stix2 will surface the error properly.
    try:
        parsed = _dt.datetime.fromisoformat(s)
    except (ValueError, TypeError):
        return s
    if parsed.tzinfo is None:
        # Naive — assume UTC to avoid silently dropping the value.
        parsed = parsed.replace(tzinfo=_dt.timezone.utc)
    else:
        parsed = parsed.astimezone(_dt.timezone.utc)
    # ``.isoformat()`` on a UTC datetime yields ``+00:00``; collapse to Z.
    out = parsed.isoformat()
    return out[:-6] + "Z" if out.endswith("+00:00") else out


# ---------------------------------------------------------------------------
# Deterministic IDs
# ---------------------------------------------------------------------------

# Fixed namespace so UUIDv5 is stable across processes/machines. This
# value is arbitrary but MUST NOT change — doing so would break ID
# stability for ResilMesh consumers that cache by STIX ID.
#
# CROSS-MODULE INVARIANT (PR-N2 §9-B1): this MUST equal
# ``node_identity.EDGEGUARD_NODE_UUID_NAMESPACE``. The deliberate
# duplication exists so each module reads correctly in isolation —
# the reuse is what makes ``compute_node_uuid("Indicator", {...})``
# (Neo4j ``n.uuid``) and ``_deterministic_id("indicator", "...")``
# (STIX SDO id UUID portion) produce the same value for the same
# logical entity, enabling cross-system traceability between Neo4j
# and STIX bundles consumed by ResilMesh.
#
# The runtime guard immediately below raises at module-load time if
# the two literals ever drift — the audit (Devil's Advocate F2)
# correctly noted that the comments say "MUST match" but nothing was
# actually enforcing it. Pre-PR-N2, a routine refactor that edited
# one literal without the other would have silently broken every
# Neo4j↔STIX cross-reference; subsequent migration to repair would
# require re-stamping every node + re-exporting every bundle.
EDGEGUARD_STIX_NAMESPACE = uuid.UUID("5f2e1f9a-6a1b-5e0f-9b25-ed9ea2d574cb")

# PR-N2 §9-B1: enforce parity at import time. ``assert`` is avoided
# because Python's ``-O`` flag strips assertions; we use an explicit
# ``raise`` instead so the check fires in production too.
from node_identity import EDGEGUARD_NODE_UUID_NAMESPACE as _EDGEGUARD_NODE_UUID_NAMESPACE_FOR_PARITY_CHECK  # noqa: E402

if EDGEGUARD_STIX_NAMESPACE != _EDGEGUARD_NODE_UUID_NAMESPACE_FOR_PARITY_CHECK:
    raise RuntimeError(
        "FATAL: UUID namespace drift detected between "
        "stix_exporter.EDGEGUARD_STIX_NAMESPACE "
        f"({EDGEGUARD_STIX_NAMESPACE}) and "
        "node_identity.EDGEGUARD_NODE_UUID_NAMESPACE "
        f"({_EDGEGUARD_NODE_UUID_NAMESPACE_FOR_PARITY_CHECK}). "
        "These MUST be identical so Neo4j n.uuid and STIX SDO id UUIDs "
        "match for the same logical entity (cross-system traceability). "
        "If you genuinely need to migrate the namespace, follow the "
        "coordinated migration in node_identity.py's FROZEN block — "
        "do NOT just edit one of the literals."
    )

del _EDGEGUARD_NODE_UUID_NAMESPACE_FOR_PARITY_CHECK


def _deterministic_id(obj_type: str, natural_key: str) -> str:
    """Return a deterministic STIX 2.1 ID for ``obj_type`` + ``natural_key``.

    STIX IDs look like ``indicator--<uuid>``; we use UUIDv5 with a fixed
    namespace so the same (type, key) pair always yields the same ID.

    PR #34 round 25: apply the same NFC + strip normalization that
    ``node_identity.canonicalize_field_value`` applies on the Neo4j side,
    so cross-system uuid parity holds even for edge-case inputs
    (trailing whitespace, NFD-encoded strings). The ``|``-escape is NOT
    applied here because ``natural_key`` may already be a joined
    multi-field string (e.g. ``"ipv4|203.0.113.5"``) — callers of this
    function at multi-field SDO types MUST pre-escape each individual
    field via ``node_identity.canonicalize_field_value`` BEFORE joining.
    """
    if not natural_key:
        natural_key = f"__missing__:{obj_type}"
    natural_key = unicodedata.normalize("NFC", natural_key).strip()
    name = f"{obj_type}:{natural_key}".lower()
    return f"{obj_type}--{uuid.uuid5(EDGEGUARD_STIX_NAMESPACE, name)}"


# ---------------------------------------------------------------------------
# Producer identity, extension definition, TLP markings
# ---------------------------------------------------------------------------

# Deterministic identifiers of the two provenance objects every bundle
# carries. Both derive from ``EDGEGUARD_STIX_NAMESPACE`` so they are stable
# across processes and releases; consumers may cache them.
EDGEGUARD_IDENTITY_NAME = "EdgeGuard Knowledge Graph"
EDGEGUARD_IDENTITY_ID = _deterministic_id("identity", EDGEGUARD_IDENTITY_NAME)
EDGEGUARD_EXTENSION_ID = _deterministic_id("extension-definition", "edgeguard-provenance")

# Version stamps of the identity and the extension definition. These are
# fixed (not wall-clock) so the two objects are byte-stable across exports;
# ``modified`` and ``version`` are bumped when the definition changes.
_PROVENANCE_OBJECTS_CREATED = "2026-10-11T00:00:00.000Z"
# The version of the producer identity: later than ``_PROVENANCE_OBJECTS_CREATED`` because the
# identity no longer carries a generation time or a build (both changed its content under one
# ``modified``); bumped whenever the identity's content changes.
_IDENTITY_MODIFIED = "2026-10-18T00:00:00.000Z"
# 1.1.0 (2026-10-14): relationship provenance properties on SROs.
# 1.2.0 (2026-10-15): x_edgeguard_status (NVD's record status) on vulnerabilities.
# 1.3.0 (2026-10-15): explainability. x_edgeguard_cited_ids on SROs (the ATT&CK ids the sources
#   cited that ATT&CK revoked into the target technique) and x_edgeguard_merged_from on
#   intrusion-sets (the names of the actor nodes EdgeGuard folded into this one).
# 1.4.0 (2026-10-15): FIRST EPSS and CISA's SSVC decision points on vulnerabilities. ``modified`` is
#   later than that of 1.3.0, as STIX versioning requires of a new version of an object.
# 1.5.0 (2026-10-16): x_edgeguard_evidence_types on the SROs of campaign links (the relationship
#   types a campaign link rests on: ATTRIBUTED_TO, USES_MALWARE, INDICATES).
# 1.6.0 (2026-10-16): x_edgeguard_description_source on SDOs with a description: the source whose
#   text the description is (``description_ranking``). ``modified`` is later than that of 1.5.0.
# 1.7.0 (2026-10-16): the aging of an indicator (``indicator_aging``): x_edgeguard_last_reported_at,
#   _last_reported_source, _last_reported_ref, _source_confidence, _aging_basis, _aging_tier,
#   _active and _retired_by on indicators. ``modified`` is later than that of 1.6.0.
# 1.8.0 (2026-11-28): report SDOs (``_report_sdo``: an OTX pulse, a CISA ICS advisory) and their properties
#   (``_REPORT_EXTENSION_FIELDS``: x_edgeguard_object_ref_counts, _object_refs_truncated, _published_estimated, the
#   record's counts and, for an open report, its stated lists and x_edgeguard_advises_on_cve); the node facts of the
#   NVD, KEV and ATT&CK records and of the indicators' file facts (``_VULNERABILITY_PROMOTED_FIELDS`` and
#   ``_NODE_FACT_FIELDS``: x_edgeguard_nvd_vuln_status, _exploit_urls, _cwe_names, _cvss_scored_by,
#   _description_truncated, _description_length, _platforms, _attack_domains, _attack_url, _revoked_ids, _file_md5,
#   ...). x_edgeguard_affected_products holds CPE strings only (a CISA ICS advisory's product names stay on its
#   ADVISES_ON_CVE links). The external_references of a merged ThreatFox value's links name every ThreatFox record of
#   the value (its ``source_refs``), and every ATT&CK page URL takes ATT&CK's own form, without a trailing slash
#   (``attack_urls.attack_page_url``). ``modified`` is later than that of 1.7.0.
_EXTENSION_MODIFIED = "2026-11-28T00:00:00.000Z"
_EXTENSION_VERSION = "1.8.0"
_EXTENSION_SCHEMA_URL = (
    "https://github.com/Kopanov/EdgeGuard-Knowledge-Graph/blob/main/docs/RESILMESH_QUICKSTART_STIX.md"
    "#edgeguard-extension-definition"
)

# Vulnerability enrichment fields promoted to top-level extension
# properties by ``_vulnerability_sdo`` (Neo4j property, STIX property).
_VULNERABILITY_PROMOTED_FIELDS: Tuple[Tuple[str, str], ...] = (
    ("cvss_score", "x_edgeguard_cvss_score"),
    ("severity", "x_edgeguard_severity"),
    ("attack_vector", "x_edgeguard_attack_vector"),
    ("published", "x_edgeguard_published"),
    ("last_modified", "x_edgeguard_last_modified"),
    ("cisa_exploit_add", "x_edgeguard_cisa_exploit_add"),
    ("cisa_action_due", "x_edgeguard_cisa_action_due"),
    ("cisa_required_action", "x_edgeguard_cisa_required_action"),
    ("cisa_vulnerability_name", "x_edgeguard_cisa_vulnerability_name"),
    ("cwe", "x_edgeguard_cwe"),
    ("cisa_cwes", "x_edgeguard_cisa_cwes"),
    ("ref_tags", "x_edgeguard_ref_tags"),
    ("reference_urls", "x_edgeguard_reference_urls"),
    ("affected_products", "x_edgeguard_affected_products"),
    # 2026-10: which CVSS version ``x_edgeguard_cvss_score`` is (3.1, 3.0, 2.0 or 4.0), and CISA
    # KEV's knownRansomwareCampaignUse ("Known" / "Unknown").
    ("cvss_version", "x_edgeguard_cvss_version"),
    ("known_ransomware_use", "x_edgeguard_known_ransomware_use"),
    # 2026-10: NVD's record status, ["rejected"] or ["active"]; without it a rejected CVE exported
    # like an active one.
    ("status", "x_edgeguard_status"),
    # 2026-10: FIRST EPSS (``cve_feed_enrichment``): the probability of exploitation in the next 30
    # days, its percentile, the date of the scores and the model; CISA's SSVC decision points from
    # NVD's record, with the SSVC version and the time of CISA's decision.
    ("epss_score", "x_edgeguard_epss_score"),
    ("epss_percentile", "x_edgeguard_epss_percentile"),
    ("epss_score_date", "x_edgeguard_epss_score_date"),
    ("epss_model_version", "x_edgeguard_epss_model_version"),
    ("ssvc_exploitation", "x_edgeguard_ssvc_exploitation"),
    ("ssvc_automatable", "x_edgeguard_ssvc_automatable"),
    ("ssvc_technical_impact", "x_edgeguard_ssvc_technical_impact"),
    ("ssvc_version", "x_edgeguard_ssvc_version"),
    ("ssvc_timestamp", "x_edgeguard_ssvc_timestamp"),
    # 2026-11-28 (extension 1.8.0): the facts of the NVD and CISA KEV records on the CVE node: NVD's record status, the
    # reference URLs by tag and whether a list was cut, the CNA's affected vendors and products, the names of the
    # CWE ids, KEV's short description, notes, forensic triage, vendor and product, which CVSS record gives
    # ``x_edgeguard_cvss_score``, and whether the description was cut and its full length.
    ("reference_urls_truncated", "x_edgeguard_reference_urls_truncated"),
    ("nvd_vuln_status", "x_edgeguard_nvd_vuln_status"),
    ("exploit_urls", "x_edgeguard_exploit_urls"),
    ("exploit_urls_truncated", "x_edgeguard_exploit_urls_truncated"),
    ("patch_urls", "x_edgeguard_patch_urls"),
    ("patch_urls_truncated", "x_edgeguard_patch_urls_truncated"),
    ("advisory_urls", "x_edgeguard_advisory_urls"),
    ("advisory_urls_truncated", "x_edgeguard_advisory_urls_truncated"),
    ("cna_vendors", "x_edgeguard_cna_vendors"),
    ("cna_products", "x_edgeguard_cna_products"),
    ("cwe_names", "x_edgeguard_cwe_names"),
    ("cisa_short_description", "x_edgeguard_cisa_short_description"),
    ("cisa_short_description_truncated", "x_edgeguard_cisa_short_description_truncated"),
    ("cisa_notes", "x_edgeguard_cisa_notes"),
    ("cisa_notes_truncated", "x_edgeguard_cisa_notes_truncated"),
    ("cisa_forensic_triage", "x_edgeguard_cisa_forensic_triage"),
    ("cisa_vendor_project", "x_edgeguard_cisa_vendor_project"),
    ("cisa_product", "x_edgeguard_cisa_product"),
    ("cvss_scored_by", "x_edgeguard_cvss_scored_by"),
    ("description_truncated", "x_edgeguard_description_truncated"),
    ("description_length", "x_edgeguard_description_length"),
)

# 2026-11-28 (extension 1.8.0): the node facts of the other labels, as top-level extension properties of their SDOs
# (Neo4j property, STIX property), each when the node holds it: whether the ranked description was cut and its full
# length; ATT&CK's platforms and domains, the object's ATT&CK page (``attack_url``) and the ids ATT&CK revoked into
# it; an indicator's file facts (MD5, SHA-1 and size of the file a hash names).
_DESCRIPTION_FLAG_FIELDS: Tuple[Tuple[str, str], ...] = (
    ("description_truncated", "x_edgeguard_description_truncated"),
    ("description_length", "x_edgeguard_description_length"),
)
_PLATFORMS = ("platforms", "x_edgeguard_platforms")
_ATTACK_DOMAINS = ("attack_domains", "x_edgeguard_attack_domains")
_ATTACK_URL = ("attack_url", "x_edgeguard_attack_url")
_REVOKED_IDS = ("revoked_ids", "x_edgeguard_revoked_ids")
_NODE_FACT_FIELDS: Dict[str, Tuple[Tuple[str, str], ...]] = {
    "indicator": (
        ("file_md5", "x_edgeguard_file_md5"),
        ("file_sha1", "x_edgeguard_file_sha1"),
        ("file_size", "x_edgeguard_file_size"),
    ),
    "malware": _DESCRIPTION_FLAG_FIELDS + (_PLATFORMS, _ATTACK_DOMAINS, _ATTACK_URL, _REVOKED_IDS),
    "threatactor": _DESCRIPTION_FLAG_FIELDS + (_ATTACK_DOMAINS, _ATTACK_URL, _REVOKED_IDS),
    "technique": _DESCRIPTION_FLAG_FIELDS + (_PLATFORMS, _ATTACK_URL, _REVOKED_IDS),
    "tactic": _DESCRIPTION_FLAG_FIELDS + (_ATTACK_URL,),
    "tool": _DESCRIPTION_FLAG_FIELDS + (_PLATFORMS, _ATTACK_DOMAINS, _ATTACK_URL, _REVOKED_IDS),
}

# 2026-11-28 (extension 1.8.0): the properties of a report SDO (``_report_sdo``) not declared before. Shown in both TLP
# states: the counts of its links by relationship type and whether a type was cut at its cap, whether ``published``
# is estimated, the record's revision and counts. Shown only for an open (white, clear, green) report: its stated
# lists and facts and an advisory's facts per CVE (``x_edgeguard_advises_on_cve``, B64). ``x_edgeguard_last_modified``
# and ``x_edgeguard_cited_ids`` are declared already, ``x_edgeguard_description_length`` with the node facts.
_REPORT_FIELDS_ALWAYS: Tuple[Tuple[str, str], ...] = (
    ("revision", "x_edgeguard_revision"),
    ("indicator_count", "x_edgeguard_indicator_count"),
    ("indicators_listed", "x_edgeguard_indicators_listed"),
    ("kind", "x_edgeguard_advisory_kind"),
    ("cve_count", "x_edgeguard_cve_count"),
    ("product_count", "x_edgeguard_product_count"),
)
_REPORT_FIELDS_OPEN: Tuple[Tuple[str, str], ...] = (
    ("description_length", "x_edgeguard_description_length"),
    ("industries", "x_edgeguard_industries"),
    ("targeted_countries", "x_edgeguard_targeted_countries"),
    ("targeted_country_codes", "x_edgeguard_targeted_country_codes"),
    ("adversary", "x_edgeguard_adversary"),
    ("csaf_version", "x_edgeguard_csaf_version"),
    ("vendors", "x_edgeguard_vendors"),
    ("products", "x_edgeguard_products"),
    ("deployment_sectors", "x_edgeguard_deployment_sectors"),
    ("deployment_zones", "x_edgeguard_deployment_zones"),
    ("deployment_countries", "x_edgeguard_deployment_countries"),
    ("deployment_country_codes", "x_edgeguard_deployment_country_codes"),
    ("vendor_headquarters", "x_edgeguard_vendor_headquarters"),
    ("vendor_headquarters_codes", "x_edgeguard_vendor_headquarters_codes"),
)
_REPORT_EXTENSION_FIELDS: Tuple[str, ...] = (
    "x_edgeguard_object_ref_counts",
    "x_edgeguard_object_refs_truncated",
    "x_edgeguard_published_estimated",
    "x_edgeguard_truncated_fields",
    "x_edgeguard_advises_on_cve",
) + tuple(stix_key for _, stix_key in _REPORT_FIELDS_ALWAYS + _REPORT_FIELDS_OPEN)

# 2026-10-16: the aging of an indicator (``indicator_aging``), as top-level extension properties of
# the indicator SDO (Neo4j property, STIX property). ``source_confidence`` falls back to
# ``confidence_score`` on a node written before its writes kept it.
_INDICATOR_AGING_FIELDS: Tuple[Tuple[str, str], ...] = (
    ("last_reported_at", "x_edgeguard_last_reported_at"),
    ("last_reported_source", "x_edgeguard_last_reported_source"),
    ("last_reported_ref", "x_edgeguard_last_reported_ref"),
    ("source_confidence", "x_edgeguard_source_confidence"),
    ("aging_basis", "x_edgeguard_aging_basis"),
    ("aging_tier", "x_edgeguard_aging_tier"),
    ("active", "x_edgeguard_active"),
    ("retired_by", "x_edgeguard_retired_by"),
)

# Every top-level ``x_edgeguard_*`` property the exporter can emit. The
# extension definition declares this list as ``extension_properties``
# (required for ``toplevel-property-extension``); a test asserts that no
# emitted property is missing from it.
EDGEGUARD_EXTENSION_PROPERTIES: Tuple[str, ...] = tuple(
    dict.fromkeys(
        (
            # Producer identity. ``x_edgeguard_git_sha`` and ``x_edgeguard_generated_at`` are no longer
            # emitted (the export response's ``X-EdgeGuard-Git-Sha`` and ``Date`` headers carry them);
            # they stay declared, which is valid.
            "x_edgeguard_exporter",
            "x_edgeguard_git_sha",
            "x_edgeguard_generated_at",
            # Source-truthful and import-wall-clock timestamps (all SDO types)
            "x_edgeguard_first_seen_at_source",
            "x_edgeguard_last_seen_at_source",
            "x_edgeguard_first_imported_at",
            "x_edgeguard_last_updated",
            "x_edgeguard_first_seen_inferred",
            # Zones and MISP traceability
            "x_edgeguard_zones",
            "x_edgeguard_misp_event_ids",
            "x_edgeguard_misp_attribute_ids",
            # Relationship provenance on SROs (2026-10): who asserts the link, which records, which kind of evidence
            "x_edgeguard_match_type",
            "x_edgeguard_sources",
            "x_edgeguard_source_refs",
            # Explainability (2026-10): ids the sources cited before an ATT&CK revocation moved the link,
            # and the actor nodes folded into an intrusion-set
            "x_edgeguard_cited_ids",
            "x_edgeguard_merged_from",
            # Explainability (2026-10-16): the relationship types a campaign link rests on
            "x_edgeguard_evidence_types",
            # Explainability (2026-10-16): the source whose text an SDO's description is
            "x_edgeguard_description_source",
        )
        + tuple(stix_key for _, stix_key in _VULNERABILITY_PROMOTED_FIELDS)
        + tuple(stix_key for _, stix_key in _INDICATOR_AGING_FIELDS)
        # 2026-11-28 (1.8.0): the node facts of the other labels and the report SDO's properties. A name two of
        # these lists share (``x_edgeguard_description_length``) is declared once.
        + tuple(stix_key for fields in _NODE_FACT_FIELDS.values() for _, stix_key in fields)
        + _REPORT_EXTENSION_FIELDS
    )
)

_EXTENSION_PREFIX = "x_edgeguard_"

# STIX 2.1 TLP marking definitions. The identifiers are fixed by the
# specification (section 7.2.1.4) and ``stix2`` rejects any TLP
# marking-definition that deviates from them, so the SDK constants are
# the single source. Node ``tlp`` values follow the write-side ladder in
# ``neo4j_client._tlp_rank_case`` (red > amber+strict > amber > green >
# white = clear). Levels without a STIX 2.1 built-in map to the nearest
# built-in that is at least as restrictive: ``clear`` is the TLP 2.0 name
# of WHITE; ``amber+strict`` has no 2.1 equivalent and is exported as RED
# rather than loosened to AMBER.
_TLP_MARKING_BY_LEVEL: Dict[str, Any] = {
    "white": stix2.TLP_WHITE,
    "clear": stix2.TLP_WHITE,
    "green": stix2.TLP_GREEN,
    "amber": stix2.TLP_AMBER,
    "amber+strict": stix2.TLP_RED,
    "red": stix2.TLP_RED,
}
_TLP_MARKINGS_BY_ID: Dict[str, Any] = {
    m.id: m for m in (stix2.TLP_WHITE, stix2.TLP_GREEN, stix2.TLP_AMBER, stix2.TLP_RED)
}
_TLP_RANK_BY_ID: Dict[str, int] = {
    stix2.TLP_WHITE.id: 1,
    stix2.TLP_GREEN.id: 2,
    stix2.TLP_AMBER.id: 3,
    stix2.TLP_RED.id: 4,
}


# Set once the fallback to TLP:WHITE in ``_default_tlp_marking_id`` has been
# logged, so a misconfigured deployment produces one warning per process
# rather than one per exported node.
_TLP_DEFAULT_WARNED = False


def _default_tlp_marking_id() -> str:
    """Marking applied when a node carries no ``tlp`` property.

    This is the deployment default ``config.EDGEGUARD_DEFAULT_TLP``
    (``white`` unless configured) — the same value the write side stamps
    on nodes that arrive without a TLP, so export and storage agree. When
    the configuration cannot be read, or names a level outside the TLP
    ladder, TLP:WHITE is applied and a warning is logged once per process.
    """
    global _TLP_DEFAULT_WARNED
    level = "white"
    problem: Optional[str] = None
    try:
        import config

        level = str(getattr(config, "EDGEGUARD_DEFAULT_TLP", "white") or "white").strip().lower()
    except Exception as exc:
        problem = f"configuration could not be read ({type(exc).__name__}: {exc})"
    marking = _TLP_MARKING_BY_LEVEL.get(level)
    if marking is None:
        problem = problem or f"configured level {level!r} is not a TLP level"
        marking = stix2.TLP_WHITE
    if problem and not _TLP_DEFAULT_WARNED:
        _TLP_DEFAULT_WARNED = True
        logger.warning(
            "[stix-export] Deployment default TLP (EDGEGUARD_DEFAULT_TLP) unavailable: %s; "
            "TLP:WHITE applied to nodes without a tlp property",
            problem,
        )
    return marking.id


def _marking_ref_for(props: Dict[str, Any]) -> str:
    """Return the TLP ``marking-definition`` id for a node's ``tlp`` property.

    A node with no TLP receives the deployment default (see
    ``_default_tlp_marking_id``). A non-empty value outside the known
    ladder is exported as TLP:AMBER — restricted rather than public — and
    logged, because the level was asserted by a source but cannot be
    interpreted.
    """
    raw = props.get("tlp")
    if raw is None or not str(raw).strip():
        # Node carries no TLP: apply the deployment default.
        return _default_tlp_marking_id()
    marking = _TLP_MARKING_BY_LEVEL.get(report_records.tlp_level(raw) or "")
    if marking is None:
        logger.warning(
            "[stix-export] Unrecognised TLP level %r on exported node; marking the SDO TLP:AMBER",
            raw,
        )
        return stix2.TLP_AMBER.id
    return marking.id


def _most_restrictive_marking(*marking_ids: Optional[str]) -> str:
    """Return the highest-ranked TLP marking id among ``marking_ids``."""
    known = [m for m in marking_ids if m in _TLP_RANK_BY_ID]
    if not known:
        return _default_tlp_marking_id()
    return max(known, key=lambda m: _TLP_RANK_BY_ID[m])


def _relationship_marking_ref(rel: Optional[Dict[str, Any]]) -> Optional[str]:
    """The TLP marking id of a graph relationship's own ``tlp``; ``None`` when it has none (2026-10).

    ``r.tlp`` is the least restrictive level of the records that state the link (``link_compiler``), and on
    the campaign links (``RUNS``, ``PART_OF_CAMPAIGN``) the most restrictive level of the links they rest on:
    a link that only an amber record states is amber, whatever the endpoints' markings. The lists on a link
    name open records only. A level outside the ladder is exported as TLP:AMBER, like an unrecognised node
    level.
    """
    raw = (rel or {}).get("tlp")
    if raw is None or not str(raw).strip():
        return None
    marking = _TLP_MARKING_BY_LEVEL.get(report_records.tlp_level(raw) or "")
    if marking is None:
        logger.warning(
            "[stix-export] Unrecognised TLP level %r on an exported relationship; marking the SRO TLP:AMBER", raw
        )
        return stix2.TLP_AMBER.id
    return marking.id


# The rank up to which a level is open (white, clear, green).
_OPEN_RANK = _TLP_RANK_BY_ID[stix2.TLP_GREEN.id]


def _relationship_tlp_rank(level: str) -> int:
    """Rank of a relationship TLP level on the marking ladder (0 when it has none)."""
    marking_id = _relationship_marking_ref({"tlp": level})
    return _TLP_RANK_BY_ID.get(marking_id, 0) if marking_id else 0


# STIX 2.1 ``industry-sector-ov`` values for EdgeGuard zones. ``global``
# is the "no sector" marker and has no vocabulary value; sectors outside
# this map are exported as a named identity without ``sectors``.
_INDUSTRY_SECTOR_OV: Dict[str, str] = {
    "healthcare": "healthcare",
    "energy": "energy",
    "finance": "financial-services",
}


def _industry_sectors(name: str) -> Optional[List[str]]:
    """Map an EdgeGuard sector name to ``industry-sector-ov`` (``None`` when unmapped)."""
    key = (name or "").strip().lower()
    vocab = _INDUSTRY_SECTOR_OV.get(key)
    return [vocab] if vocab else None


# Graph edge → STIX 2.1 relationship, keyed by (edge type, source SDO type,
# target SDO type) in GRAPH direction; the value is (relationship_type,
# reverse). ``reverse=True`` swaps source and target because the STIX 2.1
# relationship summary table defines the pair in the opposite direction.
# Pairs the table does not define at all are emitted as ``related-to``.
#
# - indicator → malware / attack-pattern: ``indicates`` (table: indicator
#   indicates attack-pattern, campaign, infrastructure, intrusion-set,
#   malware, threat-actor, tool).
# - indicator → vulnerability (EXPLOITS, the indicator's own CVE tag; INDICATES, named in the same
#   OTX report, 2026-10-18): the table defines no indicator → vulnerability pair, so ``related-to``
#   for both. Both links of one pair are one SRO (same id), whose provenance merges them
#   (``_merge_relationship``); ``x_edgeguard_match_type`` names the stronger link's label.
# - indicator → identity (TARGETS): ``indicator`` has no ``targets``
#   relationship in the table, so ``related-to``.
# - malware → intrusion-set (ATTRIBUTED_TO): ``attributed-to`` is defined
#   only for campaign / intrusion-set sources. MITRE ATT&CK — the origin
#   of these edges — models the pair as ``intrusion-set uses malware``,
#   which the table defines; the SRO is therefore reversed.
# - intrusion-set / malware / tool → attack-pattern: ``uses``.
# - intrusion-set → campaign (RUNS): the table defines ``campaign
#   attributed-to intrusion-set``; reversed.
# - vulnerability → identity (AFFECTS): ``vulnerability`` has no outgoing
#   relationships in the table, so ``related-to``.
_SRO_BY_EDGE: Dict[Tuple[str, str, str], Tuple[str, bool]] = {
    ("INDICATES", "indicator", "malware"): ("indicates", False),
    ("USES_TECHNIQUE", "indicator", "attack-pattern"): ("indicates", False),
    ("EXPLOITS", "indicator", "vulnerability"): ("related-to", False),
    ("INDICATES", "indicator", "vulnerability"): ("related-to", False),
    ("TARGETS", "indicator", "identity"): ("related-to", False),
    ("ATTRIBUTED_TO", "malware", "intrusion-set"): ("uses", True),
    ("EMPLOYS_TECHNIQUE", "intrusion-set", "attack-pattern"): ("uses", False),
    ("IMPLEMENTS_TECHNIQUE", "malware", "attack-pattern"): ("uses", False),
    ("IMPLEMENTS_TECHNIQUE", "tool", "attack-pattern"): ("uses", False),
    ("RUNS", "intrusion-set", "campaign"): ("attributed-to", True),
    ("AFFECTS", "vulnerability", "identity"): ("related-to", False),
    # 2026-10: the rest of the graph's relationships (every one EdgeGuard writes that has a
    # STIX form; IN_TACTIC is a kill-chain phase on the attack-pattern, not an SRO).
    # - intrusion-set → malware / tool (USES_MALWARE / USES_TOOL, MITRE's group → software): ``uses``.
    # - attack-pattern → attack-pattern (SUBTECHNIQUE_OF): ``subtechnique-of``, the relationship
    #   type MITRE ATT&CK's own STIX uses (not in the 2.1 summary table, which leaves the type open).
    # - malware → vulnerability (EXPLOITS): ``exploits``; intrusion-set → vulnerability: the table
    #   has no ``exploits`` for intrusion-set, so ``targets``.
    # - intrusion-set / malware → identity (TARGETS a sector): ``targets``.
    # - malware → campaign (PART_OF_CAMPAIGN): the table defines ``campaign uses malware``; reversed.
    #   indicator → campaign: ``indicates``.
    ("USES_MALWARE", "intrusion-set", "malware"): ("uses", False),
    ("USES_TOOL", "intrusion-set", "tool"): ("uses", False),
    ("SUBTECHNIQUE_OF", "attack-pattern", "attack-pattern"): ("subtechnique-of", False),
    ("EXPLOITS", "malware", "vulnerability"): ("exploits", False),
    ("EXPLOITS", "intrusion-set", "vulnerability"): ("targets", False),
    ("TARGETS", "intrusion-set", "identity"): ("targets", False),
    ("TARGETS", "malware", "identity"): ("targets", False),
    ("PART_OF_CAMPAIGN", "malware", "campaign"): ("uses", True),
    ("PART_OF_CAMPAIGN", "indicator", "campaign"): ("indicates", False),
}


def stix_relationship_mappings() -> List[Dict[str, str]]:
    """``_SRO_BY_EDGE`` as rows for the ``GET /stix/types`` discovery answer (2026-10).

    ``graph_source`` / ``graph_target`` are the STIX types of the graph relationship's endpoints in
    graph direction; ``source`` / ``target`` are the SRO's, reversed where the specification models
    the pair the other way round. Derived from the table itself, so the discovery answer cannot
    drift from what ``_edge_to_sro`` emits; a pair absent from the table is exported as
    ``related-to`` in graph direction.
    """
    rows: List[Dict[str, str]] = []
    for (edge_type, graph_source, graph_target), (relationship_type, reverse) in sorted(_SRO_BY_EDGE.items()):
        rows.append(
            {
                "graph_relationship": edge_type,
                "graph_source": graph_source,
                "graph_target": graph_target,
                "relationship_type": relationship_type,
                "source": graph_target if reverse else graph_source,
                "target": graph_source if reverse else graph_target,
            }
        )
    return rows


# Relationship provenance on SROs (2026-10). Graph relationships carry ``sources`` (who
# asserts them), ``source_refs`` (``"<source>:<record id>"``), ``misp_event_ids`` and
# ``match_type``; the SRO carries them as ``x_edgeguard_*`` properties, the confidence as the
# STIX ``confidence`` (0–100), and each record id as an ``external_reference`` — with a link
# for the sources whose records have a public page.
_RECORD_URL_TEMPLATES: Dict[str, str] = {
    "alienvault_otx": "https://otx.alienvault.com/pulse/{id}",
    "threatfox": "https://threatfox.abuse.ch/ioc/{id}/",
    "urlhaus": "https://urlhaus.abuse.ch/url/{id}/",
}
# The ATT&CK page of an ATT&CK id (``mitre_attck`` records) is ``attack_urls.attack_page_url``: the id prefix's path
# (``TA`` before ``T``), a sub-technique ``T1566.001`` as ``T1566/001``, no trailing slash; the sync's ``attack_url``
# node property is the same value.
# An ATT&CK software id (``S0039``): a tool carries it as its ``mitre-attack`` external reference.
_ATTACK_SOFTWARE_ID_RE = re.compile(r"^S\d{4}$")
# Bounds per SRO: an OTX-reported link can name hundreds of pulses.
_MAX_EXTERNAL_REFERENCES = 20
_MAX_SOURCE_REFS = 200
# Relationship property → SRO extension property, with its bound (``None`` = unbounded).
_SRO_PROVENANCE_LISTS: Tuple[Tuple[str, str, Optional[int]], ...] = (
    ("sources", "x_edgeguard_sources", None),
    ("source_refs", "x_edgeguard_source_refs", _MAX_SOURCE_REFS),
    ("misp_event_ids", "x_edgeguard_misp_event_ids", None),
    # 2026-10 (explainability): only on links a revoked ATT&CK id led to
    ("cited_ids", "x_edgeguard_cited_ids", None),
    # 2026-10-16 (explainability): only on campaign links (RUNS, PART_OF_CAMPAIGN), the relationship
    # types they rest on (ATTRIBUTED_TO, USES_MALWARE and, on an indicator's link, INDICATES)
    ("evidence_types", "x_edgeguard_evidence_types", None),
)


# ---------------------------------------------------------------------------
# Report SDOs (2026-11-28): report nodes and the objects they refer to
# ---------------------------------------------------------------------------


def _stix_ref_for(label: str, key_props: Mapping[str, Any]) -> str:
    """The STIX id of a node of *label* from its key properties: the one expression of each report target's id, which
    its SDO builder calls too, so the id in a report's ``object_refs`` is the id of the target's SDO.

    Indicator ``indicator`` from ``(indicator_type, value)`` (each field escaped before the join), Malware ``malware``
    from ``name``, ThreatActor ``intrusion-set`` from ``name``, Technique ``attack-pattern`` from ``mitre_id``, else
    ``external_id``, else ``name``, CVE / Vulnerability ``vulnerability`` from ``cve_id``, else ``name``, Sector
    ``identity`` from ``name``, else ``sector``. Raises ``ValueError`` for any other label."""
    if label == "Indicator":
        from node_identity import canonicalize_field_value

        indicator_type = key_props.get("indicator_type", "")
        value = key_props.get("value", "")
        return _deterministic_id(
            "indicator", f"{canonicalize_field_value(indicator_type)}|{canonicalize_field_value(value)}"
        )
    if label == "Malware":
        return _deterministic_id("malware", key_props.get("name", ""))
    if label == "ThreatActor":
        return _deterministic_id("intrusion-set", key_props.get("name", ""))
    if label == "Technique":
        mitre_id = key_props.get("mitre_id") or key_props.get("external_id") or ""
        return _deterministic_id("attack-pattern", mitre_id or key_props.get("name", mitre_id))
    if label in ("CVE", "Vulnerability"):
        return _deterministic_id("vulnerability", key_props.get("cve_id") or key_props.get("name") or "")
    if label == "Sector":
        return _deterministic_id("identity", key_props.get("name") or key_props.get("sector") or "")
    raise ValueError(f"no STIX id rule for label {label!r}")


def _report_stix_id(record_ref: Any) -> str:
    """The STIX id of the report of *record_ref*: ``report--`` + ``report_records.report_uuid(record_ref, label)``,
    which is the report node's uuid (both labels map to the STIX type ``report``)."""
    from node_identity import canonicalize_field_value

    return _deterministic_id("report", canonicalize_field_value(record_ref))


class _ReportLink(NamedTuple):
    """A row of ``_REPORT_LINKS``: a link type of a report label, the STIX type its targets export as, the target
    properties their id reads (``_stix_ref_for``; the link writer matches a target on them, so a linked target holds
    them and the builders' fallbacks never apply), the bundle depth at which an export includes the targets' SDOs,
    and the fixed cap on the targets one report's ``object_refs`` name."""

    label: str
    relationship: str
    target_label: str
    stix_type: str
    key_props: Tuple[str, ...]
    depth: int
    cap: int


# The report links a report SDO's ``object_refs`` name (build spec PR9-4 item 2). The caps are constants, never
# env-driven, and each is at least ``_MAX_LIMIT``, so the SDOs an export includes (at most ``limit`` per row) are among
# the ``object_refs``. No row targets Tactic or an ``x-`` type (strict parsers reject an ``x-`` id in ``object_refs``).
_REPORT_LINKS: Tuple[_ReportLink, ...] = (
    _ReportLink("ThreatReport", report_links.REPORTS_MALWARE, "Malware", "malware", ("name",), 1, 500),
    _ReportLink("ThreatReport", report_links.REPORTS_ACTOR, "ThreatActor", "intrusion-set", ("name",), 1, 500),
    _ReportLink(
        "ThreatReport", report_links.REPORTS_INDICATOR, "Indicator", "indicator", ("indicator_type", "value"), 2, 2000
    ),
    _ReportLink("ThreatReport", report_links.REPORTS_CVE, "CVE", "vulnerability", ("cve_id",), 2, 1000),
    _ReportLink("ThreatReport", report_links.REPORTS_TECHNIQUE, "Technique", "attack-pattern", ("mitre_id",), 2, 500),
    _ReportLink("ThreatReport", report_links.STATES_TARGETED_SECTOR, "Sector", "identity", ("name",), 2, 500),
    _ReportLink("VulnerabilityAdvisory", report_links.ADVISES_ON_CVE, "CVE", "vulnerability", ("cve_id",), 1, 1000),
    _ReportLink(
        "VulnerabilityAdvisory", report_links.STATES_DEPLOYMENT_SECTOR, "Sector", "identity", ("name",), 2, 500
    ),
)
_REPORT_LINKS_OF: Dict[str, Tuple[_ReportLink, ...]] = {
    label: tuple(link for link in _REPORT_LINKS if link.label == label) for label in report_nodes.REPORT_NODE_LABELS
}
# The table is the link writer's: its link types per label and their target labels (raised at import, not asserted,
# so ``python -O`` keeps the check).
if {(link.label, link.relationship) for link in _REPORT_LINKS} != {
    (label, rel_type) for label, types in report_links.LINK_TYPES.items() for rel_type in types
} or any(
    link.target_label != report_links.LINK_TARGETS[link.relationship].label
    or link.key_props != tuple(prop for prop, _ in report_links.LINK_TARGETS[link.relationship].keys)
    or link.cap < _MAX_LIMIT
    or not isinstance(link.cap, int)
    or link.depth not in (1, 2)
    or link.stix_type.startswith("x-")
    or link.target_label == "Tactic"
    for link in _REPORT_LINKS
):
    raise RuntimeError("stix_exporter._REPORT_LINKS does not match the report link types of report_links")

# The name of a report whose title cannot leave (restricted) or is empty, by label: the source's name of the record.
_REPORT_NAME_PREFIX: Dict[str, str] = {
    "ThreatReport": "AlienVault OTX pulse",
    "VulnerabilityAdvisory": "CISA ICS advisory",
}
_REPORT_TYPES: Dict[str, List[str]] = {"ThreatReport": ["threat-report"], "VulnerabilityAdvisory": ["vulnerability"]}
# What ``x_edgeguard_advises_on_cve`` shows of an open advisory's ADVISES_ON_CVE link (B64): the pair facts without the
# entry's summary text.
_ADVISES_ON_CVE_FACTS: Tuple[str, ...] = tuple(p for p in report_links.ADVISORY_PAIR_PROPS if p != "summary")


def report_object_ref_mappings() -> List[Dict[str, Any]]:
    """``_REPORT_LINKS`` as rows for the ``GET /stix/types`` discovery answer (``report_object_refs``): the report links
    a report SDO's ``object_refs`` name, the STIX type of their targets, the depth at which an export includes the
    targets' SDOs and the fixed cap per report. They are references, never relationship objects."""
    return [
        {
            "report_label": link.label,
            "graph_relationship": link.relationship,
            "target_label": link.target_label,
            "target_type": link.stix_type,
            "depth": link.depth,
            "cap": link.cap,
        }
        for link in _REPORT_LINKS
    ]


# A target of a report link: created or enriched by EdgeGuard (a partner's node is never exported; the report itself
# is read with ``report_queries.IDENTIFIED_REPORT``).
_REPORT_TARGET_SCOPE = link_tlp.node_served("t")
# An edge whose facts Query A and Query B read: EdgeGuard's own (another writer's edge of a report link type still
# names its target, but its ``match_type``, ``cited_ids`` and pair facts are never the report's), as REST and GraphQL.
_REPORT_EDGE_OWNED = report_queries.EDGE_OWNED


def _report_link_order(link: _ReportLink) -> Tuple[str, str]:
    """``(aggregates, ORDER BY)`` of a row's targets, one entry per target: the natural key (and ``uuid``), except for
    ``REPORTS_INDICATOR``: the record's own list first (``match_type = 'source_report'`` on EdgeGuard's own edge), then
    the rest (``otx_pulse_attribute``, and a target whose only ``source_report`` edge is a partner's), each by
    ``(indicator_type, value)``. Query A and Query B use the same order, so the targets an export includes are the
    first of those its report's ``object_refs`` name."""
    keys = ", ".join(f"t.{node_prop}" for node_prop, _row_field in report_links.LINK_TARGETS[link.relationship].keys)
    if link.relationship == report_links.REPORTS_INDICATOR:
        return (
            f"min(CASE WHEN {_REPORT_EDGE_OWNED} AND e.match_type = $listed_match_type THEN 0 ELSE 1 END) "
            "AS listed_rank",
            f"listed_rank, {keys}, t.uuid",
        )
    return "count(e) AS edges", f"{keys}, t.uuid"


def _report_refs_column(link: _ReportLink) -> str:
    """Query A's two columns of a row: ``<TYPE>_refs`` (the first ``cap + 1`` targets in the row's order, each its key
    properties and the edge facts the SDO reads from EdgeGuard's own edges: a technique link's ``cited_ids``, an open
    advisory's pair facts) and ``<TYPE>_total`` (the targets linked); null on a report of the other label."""
    aggregate, order = _report_link_order(link)
    item = ", ".join(f"{prop}: t.{prop}" for prop in link.key_props)
    if link.relationship == report_links.REPORTS_TECHNIQUE:
        aggregate += f", collect(CASE WHEN {_REPORT_EDGE_OWNED} THEN e.cited_ids END) AS cited"
        item += ", cited: cited"
    elif link.relationship == report_links.ADVISES_ON_CVE:
        facts = ", ".join(f".{prop}" for prop in _ADVISES_ON_CVE_FACTS)
        aggregate += f", collect(CASE WHEN r.tlp IN $open AND {_REPORT_EDGE_OWNED} THEN e {{{facts}}} END) AS pairs"
        item += ", pairs: pairs"
    pattern = f"(r)-[e:{link.relationship}]->(t:{link.target_label})"
    return (
        f"CASE WHEN r:{link.label} THEN COLLECT {{ MATCH {pattern} WHERE {_REPORT_TARGET_SCOPE} "
        f"WITH t, {aggregate} ORDER BY {order} LIMIT {int(link.cap) + 1} RETURN {{{item}}} AS item }} END "
        f"AS {link.relationship}_refs,\n"
        f"       CASE WHEN r:{link.label} THEN COUNT {{ MATCH (r)-[:{link.relationship}]->(t:{link.target_label}) "
        f"WHERE {_REPORT_TARGET_SCOPE} RETURN DISTINCT t }} END AS {link.relationship}_total"
    )


_REPORT_REFS_COLUMNS = ",\n       ".join(_report_refs_column(link) for link in _REPORT_LINKS)

# Query A of ``export_report``: the report an identifier names (``record_ref`` or uuid, ``report_queries``, read
# through each label's indexes) and the objects its ``object_refs`` name, read from the graph only (never bounded by
# the export's ``limit`` or ``depth``).
_REPORT_REFS_STATEMENT = (
    report_queries.IDENTIFIED_REPORT + "WITH r ORDER BY r.record_ref LIMIT 1\n"
    "RETURN r AS report, labels(r) AS labels,\n"
    f"       {_REPORT_REFS_COLUMNS}"
)

# Query A of the advisories in a CVE bundle (B63): the advisories that ``ADVISES_ON_CVE`` the CVE's ``:CVE`` node, by
# ``record_ref``, the first ``$limit``, and their ``object_refs``, in one statement.
_CVE_ADVISORY_REFS_STATEMENT = (
    "MATCH (c:CVE {cve_id: $cve_id})\n"
    "WHERE " + link_tlp.node_served("c") + "\n"
    "MATCH (r:VulnerabilityAdvisory)-[:ADVISES_ON_CVE]->(c)\n"
    "WHERE (r.edgeguard_managed = true OR r.edgeguard_enriched = true)\n"
    "WITH DISTINCT r ORDER BY r.record_ref LIMIT $limit\n"
    "RETURN r AS report, labels(r) AS labels,\n"
    f"       {_REPORT_REFS_COLUMNS}\n"
    "ORDER BY r.record_ref"
)


def _report_targets_statement(label: str, depth: int) -> str:
    """Query B of ``export_report``: the full properties of the targets of the rows of *label* with ``depth <=
    depth``, the first ``$limit`` per row in Query A's order, as ``<TYPE>_nodes``."""
    columns = []
    for link in _REPORT_LINKS_OF[label]:
        if link.depth > depth:
            continue
        aggregate, order = _report_link_order(link)
        columns.append(
            f"COLLECT {{ MATCH (r)-[e:{link.relationship}]->(t:{link.target_label}) WHERE {_REPORT_TARGET_SCOPE} "
            f"WITH t, {aggregate} ORDER BY {order} LIMIT $limit RETURN t }} AS {link.relationship}_nodes"
        )
    return (
        f"MATCH (r:{label}) WHERE r.record_ref = $record_ref\n"
        "  AND (r.edgeguard_managed = true OR r.edgeguard_enriched = true)\n"
        "WITH r ORDER BY r.uuid LIMIT 1\n"
        "RETURN " + ",\n       ".join(columns)
    )


_REPORT_TARGETS_STATEMENTS: Dict[Tuple[str, int], str] = {
    (label, depth): _report_targets_statement(label, depth)
    for label in report_nodes.REPORT_NODE_LABELS
    for depth in (1, 2)
}


class _ReportRefs(NamedTuple):
    """What a report SDO refers to, from Query A: the ``object_refs`` (sorted, distinct), the linked total per
    relationship type, whether a type was cut at its cap, the ``cited_ids`` of the kept technique links and, for an
    open advisory, the pair facts of the kept CVE links (by ``cve_id``)."""

    ids: Tuple[str, ...]
    counts: Dict[str, int]
    truncated: bool
    cited_ids: Tuple[str, ...]
    advises_on_cve: Tuple[Dict[str, Any], ...]


def _report_refs(label: str, row: Mapping[str, Any]) -> _ReportRefs:
    """``_ReportRefs`` of a Query A *row* of a report of *label*. A type over its cap keeps its first ``cap`` targets
    in the row's order and sets ``truncated``; an item that is not a map (no shape Query A returns) is skipped."""
    ids: set = set()
    counts: Dict[str, int] = {}
    truncated = False
    cited: set = set()
    pairs: Dict[str, Dict[str, Any]] = {}
    for link in _REPORT_LINKS_OF.get(label, ()):
        items = row.get(f"{link.relationship}_refs")
        items = items if isinstance(items, list) else []
        total = row.get(f"{link.relationship}_total")
        counts[link.relationship] = total if isinstance(total, int) and not isinstance(total, bool) else len(items)
        if len(items) > link.cap or counts[link.relationship] > link.cap:
            truncated = True
        for item in items[: link.cap]:
            if not isinstance(item, dict):
                continue
            ids.add(_stix_ref_for(link.target_label, item))
            if link.relationship == report_links.REPORTS_TECHNIQUE:
                for cited_ids in item.get("cited") or []:
                    cited.update(c for c in (cited_ids or []) if isinstance(c, str) and c)
            elif link.relationship == report_links.ADVISES_ON_CVE:
                # Every referenced CVE has an entry; its facts come from EdgeGuard's own link of an open advisory only
                # (Query A reads no other), so a CVE linked by a partner's edge alone, or by a provenance-only link,
                # has the cve_id alone.
                cve_id = item.get("cve_id")
                pair = next((p for p in item.get("pairs") or [] if isinstance(p, dict)), {})
                if isinstance(cve_id, str) and cve_id:
                    facts = {k: pair.get(k) for k in _ADVISES_ON_CVE_FACTS if pair.get(k) is not None}
                    pairs[cve_id] = {"cve_id": cve_id, **facts}
    return _ReportRefs(
        ids=tuple(sorted(ids)),
        counts=counts,
        truncated=truncated,
        cited_ids=tuple(sorted(cited)),
        advises_on_cve=tuple(pairs[cve_id] for cve_id in sorted(pairs)),
    )


def _report_created_modified(props: Mapping[str, Any]) -> Dict[str, str]:
    """``{created, modified}`` of a report SDO: ``created`` as every SDO's (``_producer_created_modified``),
    ``modified`` the latest of ``created``, ``last_updated`` and ``links_updated_at`` (the link writers stamp it
    whenever they create, delete or re-point an edge of the report, PR9-7). No time comes from the clock."""
    created = _producer_created_modified(dict(props))["created"]
    modified = created
    for key in ("last_updated", "links_updated_at"):
        modified = _later(modified, _time_of(props.get(key)))
    return {"created": created, "modified": modified}


def _report_marking_id(props: Mapping[str, Any]) -> str:
    """The TLP marking of a report SDO: its ``tlp`` level, a missing or unknown one marked AMBER (a report is gated
    at amber without a level, ``report_records.gating_tlp``; never the deployment default ``_marking_ref_for``
    applies to other nodes)."""
    level = report_records.tlp_level(props.get("tlp")) or report_records.UNKNOWN_TLP_GATES_AS
    return _TLP_MARKING_BY_LEVEL[level].id


class ReportExport(NamedTuple):
    """The answer of ``StixExporter.report_export``: the bundle, and whether the report exists but refers to no
    exported object (``unlinked``: the bundle is empty, B62)."""

    bundle: Dict[str, Any]
    unlinked: bool


# ---------------------------------------------------------------------------
# Pattern builder — STIX 2.1 patterning grammar (section 9)
# ---------------------------------------------------------------------------

_HEX_RE = re.compile(r"^[A-Fa-f0-9]+$")
_SSDEEP_RE = re.compile(r"^\d+:[A-Za-z0-9/+]*:[A-Za-z0-9/+]*$")
_TLSH_RE = re.compile(r"^(T1)?[A-Fa-f0-9]{70}$")
# hash-algorithm-ov key by hexadecimal digest length.
_HASH_ALGORITHM_BY_HEX_LENGTH: Dict[int, str] = {32: "MD5", 40: "SHA-1", 64: "SHA-256", 128: "SHA-512"}
_HEX_LENGTH_BY_HASH_ALGORITHM: Dict[str, int] = {a: n for n, a in _HASH_ALGORITHM_BY_HEX_LENGTH.items()}
# Declared EdgeGuard / MISP hash types and their vocabulary key.
_HASH_ALGORITHM_BY_TYPE: Dict[str, str] = {
    "md5": "MD5",
    "sha1": "SHA-1",
    "sha-1": "SHA-1",
    "sha256": "SHA-256",
    "sha-256": "SHA-256",
    "sha512": "SHA-512",
    "sha-512": "SHA-512",
    "ssdeep": "SSDEEP",
    "tlsh": "TLSH",
}
_HASH_INDICATOR_TYPES = frozenset(_HASH_ALGORITHM_BY_TYPE) | {"hash"}
# TLS certificate fingerprints (SSL Blacklist, 2026-10) and the declared hash type of each: a
# digest of a certificate, so the pattern is on ``x509-certificate``, not on ``file``.
_X509_FINGERPRINT_HASH_TYPES: Dict[str, str] = {"x509-fingerprint-sha1": "sha1"}
# IP address types: the declared family applies only when the value is not an address (see
# ``_build_pattern``).
_IPV4_TYPES = frozenset({"ipv4", "ip", "ip-src", "ip-dst", "ip-src|port", "ip-dst|port"})
_IPV6_TYPES = frozenset({"ipv6"})
_DOMAIN_TYPES = frozenset({"domain", "hostname"})
_URL_TYPES = frozenset({"url", "uri"})
_EMAIL_TYPES = frozenset({"email", "email-src", "email-dst", "email-addr"})
_FILENAME_TYPES = frozenset({"filename", "file-name"})
# Custom hash key used when the algorithm cannot be determined. Permitted
# by the ``hashes`` type rules (3-250 ASCII characters from
# ``[A-Za-z0-9_-]``) and preferable to mislabelling the digest.
_UNKNOWN_HASH_KEY = "UNKNOWN"


def _escape_stix_value(value: str) -> str:
    """Escape a value for a single-quoted STIX pattern string literal (backslash, then quote)."""
    return value.replace("\\", "\\\\").replace("'", "\\'")


def _hash_algorithm(indicator_type: str, value: str) -> str:
    """Pick the ``hashes`` key for a digest (``file`` and ``x509-certificate`` patterns).

    The declared type wins when the value matches its format; otherwise
    the format decides (32/40/64/128 hexadecimal characters, SSDEEP and
    TLSH shapes). A digest that matches none of these is keyed
    ``UNKNOWN`` so the pattern stays valid without asserting an
    algorithm — the pattern validator rejects a digest whose format does
    not match the declared algorithm.
    """
    digest = value.strip()
    is_hex = bool(_HEX_RE.match(digest))
    declared = _HASH_ALGORITHM_BY_TYPE.get(indicator_type)
    if declared is not None:
        expected_len = _HEX_LENGTH_BY_HASH_ALGORITHM.get(declared)
        if expected_len is not None and is_hex and len(digest) == expected_len:
            return declared
        if declared == "SSDEEP" and _SSDEEP_RE.match(digest):
            return declared
        if declared == "TLSH" and _TLSH_RE.match(digest):
            return declared
    if is_hex and len(digest) in _HASH_ALGORITHM_BY_HEX_LENGTH:
        return _HASH_ALGORITHM_BY_HEX_LENGTH[len(digest)]
    if _SSDEEP_RE.match(digest):
        return "SSDEEP"
    if _TLSH_RE.match(digest):
        return "TLSH"
    return _UNKNOWN_HASH_KEY


def _build_pattern(indicator_type: Optional[str], value: str) -> str:
    """Build a STIX 2.1 pattern literal for an indicator row.

    Observable mapping (STIX 2.1 section 6): IP addresses → ``ipv4-addr``
    or ``ipv6-addr`` by the address itself (the declared family applies
    only to a value that is not an address), domain/hostname →
    ``domain-name``, URL → ``url``, e-mail address → ``email-addr``,
    digests → ``file:hashes.'<ALGO>'`` (algorithm from the declared type or
    the digest format, see ``_hash_algorithm``), TLS certificate
    fingerprints → ``x509-certificate:hashes.'<ALGO>'``, file names →
    ``file:name``. A blank or unrecognised type is inferred from the
    value's shape with the shared ``ioc_normalize.infer_indicator_type``
    helper; when that fails the pattern uses the custom observable type
    ``x-edgeguard-observable``, which is valid under the patterning grammar
    and states that no standard object type applies instead of
    mislabelling the value. STIX requires a pattern on every Indicator, so
    this never returns ``None``.
    """
    itype = (indicator_type or "").strip().lower()
    raw = value if isinstance(value, str) else str(value)
    recognised = (
        _HASH_INDICATOR_TYPES | _IPV4_TYPES | _IPV6_TYPES | _DOMAIN_TYPES | _URL_TYPES | _EMAIL_TYPES | _FILENAME_TYPES
    )
    if itype not in recognised and itype not in _X509_FINGERPRINT_HASH_TYPES:
        from ioc_normalize import infer_indicator_type

        itype = infer_indicator_type(raw) or itype
    safe = _escape_stix_value(raw.strip())
    if itype in _IPV4_TYPES or itype in _IPV6_TYPES:
        from ioc_normalize import ip_address_type

        # 2026-10: MISP keeps IPv4 and IPv6 under one ``ip-src`` / ``ip-dst`` type, and graphs
        # synced before then hold IPv6 addresses typed ``ipv4``: the address decides.
        family = ip_address_type(raw) or ("ipv6" if itype in _IPV6_TYPES else "ipv4")
        # ``ip-src|port`` style values carry a port suffix; the address part is the observable.
        address = safe.split("|", 1)[0]
        return f"[{family}-addr:value = '{address}']"
    if itype in _X509_FINGERPRINT_HASH_TYPES:
        algorithm = _hash_algorithm(_X509_FINGERPRINT_HASH_TYPES[itype], raw)
        return f"[x509-certificate:hashes.'{algorithm}' = '{safe}']"
    if itype in _DOMAIN_TYPES:
        return f"[domain-name:value = '{safe}']"
    if itype in _URL_TYPES:
        return f"[url:value = '{safe}']"
    if itype in _EMAIL_TYPES:
        return f"[email-addr:value = '{safe}']"
    if itype in _HASH_INDICATOR_TYPES:
        algorithm = _hash_algorithm(itype, raw)
        return f"[file:hashes.'{algorithm}' = '{safe}']"
    if itype in _FILENAME_TYPES:
        return f"[file:name = '{safe}']"
    return f"[x-edgeguard-observable:value = '{safe}']"


# ---------------------------------------------------------------------------
# Main exporter
# ---------------------------------------------------------------------------


class StixExporter:
    """Build STIX 2.1 bundles from the EdgeGuard threat-intel graph.

    Each ``export_*`` method returns a ``dict`` (the serialised bundle)
    ready to be handed to a FastAPI response. Returning a dict rather
    than a ``stix2.Bundle`` instance keeps the API layer free of a hard
    dependency on the SDK's object classes.
    """

    # MIME type ResilMesh expects for STIX 2.1 payloads.
    MEDIA_TYPE = "application/stix+json;version=2.1"

    def __init__(self, neo4j_client: Any) -> None:
        """Wrap a connected Neo4jClient (or any object exposing ``.driver``)."""
        self.client = neo4j_client
        # PR (S5) (Red Team H1 + Prod #1 + Perf F1 — triple-converged
        # HIGH): per-call cache for the source-truthful edge aggregate.
        # Without it, ``_node_to_sdo`` runs one Cypher round-trip PER node
        # in the bundle — depth=2 with 20 nodes = 21 RTTs ≈ 100-200 ms
        # latency on every ResilMesh enrichment call (DoS-able by a single
        # depth-heavy export request). The cache is keyed by
        # (label, sorted-natural-key-tuple) so repeat lookups for the same
        # entity within one bundle don't re-query.
        # Cleared at the start of every public ``export_*`` method.
        self._aggregate_cache: Dict[Any, Dict[str, Any]] = {}
        # TLP marking id per emitted SDO id, so SROs can inherit the most
        # restrictive marking of their endpoints. Bundle-scoped like the
        # aggregate cache.
        self._marking_by_id: Dict[str, str] = {}
        # Bundle-scoped: the property maps of the graph edges behind each SRO, by its id (``_edge_to_sro``), so that
        # several edges that express one STIX relationship give one SRO (``_add``).
        self._edges_by_sro: Dict[str, List[Dict[str, Any]]] = {}

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def export_indicator(self, value: str, depth: int = _DEFAULT_DEPTH, limit: int = _DEFAULT_LIMIT) -> Dict[str, Any]:
        """Bundle one indicator + its 1-hop neighbourhood.

        Neighbourhood: INDICATES→Malware, EXPLOITS→CVE/Vulnerability (only a
        CVE the indicator's own MISP record tags; EdgeGuard's collectors write
        no such tag), INDICATES→CVE (a CVE named in the same OTX report,
        2026-10-18; both CVE links are ``related-to``), USES_TECHNIQUE→Technique,
        TARGETS→Sector, PART_OF_CAMPAIGN→Campaign.
        Every SRO carries the provenance of its graph relationship
        (``_edge_to_sro``, 2026-10).

        ``depth=1`` returns a minimal bundle with only the indicator's
        primary relation type (``INDICATES→Malware``). ``depth=2``
        (the default) returns the full 1-hop neighborhood across all
        four relation types. The Cypher always fetches everything —
        ``depth`` is a Python-side filter that saves bundle size, not
        query time. A future optimisation would push the filter into
        the query itself.

        ``limit`` bounds every related-node collection (malware, CVEs,
        techniques, sectors) inside the query; it is clamped to
        ``[1, _MAX_LIMIT]``. Each collection is ordered by its natural
        key before the limit is applied so truncation is deterministic.
        """
        # PR (S5) (Red Team H1 + Prod #1 + Perf F1): clear
        # the per-export-call source-aggregate cache so subsequent
        # bundles never see stale aggregates from a prior export.
        self._reset_export_cache()
        limit = _clamp_limit(limit)
        # Each OPTIONAL MATCH is aggregated into a collect() before the next
        # one starts. Without the WITH ... collect() fence pattern the four
        # OPTIONAL MATCH clauses form a Cartesian product — every row from
        # stage N is multiplied by every row in stage N+1, so a well-
        # connected indicator (a C2 IP with 10 malware × 20 CVEs × 15
        # techniques × 5 sectors = 15 000 intermediate rows) blows up long
        # before the outer DISTINCT collapses them. Same pattern as the
        # round-2/round-4 fixes to export_threat_actor and export_technique.
        # The seed is reduced to one row (the unique key is
        # (indicator_type, value), so one value may exist under several
        # types) and every stage is ordered and limited before it is
        # collected. A CVE may exist as twin ``CVE`` / ``Vulnerability``
        # nodes sharing one cve_id (and one STIX id); the CVE stage
        # keeps one node per cve_id — the ``CVE`` twin when present, the
        # same preference as ``export_cve`` — before the bound, so twins
        # never take two of the ``limit`` slots; the edges to both twins
        # stay with it and their provenance is merged (``_merge_rel_props``).
        # The CVE stage walks EXPLOITS to either twin and (2026-10-18)
        # INDICATES to the ``CVE`` node (named in the same OTX report); each
        # edge keeps its type (``edge_type``), so each becomes the SRO of its
        # own type (``_with_typed_rels``).
        rows = self._run(
            """
            MATCH (i:Indicator {value: $value})
            WHERE """
            + link_tlp.node_served("i")
            + """
            WITH i ORDER BY i.indicator_type LIMIT 1
            OPTIONAL MATCH (i)-[r1:INDICATES]->(m:Malware)
              WHERE """
            + link_tlp.node_served("m")
            + """
            WITH i, m, r1 ORDER BY m.name LIMIT $limit
            WITH i, collect({n: m, r: properties(r1)}) AS malware
            OPTIONAL MATCH (i)-[r2:EXPLOITS|INDICATES]->(v)
              WHERE ((type(r2) = "EXPLOITS" AND (v:CVE OR v:Vulnerability)) OR (type(r2) = "INDICATES" AND v:CVE))
                AND """
            + link_tlp.node_served("v")
            + """
            WITH i, malware, v, r2 ORDER BY (CASE WHEN v:CVE THEN 0 ELSE 1 END)
            WITH i, malware, v.cve_id AS cve_key, head(collect(v)) AS vn,
                 collect(r2 {.*, edge_type: type(r2)}) AS r2s
            WITH i, malware, {n: vn, r: r2s} AS vr ORDER BY vr.n.cve_id LIMIT $limit
            WITH i, malware, collect(vr) AS vulns
            OPTIONAL MATCH (i)-[r3:USES_TECHNIQUE]->(t:Technique)
              WHERE """
            + link_tlp.node_served("t")
            + """
            WITH i, malware, vulns, t, r3 ORDER BY t.mitre_id LIMIT $limit
            WITH i, malware, vulns, collect({n: t, r: properties(r3)}) AS techniques
            OPTIONAL MATCH (i)-[r4:TARGETS]->(s:Sector)
              WHERE """
            + link_tlp.node_served("s")
            + """
            WITH i, malware, vulns, techniques, s, r4 ORDER BY s.name LIMIT $limit
            WITH i, malware, vulns, techniques, collect({n: s, r: properties(r4)}) AS sectors
            OPTIONAL MATCH (i)-[r5:PART_OF_CAMPAIGN]->(c:Campaign)
              WHERE (c.edgeguard_managed = true OR c.edgeguard_enriched = true)
            WITH i, malware, vulns, techniques, sectors, c, r5 ORDER BY c.name LIMIT $limit
            RETURN i AS seed,
                   malware,
                   vulns,
                   techniques,
                   sectors,
                   collect({n: c, r: properties(r5)}) AS campaigns
            """,
            {"value": value, "limit": limit},
        )
        if not rows:
            return self._empty_bundle()
        row = rows[0]
        seed = row["seed"]
        if seed is None:
            return self._empty_bundle()

        malware = _with_rels(row["malware"])
        vulns = _with_typed_rels(row["vulns"], "EXPLOITS") if depth >= 2 else []
        techniques = _with_rels(row["techniques"]) if depth >= 2 else []
        sectors = _with_rels(row["sectors"]) if depth >= 2 else []
        campaigns = _with_rels(row.get("campaigns")) if depth >= 2 else []
        self._prefetch_source_aggregates(
            [("Indicator", dict(seed))]
            + [("Malware", m) for m, _ in malware]
            + [("Vulnerability", v) for v, _ in vulns]
            + [("Technique", t) for t, _ in techniques]
            + [("Sector", s) for s, _ in sectors]
            + [("Campaign", c) for c, _ in campaigns]
        )

        objects: Dict[str, Dict[str, Any]] = {}
        seed_sdo = self._node_to_sdo("Indicator", dict(seed))
        self._add(objects, seed_sdo)

        for md, rel in malware:
            m_sdo = self._node_to_sdo("Malware", md)
            self._add(objects, m_sdo)
            self._add(objects, self._edge_to_sro("INDICATES", seed_sdo["id"], m_sdo["id"], rel))
        # depth=1 short-circuit: bundle contains only the primary
        # relation type (INDICATES→Malware). See the docstring above.
        if depth < 2:
            return self._bundle(objects.values())
        for vd, typed in vulns:
            v_sdo = self._node_to_sdo("Vulnerability", vd)
            self._add(objects, v_sdo)
            for edge_type, rel in typed:
                self._add(objects, self._edge_to_sro(edge_type, seed_sdo["id"], v_sdo["id"], rel))
        for td, rel in techniques:
            t_sdo = self._node_to_sdo("Technique", td)
            self._add(objects, t_sdo)
            self._add(objects, self._edge_to_sro("USES_TECHNIQUE", seed_sdo["id"], t_sdo["id"], rel))
        for sd, rel in sectors:
            s_sdo = self._node_to_sdo("Sector", sd)
            self._add(objects, s_sdo)
            self._add(objects, self._edge_to_sro("TARGETS", seed_sdo["id"], s_sdo["id"], rel))
        for cd, rel in campaigns:
            c_sdo = self._node_to_sdo("Campaign", cd)
            self._add(objects, c_sdo)
            self._add(objects, self._edge_to_sro("PART_OF_CAMPAIGN", seed_sdo["id"], c_sdo["id"], rel))

        return self._bundle(objects.values())

    def export_threat_actor(
        self, name: str, depth: int = _DEFAULT_DEPTH, limit: int = _DEFAULT_LIMIT
    ) -> Dict[str, Any]:
        """Bundle centred on a ThreatActor + attributed malware + TTPs + campaigns.

        ``depth=1`` returns only actor + attributed malware (primary
        relation). ``depth=2`` (default) adds actor techniques, the
        malware→technique chain, campaigns and (2026-10) the actor's
        ``USES_MALWARE`` / ``USES_TOOL`` software, the CVEs it ``EXPLOITS``
        and the sectors it ``TARGETS``. See ``export_indicator``
        for the general semantics; ``limit`` bounds each collection
        (malware, actor techniques, malware→technique pairs, campaigns).

        Actor resolution is case-insensitive and alias-aware, identical to
        ``GET /actors/{name}/summary``: actor names are stored lower-case
        at write time (``node_identity.canonicalize_merge_key``) while
        aliases keep display case, hence ``toLower(trim(...))`` on both
        the input and each alias. When several actors match, a canonical
        name hit wins over an alias-only hit, then the lowest name, so
        the seed is deterministic.

        The query uses a ``WITH ... collect(DISTINCT ...)`` step between
        every ``OPTIONAL MATCH`` to avoid the Cartesian product that
        would otherwise arise from chaining 5 optional matches. Without
        the intermediate aggregation, Neo4j produces
        O(malware × actor_tech × mal_tech × campaigns) intermediate
        rows before the final ``DISTINCT`` collapses them — a
        well-connected actor group (e.g. APT28) would generate
        thousands of throwaway rows, materially impacting query
        latency. Aggregating at each step keeps the row count bounded
        by the size of one collection at a time.

        The malware → technique pairs are bounded inside a ``CALL``
        subquery (variable scope clause, Neo4j 5.23+): a plain ``MATCH``
        there means malware without ``IMPLEMENTS_TECHNIQUE`` edges
        produces no row and cannot consume a slot of the bound, while
        the aggregating ``RETURN collect(...)`` always yields exactly one
        row, so an actor without any such pair still exports.
        """
        # PR (S5) (Red Team H1 + Prod #1 + Perf F1): clear
        # the per-export-call source-aggregate cache so subsequent
        # bundles never see stale aggregates from a prior export.
        self._reset_export_cache()
        limit = _clamp_limit(limit)
        rows = self._run(
            """
            MATCH (a:ThreatActor)
            WHERE """
            + link_tlp.node_served("a")
            + """
              AND (a.name = toLower(trim($name))
                   OR any(x IN coalesce(a.aliases, []) WHERE toLower(trim(x)) = toLower(trim($name))))
            WITH a, (CASE WHEN a.name = toLower(trim($name)) THEN 0 ELSE 1 END) AS _match_rank
            ORDER BY _match_rank, a.name
            LIMIT 1
            WITH a
            OPTIONAL MATCH (m:Malware)-[r1:ATTRIBUTED_TO]->(a)
              WHERE """
            + link_tlp.node_served("m")
            + """
            // Both link types of the pair (one relationship object, ``_merge_rel_props``), so that neither ``depth`` nor
            // ``limit`` decides which links the object is built from.
            WITH a, m, r1 ORDER BY m.name LIMIT $limit
            WITH a, collect({n: m, r: [properties(r1)] + [(a)-[_o1:USES_MALWARE]->(m) | properties(_o1)]}) AS malware
            OPTIONAL MATCH (a)-[r2:EMPLOYS_TECHNIQUE]->(t:Technique)
              WHERE """
            + link_tlp.node_served("t")
            + """
            WITH a, malware, t, r2 ORDER BY t.mitre_id LIMIT $limit
            WITH a, malware, collect({n: t, r: properties(r2)}) AS actor_tech
            CALL (malware) {
                UNWIND malware AS m_pair
                WITH m_pair.n AS m_each
                WHERE m_each IS NOT NULL
                MATCH (m_each)-[r3:IMPLEMENTS_TECHNIQUE]->(mt:Technique)
                  WHERE """
            + link_tlp.node_served("mt")
            + """
                WITH m_each, mt, r3 ORDER BY m_each.name, mt.mitre_id LIMIT $limit
                RETURN collect({m: m_each, t: mt, r: properties(r3)}) AS mal_tech
            }
            OPTIONAL MATCH (a)-[r4:RUNS]->(c:Campaign)
              WHERE (c.edgeguard_managed = true OR c.edgeguard_enriched = true)
            WITH a, malware, actor_tech, mal_tech, c, r4 ORDER BY c.name LIMIT $limit
            WITH a, malware, actor_tech, mal_tech, collect({n: c, r: properties(r4)}) AS campaigns
            OPTIONAL MATCH (a)-[r5:USES_MALWARE]->(um:Malware)
              WHERE """
            + link_tlp.node_served("um")
            + """
            WITH a, malware, actor_tech, mal_tech, campaigns, um, r5 ORDER BY um.name LIMIT $limit
            WITH a, malware, actor_tech, mal_tech, campaigns,
                 collect({n: um, r: [properties(r5)] + [(um)-[_o5:ATTRIBUTED_TO]->(a) | properties(_o5)]}) AS uses_malware
            OPTIONAL MATCH (a)-[r6:USES_TOOL]->(tool:Tool)
              WHERE """
            + link_tlp.node_served("tool")
            + """
            WITH a, malware, actor_tech, mal_tech, campaigns, uses_malware, tool, r6
                 ORDER BY tool.mitre_id, tool.name LIMIT $limit
            WITH a, malware, actor_tech, mal_tech, campaigns, uses_malware,
                 collect({n: tool, r: properties(r6)}) AS tools
            OPTIONAL MATCH (a)-[r7:EXPLOITS]->(cve:CVE)
              WHERE """
            + link_tlp.node_served("cve")
            + """
            WITH a, malware, actor_tech, mal_tech, campaigns, uses_malware, tools, cve, r7
                 ORDER BY cve.cve_id LIMIT $limit
            WITH a, malware, actor_tech, mal_tech, campaigns, uses_malware, tools,
                 collect({n: cve, r: properties(r7)}) AS exploits
            OPTIONAL MATCH (a)-[r8:TARGETS]->(s:Sector)
              WHERE """
            + link_tlp.node_served("s")
            + """
            WITH a, malware, actor_tech, mal_tech, campaigns, uses_malware, tools, exploits, s, r8
                 ORDER BY s.name LIMIT $limit
            RETURN a AS seed,
                   malware,
                   actor_tech,
                   mal_tech,
                   campaigns,
                   uses_malware,
                   tools,
                   exploits,
                   collect({n: s, r: properties(r8)}) AS sectors
            """,
            {"name": name, "limit": limit},
        )
        if not rows:
            return self._empty_bundle()
        row = rows[0]
        seed = row["seed"]
        if seed is None:
            return self._empty_bundle()

        malware = _with_rels(row["malware"])
        actor_tech = _with_rels(row["actor_tech"]) if depth >= 2 else []
        mal_tech_pairs: List[Tuple[Dict[str, Any], Dict[str, Any], Dict[str, Any]]] = []
        if depth >= 2:
            for pair in row["mal_tech"] or []:
                m = pair.get("m") if isinstance(pair, dict) else None
                t = pair.get("t") if isinstance(pair, dict) else None
                if m and t:
                    mal_tech_pairs.append((dict(m), dict(t), dict(pair.get("r") or {})))
        campaigns = _with_rels(row["campaigns"]) if depth >= 2 else []
        uses_malware = _with_rels(row.get("uses_malware")) if depth >= 2 else []
        tools = _with_rels(row.get("tools")) if depth >= 2 else []
        exploits = _with_rels(row.get("exploits")) if depth >= 2 else []
        sectors = _with_rels(row.get("sectors")) if depth >= 2 else []
        self._prefetch_source_aggregates(
            [("ThreatActor", dict(seed))]
            + [("Malware", m) for m, _ in malware]
            + [("Technique", t) for t, _ in actor_tech]
            + [("Malware", m) for m, _, _ in mal_tech_pairs]
            + [("Technique", t) for _, t, _ in mal_tech_pairs]
            + [("Campaign", c) for c, _ in campaigns]
            + [("Malware", m) for m, _ in uses_malware]
            + [("Tool", t) for t, _ in tools]
            + [("Vulnerability", v) for v, _ in exploits]
            + [("Sector", sd) for sd, _ in sectors]
        )

        objects: Dict[str, Dict[str, Any]] = {}
        seed_sdo = self._node_to_sdo("ThreatActor", dict(seed))
        self._add(objects, seed_sdo)

        mal_ids: Dict[str, str] = {}
        for md, rel in malware:
            m_sdo = self._node_to_sdo("Malware", md)
            self._add(objects, m_sdo)
            mal_ids[md.get("name", "")] = m_sdo["id"]
            # Graph direction: (Malware)-[:ATTRIBUTED_TO]->(ThreatActor).
            # ``_edge_to_sro`` emits the STIX 2.1 form of this pair,
            # ``intrusion-set uses malware`` (MITRE ATT&CK convention).
            self._add(objects, self._edge_to_sro("ATTRIBUTED_TO", m_sdo["id"], seed_sdo["id"], rel))

        # depth=1: primary relation only (actor + attributed malware).
        if depth < 2:
            return self._bundle(objects.values())

        for td, rel in actor_tech:
            t_sdo = self._node_to_sdo("Technique", td)
            self._add(objects, t_sdo)
            self._add(objects, self._edge_to_sro("EMPLOYS_TECHNIQUE", seed_sdo["id"], t_sdo["id"], rel))
        for md, td, rel in mal_tech_pairs:
            m_sdo_id = mal_ids.get(md.get("name", "")) or self._add(objects, self._node_to_sdo("Malware", md))
            t_sdo = self._node_to_sdo("Technique", td)
            self._add(objects, t_sdo)
            # _add returns Optional[str] (None when the sdo is None or was
            # deduplicated away), so guard before building the SRO. This
            # is a no-op in practice because the Malware SDO always gets
            # an ID, but it keeps mypy honest and avoids a crash if the
            # invariant ever drifts.
            if m_sdo_id is None:
                continue
            self._add(objects, self._edge_to_sro("IMPLEMENTS_TECHNIQUE", m_sdo_id, t_sdo["id"], rel))
        for cd, rel in campaigns:
            c_sdo = self._node_to_sdo("Campaign", cd)
            self._add(objects, c_sdo)
            # The graph edge is (ThreatActor)-[:RUNS]->(Campaign) — the
            # actor owns/operates the campaign. STIX 2.1 expresses this
            # as `relationship_type: attributed-to` with source_ref on
            # the campaign and target_ref on the intrusion-set; the
            # reversal is performed by ``_edge_to_sro``. See
            # https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html#_i4tjv75ce50h
            self._add(objects, self._edge_to_sro("RUNS", seed_sdo["id"], c_sdo["id"], rel))
        # 2026-10: the actor's MITRE software, the CVEs it exploits and the sectors it targets
        # (curated-package claims included — ``x_edgeguard_sources`` says who asserts each).
        for md, rel in uses_malware:
            m_sdo = self._node_to_sdo("Malware", md)
            self._add(objects, m_sdo)
            self._add(objects, self._edge_to_sro("USES_MALWARE", seed_sdo["id"], m_sdo["id"], rel))
        for tool_d, rel in tools:
            tool_sdo = self._node_to_sdo("Tool", tool_d)
            self._add(objects, tool_sdo)
            self._add(objects, self._edge_to_sro("USES_TOOL", seed_sdo["id"], tool_sdo["id"], rel))
        for vd, rel in exploits:
            v_sdo = self._node_to_sdo("Vulnerability", vd)
            self._add(objects, v_sdo)
            self._add(objects, self._edge_to_sro("EXPLOITS", seed_sdo["id"], v_sdo["id"], rel))
        for sd, rel in sectors:
            s_sdo = self._node_to_sdo("Sector", sd)
            self._add(objects, s_sdo)
            self._add(objects, self._edge_to_sro("TARGETS", seed_sdo["id"], s_sdo["id"], rel))

        return self._bundle(objects.values())

    def export_technique(
        self, mitre_id: str, depth: int = _DEFAULT_DEPTH, limit: int = _DEFAULT_LIMIT
    ) -> Dict[str, Any]:
        """Bundle centred on a Technique + everything that uses it.

        ``depth=1`` returns the technique plus only the ThreatActors
        that employ it (primary relation). ``depth=2`` (default) also
        includes Malware, Tools, Indicators and (2026-10) the
        ``SUBTECHNIQUE_OF`` parent and sub-techniques. See ``export_indicator``
        for the general semantics; ``limit`` bounds each of the four
        collections (T1059 is the documented hotspot).

        Uses ``WITH ... collect(DISTINCT ...) AS ...`` between every
        ``OPTIONAL MATCH`` for the same reason as ``export_threat_actor``:
        chaining four optional matches without aggregation produces a
        Cartesian product of O(actors × malware × tools × indicators)
        intermediate rows that a final ``DISTINCT`` collapses. A
        well-connected technique (T1059 command-and-scripting is the
        documented hotspot) would generate thousands
        of throwaway rows under the naive query shape. Aggregating at
        each step bounds the row count by the size of one collection at
        a time.

        2026-10: a technique id ATT&CK revoked (``T1086``) is answered with the bundle of its
        successor (``T1059.001``): the graph keeps no node for a revoked technique, and the links
        feeds made to the old id are on the successor (``attack_revoked``).
        """
        # PR (S5) (Red Team H1 + Prod #1 + Perf F1): clear
        # the per-export-call source-aggregate cache so subsequent
        # bundles never see stale aggregates from a prior export.
        self._reset_export_cache()
        limit = _clamp_limit(limit)
        successor = load_revoked_ids().technique_successor(mitre_id)
        if successor is not None:
            # A request parameter: logged at DEBUG, and only as the normalised id that matched the
            # map (an ATT&CK id pattern), never the raw value (no line can be injected).
            logger.debug(
                "STIX export: technique %s is a revoked ATT&CK id; exporting its successor %s",
                str(mitre_id).strip().upper(),
                successor,
            )
            mitre_id = successor
        # ``Technique.mitre_id`` is unique, so the seed is a single row
        # without an explicit LIMIT 1.
        rows = self._run(
            """
            MATCH (t:Technique {mitre_id: $mid})
            WHERE """
            + link_tlp.node_served("t")
            + """
            WITH t
            OPTIONAL MATCH (a:ThreatActor)-[r1:EMPLOYS_TECHNIQUE]->(t)
              WHERE """
            + link_tlp.node_served("a")
            + """
            WITH t, a, r1 ORDER BY a.name LIMIT $limit
            WITH t, collect({n: a, r: properties(r1)}) AS actors
            OPTIONAL MATCH (m:Malware)-[r2:IMPLEMENTS_TECHNIQUE]->(t)
              WHERE """
            + link_tlp.node_served("m")
            + """
            WITH t, actors, m, r2 ORDER BY m.name LIMIT $limit
            WITH t, actors, collect({n: m, r: properties(r2)}) AS malware
            OPTIONAL MATCH (tool:Tool)-[r3:IMPLEMENTS_TECHNIQUE]->(t)
              WHERE """
            + link_tlp.node_served("tool")
            + """
            WITH t, actors, malware, tool, r3 ORDER BY tool.mitre_id, tool.name LIMIT $limit
            WITH t, actors, malware, collect({n: tool, r: properties(r3)}) AS tools
            OPTIONAL MATCH (i:Indicator)-[r4:USES_TECHNIQUE]->(t)
              WHERE """
            + link_tlp.node_served("i")
            + """
            WITH t, actors, malware, tools, i, r4 ORDER BY i.value, i.indicator_type LIMIT $limit
            WITH t, actors, malware, tools, collect({n: i, r: properties(r4)}) AS indicators
            OPTIONAL MATCH (t)-[r5:SUBTECHNIQUE_OF]->(p:Technique)
              WHERE """
            + link_tlp.node_served("p")
            + """
            WITH t, actors, malware, tools, indicators, p, r5 ORDER BY p.mitre_id LIMIT $limit
            WITH t, actors, malware, tools, indicators, collect({n: p, r: properties(r5)}) AS parents
            OPTIONAL MATCH (sub:Technique)-[r6:SUBTECHNIQUE_OF]->(t)
              WHERE """
            + link_tlp.node_served("sub")
            + """
            WITH t, actors, malware, tools, indicators, parents, sub, r6 ORDER BY sub.mitre_id LIMIT $limit
            RETURN t AS seed,
                   actors,
                   malware,
                   tools,
                   indicators,
                   parents,
                   collect({n: sub, r: properties(r6)}) AS subtechniques
            """,
            {"mid": mitre_id, "limit": limit},
        )
        if not rows:
            return self._empty_bundle()
        row = rows[0]
        seed = row["seed"]
        if seed is None:
            return self._empty_bundle()

        actors = _with_rels(row["actors"])
        malware = _with_rels(row["malware"]) if depth >= 2 else []
        tools = _with_rels(row["tools"]) if depth >= 2 else []
        indicators = _with_rels(row["indicators"]) if depth >= 2 else []
        parents = _with_rels(row.get("parents")) if depth >= 2 else []
        subtechniques = _with_rels(row.get("subtechniques")) if depth >= 2 else []
        self._prefetch_source_aggregates(
            [("Technique", dict(seed))]
            + [("ThreatActor", a) for a, _ in actors]
            + [("Malware", m) for m, _ in malware]
            + [("Tool", tool) for tool, _ in tools]
            + [("Indicator", i) for i, _ in indicators]
            + [("Technique", p) for p, _ in parents]
            + [("Technique", sub) for sub, _ in subtechniques]
        )

        objects: Dict[str, Dict[str, Any]] = {}
        seed_sdo = self._node_to_sdo("Technique", dict(seed))
        self._add(objects, seed_sdo)

        for ad, rel in actors:
            a_sdo = self._node_to_sdo("ThreatActor", ad)
            self._add(objects, a_sdo)
            self._add(objects, self._edge_to_sro("EMPLOYS_TECHNIQUE", a_sdo["id"], seed_sdo["id"], rel))
        # depth=1: primary relation only (technique + attributed actors).
        if depth < 2:
            return self._bundle(objects.values())
        for md, rel in malware:
            m_sdo = self._node_to_sdo("Malware", md)
            self._add(objects, m_sdo)
            self._add(objects, self._edge_to_sro("IMPLEMENTS_TECHNIQUE", m_sdo["id"], seed_sdo["id"], rel))
        for tool_d, rel in tools:
            tool_sdo = self._node_to_sdo("Tool", tool_d)
            self._add(objects, tool_sdo)
            self._add(objects, self._edge_to_sro("IMPLEMENTS_TECHNIQUE", tool_sdo["id"], seed_sdo["id"], rel))
        for idn, rel in indicators:
            i_sdo = self._node_to_sdo("Indicator", idn)
            self._add(objects, i_sdo)
            self._add(objects, self._edge_to_sro("USES_TECHNIQUE", i_sdo["id"], seed_sdo["id"], rel))
        # 2026-10: the ATT&CK hierarchy — the parent of a sub-technique and the sub-techniques
        # of a technique (``subtechnique-of``, MITRE's own relationship type).
        for pd, rel in parents:
            p_sdo = self._node_to_sdo("Technique", pd)
            self._add(objects, p_sdo)
            self._add(objects, self._edge_to_sro("SUBTECHNIQUE_OF", seed_sdo["id"], p_sdo["id"], rel))
        for sd, rel in subtechniques:
            sub_sdo = self._node_to_sdo("Technique", sd)
            self._add(objects, sub_sdo)
            self._add(objects, self._edge_to_sro("SUBTECHNIQUE_OF", sub_sdo["id"], seed_sdo["id"], rel))

        return self._bundle(objects.values())

    def export_cve(self, cve_id: str, depth: int = _DEFAULT_DEPTH, limit: int = _DEFAULT_LIMIT) -> Dict[str, Any]:
        """Bundle centred on a CVE/Vulnerability + its indicators + affected sectors.

        ``depth=1`` returns the CVE plus only its Indicators (primary
        relation). ``depth=2`` (default) also includes affected sectors and
        the ThreatActors and Malware that exploit it. See
        ``export_indicator`` for the general semantics; ``limit`` bounds the
        indicator and sector collections.

        The indicators: an Indicator exploits a CVE only when its own MISP
        record tags that CVE (``build_relationships`` steps 3a / 3b,
        ``match_type = cve_tag``), which EdgeGuard's collectors do not write;
        an Indicator ``INDICATES`` the ``CVE`` node when an OTX report names
        both (2026-10-18, ``match_type = otx_pulse``). Both links are
        ``related-to`` SROs; an indicator with both has one SRO whose
        provenance merges them. Actor and malware links come from curated
        packages.

        A CVE may exist as two twin nodes (``CVE`` — NVD canonical — and
        ``Vulnerability`` — MISP derived) that share one cve_id and one
        STIX id. The SDO properties are taken from one twin — the ``CVE``
        node when present, because it carries the NVD enrichment promoted
        by ``_vulnerability_sdo`` — while the EXPLOITS and AFFECTS
        relationships are walked from every twin, so edges that exist
        only on the other twin still enter the bundle (an indicator's INDICATES
        link exists only to the ``CVE`` twin). Each neighbour is
        one row before each bound — a neighbour linked to both twins is
        one SRO, whose provenance merges both edges (``_merge_rel_props``)
        — and rows without a match sort last, so they never displace real
        neighbours.
        """
        # PR (S5) (Red Team H1 + Prod #1 + Perf F1): clear
        # the per-export-call source-aggregate cache so subsequent
        # bundles never see stale aggregates from a prior export.
        self._reset_export_cache()
        limit = _clamp_limit(limit)
        rows = self._run(
            """
            MATCH (v)
            WHERE (v:CVE OR v:Vulnerability)
              AND v.cve_id = $cve_id
              AND """
            + link_tlp.node_served("v")
            + """
            WITH v ORDER BY (CASE WHEN v:CVE THEN 0 ELSE 1 END)
            WITH head(collect(v)) AS seed, collect(v) AS twins
            UNWIND twins AS tw
            OPTIONAL MATCH (i:Indicator)-[r1:EXPLOITS|INDICATES]->(tw)
              WHERE (type(r1) = "EXPLOITS" OR tw:CVE)
                AND """
            + link_tlp.node_served("i")
            + """
            WITH seed, twins, i, collect(r1 {.*, edge_type: type(r1)}) AS r1s
                 ORDER BY (CASE WHEN i IS NULL THEN 1 ELSE 0 END), i.value, i.indicator_type LIMIT $limit
            WITH seed, twins, collect({n: i, r: r1s}) AS indicators
            UNWIND twins AS tw
            OPTIONAL MATCH (x)-[r2:EXPLOITS]->(tw)
              WHERE (x:ThreatActor OR x:Malware)
                AND """
            + link_tlp.node_served("x")
            + """
            WITH seed, twins, indicators, x, collect(properties(r2)) AS r2s
                 ORDER BY (CASE WHEN x IS NULL THEN 1 ELSE 0 END), x.name LIMIT $limit
            WITH seed, twins, indicators,
                 collect({n: x, r: r2s, kind: CASE WHEN x:ThreatActor THEN "ThreatActor" ELSE "Malware" END})
                     AS threats
            UNWIND twins AS tw
            OPTIONAL MATCH (tw)-[r3:AFFECTS]->(s:Sector)
              WHERE """
            + link_tlp.node_served("s")
            + """
            WITH seed, indicators, threats, s, collect(properties(r3)) AS r3s
                 ORDER BY (CASE WHEN s IS NULL THEN 1 ELSE 0 END), s.name LIMIT $limit
            RETURN seed,
                   indicators,
                   threats,
                   collect({n: s, r: r3s}) AS sectors
            """,
            {"cve_id": cve_id, "limit": limit},
        )
        if not rows:
            return self._empty_bundle()
        row = rows[0]
        seed = row["seed"]
        if seed is None:
            return self._empty_bundle()

        indicators = _with_typed_rels(row["indicators"], "EXPLOITS")
        sectors = _with_rels(row["sectors"]) if depth >= 2 else []
        threats: List[Tuple[str, Dict[str, Any], Dict[str, Any]]] = []
        if depth >= 2:
            for item in row.get("threats") or []:
                if isinstance(item, dict) and item.get("n") is not None:
                    kind = "ThreatActor" if item.get("kind") == "ThreatActor" else "Malware"
                    threats.append((kind, dict(item["n"]), _merge_rel_props(item.get("r"))))
        self._prefetch_source_aggregates(
            [("Vulnerability", dict(seed))]
            + [("Indicator", i) for i, _ in indicators]
            + [(kind, x) for kind, x, _ in threats]
            + [("Sector", s) for s, _ in sectors]
        )

        objects: Dict[str, Dict[str, Any]] = {}
        seed_sdo = self._node_to_sdo("Vulnerability", dict(seed))
        self._add(objects, seed_sdo)

        for idn, typed in indicators:
            i_sdo = self._node_to_sdo("Indicator", idn)
            self._add(objects, i_sdo)
            for edge_type, rel in typed:
                self._add(objects, self._edge_to_sro(edge_type, i_sdo["id"], seed_sdo["id"], rel))
        # depth=1: primary relation only (CVE + its indicators).
        if depth < 2:
            return self._bundle(objects.values())
        # 2026-10: the actors and malware that exploit the CVE (curated-package claims
        # included; ``x_edgeguard_sources`` says who asserts each link).
        for kind, xd, rel in threats:
            x_sdo = self._node_to_sdo(kind, xd)
            self._add(objects, x_sdo)
            self._add(objects, self._edge_to_sro("EXPLOITS", x_sdo["id"], seed_sdo["id"], rel))
        for sd, rel in sectors:
            s_sdo = self._node_to_sdo("Sector", sd)
            self._add(objects, s_sdo)
            self._add(objects, self._edge_to_sro("AFFECTS", seed_sdo["id"], s_sdo["id"], rel))
        # 2026-11-28 (B63): the CISA ICS advisories on the CVE, each the SDO its own ``export_report`` gives.
        for advisory_sdo in self._cve_advisory_sdos(cve_id, limit):
            self._add(objects, advisory_sdo)

        return self._bundle(objects.values())

    # ------------------------------------------------------------------
    # Reports (2026-11-28)
    # ------------------------------------------------------------------

    def export_report(
        self, identifier: str, depth: int = _DEFAULT_DEPTH, limit: int = _DEFAULT_LIMIT
    ) -> Dict[str, Any]:
        """Bundle one report record (an OTX pulse, a CISA ICS advisory) and the objects it refers to: the bundle of
        ``report_export``."""
        return self.report_export(identifier, depth=depth, limit=limit).bundle

    def report_export(self, identifier: str, depth: int = _DEFAULT_DEPTH, limit: int = _DEFAULT_LIMIT) -> ReportExport:
        """Bundle one report record and the objects it refers to (build spec PR9-4 item 5), and whether the report
        exists but refers to no exported object.

        *identifier* is the report's ``record_ref`` (``alienvault_otx:<pulse id>``, ``cisa_ics:<advisory id>``), its
        uuid or ``report--<uuid>`` (``report_queries.report_identifier``), over both labels, EdgeGuard's nodes only.

        - Query A reads the report and what its ``object_refs`` name (``_REPORT_REFS_STATEMENT``, ``_report_refs``):
          the graph only, never bounded by *depth* or *limit*, so the report SDO is the same in every bundle.
        - Query B reads the full properties of the targets of the rows with a depth up to *depth*, the first *limit*
          (clamped to ``[1, _MAX_LIMIT]``) per row in Query A's order; their SDOs join the bundle. An included SDO
          whose id is not among the ``object_refs`` is logged as an ERROR and left out. No relationship object is
          emitted: the report's links are its ``object_refs``.
        - A report that refers to no exported object gives the empty bundle, one log line and ``unlinked`` true
          (B62); an unknown identifier gives the empty bundle with ``unlinked`` false, as the other types do.
        """
        self._reset_export_cache()
        limit = _clamp_limit(limit)
        depth = 1 if depth < 2 else 2
        try:
            record_ref, node_uuid = report_queries.report_identifier(identifier)
        except report_queries.ReportQueryError:
            logger.debug("[stix-export] report identifier refused (length %d)", len(str(identifier or "")))
            return ReportExport(self._empty_bundle(), False)
        rows = self._run(
            _REPORT_REFS_STATEMENT,
            {
                "record_ref": record_ref,
                "uuid": node_uuid,
                "open": list(report_queries.OPEN_TLP_LEVELS),
                "listed_match_type": report_links.MATCH_TYPE,
            },
        )
        row = rows[0] if rows else {}
        report = row.get("report") if isinstance(row, dict) else None
        label = report_nodes.report_label_of(_labels_of(report, row.get("labels") if isinstance(row, dict) else None))
        if report is None or label is None:
            return ReportExport(self._empty_bundle(), False)
        props = dict(report)
        refs = _report_refs(label, row)
        report_ref = str(props.get("record_ref") or "")
        if not refs.ids:
            logger.info("[stix-export] report %s: no linked exported object; not exported", report_ref)
            return ReportExport(self._empty_bundle(), True)

        target_rows = self._run(
            _REPORT_TARGETS_STATEMENTS[(label, depth)],
            {"record_ref": report_ref, "limit": limit, "listed_match_type": report_links.MATCH_TYPE},
        )
        target_row = target_rows[0] if target_rows and isinstance(target_rows[0], dict) else {}
        targets: List[Tuple[str, Dict[str, Any]]] = []
        for link in _REPORT_LINKS_OF[label]:
            if link.depth > depth:
                continue
            nodes = target_row.get(f"{link.relationship}_nodes")
            for node in (nodes if isinstance(nodes, list) else [])[:limit]:
                if node is not None:
                    targets.append((link.target_label, dict(node)))
        self._prefetch_source_aggregates(targets)

        objects: Dict[str, Dict[str, Any]] = {}
        referenced = set(refs.ids)
        outside = 0
        for target_label, target_props in targets:
            sdo = self._node_to_sdo(target_label, target_props)
            if sdo["id"] not in referenced:
                outside += 1
                continue
            self._add(objects, sdo)
        if outside:
            logger.error(
                "[stix-export] report %s: %d included object(s) not among its object_refs left out", report_ref, outside
            )
        self._add(objects, self._report_sdo(label, props, refs))
        return ReportExport(self._bundle(objects.values()), False)

    def _cve_advisory_sdos(self, cve_id: str, limit: int) -> List[Dict[str, Any]]:
        """The SDOs of the CISA ICS advisories that ``ADVISES_ON_CVE`` the ``:CVE`` node *cve_id* (B63), the first
        *limit* by ``record_ref``, their ``object_refs`` read in one statement (``_CVE_ADVISORY_REFS_STATEMENT``).
        Each is the SDO the advisory's own ``export_report`` gives. A ThreatReport joins no bundle but its own."""
        rows = self._run(
            _CVE_ADVISORY_REFS_STATEMENT,
            {
                "cve_id": cve_id,
                "limit": limit,
                "open": list(report_queries.OPEN_TLP_LEVELS),
                "listed_match_type": report_links.MATCH_TYPE,
            },
        )
        sdos: List[Dict[str, Any]] = []
        for row in rows:
            report = row.get("report") if isinstance(row, dict) else None
            if report is None:
                continue
            label = report_nodes.report_label_of(_labels_of(report, row.get("labels")))
            if label != report_nodes.VULNERABILITY_ADVISORY:
                continue
            sdo = self._report_sdo(label, dict(report), _report_refs(label, row))
            if sdo is not None:
                sdos.append(sdo)
        return sdos

    def _report_sdo(self, label: str, props: Dict[str, Any], refs: _ReportRefs) -> Optional[Dict[str, Any]]:
        """The STIX ``report`` SDO of a report node of *label* (build spec PR9-4 item 4); None when *refs* name no
        object (stix2 refuses an empty ``object_refs``; such a report is not exported, B62).

        Every text and extension value comes from the API projection (``report_nodes.api_projection``), so a
        restricted (amber, red, unknown TLP) report carries no title, summary, tags or stated list: its name is the
        source's name of the record, it has no ``description`` or ``labels``. The times alone come from *props*:
        ``created`` / ``modified`` (``_report_created_modified``; ``links_updated_at`` leaves only as ``modified``).
        ``published`` is the record's date, else its last modification, else ``created``, the latter two flagged
        ``x_edgeguard_published_estimated``. The marking is the report's TLP, a missing or unknown level AMBER
        (``_report_marking_id``)."""
        if not refs.ids:
            return None
        view = report_nodes.api_projection(props, [label])
        open_text = view.get("text_withheld") is False
        record_ref = str(view.get("record_ref") or props.get("record_ref") or "")
        record_id = str(view.get("record_id") or record_ref.partition(":")[2])
        stix_id = _report_stix_id(record_ref)
        node_uuid = props.get("uuid")
        if node_uuid and stix_id != f"report--{node_uuid}":
            logger.error("[stix-export] report %s: node uuid differs from its STIX id; the STIX id is kept", record_ref)
        title = view.get("title") if open_text else None
        name = (
            title.strip() if isinstance(title, str) and title.strip() else f"{_REPORT_NAME_PREFIX[label]} {record_id}"
        )
        created_modified = _report_created_modified(props)
        published = _time_of(view.get("published"))
        estimated = published is None
        if published is None:
            published = _time_of(view.get("last_modified")) or created_modified["created"]
        marking = _report_marking_id(props)
        kwargs: Dict[str, Any] = {
            "id": stix_id,
            "name": name,
            "report_types": list(_REPORT_TYPES[label]),
            "published": published,
            "object_refs": list(refs.ids),
            "created_by_ref": EDGEGUARD_IDENTITY_ID,
            "object_marking_refs": [marking],
            "allow_custom": True,
            **created_modified,
        }
        summary = view.get("summary") if open_text else None
        if isinstance(summary, str) and summary.strip():
            kwargs["description"] = summary
        external_references = self._report_external_references(record_ref, view, open_text)
        if external_references:
            kwargs["external_references"] = external_references
        tags = [t for t in (_listify(view.get("report_tags")) or []) if t.strip()] if open_text else []
        if tags:
            kwargs["labels"] = tags
        sdo = _to_dict(stix2.Report(**kwargs))

        extension: Dict[str, Any] = {
            # The ISO-8601 form of every other x_edgeguard_* time (``_extension_value``), not the STIX timestamp form.
            "x_edgeguard_last_modified": _extension_value(view.get("last_modified")),
            "x_edgeguard_object_ref_counts": dict(sorted(refs.counts.items())),
            "x_edgeguard_object_refs_truncated": True if refs.truncated else None,
            "x_edgeguard_published_estimated": True if estimated else None,
            "x_edgeguard_cited_ids": list(refs.cited_ids) or None,
        }
        for neo_key, stix_key in _REPORT_FIELDS_ALWAYS:
            extension[stix_key] = _extension_value(view.get(neo_key))
        if open_text:
            for neo_key, stix_key in _REPORT_FIELDS_OPEN:
                extension[stix_key] = _extension_value(view.get(neo_key))
            extension["x_edgeguard_truncated_fields"] = (
                sorted(k[: -len("_truncated")] for k, v in view.items() if k.endswith("_truncated") and v is True)
                or None
            )
            if label == report_nodes.VULNERABILITY_ADVISORY:
                extension["x_edgeguard_advises_on_cve"] = [dict(pair) for pair in refs.advises_on_cve] or None
        sdo.update({k: v for k, v in extension.items() if v is not None})
        _attach_zones(sdo, view)
        _attach_misp_provenance(sdo, view)
        self._apply_source_truthful_custom_props(sdo, view)
        self._marking_by_id[sdo["id"]] = marking
        return sdo

    @staticmethod
    def _report_external_references(record_ref: str, view: Mapping[str, Any], open_text: bool) -> List[Dict[str, str]]:
        """A report SDO's ``external_references``, in order and at most ``_MAX_EXTERNAL_REFERENCES``: the record's page
        (``_external_references``), the MISP Event Report page when ``EDGEGUARD_MISP_PUBLIC_URL`` is set (B33) and,
        for an open report, the advisory's CSAF document and the pulse's reference URLs. References beyond the bound
        are counted in a log line."""
        refs: List[Dict[str, str]] = list(_external_references([record_ref]))
        misp_url = view.get("misp_report_url")
        if isinstance(misp_url, str) and misp_url:
            refs.append({"source_name": "misp", "description": "MISP Event Report", "url": misp_url})
        if open_text:
            csaf_url = view.get("csaf_url")
            if isinstance(csaf_url, str) and csaf_url:
                refs.append({"source_name": "cisa_ics", "description": "CSAF document", "url": csaf_url})
            for url in _listify(view.get("reference_urls")) or []:
                if url.strip():
                    refs.append({"source_name": "reference", "url": url})
        if len(refs) > _MAX_EXTERNAL_REFERENCES:
            logger.info(
                "[stix-export] report %s: %d external reference(s) beyond %d left out",
                record_ref,
                len(refs) - _MAX_EXTERNAL_REFERENCES,
                _MAX_EXTERNAL_REFERENCES,
            )
        return refs[:_MAX_EXTERNAL_REFERENCES]

    # ------------------------------------------------------------------
    # Node → SDO mapping
    # ------------------------------------------------------------------

    def _enrich_props_with_source_aggregates(self, label: str, props: Dict[str, Any]) -> Dict[str, Any]:
        """Pull per-source MIN(first)/MAX(last) aggregates from the
        ``SOURCED_FROM`` edges and inject them into the props dict so
        the per-type SDO builders find them under the same keys they
        used to read from the node.

        PR (S5) (architecture redesign): per-source timestamps
        live on edges (``r.source_reported_first_at`` /
        ``r.source_reported_last_at``), not on the node. The STIX
        ``valid_from`` semantics still want a single value per
        Indicator — we compute it as MIN across all SOURCED_FROM edges
        so the bundle reflects "the earliest claim from any source
        about when this entity was first observed". MAX symmetric for
        last_seen.

        PR (S5) (Bug Hunter v2 #3 MED): for ``Campaign`` the
        SOURCED_FROM edges don't carry source claims (Campaign is a
        derived aggregate built by enrichment_jobs). We instead read
        the campaign's own ``first_seen`` / ``last_seen`` properties —
        which the campaign builder aggregates across the seen dates of
        the campaign's indicators (``indicator_seen_dates``). So
        Campaign SDOs DO get the ``x_edgeguard_*`` extensions, just
        sourced from a different place than other entity types.

        2026-10-25: the other labels keep the sources' claims only. An
        indicator only OTX reported gets neither
        ``x_edgeguard_*_seen_at_source``: its latest report is exported as
        ``x_edgeguard_last_reported_at``, and ``valid_from`` takes its
        first import (``_indicator_sdo``).

        The aggregates are read from the bundle-scoped cache populated by
        ``_prefetch_source_aggregates`` (one query per label and bundle).
        A node missing from the cache — a direct caller that did not
        prefetch — is fetched on its own through the same batched path,
        so the export methods never issue per-node queries.

        PR (S5) (Bug Hunter v2 #4 + Logic Tracker v2 F8 MED):
        previously the silent-bail paths returned props with NO log
        — operator could not see why ``x_edgeguard_*`` extensions were
        missing from a bundle. Now both bail paths emit a WARNING.

        Returns a new dict (does not mutate the input). Safe for
        labels without a SOURCED_FROM edge — props is returned
        unchanged when no edges exist.
        """
        # ----- Special case: Campaign reads its own pre-aggregated props
        if label == "Campaign":
            out = dict(props)
            if props.get("first_seen") is not None and "first_seen_at_source" not in out:
                out["first_seen_at_source"] = props["first_seen"]
            if props.get("last_seen") is not None and "last_seen_at_source" not in out:
                out["last_seen_at_source"] = props["last_seen"]
            return out

        cache_key = self._aggregate_cache_key(label, props)
        if cache_key is None:
            return props
        if cache_key not in self._aggregate_cache:
            self._prefetch_source_aggregates([(label, props)])
        agg = self._aggregate_cache.get(cache_key) or {}

        out = dict(props)
        if agg.get("first_seen_at_source") is not None:
            out["first_seen_at_source"] = agg["first_seen_at_source"]
        if agg.get("last_seen_at_source") is not None:
            out["last_seen_at_source"] = agg["last_seen_at_source"]
        return out

    @staticmethod
    def _aggregate_cache_key(label: str, props: Dict[str, Any]) -> Optional[Tuple[str, Tuple[Tuple[str, Any], ...]]]:
        """Return ``(label, sorted natural-key items)`` or ``None`` when the
        label carries no per-source claims or a natural-key value is missing.

        ``Source`` is the source itself and ``Sector`` is a category; both
        are skipped. A missing natural-key value is logged (the SDO is
        emitted without the ``x_edgeguard_*_at_source`` properties). The
        report labels (2026-11-28) are skipped too: a report's ``SOURCED_FROM``
        carries no source claims, and its SDO is built by ``_report_sdo`` only.
        """
        from node_identity import natural_key_props

        if label in ("Source", "Sector", "Campaign") or label in report_nodes.REPORT_NODE_LABELS:
            return None
        try:
            keys = natural_key_props(label)
        except KeyError:
            return None
        # Sort so the key is order-independent for multi-key labels.
        key_items = tuple(sorted((k, props.get(k)) for k in keys))
        if any(v is None for _, v in key_items):
            logger.warning(
                "STIX source-aggregate skipped for %s — missing natural-key value(s) %s; "
                "x_edgeguard_first_seen_at_source extension will be absent from this SDO",
                label,
                dict(key_items),
            )
            return None
        return (label, key_items)

    def _prefetch_source_aggregates(self, nodes: Iterable[Tuple[str, Dict[str, Any]]]) -> None:
        """Populate the aggregate cache for ``nodes`` with ONE query per label.

        The natural keys of the not-yet-cached nodes are grouped by label
        and sent as a single ``UNWIND $rows`` statement that returns one
        row per matched node (grouped by the natural-key columns) with
        ``min(r.source_reported_first_at)`` / ``max(r.source_reported_last_at)``
        over its ``SOURCED_FROM`` edges whose records are all open
        (``link_records.cypher_edge_open``; 2026-12-24): a restricted record's
        dates never leave. Every requested key is written to
        the cache (an empty dict when the node returned no row) so a
        later lookup never falls back to a per-node query. A failed query
        is logged and leaves the affected keys empty — the SDOs are still
        emitted, without the source-truthful properties.
        """
        from neo4j_client import _validate_label
        from node_identity import natural_key_props

        pending: Dict[str, Dict[Tuple[str, Tuple[Tuple[str, Any], ...]], Dict[str, Any]]] = {}
        for label, props in nodes:
            cache_key = self._aggregate_cache_key(label, props)
            if cache_key is None or cache_key in self._aggregate_cache:
                continue
            pending.setdefault(label, {})[cache_key] = dict(cache_key[1])

        for label, keyed_rows in pending.items():
            # Validate the label before f-string interpolation (Cypher
            # injection guard, project rule). The callers pass fixed
            # labels, but this is the boundary where a future caller
            # could pass an attacker-controlled value.
            _validate_label(label)
            keys = natural_key_props(label)
            where = " AND ".join(f"n.`{k}` = row.`{k}`" for k in keys)
            key_columns = ", ".join(f"n.`{k}` AS `{k}`" for k in keys)
            if label in ("CVE", "Vulnerability"):
                # Twin ``CVE`` / ``Vulnerability`` nodes share the cve_id and
                # the STIX id; match either label so the aggregate covers
                # the SOURCED_FROM edges of both twins (the RETURN groups
                # by cve_id, which merges them into one row).
                match_clause = f"MATCH (n) WHERE (n:CVE OR n:Vulnerability) AND {where} AND {link_tlp.node_served('n')}"
            else:
                match_clause = f"MATCH (n:{label}) WHERE {where}"
            cypher = f"""
                UNWIND $rows AS row
                {match_clause}
                OPTIONAL MATCH (n)-[r:SOURCED_FROM]->(:Source) WHERE {link_records.cypher_edge_open("r")}
                RETURN {key_columns},
                       min(r.source_reported_first_at) AS first_seen_at_source,
                       max(r.source_reported_last_at) AS last_seen_at_source
            """
            # Mark every requested key as resolved up front; rows that
            # come back overwrite the placeholder.
            for cache_key in keyed_rows:
                self._aggregate_cache[cache_key] = {}
            try:
                rows = self._run(cypher, {"rows": list(keyed_rows.values())})
            except Exception as e:
                logger.warning(
                    "STIX source-aggregate query FAILED for %s (%d node(s)): %s: %s — "
                    "SDOs emitted without x_edgeguard_*_at_source properties",
                    label,
                    len(keyed_rows),
                    type(e).__name__,
                    e,
                )
                continue
            for r in rows:
                if not isinstance(r, dict):
                    continue
                returned_key = (label, tuple(sorted((k, r.get(k)) for k in keys)))
                if returned_key not in keyed_rows:
                    continue
                self._aggregate_cache[returned_key] = {
                    "first_seen_at_source": r.get("first_seen_at_source"),
                    "last_seen_at_source": r.get("last_seen_at_source"),
                }

    def _reset_export_cache(self) -> None:
        """Clear the bundle-scoped caches (source aggregates, SDO markings, the edges behind each SRO).

        PR (S5): called at the start of every public ``export_*``
        method so subsequent exports don't see stale aggregates from
        prior calls. The cache is bundle-scoped — eliminates N+1
        within one bundle without leaking state across bundles.
        """
        self._aggregate_cache.clear()
        self._marking_by_id.clear()
        self._edges_by_sro.clear()

    def _node_to_sdo(self, label: str, props: Dict[str, Any]) -> Dict[str, Any]:
        """Turn a Neo4j node dict into a STIX 2.1 SDO dict.

        We build objects through the stix2 SDK so the library enforces
        schema and formats timestamps, then serialise back to a
        plain dict for the bundle (``stix2.parsing.dict_to_stix2`` would
        round-trip but the dict form is what FastAPI serialises anyway).

        After the SDO is built, any EdgeGuard zone tags on the source
        node (stored in Neo4j as ``n.zone`` list — ``healthcare``,
        ``energy``, ``finance``, ``global``) are attached to the SDO as
        an ``x_edgeguard_zones`` custom property, so a consumer can
        filter bundles by sector without traversing the graph itself.

        PR (S5) (architecture redesign): the source-truthful
        first_seen / last_seen used to live on the node; they're now
        on the per-source ``SOURCED_FROM`` edges. We aggregate across
        edges (MIN/MAX) here before passing to the per-type builder
        so ``valid_from`` and ``x_edgeguard_*`` extensions remain
        populated correctly.
        """
        # 2026-11-28: a report SDO needs its ``object_refs`` (``_report_sdo``, ``export_report``); a report node
        # never takes this generic path, which would build no report, and is refused before any query runs.
        if label in report_nodes.REPORT_NODE_LABELS or label.lower() in ("threatreport", "vulnerabilityadvisory"):
            raise ValueError("a report node is exported by export_report only")
        # Enrich with per-source aggregates BEFORE delegating to type
        # builders so they see the same `first_seen_at_source` /
        # `last_seen_at_source` keys they used to read from the node.
        props = self._enrich_props_with_source_aggregates(label, props)
        label = label.lower()
        if label == "indicator":
            sdo = self._indicator_sdo(props)
        elif label == "malware":
            sdo = self._malware_sdo(props)
        elif label == "threatactor":
            sdo = self._actor_sdo(props)
        elif label == "technique":
            sdo = self._technique_sdo(props)
        elif label == "tool":
            sdo = self._tool_sdo(props)
        elif label == "tactic":
            # PR (S5) (Logic Tracker v2 F1 HIGH): Tactic was
            # missing from the dispatcher and silently routed to
            # ``x-edgeguard-unknown``, so MITRE x-mitre-tactic SDOs
            # never received the source-truthful x_edgeguard_*
            # extensions even though the per-source edges DID get
            # populated correctly. Fix: explicit dispatcher branch +
            # dedicated builder that emits MITRE's canonical
            # ``x-mitre-tactic`` custom SDO type.
            sdo = self._tactic_sdo(props)
        elif label == "campaign":
            sdo = self._campaign_sdo(props)
        elif label in ("cve", "vulnerability"):
            sdo = self._vulnerability_sdo(props)
        elif label == "sector":
            sdo = self._sector_sdo(props)
        else:
            # Unknown — never happens with well-formed graph, but fail soft.
            sdo = {
                "type": "x-edgeguard-unknown",
                "id": _deterministic_id("x-edgeguard-unknown", str(props)),
                "spec_version": "2.1",
            }
        _attach_zones(sdo, props)
        _attach_misp_provenance(sdo, props)
        _attach_description_source(sdo, props)
        _attach_node_facts(sdo, label, props)
        # Remember the SDO's marking so SROs can inherit the most
        # restrictive marking of their endpoints (``_edge_to_sro``).
        refs = sdo.get("object_marking_refs") or []
        if refs:
            self._marking_by_id[sdo["id"]] = refs[0]
        return sdo

    # ---- per-type constructors ----------------------------------------

    def _apply_source_truthful_custom_props(self, sdo_dict: Dict[str, Any], props: Dict[str, Any]) -> Dict[str, Any]:
        """Attach the EdgeGuard source-truthful / import-wall-clock
        timestamp custom properties to any STIX 2.1 SDO dict.

        PR (S5) (Logic Tracker + Cross-Checker HIGH): originally
        these `x_edgeguard_*` fields were only added to the Indicator
        SDO. Vulnerability / Malware / ThreatActor / Technique / Tactic /
        Tool / Campaign SDOs shipped to ResilMesh without the
        source-truth extension — so the PR's named bug ("Indicator.
        valid_from = 1970 epoch leak") was only half-fixed: downstream
        STIX consumers still lost the source-truth signal for every
        non-Indicator entity type.

        The three custom properties emitted (all optional, all gated on
        presence + `_iso_str` coercion so a `neo4j.time.DateTime`
        serializes as a plain string):

        - ``x_edgeguard_first_seen_at_source`` — source-truthful first
          observation (STIX 2.1 §11.2 producer extension, analogous to
          the OpenCTI `first_seen` concept for non-Indicator SDOs)
        - ``x_edgeguard_last_seen_at_source`` — source-truthful last
          observation (analogous to OpenCTI `last_seen`)
        - ``x_edgeguard_first_imported_at`` — EdgeGuard-local
          "when we first synced this node" wall-clock, DB-record
          semantic (analogous to OpenCTI `created_at`)
        - ``x_edgeguard_last_updated`` — EdgeGuard-local last-sync
          wall-clock (analogous to OpenCTI `updated_at`). Cross-Checker
          F8: symmetric with `first_imported_at`; consumers polling for
          "has this SDO been touched since my last read" need the pair.
          ``_indicator_sdo`` removes it again: an indicator's ``modified``
          does not follow ``last_updated``.
        """
        if props.get("first_seen_at_source"):
            sdo_dict["x_edgeguard_first_seen_at_source"] = _iso_str(props["first_seen_at_source"])
        if props.get("last_seen_at_source"):
            sdo_dict["x_edgeguard_last_seen_at_source"] = _iso_str(props["last_seen_at_source"])
        if props.get("first_imported_at"):
            sdo_dict["x_edgeguard_first_imported_at"] = _iso_str(props["first_imported_at"])
        if props.get("last_updated"):
            sdo_dict["x_edgeguard_last_updated"] = _iso_str(props["last_updated"])
        return sdo_dict

    def _indicator_sdo(self, props: Dict[str, Any]) -> Dict[str, Any]:
        value = props.get("value", "")
        ind_type = props.get("indicator_type", "")
        pattern = _build_pattern(ind_type, value)
        # PR #34 round 25: pre-escape individual fields via
        # ``canonicalize_field_value`` BEFORE joining with ``|`` so the
        # resulting natural_key string cannot be ambiguous with another
        # (type, value) pair where ``|`` appears in a different position.
        # E.g. Indicator(type="ipv4|x", value="y") and
        # Indicator(type="ipv4", value="x|y") used to both render as
        # ``"ipv4|x|y"`` → same uuid → collision. Escaping disambiguates.
        stix_id = _stix_ref_for("Indicator", props)
        # valid_from is the canonical STIX 2.1 timestamp for "when did the world first observe this
        # indicator". Resolution order (docs/TIMESTAMPS.md "valid_from fallback chain"):
        #   1. first_seen_at_source — source-truthful, the MIN of ``r.source_reported_first_at`` over
        #      the SOURCED_FROM edges (see source_truthful_timestamps.py)
        #   2. first_imported_at — when EdgeGuard first synced the node (set on create, never
        #      overwritten)
        #   3. the SDO's ``created`` (``_producer_created_modified``), the convention of OpenCTI and
        #      of MITRE's own indicators when no first-seen exists
        # Branches 2 and 3 stamp ``x_edgeguard_first_seen_inferred`` so consumers can filter for
        # source-truthful evidence. Each candidate goes through ``_iso_str`` so a
        # ``neo4j.time.DateTime`` becomes a plain ISO-8601 string before stix2 sees it. No branch
        # reads the clock: re-exporting the same node gives the same value.
        # 2026-10-25: a source's latest report (``r.last_reported_at``) is no branch, though the
        # campaign build reads it (``indicator_seen_dates``): an edge keeps only the latest report,
        # so ``valid_from`` would move later, to the import time, once a source reports the
        # indicator again after its import, whereas the campaign keeps the earliest date it computed.
        created_modified = _indicator_created_modified(props)
        source_truthful = _iso_str(props.get("first_seen_at_source"))
        if source_truthful:
            valid_from = _stix_ts(source_truthful)
            valid_from_inferred = False
        else:
            valid_from = _time_of(props.get("first_imported_at")) or created_modified["created"]
            valid_from_inferred = True
        # STIX confidence (the aged ``confidence_score``) and expiry (the retirement), each when the
        # node has it; ``revoked`` is not set (a retired indicator expires, it is not withdrawn).
        optional: Dict[str, Any] = {}
        confidence = _indicator_confidence(props)
        if confidence is not None:
            optional["confidence"] = confidence
        valid_until = _indicator_valid_until(props, valid_from)
        if valid_until is not None:
            optional["valid_until"] = valid_until
        obj = stix2.Indicator(
            id=stix_id,
            pattern=pattern,
            pattern_type="stix",
            valid_from=valid_from,
            name=props.get("name") or f"{ind_type}:{value}",
            indicator_types=_listify(props.get("indicator_classification") or ["malicious-activity"]),
            created_by_ref=EDGEGUARD_IDENTITY_ID,
            object_marking_refs=[_marking_ref_for(props)],
            allow_custom=True,
            **optional,
            **created_modified,
        )
        # PR (S5): expose source-truthful + import-wall-clock timestamps
        # as producer-specific custom properties so consumers can
        # distinguish the two semantics. Mirrors the OpenCTI / STIX 2.1
        # best-practice pattern. Now applied via shared helper so every
        # SDO type emits the same envelope (Logic Tracker HIGH —
        # previously only Indicator got the custom props).
        sdo_dict = self._apply_source_truthful_custom_props(_to_dict(obj), props)
        # An indicator's ``modified`` does not follow ``last_updated`` (every full sync moves it), so
        # the property is not emitted: a full sync that writes the same data again does not change
        # the exported indicator under the same ``modified``.
        sdo_dict.pop("x_edgeguard_last_updated", None)
        # PR-M2: mark indicators whose valid_from came from the fallback
        # chain so consumers can filter for source-truthful evidence
        # only. Conscientious consumers (analyst UIs) check the flag;
        # automation consumers can use valid_from directly.
        if valid_from_inferred:
            sdo_dict["x_edgeguard_first_seen_inferred"] = True
        _attach_indicator_aging(sdo_dict, props)
        return sdo_dict

    def _malware_sdo(self, props: Dict[str, Any]) -> Dict[str, Any]:
        name = props.get("name", "")
        stix_id = _stix_ref_for("Malware", props)
        # A graph Malware node is a named family (MITRE software, a feed's family label), so
        # ``is_family`` is always true. ``malware_types`` is an open vocabulary: only the
        # placeholder ``malware`` (no type) is dropped, ``unknown`` when nothing else remains.
        obj = stix2.Malware(
            id=stix_id,
            name=name,
            is_family=True,
            malware_types=_typed_vocabulary(props.get("malware_types"), "malware"),
            aliases=_listify(props.get("aliases")),
            description=props.get("description"),
            created_by_ref=EDGEGUARD_IDENTITY_ID,
            object_marking_refs=[_marking_ref_for(props)],
            allow_custom=True,
            **_producer_created_modified(props),
        )
        # PR (S5) (Logic Tracker HIGH): source-truthful +
        # import-wall-clock custom props now emitted on every SDO type.
        return self._apply_source_truthful_custom_props(_to_dict(obj), props)

    def _actor_sdo(self, props: Dict[str, Any]) -> Dict[str, Any]:
        name = props.get("name", "")
        # Default to intrusion-set (group convention, matches MITRE ATT&CK).
        stix_id = _stix_ref_for("ThreatActor", props)
        obj = stix2.IntrusionSet(
            id=stix_id,
            name=name,
            aliases=_listify(props.get("aliases")),
            description=props.get("description"),
            created_by_ref=EDGEGUARD_IDENTITY_ID,
            object_marking_refs=[_marking_ref_for(props)],
            allow_custom=True,
            **_producer_created_modified(props),
        )
        sdo = self._apply_source_truthful_custom_props(_to_dict(obj), props)
        # 2026-10 (explainability): the actor nodes the alias merge folded into this one; their
        # intrusion-set ids (derived from the names) no longer appear in exports.
        merged_from = sorted({m for m in (_listify(props.get("merged_from")) or []) if isinstance(m, str) and m})
        if merged_from:
            sdo["x_edgeguard_merged_from"] = merged_from
        return sdo

    def _technique_sdo(self, props: Dict[str, Any]) -> Dict[str, Any]:
        mitre_id = props.get("mitre_id") or props.get("external_id") or ""
        name = props.get("name", mitre_id)
        stix_id = _stix_ref_for("Technique", props)

        kcp: List[Dict[str, str]] = []
        # Tactic → kill_chain_phases. We accept either a list of phases
        # stored on the node or the legacy ``tactic_phases`` property.
        phases = props.get("tactic_phases") or props.get("kill_chain_phases") or []
        for phase in phases:
            if isinstance(phase, dict):
                name_ = phase.get("phase_name") or phase.get("name")
            else:
                name_ = str(phase)
            if name_:
                kcp.append({"kill_chain_name": "mitre-attack", "phase_name": str(name_).lower()})

        ext_refs = []
        if mitre_id:
            ext_refs.append(
                {
                    "source_name": "mitre-attack",
                    "external_id": mitre_id,
                    "url": f"https://attack.mitre.org/techniques/{mitre_id.replace('.', '/')}",
                }
            )

        kwargs: Dict[str, Any] = {
            "id": stix_id,
            "name": name,
            "description": props.get("description"),
            "created_by_ref": EDGEGUARD_IDENTITY_ID,
            "object_marking_refs": [_marking_ref_for(props)],
            "allow_custom": True,
        }
        if kcp:
            kwargs["kill_chain_phases"] = kcp
        if ext_refs:
            kwargs["external_references"] = ext_refs
        kwargs.update(_producer_created_modified(props))
        obj = stix2.AttackPattern(**kwargs)
        return self._apply_source_truthful_custom_props(_to_dict(obj), props)

    def _tool_sdo(self, props: Dict[str, Any]) -> Dict[str, Any]:
        name = props.get("name", "")
        # The id derives from the name, not from ``mitre_id``: Tool is the documented exception to
        # the ``n.uuid`` parity (``node_identity``); consumers match the ATT&CK reference below.
        stix_id = _deterministic_id("tool", name)
        kwargs: Dict[str, Any] = {
            "id": stix_id,
            "name": name,
            # Open vocabulary: only the placeholder ``tool`` (no type) is dropped.
            "tool_types": _typed_vocabulary(props.get("tool_types"), "tool"),
            "description": props.get("description"),
            "aliases": _listify(props.get("aliases")),
            "created_by_ref": EDGEGUARD_IDENTITY_ID,
            "object_marking_refs": [_marking_ref_for(props)],
            "allow_custom": True,
        }
        mitre_id = str(props.get("mitre_id") or "").strip().upper()
        if _ATTACK_SOFTWARE_ID_RE.match(mitre_id):
            reference = {"source_name": "mitre-attack", "external_id": mitre_id}
            # 2026-11-28: ATT&CK's own form of the page, without a trailing slash (``attack_urls``).
            url = attack_page_url(mitre_id)
            if url:
                reference["url"] = url
            kwargs["external_references"] = [reference]
        kwargs.update(_producer_created_modified(props))
        obj = stix2.Tool(**kwargs)
        return self._apply_source_truthful_custom_props(_to_dict(obj), props)

    def _tactic_sdo(self, props: Dict[str, Any]) -> Dict[str, Any]:
        """Build a MITRE ``x-mitre-tactic`` custom SDO.

        PR (S5) (Logic Tracker v2 F1 HIGH): Tactic was
        missing from ``_node_to_sdo`` so MITRE-derived Tactic nodes
        either fell through to the ``x-edgeguard-unknown`` bucket OR
        (after this fix) emit the canonical MITRE custom type.

        STIX 2.1 has no first-class Tactic SDO. MITRE ATT&CK STIX
        bundles model tactics two ways:
        1. As ``kill_chain_phases`` on attack-pattern (which our
           Technique SDO already does — see ``_technique_sdo``).
        2. As standalone ``x-mitre-tactic`` custom SDOs with their
           own description, x-mitre-shortname, and external_references.

        We emit (2) here so consumers that want the full tactic-
        as-entity (description, source-truthful timestamps,
        cross-references) can resolve them — without disturbing the
        kill-chain-phase representation embedded on attack-patterns.
        """
        mitre_id = props.get("mitre_id") or ""
        name = props.get("name", mitre_id)
        stix_id = _deterministic_id("x-mitre-tactic", mitre_id or name)
        ext_refs = []
        if mitre_id:
            ext_refs.append(
                {
                    "source_name": "mitre-attack",
                    "external_id": mitre_id,
                    "url": f"https://attack.mitre.org/tactics/{mitre_id}",
                }
            )
        # STIX 2.1 §3.2 + §11.2 require ``created`` + ``modified`` on EVERY SDO including custom
        # types. x-mitre-tactic is a custom type the SDK doesn't natively model, so they are set
        # here, by the rule of every SDO (``_producer_created_modified``).
        created_modified = _producer_created_modified(props)
        sdo: Dict[str, Any] = {
            "type": "x-mitre-tactic",
            "spec_version": "2.1",
            "id": stix_id,
            "created": created_modified["created"],
            "modified": created_modified["modified"],
            "created_by_ref": EDGEGUARD_IDENTITY_ID,
            "object_marking_refs": [_marking_ref_for(props)],
            "name": name,
            "description": props.get("description"),
        }
        if props.get("shortname"):
            sdo["x_mitre_shortname"] = props["shortname"]
        if ext_refs:
            sdo["external_references"] = ext_refs
        # Stamp source-truthful + DB-local timestamps via the shared helper.
        return self._apply_source_truthful_custom_props(sdo, props)

    def _campaign_sdo(self, props: Dict[str, Any]) -> Dict[str, Any]:
        name = props.get("name", "")
        stix_id = _deterministic_id("campaign", name)
        obj = stix2.Campaign(
            id=stix_id,
            name=name,
            description=props.get("description"),
            aliases=_listify(props.get("aliases")),
            created_by_ref=EDGEGUARD_IDENTITY_ID,
            # 2026-12-24: a campaign has no ``tlp`` when every link it rests on is white or clear (``link_tlp.node_open``),
            # so the deployment default says nothing of it.
            object_marking_refs=[_marking_ref_for({"tlp": props.get("tlp") or "white"})],
            allow_custom=True,
            **_producer_created_modified(props),
        )
        return self._apply_source_truthful_custom_props(_to_dict(obj), props)

    def _vulnerability_sdo(self, props: Dict[str, Any]) -> Dict[str, Any]:
        cve_id = props.get("cve_id") or props.get("name") or ""
        stix_id = _stix_ref_for("Vulnerability", props)
        ext_refs = []
        if cve_id:
            ext_refs.append(
                {
                    "source_name": "cve",
                    "external_id": cve_id,
                    "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                }
            )

        # PR-N23 BLOCKER #3 (proactive audit 2026-04-22): pre-N23 the
        # STIX Vulnerability SDO emitted ONLY ``name`` + ``description``
        # + ``external_references`` — dropping 13+ enrichment fields
        # silently on every export. ResilMesh cloud dashboards showed
        # ``severity="UNKNOWN"`` for every CVE, even though Neo4j knew
        # the real CVSS score + severity + CISA KEV status. The
        # ``published`` / ``last_modified`` fields PR-N19 Fix #1 worked
        # so hard to preserve were also being stripped at this boundary.
        #
        # Fix: emit each enrichment field as an ``x_edgeguard_*`` STIX
        # custom-property via ``allow_custom=True``. STIX 2.1 allows
        # producer-specific custom props on any SDO as long as the key
        # starts with ``x_``. ResilMesh consumers that know to look for
        # the ``x_edgeguard_*`` prefix get the full enrichment; STIX
        # consumers that don't, still get the valid Vulnerability SDO.
        kwargs: Dict[str, Any] = {
            "id": stix_id,
            "name": cve_id,
            "description": props.get("description"),
            "created_by_ref": EDGEGUARD_IDENTITY_ID,
            "object_marking_refs": [_marking_ref_for(props)],
            "allow_custom": True,
        }
        if ext_refs:
            kwargs["external_references"] = ext_refs

        # Promote CVSS + severity + CISA KEV + NVD dates + CWE /
        # references to STIX top-level extension properties so the SDO
        # actually carries the Neo4j enrichment through to ResilMesh
        # (``x_edgeguard_cvss_score``, ``x_edgeguard_severity``,
        # ``x_edgeguard_published``, ``x_edgeguard_last_modified``, the
        # ``x_edgeguard_cisa_*`` fields, ``x_edgeguard_cwe``,
        # ``x_edgeguard_ref_tags``, ``x_edgeguard_reference_urls``, ...).
        # The field list is the module-level
        # ``_VULNERABILITY_PROMOTED_FIELDS`` so the extension definition
        # declares exactly the same names.
        for neo4j_key, stix_key in _VULNERABILITY_PROMOTED_FIELDS:
            val = props.get(neo4j_key)
            # Skip None / empty strings / empty collections so we don't
            # bloat the STIX bundle with "x_edgeguard_cvss_score: null".
            if val is None or val == "" or val == [] or val == {}:
                continue
            kwargs[stix_key] = val

        kwargs.update(_producer_created_modified(props))
        obj = stix2.Vulnerability(**kwargs)
        return self._apply_source_truthful_custom_props(_to_dict(obj), props)

    def _sector_sdo(self, props: Dict[str, Any]) -> Dict[str, Any]:
        # PR #34 round 22 (multi-agent UUID audit, HIGH): the previous
        # ``f"sector|{name}"`` natural-key form prefixed every Sector
        # canonical with ``sector|`` to disambiguate against generic STIX
        # ``identity`` SDOs (which can represent users, organizations, etc.).
        # That defensive prefix BROKE the central PR #34 parity contract:
        # ``compute_node_uuid("Sector", {"name": name})`` canonicalizes to
        # ``"identity:{name}"`` (no prefix) — different string, different
        # UUID. The Neo4j n.uuid and the STIX SDO id UUID portion diverged
        # for every Sector. EdgeGuard only ever emits sector-type identity
        # SDOs, so the disambiguation prefix was dead defense. Drop it to
        # restore parity. Pinned by test_sector_stix_parity_end_to_end.
        name = props.get("name") or props.get("sector") or ""
        stix_id = _stix_ref_for("Sector", props)
        # ``sectors`` values come from the STIX 2.1 ``industry-sector-ov``
        # vocabulary (``_INDUSTRY_SECTOR_OV``); the EdgeGuard zone name is
        # kept as the identity ``name``. Unmapped zones (``global`` is the
        # "no sector" marker) are exported without ``sectors``.
        obj = stix2.Identity(
            id=stix_id,
            name=name,
            identity_class="class",
            sectors=_industry_sectors(name),
            created_by_ref=EDGEGUARD_IDENTITY_ID,
            # A sector has no level: it is open, whatever the deployment default, which its relationships would take too.
            object_marking_refs=[_marking_ref_for({"tlp": props.get("tlp") or "white"})],
            allow_custom=True,
            # A Sector node carries ``first_imported_at`` (relationship build) or ``created_at``
            # (sync sector links).
            **_producer_created_modified(props),
        )
        return _to_dict(obj)

    # ------------------------------------------------------------------
    # Edge → SRO
    # ------------------------------------------------------------------

    def _edge_to_sro(
        self, edge_type: str, source_ref: str, target_ref: str, rel_props: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """Build a deterministic Relationship SRO for a graph edge.

        ``edge_type`` is the EdgeGuard relationship type in graph
        direction (``source_ref`` → ``target_ref``). The STIX
        ``relationship_type`` — and, where the specification models the
        pair the other way round, the direction — comes from
        ``_SRO_BY_EDGE`` (see the table for the rationale per pair);
        pairs absent from the table are emitted as ``related-to`` in graph
        direction. The SRO carries ``created_by_ref`` and the most
        restrictive ``object_marking_refs`` of its two endpoints and of the
        relationship's own ``tlp`` (``_relationship_marking_ref``).

        ``rel_props`` (2026-10) are the graph relationship's properties: the SRO
        then also carries its ``confidence`` (0–100), its record ids as
        ``external_references`` and ``x_edgeguard_match_type`` /
        ``x_edgeguard_sources`` / ``x_edgeguard_source_refs`` /
        ``x_edgeguard_misp_event_ids`` (``_attach_relationship_provenance``),
        and its ``created`` / ``modified`` come from the relationship's
        ``created_at`` / ``imported_at`` / ``updated_at``
        (``_relationship_created_modified``).
        """
        source_type = source_ref.split("--", 1)[0]
        target_type = target_ref.split("--", 1)[0]
        mapping = _SRO_BY_EDGE.get((edge_type, source_type, target_type))
        if mapping is None:
            logger.warning(
                "[stix-export] No STIX 2.1 relationship mapping for %s (%s -> %s); emitting related-to",
                edge_type,
                source_type,
                target_type,
            )
            relationship_type, reverse = "related-to", False
        else:
            relationship_type, reverse = mapping
        if reverse:
            source_ref, target_ref = target_ref, source_ref
        rel = dict(rel_props or {})
        sro = self._relationship_sro(source_ref, relationship_type, target_ref, rel)
        self.__dict__.setdefault("_edges_by_sro", {}).setdefault(sro["id"], []).append(rel)
        return sro

    def _relationship_sro(
        self, source_ref: str, relationship_type: str, target_ref: str, rel: Dict[str, Any]
    ) -> Dict[str, Any]:
        """The SRO of one STIX relationship from the properties *rel* of its graph edge, or of several merged
        (``_merge_rel_props``). See ``_edge_to_sro``."""
        marking_by_id = getattr(self, "_marking_by_id", {})
        # The link's own level too: taking only the endpoints' markings exported restricted links as TLP:WHITE.
        marking = _most_restrictive_marking(
            marking_by_id.get(source_ref), marking_by_id.get(target_ref), _relationship_marking_ref(rel)
        )
        stix_id = _deterministic_id("relationship", f"{source_ref}|{relationship_type}|{target_ref}")
        optional: Dict[str, Any] = {}
        confidence = rel.get("confidence_score")
        if isinstance(confidence, (int, float)) and not isinstance(confidence, bool) and 0 <= confidence <= 1:
            optional["confidence"] = int(round(confidence * 100))
        external_references = _external_references(rel.get("source_refs"))
        if external_references:
            optional["external_references"] = external_references
        obj = stix2.Relationship(
            id=stix_id,
            relationship_type=relationship_type,
            source_ref=source_ref,
            target_ref=target_ref,
            created_by_ref=EDGEGUARD_IDENTITY_ID,
            object_marking_refs=[marking],
            allow_custom=True,
            **optional,
            # The graph relationship's own times; without them stix2 stamps the wall clock.
            **_relationship_created_modified(rel),
        )
        sro = _to_dict(obj)
        _attach_relationship_provenance(sro, rel)
        return sro

    # ------------------------------------------------------------------
    # Bundle assembly
    # ------------------------------------------------------------------

    def _add(self, objects: Dict[str, Dict[str, Any]], sdo: Optional[Dict[str, Any]]) -> Optional[str]:
        """Insert a SDO/SRO into the bundle dict, keyed by its STIX id.

        The first SDO with an id is kept. Two graph edges that express one STIX relationship (e.g.
        ``ATTRIBUTED_TO`` and ``USES_MALWARE``) give SROs with the same id: the bundle holds the SRO of
        both edges' merged properties (``_merge_rel_props``), whichever came first.
        """
        if not sdo:
            return None
        existing = objects.setdefault(sdo["id"], sdo)
        if existing is not sdo and existing.get("type") == "relationship":
            objects[sdo["id"]] = self._relationship_sro(
                sdo["source_ref"],
                sdo["relationship_type"],
                sdo["target_ref"],
                _merge_rel_props(self._edges_by_sro[sdo["id"]]),
            )
        return sdo["id"]

    def _bundle(self, objects: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
        # PR #37: bundle assembly is now FULLY DETERMINISTIC. The
        # previous form used ``uuid.uuid4()`` for ``bundle.id`` and
        # iterated ``objects`` in dict-insertion order (which depends
        # on Cypher row order — Neo4j does NOT guarantee row order
        # absent ``ORDER BY``). Two consecutive identical exports
        # produced different bundle IDs and different object array
        # orders, so ResilMesh's ``diff bundles`` saw "everything
        # changed" on every poll — directly contradicting the
        # docstring promise (line 16) that "ResilMesh can diff
        # bundles safely". The audit (Devil's Advocate + Logic Tracker
        # both flagged this independently) made it Tier S for PR #37.
        #
        # Determinism plan:
        #   1. Sort ``objects`` by ``id`` (stable across runs).
        #   2. Compute ``bundle.id`` as ``uuid5`` of the sorted-id
        #      content hash, so identical content → identical id.
        #   3. No object carries a wall-clock value: every ``created`` /
        #      ``modified`` / ``valid_from`` comes from the graph
        #      (``_producer_created_modified``, ``_relationship_created_modified``)
        #      and the producer identity is fixed, so re-exporting the same
        #      graph gives a byte-identical bundle.
        #
        # Strict-parser compliance (see the module docstring): a STIX 2.1
        # Bundle carries only ``type``, ``id`` and ``objects``. The
        # former bundle-level ``x_edgeguard_source`` provenance now lives
        # on the EdgeGuard producer ``identity`` (referenced by every
        # object's ``created_by_ref``); the ``extension-definition`` that
        # declares the ``x_edgeguard_*`` top-level properties and the TLP
        # ``marking-definition`` objects referenced by the bundle are
        # appended as well, so the bundle is self-contained.
        exported = [o for o in objects if o]
        for o in exported:
            _declare_extension(o)
        all_objects: List[Dict[str, Any]] = exported + [_producer_identity(), _extension_definition()]
        marking_ids = {ref for o in all_objects for ref in (o.get("object_marking_refs") or [])}
        all_objects.extend(
            _to_dict(_TLP_MARKINGS_BY_ID[mid]) for mid in sorted(marking_ids) if mid in _TLP_MARKINGS_BY_ID
        )
        objects_list = sorted(all_objects, key=lambda o: o.get("id", ""))
        # Hash over the sorted ids only (NOT full payloads — payload
        # field churn within an SDO would change the id otherwise; the
        # bundle "identity" is "which objects are in it", not "what's
        # the current snapshot of each").
        ids_payload = json.dumps([o.get("id", "") for o in objects_list], separators=(",", ":"))
        content_hash = hashlib.sha256(ids_payload.encode("utf-8")).hexdigest()
        bundle_id = "bundle--" + str(uuid.uuid5(EDGEGUARD_STIX_NAMESPACE, content_hash))
        return {
            "type": "bundle",
            "id": bundle_id,
            "objects": objects_list,
        }

    def _empty_bundle(self) -> Dict[str, Any]:
        return self._bundle([])

    # ------------------------------------------------------------------
    # Neo4j helper
    # ------------------------------------------------------------------

    def _run(self, cypher: str, params: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Run a Cypher query, returning a list of row dicts.

        Sessions are opened with ``default_access_mode="READ"`` so Neo4j
        itself rejects any accidental write from this API surface — the
        same defense-in-depth pattern used by the graph-explore and
        admin-query endpoints in ``query_api.py``. The STIX exporter is a
        strictly read-only consumer; a bug that produced a MERGE/CREATE
        here should fail at the driver rather than silently mutate the
        shared graph that ResilMesh also writes to.
        """
        driver = getattr(self.client, "driver", None)
        if driver is None:
            logger.warning("StixExporter: Neo4j driver not connected")
            return []
        with driver.session(default_access_mode="READ") as session:
            result = session.run(cypher, **params, timeout=_STIX_QUERY_TIMEOUT)
            return [dict(record) for record in result]


# ---------------------------------------------------------------------------
# Module helpers
# ---------------------------------------------------------------------------


def _listify(value: Any) -> Optional[List[str]]:
    if value is None:
        return None
    if isinstance(value, (list, tuple)):
        out = [str(v) for v in value if v is not None]
        return out or None
    return [str(value)]


def _labels_of(node: Any, labels: Any) -> List[str]:
    """The labels of a node a statement returned: its row's ``labels(r)`` column, else the driver node's labels; empty
    when neither names any (a report then counts as unknown)."""
    if isinstance(labels, (list, tuple, set, frozenset)):
        named = [label for label in labels if isinstance(label, str)]
        if named:
            return named
    node_labels = getattr(node, "labels", None)
    if isinstance(node_labels, (list, tuple, set, frozenset)):
        return [label for label in node_labels if isinstance(label, str)]
    return []


def _typed_vocabulary(value: Any, placeholder: str) -> List[str]:
    """An open-vocabulary list (``malware_types``, ``tool_types``) without the placeholder value
    (the label name itself, which says no type), ``["unknown"]`` when nothing else remains. Other
    values are kept: the vocabularies are open, and values from MISP tags carry meaning."""
    values = [v for v in (_listify(value) or []) if v.strip() and v.strip().lower() != placeholder]
    return values or ["unknown"]


def _unit_confidence(value: Any) -> float:
    """A ``confidence_score`` in [0, 1], or ``-1.0`` when absent or not a unit-interval number."""
    if isinstance(value, (int, float)) and not isinstance(value, bool) and 0 <= value <= 1:
        return float(value)
    return -1.0


def _stating_edges(maps: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The edges, of those that express one STIX relationship, its SRO is built from (2026-12-24).

    - A partner's edge (``edgeguard_managed`` not ``true``) beside one of EdgeGuard's: the partner's alone. The
      exporter never folds the two into one object.
    - Every open edge (no ``tlp``, white, clear or green) when there is one, so an open statement stays open and
      nothing of a restricted edge (its confidence, evidence type, records or times) is on the open SRO; without an
      open one, the edges of the least restrictive level.
    """
    partner = [r for r in maps if r.get("edgeguard_managed") is not True]
    maps = partner or maps
    ranks = [max(_relationship_tlp_rank(str(r.get("tlp") or "")), _OPEN_RANK) for r in maps]
    return [r for r, rank in zip(maps, ranks, strict=True) if rank == min(ranks)]


def _merge_rel_props(rels: Any) -> Dict[str, Any]:
    """One provenance map from the property maps of the graph edges behind one SRO (2026-10).

    A single map is returned unchanged. Several maps arise when edges share an SRO: the twin
    ``CVE`` / ``Vulnerability`` nodes share one STIX id, and ``ATTRIBUTED_TO`` and
    ``USES_MALWARE`` both become ``intrusion-set uses malware``. The merged map reads only the
    edges ``_stating_edges`` keeps (2026-12-24). It carries the
    union of ``sources`` / ``source_refs`` / ``misp_event_ids``, the highest
    ``confidence_score``, the ``match_type`` of the strongest edge (on a tie, the
    alphabetically first), the least restrictive ``tlp`` (none when an edge has none), and as
    ``created_at`` / ``updated_at``
    the earliest ``created`` and the latest ``modified`` of the edges
    (``_relationship_created_modified``; edges without times add none), so the result does not
    depend on row order.
    """
    if isinstance(rels, dict):
        return dict(rels)
    maps = [dict(r) for r in rels or [] if isinstance(r, dict)]  # an empty one is a partner's edge
    if len(maps) > 1:
        maps = _stating_edges(maps)
    if len(maps) <= 1:
        return maps[0] if maps else {}
    merged: Dict[str, Any] = {}
    if all(r.get("edgeguard_managed") is True for r in maps):
        merged["edgeguard_managed"] = True  # the map may meet another edge of the same SRO
    for prop, _key, _cap in _SRO_PROVENANCE_LISTS:
        values = sorted({v for r in maps for v in (_listify(r.get(prop)) or [])})
        if values:
            merged[prop] = values
    best = max(_unit_confidence(r.get("confidence_score")) for r in maps)
    if best >= 0:
        merged["confidence_score"] = best

    def _match_types(candidates: List[Dict[str, Any]]) -> List[str]:
        return sorted({r["match_type"] for r in candidates if isinstance(r.get("match_type"), str) and r["match_type"]})

    strongest = [r for r in maps if _unit_confidence(r.get("confidence_score")) == best]
    match_types = _match_types(strongest) or _match_types(maps)
    if match_types:
        merged["match_type"] = match_types[0]
    # A relationship is as open as its most open statement: every edge has its own level.
    levels = [str(r.get("tlp") or "").strip().lower() for r in maps]
    if all(levels):
        merged["tlp"] = min(sorted(levels), key=_relationship_tlp_rank)
    created = [ts for ts in (_first_time(r, _RELATIONSHIP_CREATED_KEYS) for r in maps) if ts]
    updated = [ts for ts in (_time_of(r.get("updated_at")) for r in maps) if ts] + created
    if created:
        merged["created_at"] = _earliest(created)
    if updated:
        merged["updated_at"] = _latest(updated)
    return merged


def _earliest(timestamps: Iterable[str]) -> str:
    """The earliest of non-empty ``_stix_ts`` strings, by time (not by text: fractions differ in length)."""
    return min(timestamps, key=lambda ts: _parse_stix_ts(ts) or _dt.datetime.max.replace(tzinfo=_dt.timezone.utc))


def _latest(timestamps: Iterable[str]) -> str:
    """The latest of non-empty ``_stix_ts`` strings, by time."""
    return max(timestamps, key=lambda ts: _parse_stix_ts(ts) or _dt.datetime.min.replace(tzinfo=_dt.timezone.utc))


def _with_rels(items: Any) -> List[Tuple[Dict[str, Any], Dict[str, Any]]]:
    """``[(node, relationship)]`` property pairs from a collected export list (2026-10).

    The export queries collect ``{n: node, r: properties(rel)}`` maps so each SRO can carry
    the provenance of its graph relationship; where one neighbour is reached over several
    edges (CVE twins), ``r`` is the list of their property maps, merged by
    ``_merge_rel_props``. Entries without a node (an OPTIONAL MATCH that found nothing) are
    dropped; a plain node (no map) yields an empty relationship.
    """
    out: List[Tuple[Dict[str, Any], Dict[str, Any]]] = []
    for item in items or []:
        if item is None:
            continue
        if isinstance(item, dict) and "n" in item and set(item) <= {"n", "r", "kind"}:
            node = item.get("n")
            if node is None:
                continue
            out.append((dict(node), _merge_rel_props(item.get("r"))))
        else:
            out.append((dict(item), {}))
    return out


def _with_typed_rels(items: Any, default_type: str) -> List[Tuple[Dict[str, Any], List[Tuple[str, Dict[str, Any]]]]]:
    """``[(node, [(edge type, relationship)])]`` from a collected export list (2026-10-18).

    For a stage that walks several relationship types to one neighbour (an indicator's CVE links:
    ``EXPLOITS`` and ``INDICATES``): the query collects ``r {.*, edge_type: type(r)}`` maps, and the maps
    of each type are merged by ``_merge_rel_props`` (CVE twins), so each type becomes the SRO of its own
    type. A map without ``edge_type`` counts as *default_type*; a neighbour without a map yields one
    relationship of *default_type* with no properties. Entries without a node are dropped, as in
    ``_with_rels``.
    """
    out: List[Tuple[Dict[str, Any], List[Tuple[str, Dict[str, Any]]]]] = []
    for item in items or []:
        if item is None:
            continue
        if not (isinstance(item, dict) and "n" in item and set(item) <= {"n", "r", "kind"}):
            out.append((dict(item), [(default_type, {})]))
            continue
        node = item.get("n")
        if node is None:
            continue
        rels = item.get("r")
        maps = [rels] if isinstance(rels, dict) else [r for r in rels or [] if isinstance(r, dict)]
        by_type: Dict[str, List[Dict[str, Any]]] = {}
        for rel in maps:
            props = dict(rel)
            edge_type = props.pop("edge_type", None)
            by_type.setdefault(edge_type if isinstance(edge_type, str) and edge_type else default_type, []).append(
                props
            )
        typed = [(edge_type, _merge_rel_props(by_type[edge_type])) for edge_type in sorted(by_type)]
        out.append((dict(node), typed or [(default_type, {})]))
    return out


def _record_url(source: str, record_id: str) -> Optional[str]:
    """Public page of a source record (``_RECORD_URL_TEMPLATES``, ATT&CK by id prefix, and since
    2026-10-16 a CISA ICS advisory on cisa.gov, ``source_registry.cisa_ics_advisory_url``); ``None`` if none."""
    if source == "cisa_ics":
        return cisa_ics_advisory_url(record_id)
    if source == "mitre_attck":
        # 2026-11-28: ATT&CK's own form of the page, without a trailing slash, as the ``attack_url`` node property.
        return attack_page_url(record_id)
    template = _RECORD_URL_TEMPLATES.get(source)
    return template.format(id=quote(record_id, safe="")) if template else None


def _external_references(source_refs: Any) -> List[Dict[str, str]]:
    """STIX ``external_references`` from ``"<source>:<record id>"`` strings (deduplicated, bounded).

    Sorted before the bound, in the order of ``x_edgeguard_source_refs``: a long list cites the
    same records on every export, and they are the first ones of that property.
    """
    out: List[Dict[str, str]] = []
    raws = source_refs if isinstance(source_refs, (list, tuple)) else []
    for raw in sorted({r for r in raws if isinstance(r, str)}):
        source, sep, record_id = raw.partition(":")
        if not sep or not source or not record_id:
            continue
        ref = {"source_name": source, "external_id": record_id}
        url = _record_url(source, record_id)
        if url:
            ref["url"] = url
        out.append(ref)
        if len(out) >= _MAX_EXTERNAL_REFERENCES:
            break
    return out


def _attach_relationship_provenance(sro: Dict[str, Any], rel: Dict[str, Any]) -> None:
    """Attach the graph relationship's provenance to an SRO dict (omitted when absent).

    ``x_edgeguard_match_type`` (kind of evidence), ``x_edgeguard_sources`` (who asserts the
    link — e.g. ``mitre_attck``, ``alienvault_otx``, ``coreideas``), ``x_edgeguard_source_refs``
    (their record ids, bounded), ``x_edgeguard_misp_event_ids``, on a link a revoked ATT&CK
    id led to, ``x_edgeguard_cited_ids`` and, on a campaign link (2026-10-16),
    ``x_edgeguard_evidence_types``. Set after the stix2 SDK serialisation, like
    ``_attach_misp_provenance``.

    A link of EdgeGuard's that only restricted records state has no ``x_edgeguard_match_type``: the label may name
    its source (``coreideas_curated``). The campaign links' names none (2026-12-24).
    """
    if not isinstance(sro, dict) or not rel:
        return
    match_type = rel.get("match_type")
    restricted = rel.get("edgeguard_managed") is True and (
        _relationship_tlp_rank(str(rel.get("tlp") or "")) > _OPEN_RANK and match_type != "campaign_grouping"
    )
    if isinstance(match_type, str) and match_type and not restricted:
        sro["x_edgeguard_match_type"] = match_type
    for prop, key, cap in _SRO_PROVENANCE_LISTS:
        values = _listify(rel.get(prop))
        if values:
            sro[key] = sorted(dict.fromkeys(values))[:cap] if cap else sorted(dict.fromkeys(values))


def _extract_zones(props: Dict[str, Any]) -> List[str]:
    """Return the EdgeGuard zone list from a Neo4j node dict.

    Neo4j stores zones on ``n.zone`` (array of strings like
    ``["healthcare", "global"]``) per ``neo4j_client.py`` merge
    semantics. Fall back to ``zones`` (plural) if present, and accept a
    scalar string for defensive tolerance. Empty/null → ``[]``.

    PR-N6 hotfix #1 (audit 09, Cross-Checker F2): defense-in-depth
    VALID_ZONES filter. Every writer today validates zones against
    the whitelist before storing on Neo4j, so in principle this
    filter is redundant. But ``_extract_zones`` is the last stop
    before zones flow out to ResilMesh via STIX — if ANY writer ever
    slips an unvalidated zone through (a future bug, an out-of-band
    Cypher write, a direct Bolt query from an ops script), this
    prevents the corruption from propagating to downstream
    consumers. Also logs a WARNING so the operator notices.
    """
    from config import VALID_ZONES

    raw = props.get("zone")
    if raw is None:
        raw = props.get("zones")
    if raw is None:
        return []
    if isinstance(raw, str):
        candidates = [raw] if raw else []
    elif isinstance(raw, (list, tuple)):
        candidates = [str(z) for z in raw if z]
    else:
        return []

    valid = [z for z in candidates if z in VALID_ZONES]
    # Log a single WARN per call if ANY candidate was dropped — a
    # non-zero rate is the signal that upstream write-path validation
    # has regressed somewhere.
    if len(valid) != len(candidates):
        dropped = [z for z in candidates if z not in VALID_ZONES]
        logger.warning(
            "[stix-export] Dropped %d non-canonical zone(s) %r from Neo4j node "
            "while exporting to STIX — check upstream write-path validation.",
            len(dropped),
            dropped,
        )
    return valid


def _producer_identity() -> Dict[str, Any]:
    """Build the EdgeGuard producer ``identity`` SDO.

    Every exported object references it through ``created_by_ref``. It names the exporter
    (``x_edgeguard_exporter``) as a top-level extension property. Its content is fixed, so the
    object is byte-stable and ``modified`` (``_IDENTITY_MODIFIED``) names its one version; the
    build that served a bundle is the ``X-EdgeGuard-Git-Sha`` header of the export response and the
    time is the response's ``Date`` header. The identity is marked TLP:WHITE because it describes
    the producer, not the data.
    """
    obj = stix2.Identity(
        id=EDGEGUARD_IDENTITY_ID,
        created=_PROVENANCE_OBJECTS_CREATED,
        modified=_IDENTITY_MODIFIED,
        name=EDGEGUARD_IDENTITY_NAME,
        identity_class="system",
        description="Producer of this STIX 2.1 bundle: the EdgeGuard threat-intelligence knowledge graph exporter.",
        object_marking_refs=[stix2.TLP_WHITE.id],
        extensions={EDGEGUARD_EXTENSION_ID: {"extension_type": "toplevel-property-extension"}},
        allow_custom=True,
        x_edgeguard_exporter="stix_exporter",
    )
    return _to_dict(obj)


def _extension_definition() -> Dict[str, Any]:
    """Build the ``extension-definition`` that declares the ``x_edgeguard_*`` properties.

    ``extension_types`` is ``toplevel-property-extension`` so the
    properties stay at the top level of each object (where ResilMesh
    reads them) while remaining acceptable to strict STIX 2.1 parsers;
    ``extension_properties`` lists every property name the exporter can
    emit (``EDGEGUARD_EXTENSION_PROPERTIES``).
    """
    obj = stix2.ExtensionDefinition(
        id=EDGEGUARD_EXTENSION_ID,
        created=_PROVENANCE_OBJECTS_CREATED,
        modified=_EXTENSION_MODIFIED,
        created_by_ref=EDGEGUARD_IDENTITY_ID,
        name="EdgeGuard provenance and enrichment properties",
        description=(
            "Top-level properties prefixed x_edgeguard_ carrying EdgeGuard provenance "
            "(source-truthful and import timestamps, zones, MISP traceability, NVD and CISA KEV "
            "enrichment, exporter build information) and, on relationships, who asserts the link "
            "(sources, their record ids, the kind of evidence)."
        ),
        schema=_EXTENSION_SCHEMA_URL,
        version=_EXTENSION_VERSION,
        extension_types=["toplevel-property-extension"],
        extension_properties=list(EDGEGUARD_EXTENSION_PROPERTIES),
    )
    return _to_dict(obj)


def _declare_extension(sdo: Dict[str, Any]) -> None:
    """Declare the EdgeGuard extension on ``sdo`` when it carries ``x_edgeguard_*`` properties.

    In-place mutation. Objects without such properties are left
    untouched so lean objects (for example sector identities) do not
    grow an ``extensions`` map. An existing ``extensions`` map is
    extended, not replaced.
    """
    if not isinstance(sdo, dict):
        return
    if not any(isinstance(k, str) and k.startswith(_EXTENSION_PREFIX) for k in sdo):
        return
    extensions = sdo.get("extensions")
    if not isinstance(extensions, dict):
        extensions = {}
        sdo["extensions"] = extensions
    extensions.setdefault(EDGEGUARD_EXTENSION_ID, {"extension_type": "toplevel-property-extension"})


def _attach_zones(sdo: Dict[str, Any], props: Dict[str, Any]) -> None:
    """Attach ``x_edgeguard_zones`` to an SDO dict when the source node has zones.

    In-place mutation. The custom property is omitted entirely when the
    node has no zones — this keeps bundles from growing an empty field
    on every single object. The stix2 SDK serialisation does not round-
    trip this custom property (it is not declared on the Python class),
    so we set it on the already-serialised dict.
    """
    if not isinstance(sdo, dict):
        return
    zones = _extract_zones(props)
    if zones:
        sdo["x_edgeguard_zones"] = zones


def _attach_description_source(sdo: Dict[str, Any], props: Dict[str, Any]) -> None:
    """Attach ``x_edgeguard_description_source`` (2026-10-16): the canonical id of the source whose text
    the SDO's ``description`` is (the node's ``description_source``, ``description_ranking``). Omitted
    when the SDO has no description or the node names no source (a node written before 2026-10-16, a
    campaign EdgeGuard built). The text of every source, the chosen one included, stays in MISP: the
    node's ``SOURCED_FROM`` edge to each source names its MISP events (docs/RUNBOOK.md, "Retrieving raw
    MISP data from a Neo4j node")."""
    if not isinstance(sdo, dict) or not sdo.get("description"):
        return
    source = props.get("description_source")
    if isinstance(source, str) and source:
        sdo["x_edgeguard_description_source"] = source


def _extension_value(value: Any) -> Any:
    """A node value as an extension property's value: None (omitted) for None, an empty string or collection; a
    driver or Python time as an ISO-8601 string; anything else as it is."""
    if value is None or value == "" or value == [] or value == {}:
        return None
    if hasattr(value, "iso_format") or isinstance(value, (_dt.datetime, _dt.date)):
        return _iso_str(value)
    return value


def _attach_node_facts(sdo: Dict[str, Any], label: str, props: Dict[str, Any]) -> None:
    """Attach the node facts of ``_NODE_FACT_FIELDS[label]`` (2026-11-28, extension 1.8.0), each when the node holds
    it: the ranked description's flags, ATT&CK's platforms, domains, page and revoked ids, an indicator's file
    facts. In-place, after the SDK serialisation, like ``_attach_zones``."""
    if not isinstance(sdo, dict):
        return
    for neo_key, stix_key in _NODE_FACT_FIELDS.get(label, ()):
        value = _extension_value(props.get(neo_key))
        if value is not None:
            sdo[stix_key] = value


def _attach_misp_provenance(sdo: Dict[str, Any], props: Dict[str, Any]) -> None:
    """Attach ``x_edgeguard_misp_event_ids`` and ``x_edgeguard_misp_attribute_ids``
    custom properties to an SDO dict when the source node carries MISP traceability.

    Mirrors the ``_attach_zones`` pattern (in-place mutation, omitted when empty,
    set after stix2 SDK serialisation since these are non-standard fields). Closes
    the trace loop for ResilMesh consumers: a STIX bundle object can be resolved
    back to the originating MISP event(s) and attribute(s) without round-tripping
    through Neo4j.

    Field semantics (PR #33 round 10 — array-only after legacy-scalar drop):
    - ``x_edgeguard_misp_event_ids``: ``misp_event_ids[]`` deduped and stringified.
      Omitted from SDO when the source node has no array.
    - ``x_edgeguard_misp_attribute_ids``: ``misp_attribute_ids[]`` deduped. Only
      present on Indicator-derived SDOs in practice; harmless on other SDOs
      (omitted when empty).
    """
    if not isinstance(sdo, dict):
        return

    def _gather(array_key: str) -> List[str]:
        arr = props.get(array_key)
        if not isinstance(arr, (list, tuple)):
            return []
        out: List[str] = []
        seen: set = set()
        for v in arr:
            if v is None:
                continue
            s = str(v)
            if not s or s in seen:
                continue
            seen.add(s)
            out.append(s)
        return out

    events = _gather("misp_event_ids")
    if events:
        sdo["x_edgeguard_misp_event_ids"] = events

    attrs = _gather("misp_attribute_ids")
    if attrs:
        sdo["x_edgeguard_misp_attribute_ids"] = attrs


def _to_dict(stix_obj: Any) -> Dict[str, Any]:
    """Serialise a stix2 SDO/SRO to a plain dict."""
    # stix2 objects expose ``serialize`` (json) and ``.get`` on __dict__.
    # The simplest stable round-trip is ``json.loads(obj.serialize())``.
    import json

    return json.loads(stix_obj.serialize())
