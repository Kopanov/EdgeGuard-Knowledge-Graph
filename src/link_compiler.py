"""The link compiler (2026-12-19, slice S2a, build spec 0.5, 0.6, 0.8): "records in, links out".

A **kind** is a link type with its start and end labels (``link_tlp.Kind``). The links of a compiled kind are a cache
of what its **generators** state: each generator reads the start node's inputs (its ``SOURCED_FROM`` record entries
and facts, the report layer, the levels map) and returns one assertion per record and end node (build spec 0.3). The
compiler groups the assertions per pair, derives the link's public fields (``relationship_provenance.derive_with``,
the Cypher form of ``link_tlp.derive``) and writes them on EdgeGuard's own link of the pair, which no other writer
touches. A partner's link of the kind (``edgeguard_managed`` not true) is never written, marked or deleted: a pair
that holds one is left to the partner, and an own link on it yields (build spec O-C8 (a)).

``compile_kind(client, kind, params, visit=None)`` runs one pass of one kind:

* **the plan pass** (0.6.1, read only): the own links of the kind (one count), and over the outer rows the links
  that lost every generator (``lost``), the own links on a pair a partner link joins, stated or not (``yielded``),
  and the stated pairs a partner holds. Then the stale action: delete, or close (the closed form of 0.6.3) when the report feeds the kind's R
  generators read are unhealthy (a failed report phase, ``Source.report_phase_failed_at``, or refs on item edges and
  no report node) for the lost links that cite them, when ``lost > max(share x own, min links)``
  (``EDGEGUARD_LINK_REMOVAL_MAX_SHARE``, ``EDGEGUARD_LINK_REMOVAL_MIN_LINKS``: a refusal fails the pass), or for every
  stale link when the share is 0 (a hold, not a failure);
* **the compile pass** (0.6.2): the outer rows are the start nodes with a generator input or an own link (graft 1),
  or the settle's visit set; the client sends them in batches of element ids (500 for a kind with a report join,
  5,000 otherwise), all with one statement text. Per start node: every generator (``CALL (n) { g1 UNION ALL g2 }``),
  the derive per end node, the partner guard, ``MERGE (n)-[r:T {edgeguard_managed: true}]->(e)`` (a ``Sector`` end
  is merged first), a write only when a derived field differs in value or type (graft 4), and the stale links of the
  node, deleted or closed as planned, whether or not a pair was stated. One ``SET`` writes the links;
* **failures** (0.8): a failed batch is retried once; then the own links of its nodes take the closed form and the
  pass fails. A failed plan pass compiles nothing; in the settle it closes the visit set's own links. The plan reads
  in batches too, and a plan batch that fails twice (a generator that raises, a read that times out) fails the plan
  pass: its lost links are unknown, so the share guard cannot judge the others;
* **stats, logs, metrics** (0.6.4): ``[LINK-COMPILE]`` per kind and pass; ``[LINK-COMPILE-REFUSED]``,
  ``[LINK-COMPILE-INPUT]``, ``[LINK-COMPILE-YIELD]``, ``[LINK-COMPILE-FAILED]``; ``[LINK-COMPILE-HOLD]`` (share 0)
  and ``[LINK-COMPILE-RETRY]`` (a batch retried). Lines print kinds, counts, feeds and exception types only.

``debug_kind`` returns the assertions and the derived fields per pair without writing (conformance tests).
``check_kind`` (check 18e, S2-10) compares the same pairs with the stored links, read only: per kind the counts of
``differs``, ``missing``, ``stale`` and ``beside_partner`` with at most five ``src_uuid -> trg_uuid`` examples each.
``register`` adds a kind to the registry: ``link_kinds`` registers the real kinds (``link_tlp.COMPILED_KINDS``) when
this module is imported. The sync's settle (``settle_kinds``), build step 2d and the compiles after the merges
(``compile_after_merge``) call ``compile_kind`` for them.

Every fragment uses double quotes only, as the other link writers do.
"""

from __future__ import annotations

import datetime as _dt
import logging
import re
import time
from dataclasses import dataclass, field, replace
from fractions import Fraction
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union

import link_tlp
from graph_shape_checks import SECTOR_ZONES
from link_records import (
    ENTRY_PARAMS,
    REPORT_LINK_REMOVED_AT,
    SETTLE_DUE_SINCE,
    SETTLE_REFS_DUE,
    SOURCED_REMOVED_AT,
    cypher_skipped_entries,
)
from neo4j_error_text import error_for_log
from node_identity import compute_node_uuid
from relationship_provenance import closed_form, derive_with, native_as_list

logger = logging.getLogger(__name__)

__all__ = [
    "LINK_COMPILE_PASSES",
    "REPORT_JOIN_BATCH_SIZE",
    "PLAIN_BATCH_SIZE",
    "STAT_KEYS",
    "CompileResult",
    "RUN_START_QUERY",
    "SETTLE_DONE_QUERY",
    "SETTLE_OPEN_QUERY",
    "SettleResult",
    "Touched",
    "Generator",
    "LinkKind",
    "Reads",
    "StaleDecision",
    "LINK_CHECK_DEFECTS",
    "check_kind",
    "check_statement",
    "close_statement",
    "compile_kind",
    "compile_statement",
    "debug_kind",
    "debug_statement",
    "decide_stale",
    "fail_kind",
    "get_kind",
    "outer_statement",
    "own_count_statement",
    "plan_statement",
    "read_run_start",
    "open_settle",
    "close_settle",
    "read_touched",
    "record_step_stats",
    "register",
    "registered_kinds",
    "settle_kinds",
    "touched_statements",
    "unregister",
    "visit_cited_statement",
    "visit_set",
]

LINK_COMPILE_PASSES: Tuple[str, ...] = ("settle", "build")
# Client-side batch sizes (0.6.2.1): a kind whose generators join report links reads more per node.
REPORT_JOIN_BATCH_SIZE = 500
PLAIN_BATCH_SIZE = 5000

# Node lists no generator reads from S2 on (0.5.2): the records' ``pf``, ``pp`` and ``sa`` replace them.
_RETIRED_NODE_LISTS: Tuple[str, ...] = ("pulse_malware_families", "pulse_malware_actor_pairs", "several_actor_pulses")
# The link types a generator never names (0.5.1): it reads inputs, never a feed or campaign link.
_LINK_TYPES: Tuple[str, ...] = link_tlp.FEED_LINK_TYPES + link_tlp.CAMPAIGN_LINK_TYPES
# Variables the framework binds; a generator's text uses neither prefix.
_RESERVED_PREFIXES: Tuple[str, ...] = ("_lc_", "_dw_", "_cf_")
_IDENT = re.compile(r"[A-Za-z][A-Za-z0-9_]*")
_GID = re.compile(r"[a-z0-9][a-z0-9_.-]{0,39}")
_BODY_RETURN = re.compile(r"\bRETURN\s.*\be\s*,.*\ba\s*$", re.DOTALL)
_STARTS_RETURN = re.compile(r"\bRETURN\s+(DISTINCT\s+)?n\s*$")


def _config() -> Any:
    """The services' settings module, imported when first used (2026-12-19, S2b): ``config`` requires the services'
    secrets (``NEO4J_PASSWORD``, ``MISP_API_KEY``) at import, and check 18e (``check_kind``, read only, run by the
    acceptance script on an operator's machine) needs none of them. Only a compile pass (the removal settings) reads
    it; the sectors come from ``graph_shape_checks.SECTOR_ZONES`` (2026-12-22)."""
    import config

    return config


def _sector_uuids() -> Dict[str, str]:
    """The node uuid of each sector a link may name (``SECTOR_ZONES``: ``config.VALID_ZONES`` without ``global``, the
    "no sector" marker, which is never linked; pinned by a test)."""
    return {z: compute_node_uuid("Sector", {"name": z}) for z in SECTOR_ZONES}


# --------------------------------------------------------------------------- #
# The registry (S2-2.1)
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class Reads:
    """One line of a generator's reader declaration (build spec 0.5.10): the node it reads (``label``), what it reads
    there (``what``: records, facts, lists or report links, as text for the docs and the settle), and how that node,
    when the run touched it (or created it, ``created``), reaches the kind's start nodes: ``path`` is a Cypher pattern
    from ``(t)``, the touched node, to ``(n)``, a start node; ``lookup`` names a per-run lookup where no graph path
    reaches them (2026-12-19, S2b: the pair table of g2d, the scan of 0.5.10 for a created end node); both empty when
    the node is the start node itself."""

    label: str
    what: str
    path: str = ""
    created: bool = False
    lookup: str = ""


@dataclass(frozen=True)
class Generator:
    """One generator of a kind (build spec 0.5).

    ``gid``: its id (``report_join``, ``g9``, ...). ``body``: Cypher run with the start node bound as ``n`` (``CALL
    (n) { ... }``), ending in ``RETURN <end> AS e, <assertion map> AS a``; ``e`` is the end node (for a ``Sector``
    kind, the sector's name) and ``a`` a map with the fields of ``link_tlp.Assertion``. 2026-12-21 (owner decision): an
    assertion may also say ``doubtful: true``, that its record may not give it (K5: a pulse a corrupt entry may hide a
    several-actor mark of). It then reads at ``link_tlp.MALFORMED_REF_LEVEL`` (red) whatever level it names, and a pair
    with no other assertion is not stated (``_pair_rows``): it neither gives a link nor opens one. ``starts``: Cypher that
    returns (``RETURN n``) every start node the generator may state a pair for (a superset is fine): the outer rows of
    the build. ``reads``: its reader declaration (0.5.10), at least one line. ``report_feeds``: the report feeds of
    its R assertions (input health, 0.6.1); empty for a generator with no R assertion. ``report_join``: it joins
    report links (the smaller batch)."""

    gid: str
    body: str
    starts: str
    reads: Tuple[Reads, ...]
    report_feeds: Tuple[str, ...] = ()
    report_join: bool = False


@dataclass(frozen=True)
class LinkKind:
    """A compiled kind (S2-2.1): the type, its start and end labels, its generators, the client-side batch size
    (``None``: 500 for a kind with a report join, 5,000 otherwise). ``params``: the per-run values its generators read
    besides the levels map (2026-12-19, S2b; 0.5.5: the pair table, the several-actor set), read once per pass by
    ``read_params(client)`` when the caller did not pass them; a failed read fails the plan pass (0.8).
    ``visit_lookup(client, touched, values)`` (2026-12-19, S2c): the settle's start nodes the reader declarations
    reach through a per-run lookup (``Reads.lookup``) rather than a graph path, from the touched nodes and the kind's
    per-run values; it raises when a read fails. *values* is None when the per-run values could not be read: the
    lookup then returns a superset it can read without them (the start nodes of every own link those values could
    state, 0.8: the kind closes them), so a failed per-run read still closes every link whose inputs the run wrote. ``batch_params(client, ids, params)`` (2026-12-19, S2c, the owner's
    accepted follow-up g): the per-run values one batch of start nodes needs, narrowed from *params* before the batch's
    statement is sent (the plan, the compile, the debug entry and check 18e); it may read the graph and raises when a
    read fails (the batch's attempt fails). ``share_guard`` (2026-12-24): whether the removal share guards the kind
    (``decide_stale``). False for a kind with a finding of the scanner at an end: the scanner may give any number of its
    findings another CVE id at once, and a refusal then lasts, since no sync of EdgeGuard brings the old id back. What
    EdgeGuard's records state there is guarded on the CVE's kind (K9, K22). A share of 0 still holds every stale link.
    ``visit_first`` (2026-12-25): the settle reads the kind's visit set before it compiles any kind. True for a kind
    whose ``visit_lookup`` follows own links another kind's compile moves (K23, K24: each finds the pair the other one
    still states)."""

    rel_type: str
    start: str
    end: str
    generators: Tuple[Generator, ...]
    batch_size: Optional[int] = None
    params: Tuple[str, ...] = ()
    read_params: Optional[Callable[[Any], Dict[str, Any]]] = None
    visit_lookup: Optional[Callable[[Any, "Touched", Optional[Mapping[str, Any]]], Iterable[str]]] = None
    batch_params: Optional[Callable[[Any, Sequence[str], Mapping[str, Any]], Dict[str, Any]]] = None
    share_guard: bool = True
    visit_first: bool = False

    @property
    def kind(self) -> link_tlp.Kind:
        return (self.rel_type, self.start, self.end)

    @property
    def label(self) -> str:
        """The kind's name in logs and metric labels (``link_tlp.kind_label``)."""
        return link_tlp.kind_label(self.kind)

    @property
    def has_r(self) -> bool:
        """Whether a generator of the kind states R assertions."""
        return any(g.report_feeds for g in self.generators)

    @property
    def report_feeds(self) -> Tuple[str, ...]:
        """The report feeds the kind's R generators read (input health, 0.6.1)."""
        return tuple(sorted({f for g in self.generators for f in g.report_feeds}))

    @property
    def batch(self) -> int:
        if self.batch_size is not None:
            return self.batch_size
        return REPORT_JOIN_BATCH_SIZE if any(g.report_join for g in self.generators) else PLAIN_BATCH_SIZE

    @property
    def sector(self) -> bool:
        """A ``Sector`` end: the compile merges the sector node first (0.6.2.2.4)."""
        return self.end == "Sector"

    @property
    def stat_key(self) -> str:
        """The kind's key in ``build_relationships._StepStats``."""
        return f"compile_{self.rel_type}_{self.start}_{self.end}".lower()


_REGISTRY: Dict[link_tlp.Kind, LinkKind] = {}


def _check_text(where: str, text: str) -> None:
    """The contracts a generator's text keeps (build spec 0.5.1, 0.5.2, S2-T1): double quotes only, no backslash, no
    framework variable, no feed or campaign link type, no retired node list."""
    if "'" in text or "\\" in text:
        raise ValueError(f"{where}: double quotes only, no backslash")
    for prefix in _RESERVED_PREFIXES:
        if prefix in text:
            raise ValueError(f"{where}: uses the reserved prefix {prefix!r}")
    for rel_type in _LINK_TYPES:
        if re.search(rf"(?<![A-Za-z0-9_]){rel_type}(?![A-Za-z0-9_])", text):
            raise ValueError(f"{where}: names the link type {rel_type} (a generator reads inputs only)")
    for name in _RETIRED_NODE_LISTS:
        if name in text:
            raise ValueError(f"{where}: reads the node list {name} (the records replace it)")


def _own_links_removed(spec: LinkKind, path: str) -> str:
    """*path* with every relationship pattern of the kind's own links (``[:T {edgeguard_managed: true}]``, a variable
    allowed) taken out."""
    return re.sub(
        rf"\[\s*(?:[A-Za-z][A-Za-z0-9_]*\s*)?:\s*{spec.rel_type}\s*\{{\s*edgeguard_managed\s*:\s*true\s*\}}\s*\]",
        "[]",
        path,
    )


def validate(spec: LinkKind) -> None:
    """Raise ``ValueError`` when *spec* breaks a contract of the registry (S2-2.1, S2-T1)."""
    for name in (spec.rel_type, spec.start, spec.end):
        if not _IDENT.fullmatch(name or ""):
            raise ValueError(f"not a plain identifier: {name!r}")
    if spec.rel_type not in link_tlp.FEED_LINK_TYPES:
        raise ValueError(f"{spec.rel_type} is not a feed link type (no new relationship type)")
    if not spec.generators:
        raise ValueError(f"{spec.label}: no generator")
    if spec.batch_size is not None and spec.batch_size < 1:
        raise ValueError(f"{spec.label}: batch size below 1")
    for name in spec.params:
        if not _IDENT.fullmatch(name or ""):
            raise ValueError(f"{spec.label}: not a parameter name: {name!r}")
    if bool(spec.params) != (spec.read_params is not None):
        raise ValueError(f"{spec.label}: per-run parameters need their reader, and a reader its parameters")
    gids = [g.gid for g in spec.generators]
    if len(set(gids)) != len(gids):
        raise ValueError(f"{spec.label}: a generator id is used twice")
    for g in spec.generators:
        where = f"{spec.label} generator {g.gid}"
        if not _GID.fullmatch(g.gid or ""):
            raise ValueError(f"{where}: not a generator id")
        if not g.reads:
            raise ValueError(f"{where}: no reader declaration (build spec 0.5.10)")
        for line in g.reads:
            if not _IDENT.fullmatch(line.label or "") or not line.what.strip():
                raise ValueError(f"{where}: a reader declaration line needs a label and what it reads")
            if line.path:
                # A settle lookup may reach the start nodes through the kind's own links (0.5.10, g2d of K5: "the
                # start nodes of own ATTRIBUTED_TO links that end at it"): the own type with the marker is allowed
                # in a reader path, never in a body or a starts query.
                _check_text(f"{where} reader path", _own_links_removed(spec, line.path))
                if "(t" not in line.path or "(n" not in line.path:
                    raise ValueError(f"{where}: a reader path goes from (t) to (n)")
        unknown = sorted(set(g.report_feeds) - set(link_tlp.REPORT_FEEDS))
        if unknown:
            raise ValueError(f"{where}: not report feeds: {unknown}")
        _check_text(where, g.body)
        _check_text(f"{where} starts", g.starts)
        if not _BODY_RETURN.search(g.body.strip()):
            raise ValueError(f"{where}: the body ends in RETURN <end> AS e, <assertion> AS a")
        if not _STARTS_RETURN.search(g.starts.strip()):
            raise ValueError(f"{where}: starts ends in RETURN n")


def register(spec: LinkKind) -> LinkKind:
    """Add a kind to the registry (one compiler per kind). Raises ``ValueError`` when it breaks a contract or is
    registered already."""
    validate(spec)
    if spec.kind in _REGISTRY:
        raise ValueError(f"{spec.label} is registered already")
    _REGISTRY[spec.kind] = spec
    return spec


def unregister(kind: Union[link_tlp.Kind, LinkKind]) -> None:
    """Remove a kind from the registry (tests)."""
    _REGISTRY.pop(kind.kind if isinstance(kind, LinkKind) else tuple(kind), None)  # type: ignore[arg-type]


def registered_kinds() -> List[LinkKind]:
    """The registered kinds, in registration order."""
    return list(_REGISTRY.values())


def get_kind(kind: Union[link_tlp.Kind, LinkKind]) -> LinkKind:
    """The registered kind of *kind* (a ``LinkKind`` is returned as it is, after the contract check)."""
    if isinstance(kind, LinkKind):
        validate(kind)
        return kind
    try:
        return _REGISTRY[tuple(kind)]  # type: ignore[index]
    except KeyError:
        raise KeyError(f"no compiled kind {link_tlp.kind_label(tuple(kind))}") from None  # type: ignore[arg-type]


# --------------------------------------------------------------------------- #
# Statements (0.6.2)
# --------------------------------------------------------------------------- #


def _cy_list(values: Iterable[str]) -> str:
    return "[" + ", ".join(f'"{v}"' for v in values) + "]"


def _partner_held(spec: LinkKind, start: str, end: str) -> str:
    """Cypher: whether a partner link of the kind (``edgeguard_managed`` not true) joins *start* and *end* (O-C8)."""
    return (
        f"EXISTS {{ MATCH ({start})-[_lc_q:{spec.rel_type}]->({end}) "
        "WHERE coalesce(_lc_q.edgeguard_managed, false) <> true }"
    )


def _sector_merge(zone: str) -> str:
    """Cypher: ``MERGE`` the ``Sector`` named *zone* as ``e`` (0.6.2.2.4): stamped EdgeGuard's on create only, its uuid
    the deterministic one of ``node_identity``. 2026-12-23: an existing node is written only when it lacks its uuid, or
    is a partner's not yet marked as enriched: every pair of every pass comes here, and a pass that changes no link
    writes nothing."""
    uuid_case = f"CASE {zone} " + " ".join(f'WHEN "{z}" THEN "{u}"' for z, u in _sector_uuids().items()) + " END"
    return (
        f"MERGE (e:Sector {{name: {zone}}}) "
        f"ON CREATE SET e.uuid = {uuid_case}, e.edgeguard_managed = true, e.first_imported_at = datetime(), "
        "e.last_updated = datetime() "
        "FOREACH (_lc_w IN CASE WHEN e.uuid IS NULL OR "
        "(coalesce(e.edgeguard_managed, false) <> true AND coalesce(e.edgeguard_enriched, false) <> true) "
        "THEN [1] ELSE [] END | "
        f"SET e.uuid = coalesce(e.uuid, {uuid_case}), e.last_updated = datetime(), "
        "e.edgeguard_enriched = CASE WHEN e.edgeguard_managed = true THEN e.edgeguard_enriched ELSE true END) "
    )


# 2026-12-24: the ``Sector`` nodes of ``SECTOR_ZONES``, which ``Neo4jClient.ensure_sectors`` creates when the sync
# connects. The report links only match a sector, and the report phase runs before the first compile: on an empty graph
# they found none, and every report's sector link waited for the next full sync.
ENSURE_SECTORS = f"UNWIND {_cy_list(SECTOR_ZONES)} AS _lc_z {_sector_merge('_lc_z')}RETURN count(e) AS sectors"


def _pair_rows(spec: LinkKind, *, write: bool) -> str:
    """Cypher clauses with ``n`` bound, ending with one row per stated pair: ``n``, ``e`` (the end node; null for a
    ``Sector`` not yet in the graph when *write* is false), ``_lc_end`` (the end's element id, or the sector's name),
    ``_lc_as`` (its assertions), ``_v`` and ``_unjoined``
    (the derive), ``_lc_h`` (a partner link holds the pair). A doubtful assertion reads red and states no pair alone
    (``Generator``)."""
    gens = " UNION ALL ".join(g.body.strip() for g in spec.generators)
    head = f"CALL (n) {{ {gens} }} WITH n, e, a WHERE e IS NOT NULL AND a IS NOT NULL "
    stated = (
        f'collect(CASE WHEN a.doubtful THEN a {{.*, level: "{link_tlp.MALFORMED_REF_LEVEL}"}} ELSE a END) AS _lc_as '
        "WHERE any(_lc_a IN _lc_as WHERE NOT coalesce(_lc_a.doubtful, false)) "
    )
    if spec.sector:
        group = f"AND e IN {_cy_list(SECTOR_ZONES)} WITH n, e AS _lc_z, {stated}"
        end = _sector_merge("_lc_z") if write else "OPTIONAL MATCH (e:Sector {name: _lc_z}) "
        group += end + "WITH n, e, _lc_z AS _lc_end, _lc_as "
    else:
        group = f"AND e:{spec.end} WITH n, e, elementId(e) AS _lc_end, {stated}"
    return (
        head
        + group
        + derive_with("_lc_as")
        + f" WITH n, e, _lc_end, _lc_as, _v, _unjoined, {_partner_held(spec, 'n', 'e')} AS _lc_h "
    )


def _pairs_collect(spec: LinkKind, *, write: bool) -> str:
    """Cypher: ``CALL (n) { ... }`` binding ``_lc_pairs``, the node's stated pairs as maps ``{e, v, u, h}`` (one row
    per node, ``[]`` when none)."""
    return (
        "CALL (n) { "
        + _pair_rows(spec, write=write)
        + "RETURN collect({e: e, v: _v, u: _unjoined, h: _lc_h}) AS _lc_pairs } "
    )


# The end nodes of a node's pairs that the compile writes (no partner link), bound once per node (2026-12-24: read in the
# test of each stored link, the list was built again for every one, which a CVE with thousands of findings shows).
_BIND_KEPT_ENDS = (
    "WITH n, [_lc_x IN _lc_pairs WHERE NOT _lc_x.h AND _lc_x.e IS NOT NULL | elementId(_lc_x.e)] AS _lc_kept "
)


def _second_own(spec: LinkKind, rel: str, start: str, end: str) -> str:
    """Cypher: whether the own link *rel* is a second own link of its pair (2026-12-19, S2c, the owner's accepted
    follow-up a): another own link of the kind joins *start* and *end* with a smaller element id. The first own link of
    a pair is the one the compile writes; every other is stale, in the compile, the plan and check 18e."""
    return (
        f"EXISTS {{ MATCH ({start})-[_lc_dup:{spec.rel_type} {{edgeguard_managed: true}}]->({end}) "
        f"WHERE elementId(_lc_dup) < elementId({rel}) }}"
    )


def _stale_yields(spec: LinkKind) -> str:
    """Cypher: whether the stale own link to ``_lc_e`` yields (0.6.1.2, 0.6.2.2.6): a partner link of the kind joins
    ``n`` and ``_lc_e``, whether or not a generator still states the pair. Such a link is never lost (it is not in the
    share's numerator, and a refusal still deletes it), so the pair ends with the partner link only (0.6.2.3)."""
    return _partner_held(spec, "n", "_lc_e")


def _same(rel: str, new: str, fields: Sequence[str] = link_tlp.DERIVED_FIELDS) -> str:
    """Cypher: the change test of graft 4 (0.6.2.2.5): every derived field (*fields*) equal in value and in
    ``valueType`` (a list stored as a string, or ``1`` where the derive gives ``1.0``, differs), or null on both
    sides."""
    return " AND ".join(
        f"coalesce(valueType({rel}.{f}) = valueType({new}.{f}) AND {rel}.{f} = {new}.{f}, "
        f"{rel}.{f} IS NULL AND {new}.{f} IS NULL)"
        for f in fields
    )


def _times(rel: str, new: str) -> str:
    """Cypher map items: the times of 0.4.8. ``created_at`` and ``imported_at`` now when absent, or when the stored
    link had no open assertion and the derived one has; ``updated_at`` now on a change; the end uuids by
    ``coalesce``."""
    # The stored value is read as a list, as the closed form reads it: a number or a boolean stored there (a value of
    # another type, rewritten by the change test) must not fail the batch in size().
    stored = (
        f'CASE WHEN {rel}.sources IS NULL THEN [] WHEN valueType({rel}.sources) STARTS WITH "LIST" '
        f"THEN {rel}.sources ELSE [{rel}.sources] END"
    )
    reopen = f"(size({stored}) = 0 AND size({new}.sources) > 0)"
    return (
        f"created_at: CASE WHEN {rel}.created_at IS NULL OR {reopen} THEN datetime() ELSE {rel}.created_at END, "
        f"imported_at: CASE WHEN {rel}.imported_at IS NULL OR {reopen} THEN datetime() ELSE {rel}.imported_at END, "
        f"updated_at: CASE WHEN _lc_same AND {rel}.updated_at IS NOT NULL THEN {rel}.updated_at ELSE datetime() END, "
        f"src_uuid: coalesce({rel}.src_uuid, n.uuid), trg_uuid: coalesce({rel}.trg_uuid, e.uuid)"
    )


def _cites(rel: str) -> str:
    """Cypher: whether the stored link *rel* cites a ref of a feed in ``$lc_close_prefixes`` (its ``source_refs`` or
    the keys of its ``restricted_refs``): input health closes such lost links (0.6.1)."""
    listed = ('CASE WHEN {x} IS NULL THEN [] WHEN valueType({x}) STARTS WITH "LIST" THEN {x} ELSE [{x}] END').format
    keys = (
        f"[_lc_k IN {listed(x=rel + '.source_refs')} WHERE _lc_k IS NOT NULL | toString(_lc_k)] + "
        f"[_lc_k IN [_lc_s IN {listed(x=rel + '.restricted_refs')} WHERE _lc_s IS NOT NULL | toString(_lc_s)] | "
        'CASE WHEN _lc_k CONTAINS "|" THEN substring(_lc_k, size(split(_lc_k, "|")[0]) + 1) ELSE _lc_k END]'
    )
    return f"any(_lc_k IN {keys} WHERE any(_lc_p IN $lc_close_prefixes WHERE _lc_k STARTS WITH _lc_p))"


def _closed(rel: str) -> str:
    """Cypher map: the closed form of the stored link (0.6.3) with ``updated_at`` now, or null when the link already
    holds it (2026-12-19, S2c: the closed form is written only on a change, so a link a hold or a refusal keeps closed
    keeps its ``updated_at`` from pass to pass)."""
    same = _same(rel, "_lc_m", link_tlp.CLOSED_FORM_FIELDS)
    return (
        f"[_lc_m IN [{closed_form(rel)}] | CASE WHEN {same} THEN null ELSE _lc_m {{.*, updated_at: datetime()}} END][0]"
    )


# The stale links of a node that are deleted (the plan said delete); the others take the closed form.
_DELETE_STALE = 'CALL (_lc_r, _lc_t) { WITH _lc_r, _lc_t WHERE _lc_t = "deleted" DELETE _lc_r } '
# The one write of a pair or a closed link: a link whose value did not change has ``_lc_w`` null.
_SET_CHANGED = (
    "CALL (_lc_r, _lc_w) { WITH _lc_r, _lc_w WHERE _lc_r IS NOT NULL AND _lc_w IS NOT NULL SET _lc_r += _lc_w } "
)


def compile_statement(spec: LinkKind) -> str:
    """The one statement of the kind (0.6.2): the same text for every batch and every pass. A failed batch is closed
    by ``close_statement`` (2026-12-19, S2c), which holds no generator text.

    Parameters: ``$lc_ids`` (the batch's start node element ids), ``$lc_close_lost``, ``$lc_close_yielded``,
    ``$lc_close_prefixes`` (the plan's stale action), ``$stating_join``, ``$link_levels`` and the per-run values the
    generators read. One row: ``nodes``, ``pairs``, ``partner``, ``restricted``, ``unjoined``, ``written``,
    ``created``, ``unchanged``, ``deleted``, ``closed`` (the stale links in the closed form, written now or already
    closed), ``yielded``."""
    t, s, end = spec.rel_type, spec.start, spec.end
    write_pairs = (
        "UNWIND [_lc_x IN _lc_pairs WHERE NOT _lc_x.h] AS _lc_x "
        "WITH n, _lc_x.e AS e, _lc_x.v AS _v "
        f"MERGE (n)-[_lc_r:{t} {{edgeguard_managed: true}}]->(e) "
        f"WITH n, e, _v, _lc_r WHERE NOT {_second_own(spec, '_lc_r', 'n', 'e')} "
        f"WITH n, e, _v, _lc_r, size(keys(_lc_r)) = 1 AS _lc_new, {_same('_lc_r', '_v')} "
        # 2026-12-24: an end that got its uuid after the link was written; the delta export needs both.
        "AND NOT (_lc_r.src_uuid IS NULL AND n.uuid IS NOT NULL) "
        "AND NOT (_lc_r.trg_uuid IS NULL AND e.uuid IS NOT NULL) AS _lc_same "
        "WITH _lc_r, _lc_new, _lc_same, CASE WHEN _lc_same AND _lc_r.created_at IS NOT NULL "
        "AND _lc_r.imported_at IS NOT NULL AND _lc_r.updated_at IS NOT NULL THEN null "
        f"ELSE _v {{.*, {_times('_lc_r', '_v')}}} END AS _lc_w "
        'RETURN _lc_r, _lc_w, CASE WHEN _lc_w IS NULL THEN "unchanged" ELSE "written" END AS _lc_t, '
        "false AS _lc_y, _lc_new AND _lc_w IS NOT NULL AS _lc_c "
    )
    stale = (
        f"{_BIND_KEPT_ENDS}MATCH (n)-[_lc_r:{t} {{edgeguard_managed: true}}]->(_lc_e:{end}) "
        f"WHERE NOT elementId(_lc_e) IN _lc_kept OR {_second_own(spec, '_lc_r', 'n', '_lc_e')} "
        f"WITH _lc_r, {_stale_yields(spec)} AS _lc_y "
        "WITH _lc_r, _lc_y, CASE WHEN _lc_y THEN $lc_close_yielded "
        f"ELSE ($lc_close_lost OR {_cites('_lc_r')}) END AS _lc_close "
        f"RETURN _lc_r, CASE WHEN _lc_close THEN {_closed('_lc_r')} ELSE null END AS _lc_w, "
        'CASE WHEN _lc_close THEN "closed" ELSE "deleted" END AS _lc_t, _lc_y, false AS _lc_c '
    )
    per_node = (
        "WITH n, _lc_pairs, size(_lc_pairs) AS _lc_np, size([_lc_x IN _lc_pairs WHERE _lc_x.h]) AS _lc_nh, "
        "size([_lc_x IN _lc_pairs WHERE NOT _lc_x.h AND _lc_x.v.restricted_refs IS NOT NULL]) AS _lc_nr, "
        "size([_lc_x IN _lc_pairs WHERE NOT _lc_x.h AND _lc_x.u]) AS _lc_nu "
    )
    return (
        f"UNWIND $lc_ids AS _lc_id MATCH (n:{s}) WHERE elementId(n) = _lc_id "
        + _pairs_collect(spec, write=True)
        + per_node
        + "OPTIONAL CALL (n, _lc_pairs) { "
        + write_pairs
        + "UNION ALL "
        + stale
        + "} "
        + _SET_CHANGED
        + _DELETE_STALE
        + "WITH n, _lc_np, _lc_nh, _lc_nr, _lc_nu, "
        'sum(CASE WHEN _lc_t = "written" THEN 1 ELSE 0 END) AS _lc_w1, '
        "sum(CASE WHEN _lc_c THEN 1 ELSE 0 END) AS _lc_c1, "
        'sum(CASE WHEN _lc_t = "unchanged" THEN 1 ELSE 0 END) AS _lc_u1, '
        'sum(CASE WHEN _lc_t = "deleted" THEN 1 ELSE 0 END) AS _lc_d1, '
        'sum(CASE WHEN _lc_t = "closed" THEN 1 ELSE 0 END) AS _lc_x1, '
        "sum(CASE WHEN _lc_y THEN 1 ELSE 0 END) AS _lc_y1 "
        "RETURN count(n) AS nodes, sum(_lc_np) AS pairs, sum(_lc_nh) AS partner, sum(_lc_nr) AS restricted, "
        "sum(_lc_nu) AS unjoined, sum(_lc_w1) AS written, sum(_lc_c1) AS created, sum(_lc_u1) AS unchanged, "
        "sum(_lc_d1) AS deleted, sum(_lc_x1) AS closed, sum(_lc_y1) AS yielded"
    )


def close_statement(spec: LinkKind) -> str:
    """The close of a batch (0.6.3; 2026-12-19, S2c): every own link of the kind from the batch's start nodes takes
    the closed form, written only where it changes a field. A statement of its own with no generator text, so a
    generator that fails cannot fail the close too. Parameter: ``$lc_ids``. One row: ``nodes``, ``closed`` (the own
    links now in the closed form) and ``written`` (those it changed)."""
    t, s, end = spec.rel_type, spec.start, spec.end
    return (
        f"UNWIND $lc_ids AS _lc_id MATCH (n:{s}) WHERE elementId(n) = _lc_id "
        f"OPTIONAL MATCH (n)-[_lc_r:{t} {{edgeguard_managed: true}}]->(:{end}) "
        f"WITH n, _lc_r, CASE WHEN _lc_r IS NULL THEN null ELSE {_closed('_lc_r')} END AS _lc_w "
        + _SET_CHANGED
        + "RETURN count(DISTINCT n) AS nodes, count(_lc_r) AS closed, "
        "sum(CASE WHEN _lc_w IS NULL THEN 0 ELSE 1 END) AS written"
    )


def plan_statement(spec: LinkKind) -> str:
    """The plan pass's read over one batch of outer rows (0.6.1, read only): ``nodes``, ``pairs``, ``partner`` (stated
    pairs a partner link holds), ``lost`` (own links to an end no generator states and no partner link joins),
    ``yielded`` (own links on a pair a partner link joins, stated or not) and ``cites`` (per feed of ``spec.report_feeds``, the lost links that cite one
    of its refs)."""
    t, s, end = spec.rel_type, spec.start, spec.end
    feeds = spec.report_feeds
    cite_cols = "".join(
        f", sum(CASE WHEN NOT _lc_y AND {_cites_feed('_lc_r', f)} THEN 1 ELSE 0 END) AS _lc_c{i}"
        for i, f in enumerate(feeds)
    )
    cite_sums = "[" + ", ".join(f"sum(_lc_c{i})" for i in range(len(feeds))) + "]"
    return (
        f"UNWIND $lc_ids AS _lc_id MATCH (n:{s}) WHERE elementId(n) = _lc_id "
        + _pairs_collect(spec, write=False)
        + f"CALL (n, _lc_pairs) {{ {_BIND_KEPT_ENDS}"
        f"MATCH (n)-[_lc_r:{t} {{edgeguard_managed: true}}]->(_lc_e:{end}) "
        f"WHERE NOT elementId(_lc_e) IN _lc_kept OR {_second_own(spec, '_lc_r', 'n', '_lc_e')} "
        f"WITH _lc_r, {_stale_yields(spec)} AS _lc_y "
        "RETURN sum(CASE WHEN _lc_y THEN 1 ELSE 0 END) AS _lc_ny, sum(CASE WHEN _lc_y THEN 0 ELSE 1 END) AS _lc_nl"
        + cite_cols
        + " } "
        "RETURN count(n) AS nodes, sum(size(_lc_pairs)) AS pairs, "
        "sum(size([_lc_x IN _lc_pairs WHERE _lc_x.h])) AS partner, sum(_lc_nl) AS lost, sum(_lc_ny) AS yielded, "
        f"{cite_sums} AS cites"
    )


def _cites_feed(rel: str, feed: str) -> str:
    """Cypher: ``_cites`` for one feed (the plan's per-feed count)."""
    return _cites(rel).replace("$lc_close_prefixes", f'["{feed}:"]')


def own_count_statement(spec: LinkKind) -> str:
    """The own links of the kind (0.6.1.1): one count, start and end labels pinned."""
    return (
        f"MATCH (:{spec.start})-[_lc_r:{spec.rel_type} {{edgeguard_managed: true}}]->(:{spec.end}) "
        "RETURN count(_lc_r) AS own"
    )


def outer_statement(spec: LinkKind) -> str:
    """The outer rows of the build (0.6.2.1, graft 1): the element ids of every start node with a generator input
    (each generator's ``starts``) or an own link of the kind, sorted."""
    parts = [g.starts.strip() for g in spec.generators] + [
        f"MATCH (n:{spec.start})-[:{spec.rel_type} {{edgeguard_managed: true}}]->(:{spec.end}) RETURN n"
    ]
    return (
        "CALL () { "
        + " UNION ".join(parts)
        + f" }} WITH DISTINCT n WHERE n:{spec.start} RETURN elementId(n) AS id ORDER BY id"
    )


def debug_statement(spec: LinkKind) -> str:
    """The debug entry's read (S2-2.3): per stated pair of the batch's start nodes, the assertions and the derived
    fields, without writing (``Sector`` ends are read, not merged)."""
    return (
        f"UNWIND $lc_ids AS _lc_id MATCH (n:{spec.start}) WHERE elementId(n) = _lc_id "
        "CALL (n) { " + _pair_rows(spec, write=False) + "RETURN e, _lc_end, _lc_as, _v, _unjoined, _lc_h } "
        "RETURN elementId(n) AS start, n.uuid AS start_uuid, _lc_end AS end, "
        "CASE WHEN e IS NULL THEN null ELSE e.uuid END AS end_uuid, "
        "_lc_as AS assertions, _v AS derived, _unjoined AS unjoined, _lc_h AS partner "
        "ORDER BY start, end"
    )


# --------------------------------------------------------------------------- #
# The plan decision (0.6.1.5)
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class StaleDecision:
    """The stale action of one pass (0.6.1.5): close every lost link (``close_lost``), every yielded link
    (``close_yielded``), or the lost links that cite a ref of a feed in ``close_prefixes``; delete the rest.
    ``refused_share``: the share guard refused; ``refused_feeds``: unhealthy feeds with a lost link that cites them;
    ``warned_feeds``: unhealthy feeds with none; ``hold``: the share is 0; ``yield_warning``: more yields than the
    share."""

    close_lost: bool = False
    close_yielded: bool = False
    close_prefixes: Tuple[str, ...] = ()
    refused_share: bool = False
    refused_feeds: Tuple[str, ...] = ()
    warned_feeds: Tuple[str, ...] = ()
    hold: bool = False
    yield_warning: bool = False

    @property
    def refused(self) -> bool:
        """A refusal fails the pass (0.8)."""
        return self.refused_share or bool(self.refused_feeds)


def decide_stale(
    own: int,
    lost: int,
    yielded: int,
    cites: Mapping[str, int],
    unhealthy: Mapping[str, str],
    share: float,
    min_links: int,
) -> StaleDecision:
    """The stale action (0.6.1.5; O-C14). *unhealthy*: feed -> reason, the report feeds the kind reads that are
    unhealthy; *cites*: per feed, the lost links that cite one of its refs.

    * Input health: an unhealthy feed refuses for the lost links that cite it (they close; the pass fails); with
      none, a warning only.
    * The share: ``>= 1`` no cap; ``0`` closes every stale link, yields included (a hold: no failure); otherwise
      ``lost > max(share x own, min_links)`` closes every lost link and fails. Yields are not counted; above
      ``share x own`` they give a warning and are still deleted."""
    refused_feeds = tuple(sorted(f for f in unhealthy if cites.get(f, 0) > 0))
    warned_feeds = tuple(sorted(f for f in unhealthy if cites.get(f, 0) <= 0))
    hold = share <= 0
    # Exact arithmetic (the share as the decimal it was written as): 0.29 x 100 is 29, not 28.999999999999996, so
    # 29 lost links of 100 are not above the bound.
    bound = Fraction(repr(float(share))) * own
    refused_share = (not hold) and share < 1 and lost > max(bound, Fraction(min_links))
    return StaleDecision(
        close_lost=hold or refused_share,
        close_yielded=hold,
        close_prefixes=tuple(f"{f}:" for f in refused_feeds),
        refused_share=refused_share,
        refused_feeds=refused_feeds,
        warned_feeds=warned_feeds,
        hold=hold,
        yield_warning=yielded > bound,
    )


# --------------------------------------------------------------------------- #
# compile_kind (S2-2.2)
# --------------------------------------------------------------------------- #

STAT_KEYS: Tuple[str, ...] = (
    "nodes",
    "pairs",
    "written",
    "created",
    "unchanged",
    "deleted",
    "closed",
    "partner",
    "yielded",
    "restricted",
    "unjoined",
    "own",
    "lost",
    "plan_yielded",
    "refused",
    "batches",
    "batches_retried",
    "batches_failed",
)
_BATCH_COUNTS: Tuple[str, ...] = (
    "pairs",
    "partner",
    "restricted",
    "unjoined",
    "written",
    "created",
    "unchanged",
    "deleted",
    "closed",
    "yielded",
)
_INPUT_REASONS = {"report_phase_failed": "report_phase_failed", "no_report_nodes": "no_report_nodes"}


@dataclass
class CompileResult:
    """One pass of one kind: ``ok`` false when it failed (a refusal, a failed plan, batch or close); ``failed``
    lists the stages that failed (``plan``, ``batch``, ``close``, ``refused``); ``stats`` holds ``STAT_KEYS``;
    ``seconds`` and ``plan_seconds`` its times."""

    kind: str
    pass_name: str
    ok: bool = True
    stats: Dict[str, int] = field(default_factory=lambda: dict.fromkeys(STAT_KEYS, 0))
    failed: List[str] = field(default_factory=list)
    seconds: float = 0.0
    plan_seconds: float = 0.0


def record_step_stats(step_stats: Any, spec: LinkKind, result: CompileResult) -> None:
    """Record a pass on ``build_relationships._StepStats``: the outer rows under the kind's key, the links created
    in ``created`` and the key in ``partial`` when a batch or the pass failed (a plain dict takes the rows only)."""
    key = spec.stat_key
    step_stats[key] = int(result.stats.get("nodes", 0))
    created = getattr(step_stats, "created", None)
    if isinstance(created, dict):
        created[key] = int(result.stats.get("created", 0))
    partial = getattr(step_stats, "partial", None)
    if isinstance(partial, set) and not result.ok:
        partial.add(key)


def _metric(name: str, *args: Any) -> None:
    try:
        import metrics_server

        getattr(metrics_server, name)(*args)
    except Exception:  # noqa: BLE001 - a metric never fails a pass
        logger.debug("link compiler metric %s not recorded", name, exc_info=True)


def _run(client: Any, query: str, params: Dict[str, Any]) -> List[Dict[str, Any]]:
    """One statement in its own transaction, raising on any error (``Neo4jClient.run_strict``)."""
    return list(client.run_strict(query, params))


# 2026-12-19 (S2c, follow-up b): the entries of the batch's start nodes that are not of the entry form, which every
# batch statement skips (``_run_entries``). 2026-12-20 (S2c follow-up): run for one pass of batches only (a compile's
# plan pass, a debug read, a check), not after every batch statement.
BATCH_MALFORMED_STATEMENT = (
    "UNWIND $lc_ids AS _me_id MATCH (n) WHERE elementId(n) = _me_id "
    f"MATCH (n)-[_me_sf:SOURCED_FROM]->(:Source) RETURN sum({cypher_skipped_entries('_me_sf', '_me_x')}) AS malformed"
)


def _run_entries(
    client: Any, spec: "LinkKind", statement: str, params: Dict[str, Any], *, count: bool = False
) -> Tuple[List[Dict[str, Any]], int]:
    """A batch statement of the kind's generators (a plan, compile, debug or check batch; 2026-12-19, S2c, the owner's
    accepted follow-up b), and the entries it skipped. It reads the ``record_tlps`` and ``link_facts`` entries of the
    entry form only (``link_records.cypher_entries_of_form``): an entry is corrupt exactly when it is not of that
    form, whether or not APOC could parse it, so a batch's result never depends on the other nodes of the
    batch. The corrupt entry states no pair of its own, and the refs of its edge read red
    (``link_tlp.MALFORMED_REF_LEVEL``, owner decision 2026-12-19) through the levels map, which skips it the same way;
    where a level is read from the node's own records it reads as a closed red record (``link_kinds._records``), and
    every other key a record or a fact of the entry form on its edge states is asserted red too (owner decision
    2026-12-21, ``link_kinds._asserted``).
    *count*: the entries skipped on the batch's start nodes are counted too (``BATCH_MALFORMED_STATEMENT``, one more
    read; else 0). 2026-12-20 (S2c follow-up): one pass of batches counts, and its caller notes the sum once
    (``_note_batch_malformed``): a compile's plan pass (its compile batches read the same nodes), a debug read, a
    check. An error is raised."""
    entry_params = {**params, **ENTRY_PARAMS}
    rows = _run(client, statement, entry_params)
    if not count:
        return rows, 0
    counted = _run(client, BATCH_MALFORMED_STATEMENT, {"lc_ids": entry_params.get("lc_ids") or [], **ENTRY_PARAMS})
    return rows, int((counted[0] if counted else {}).get("malformed") or 0)


def _note_batch_malformed(spec: "LinkKind", skipped: int) -> None:
    """The entries one pass of the kind's batches skipped on its start nodes (2026-12-20, S2c follow-up): when there
    are any, one WARNING ``[LINK-ENTRIES-MALFORMED] <kind>`` and the metric (``link_tlp.note_malformed_entries``), so
    an entry counts once per pass of the kind, whatever the batch size and the retries."""
    if skipped:
        link_tlp.note_malformed_entries(spec.label, skipped)


def _chunks(ids: Sequence[str], size: int) -> List[List[str]]:
    return [list(ids[i : i + size]) for i in range(0, len(ids), size)]


def _cypher_params(spec: LinkKind, params: Mapping[str, Any]) -> Dict[str, Any]:
    """The per-run values as Cypher parameters: ``link_levels`` (a ``LinkLevels`` as its map), ``link_bare_feeds``
    (the report feeds without report nodes, whose refs keep their record's level, 0.5.3; from a ``LinkLevels``, else
    as passed, else none), ``link_unforced`` (``LinkLevels.unforced_param``, else as passed, else none; 2026-12-19,
    S2c), ``stating_join`` and ``link_type`` (the kind's type, for a generator that matches a fact's
    ``t``: a generator names no feed link type, 0.5.1; 2026-12-19, S2b)."""
    out = dict(params)
    levels = out.get("link_levels")
    if levels is None:
        raise ValueError("compile_kind: params has no link_levels (the levels map of the pass)")
    if isinstance(levels, link_tlp.LinkLevels):
        out["link_levels"] = levels.as_param()
        out["link_bare_feeds"] = list(levels.feeds_without_nodes)
        out["link_unforced"] = levels.unforced_param()
    out.setdefault("link_bare_feeds", [])
    out.setdefault("link_unforced", {})
    out.update(ENTRY_PARAMS)  # an entry not of the entry form is corrupt in every read (2026-12-19, S2c)
    out["stating_join"] = spec.kind in link_tlp.STATING_JOIN
    out["link_type"] = spec.rel_type
    return out


def _with_kind_params(client: Any, spec: LinkKind, base: Dict[str, Any]) -> Dict[str, Any]:
    """*base* with the kind's per-run values (``LinkKind.params``), read once by ``read_params`` when one is missing
    (0.5.5). Raises when the read fails or does not give every value: the caller's plan pass fails (0.8)."""
    if spec.read_params is None or all(name in base for name in spec.params):
        return base
    read = dict(spec.read_params(client))
    missing = [name for name in spec.params if name not in read]
    if missing:
        raise ValueError(f"{spec.label}: the per-run read gave no {missing}")
    return {**base, **{name: read[name] for name in spec.params if name not in base}}


def _unhealthy_feeds(
    client: Any, spec: LinkKind, levels: Any, phase_failed: Optional[Mapping[str, bool]]
) -> Dict[str, str]:
    """The report feeds the kind's R generators read that are unhealthy (0.6.1.5, O-D8): the report phase failed for
    it (this run's result in the settle, the stored one in the build), or it has refs on item edges and no report
    node. Raises when a read fails (a plan-pass failure)."""
    feeds = spec.report_feeds
    if not feeds:
        return {}
    if not isinstance(levels, link_tlp.LinkLevels):
        raise ValueError("compile_kind: a kind with report feeds needs the levels map as a LinkLevels")
    failed = dict(phase_failed) if phase_failed is not None else client.read_report_phase_failed()
    out: Dict[str, str] = {}
    for feed in feeds:
        if failed.get(feed) is True:
            out[feed] = "report_phase_failed"
        elif feed in levels.feeds_without_nodes and client.report_feed_has_refs(feed):
            out[feed] = "no_report_nodes"
    return out


def _int(row: Mapping[str, Any], key: str) -> int:
    value = row.get(key)
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise ValueError(f"no count {key}")
    return value


def compile_kind(
    client: Any,
    kind: Union[link_tlp.Kind, LinkKind],
    params: Mapping[str, Any],
    visit: Optional[Iterable[str]] = None,
    *,
    report_phase_failed: Optional[Mapping[str, bool]] = None,
    pass_name: Optional[str] = None,
) -> CompileResult:
    """One pass of one kind (build spec 0.6; S2-2.2). *client*: a ``Neo4jClient`` (``run_strict``,
    ``read_report_phase_failed``, ``report_feed_has_refs``). *params*: the per-run values the generators read, with
    ``link_levels`` (the ``LinkLevels`` of the pass). *visit*: the settle's visit set (start node element ids); None
    for the build, which compiles every start node with an input or an own link. *report_phase_failed*: this run's
    report phase result per feed (the settle); None reads the stored one (the build). *pass_name*: ``settle`` or
    ``build`` (default: ``settle`` with a visit set).

    Never raises for a failure of the graph: the result says it (``ok``), and the lines of 0.6.4 name it."""
    spec = get_kind(kind)
    name = pass_name or ("settle" if visit is not None else "build")
    if name not in LINK_COMPILE_PASSES:
        raise ValueError(f"compile_kind: pass {name!r} is not settle or build")
    result = CompileResult(kind=spec.label, pass_name=name)
    stats = result.stats
    t0 = time.monotonic()
    ids: List[str] = sorted({str(x) for x in visit if x}) if visit is not None else []
    base: Dict[str, Any] = {}
    decision = StaleDecision()
    unhealthy: Dict[str, str] = {}
    cites: Dict[str, int] = dict.fromkeys(spec.report_feeds, 0)
    batches: List[List[str]] = []
    try:
        base = _with_kind_params(client, spec, _cypher_params(spec, params))
        if visit is None:
            ids = [str(r["id"]) for r in _run(client, outer_statement(spec), base) if r.get("id")]
        stats["nodes"] = len(ids)
        batches = _chunks(ids, spec.batch)
        stats["batches"] = len(batches)
        own_rows = _run(client, own_count_statement(spec), {})
        if not own_rows:
            raise RuntimeError("no row")
        own = _int(own_rows[0], "own")
        lost = yielded = 0
        plan = plan_statement(spec)
        malformed = [0]  # the entries the plan batches skipped (2026-12-20: the plan pass counts, the compile not)
        for batch in batches:
            # A plan batch that fails twice raises: the plan pass failed (0.8). Its lost links are unknown, so the
            # share guard cannot judge the other batches' (a partial count could let a deletion through).
            row = _attempt(
                client,
                spec,
                name,
                plan,
                {**base, "lc_ids": batch},
                _plan_row(spec),
                stats,
                result,
                raise_failure=True,
                malformed=malformed,
            )
            assert row is not None
            lost += row["lost"]
            yielded += row["yielded"]
            for feed, count in zip(spec.report_feeds, row["cites"], strict=True):
                cites[feed] += count
        _note_batch_malformed(spec, malformed[0])
        unhealthy = _unhealthy_feeds(client, spec, params.get("link_levels"), report_phase_failed)
        share = _config().link_removal_max_share()
        if share > 0 and not spec.share_guard:
            share = 1.0
        decision = decide_stale(own, lost, yielded, cites, unhealthy, share, _config().link_removal_min_links())
        stats.update(own=own, lost=lost, plan_yielded=yielded)
    except Exception as e:  # noqa: BLE001 - named by its type; the kind does not compile
        result.plan_seconds = time.monotonic() - t0
        result.ok = False
        result.failed.append("plan")
        logger.error("[LINK-COMPILE-FAILED] %s stage=plan %s %d nodes", spec.label, error_for_log(e), len(ids))
        if visit is not None and ids:
            _close(client, spec, ids, result)
        return _finish(spec, result, t0)
    result.plan_seconds = time.monotonic() - t0
    _log_decision(spec, decision, stats, unhealthy, cites)
    if decision.refused:
        result.ok = False
        result.failed.append("refused")
        stats["refused"] = 1
        _metric("record_link_removal_refused", spec.label)
        if spec.kind in link_tlp.OTX_TECHNIQUE_KINDS.values():
            _metric("record_otx_technique_link_removal_refused", spec.rel_type)
    run_params = {
        **base,
        "lc_close_lost": decision.close_lost,
        "lc_close_yielded": decision.close_yielded,
        "lc_close_prefixes": list(decision.close_prefixes),
    }
    statement = compile_statement(spec)
    for batch in batches:
        row = _attempt(client, spec, name, statement, {**run_params, "lc_ids": batch}, _compile_row, stats, result)
        if row is None:
            _close(client, spec, batch, result)
            continue
        for key in _BATCH_COUNTS:
            stats[key] += row[key]
    return _finish(spec, result, t0)


def _batch_params(client: Any, spec: LinkKind, params: Dict[str, Any]) -> Dict[str, Any]:
    """*params* with the kind's per-batch values (``LinkKind.batch_params``) for the batch ``params["lc_ids"]``."""
    if spec.batch_params is None:
        return params
    return {**params, **spec.batch_params(client, list(params.get("lc_ids") or []), params)}


def _compile_row(row: Mapping[str, Any]) -> Dict[str, Any]:
    """The counts of a compile batch's row; raises on a missing or malformed count."""
    return {key: _int(row, key) for key in _BATCH_COUNTS}


def _plan_row(spec: LinkKind) -> Any:
    def check(row: Mapping[str, Any]) -> Dict[str, Any]:
        counts = row.get("cites")
        if not isinstance(counts, list) or len(counts) != len(spec.report_feeds):
            raise ValueError("no cite counts")
        cites = [_int({"c": c}, "c") for c in counts]
        return {"lost": _int(row, "lost"), "yielded": _int(row, "yielded"), "cites": cites}

    return check


def _attempt(
    client: Any,
    spec: LinkKind,
    pass_name: str,
    statement: str,
    params: Dict[str, Any],
    check: Any,
    stats: Dict[str, int],
    result: CompileResult,
    *,
    raise_failure: bool = False,
    malformed: Optional[List[int]] = None,
) -> Optional[Dict[str, Any]]:
    """One batch statement (a plan read or a compile), retried once (0.8): its checked row, or None when it failed
    twice (``[LINK-COMPILE-RETRY]``, then ERROR ``[LINK-COMPILE-FAILED] stage=batch``; the pass fails).
    *raise_failure* (the plan): the second failure is raised instead, for the caller's ``stage=plan``. *malformed*
    (the plan; 2026-12-20, S2c follow-up): the entries the batch skipped on its start nodes are added to its one
    element, once, by the attempt that gives the row."""
    n = len(params.get("lc_ids") or [])
    for attempt in (1, 2):
        try:
            rows, skipped = _run_entries(
                client, spec, statement, _batch_params(client, spec, params), count=malformed is not None
            )
            if not rows:
                raise RuntimeError("no row")
            checked = dict(check(rows[0]))
            if malformed is not None:
                malformed[0] += skipped
            return checked
        except Exception as e:  # noqa: BLE001 - named by its type
            if attempt == 1:
                stats["batches_retried"] += 1
                logger.warning(
                    "[LINK-COMPILE-RETRY] %s %s: %s %d nodes; retrying the batch once",
                    spec.label,
                    pass_name,
                    error_for_log(e),
                    n,
                )
            elif raise_failure:
                raise
            else:
                stats["batches_failed"] += 1
                result.ok = False
                if "batch" not in result.failed:
                    result.failed.append("batch")
                logger.error("[LINK-COMPILE-FAILED] %s stage=batch %s %d nodes", spec.label, error_for_log(e), n)
    return None


def _close(client: Any, spec: LinkKind, ids: Sequence[str], result: CompileResult) -> None:
    """The closed form (0.6.3) for every own link of the kind from *ids*: ``close_statement`` (no generator text, no
    per-run value; 2026-12-19, S2c), in the kind's batches. A failure is ERROR ``stage=close`` (the run fails)."""
    statement = close_statement(spec)
    for batch in _chunks(list(ids), spec.batch):
        try:
            rows = _run(client, statement, {"lc_ids": batch})
            if not rows:
                raise RuntimeError("no row")
            result.stats["closed"] += _int(rows[0], "closed")
        except Exception as e:  # noqa: BLE001 - named by its type
            result.ok = False
            if "close" not in result.failed:
                result.failed.append("close")
            logger.error("[LINK-COMPILE-FAILED] %s stage=close %s %d nodes", spec.label, error_for_log(e), len(batch))


def _log_decision(
    spec: LinkKind,
    decision: StaleDecision,
    stats: Mapping[str, int],
    unhealthy: Mapping[str, str],
    cites: Mapping[str, int],
) -> None:
    """The plan's lines (0.6.4): input health per unhealthy feed, the refusal, the hold and the yield warning."""
    for feed in sorted(unhealthy):
        n = int(cites.get(feed, 0))
        log = logger.error if n > 0 else logger.warning
        log(
            "[LINK-COMPILE-INPUT] %s: %s %s: %d stale link(s) closed, not deleted",
            spec.label,
            feed,
            _INPUT_REASONS.get(unhealthy[feed], "unhealthy"),
            n,
        )
    if decision.refused_share:
        logger.error(
            "[LINK-COMPILE-REFUSED] %s: %d of %d links lost every record (above max(%s × own, %d)): closed, not deleted",
            spec.label,
            stats["lost"],
            stats["own"],
            f"{_config().link_removal_max_share():g}",
            _config().link_removal_min_links(),
        )
    if decision.hold:
        logger.warning(
            "[LINK-COMPILE-HOLD] %s: EDGEGUARD_LINK_REMOVAL_MAX_SHARE=0: %d stale link(s) closed, not deleted",
            spec.label,
            stats["lost"] + stats["plan_yielded"],
        )
    if decision.yield_warning:
        logger.warning(
            "[LINK-COMPILE-YIELD] %s: %d of %d links yielded to partner links",
            spec.label,
            stats["plan_yielded"],
            stats["own"],
        )


def _finish(spec: LinkKind, result: CompileResult, t0: float) -> CompileResult:
    """The pass's INFO line and its seconds gauge (0.6.4)."""
    result.seconds = time.monotonic() - t0
    s = result.stats
    logger.info(
        "[LINK-COMPILE] %s %s: %d nodes; %d pairs; %d written; %d unchanged; %d deleted; %d closed; "
        "%d left to a partner; %d yielded to a partner; %d with restricted refs; %d unjoined; %.1f s (plan %.1f s)",
        spec.label,
        result.pass_name,
        s["nodes"],
        s["pairs"],
        s["written"],
        s["unchanged"],
        s["deleted"],
        s["closed"],
        s["partner"],
        s["yielded"],
        s["restricted"],
        s["unjoined"],
        result.seconds,
        result.plan_seconds,
    )
    _metric("record_link_compile_seconds", spec.label, result.pass_name, result.seconds)
    return result


def fail_kind(
    client: Any,
    kind: Union[link_tlp.Kind, LinkKind],
    visit: Iterable[str],
    error: BaseException,
    *,
    pass_name: str = "settle",
) -> CompileResult:
    """A pass of a kind that cannot start (2026-12-19, S2c; 0.7.5, 0.8): its levels map, a per-run value or its visit
    set could not be read. ERROR ``[LINK-COMPILE-FAILED] <kind> stage=plan <exception type> <n> nodes``; the own links
    of *visit* take the closed form (``close_statement``); the result is not ok. The ``[LINK-COMPILE]`` line follows,
    as for every pass."""
    spec = get_kind(kind)
    if pass_name not in LINK_COMPILE_PASSES:
        raise ValueError(f"fail_kind: pass {pass_name!r} is not settle or build")
    t0 = time.monotonic()
    result = CompileResult(kind=spec.label, pass_name=pass_name, ok=False, failed=["plan"])
    ids = sorted({str(x) for x in visit if x})
    result.stats["nodes"] = len(ids)
    logger.error("[LINK-COMPILE-FAILED] %s stage=plan %s %d nodes", spec.label, error_for_log(error), len(ids))
    if ids:
        _close(client, spec, ids, result)
    result.plan_seconds = time.monotonic() - t0
    return _finish(spec, result, t0)


# --------------------------------------------------------------------------- #
# The settle (0.7; 2026-12-19, S2c, build spec S2-8)
# --------------------------------------------------------------------------- #

# The run start on Neo4j's clock (0.7.2, O-D30): the sync reads it when it starts, so it compares with the
# ``updated_at`` and ``first_imported_at`` its writers set with ``datetime()``.
RUN_START_QUERY = "RETURN datetime() AS now"
# 2026-12-26: since when no settle has succeeded (``link_records.SETTLE_DUE_SINCE``): a run sets it to its start when it is
# not set, a settle that succeeded takes it off. A run that was killed or failed before its settle wrote (a deleted record,
# a rebuilt value) what only a settle carries on, and the next run may find no change of its own there: its settle
# therefore starts from this time, not from its own start.
_SETTLE_NODE = 'MATCH (s:Source {source_id: "misp"}) '
SETTLE_OPEN_QUERY = (
    f"{_SETTLE_NODE}SET s.{SETTLE_DUE_SINCE} = coalesce(s.{SETTLE_DUE_SINCE}, $now) RETURN s.{SETTLE_DUE_SINCE} AS now"
)
SETTLE_DONE_QUERY = (
    f"{_SETTLE_NODE}SET s.{SETTLE_DUE_SINCE} = null, s.{SETTLE_REFS_DUE} = null RETURN count(s) AS nodes"
)
# Element ids per statement of the visit-set reads.
VISIT_BATCH_SIZE = 5000


def read_run_start(client: Any) -> Any:
    """The run start on Neo4j's clock (``RUN_START_QUERY``), as a fixed UTC offset. Raises when it cannot be read.

    The driver hands ``datetime()`` back with a named zone (``UTC``) and sends it so; Cypher orders a named-zone value
    after an offset value of the same instant (``...Z`` is not ``>=`` ``...Z[UTC]``), so a stamp the sync writes in the
    run start's millisecond would read as before it. The offset form compares by the instant alone."""
    rows = _run(client, RUN_START_QUERY, {})
    if not rows or rows[0].get("now") is None:
        raise RuntimeError("no row")
    return _fixed_offset(rows[0]["now"])


def _fixed_offset(now: Any) -> Any:
    if getattr(now, "tzinfo", None) is not None and callable(getattr(now, "astimezone", None)):
        now = now.astimezone(_dt.timezone.utc)
    return now


def open_settle(client: Any, run_start: Any) -> Any:
    """Note on the graph that a settle is due (``SETTLE_DUE_SINCE``) and return the time it starts from: *run_start*, or
    the start of the first run since the last settle that succeeded. Raises when it cannot be written. A graph without
    the ``Source`` node holds no record yet: *run_start*."""
    rows = _run(client, SETTLE_OPEN_QUERY, {"now": run_start})
    return _fixed_offset(rows[0]["now"]) if rows else run_start


def close_settle(client: Any) -> None:
    """The settle of this run succeeded: none is due."""
    _run(client, SETTLE_DONE_QUERY, {})


@dataclass(frozen=True)
class Touched:
    """The settle's touched nodes (0.7.2), element ids: ``nodes`` per label (a ``SOURCED_FROM`` edge written at or
    after the run start, a ``SOURCED_FROM`` edge a write deleted since then (``removed``), refs that include a changed
    or missing report ref, an end of a report link of ``reports``), ``created`` per label (``first_imported_at`` at or
    after the run start), ``reports`` (the report nodes whose level changed or whose links the run wrote or deleted)
    and ``report_refs`` (their refs, those of deleted reports included; in the compile after a merge, the forced refs:
    the own links that cite one are visited).

    ``removed`` per label (2026-12-19, S2c; 0.7.2 "nodes whose edge the run deleted"): the nodes whose
    ``SOURCED_FROM`` edge a write deleted at or after the run start (``SOURCED_REMOVED_AT``: a record moved to another
    feed by a ``source:`` tag edit, a curated claim withdrawn); they are in ``nodes`` too. The deleted edge's feed is
    not kept. ``sync_run`` (2026-12-19, S2c): the touched nodes of a sync run (``read_touched``); the compile after a
    merge builds its own (false), so a kind's lookup that widens for the sync's settle only (``ATTRIBUTED_TO``, owner
    decision) keeps its narrow visit set there."""

    nodes: Mapping[str, frozenset] = field(default_factory=dict)
    created: Mapping[str, frozenset] = field(default_factory=dict)
    reports: frozenset = frozenset()
    report_refs: frozenset = frozenset()
    removed: Mapping[str, frozenset] = field(default_factory=dict)
    sync_run: bool = False

    def of(self, label: str, *, created: bool = False) -> frozenset:
        """The touched nodes of *label*, with the nodes created in the run when *created*."""
        out = frozenset(self.nodes.get(label, frozenset()))
        if created:
            out = out | frozenset(self.created.get(label, frozenset()))
        return out

    @property
    def size(self) -> int:
        """The touched nodes, created ones included, counted once."""
        return len(set().union(*self.nodes.values(), *self.created.values()))


def _declared(specs: Sequence[LinkKind]) -> Tuple[List[str], List[str]]:
    """The node labels the kinds' reader declarations name (their start labels included), and those of the lines that
    cover a node created in the run (``Reads.created``), report labels left out (a report is touched by its ref)."""
    reports = set(link_tlp.REPORT_LABELS.values())
    labels = {spec.start for spec in specs} | {
        line.label for spec in specs for g in spec.generators for line in g.reads
    }
    created = {line.label for spec in specs for g in spec.generators for line in g.reads if line.created}
    return sorted(labels - reports), sorted(created - reports)


def _label_rows(rows: Iterable[Mapping[str, Any]], into: Dict[str, set]) -> None:
    for row in rows:
        node_id = row.get("id")
        if not node_id:
            continue
        for label in row.get("labels") or []:
            if label in into:
                into[label].add(str(node_id))


def touched_statements(labels: Sequence[str], created: Sequence[str]) -> Dict[str, str]:
    """The reads of ``read_touched`` (0.7.2), by name: ``written`` (a ``SOURCED_FROM`` edge written at or after
    ``$run_start``), ``removed`` (``SOURCED_REMOVED_AT`` at or after ``$run_start``: a ``SOURCED_FROM`` edge a write
    deleted), ``unlisted`` (an indicator that lost a report's link, ``REPORT_LINK_REMOVED_AT``), ``refs`` (an edge whose ``source_refs`` hold a ref of ``$refs``), ``reports`` (the report nodes of
    ``$report_refs``) and their ``ends``, and ``created`` (``first_imported_at`` at or after ``$run_start``). Each
    returns ``labels`` (those of *labels*) and ``id``, or ``id`` for the reports."""
    pick = "[_lc_l IN labels(n) WHERE _lc_l IN $labels] AS labels, elementId(n) AS id"
    is_report = " OR ".join(f"r:{lbl}" for lbl in sorted(set(link_tlp.REPORT_LABELS.values())))
    has_label = " OR ".join(f"n:{lbl}" for lbl in labels) or "false"
    out = {
        "written": (
            "MATCH (n)-[_lc_sf:SOURCED_FROM]->(:Source) WHERE _lc_sf.updated_at >= $run_start "
            f"WITH DISTINCT n WHERE {has_label} RETURN {pick}"
        ),
        "removed": (
            "CALL () { "
            + " UNION ".join(f"MATCH (n:{lbl}) WHERE n.{SOURCED_REMOVED_AT} >= $run_start RETURN n" for lbl in labels)
            + f" }} RETURN {pick}"
            if labels
            else "RETURN null AS id LIMIT 0"
        ),
        "unlisted": (
            f"MATCH (n:Indicator) WHERE n.{REPORT_LINK_REMOVED_AT} >= $run_start RETURN {pick}"
            if "Indicator" in labels
            else "RETURN null AS id LIMIT 0"
        ),
        "refs": (
            "MATCH (n)-[_lc_sf:SOURCED_FROM]->(:Source) WHERE _lc_sf.source_refs IS NOT NULL "
            f"AND any(_lc_x IN {native_as_list('_lc_sf.source_refs')} WHERE _lc_x IN $refs) "
            f"WITH DISTINCT n WHERE {has_label} RETURN {pick}"
        ),
        "reports": f"UNWIND $report_refs AS _lc_ref MATCH (r) WHERE ({is_report}) AND r.record_ref = _lc_ref "
        "RETURN DISTINCT elementId(r) AS id",
        "ends": "UNWIND $lc_ids AS _lc_id MATCH (r) WHERE elementId(r) = _lc_id MATCH (r)-[_lc_e]->(n) "
        f'WHERE _lc_e.edgeguard_managed = true AND type(_lc_e) STARTS WITH "REPORTS_" AND ({has_label}) '
        f"WITH DISTINCT n RETURN {pick}",
    }
    if created:
        out["created"] = (
            "CALL () { "
            + " UNION ".join(f"MATCH (n:{lbl}) WHERE n.first_imported_at >= $run_start RETURN n" for lbl in created)
            + f" }} RETURN {pick}"
        )
    return out


def read_touched(
    client: Any,
    specs: Sequence[LinkKind],
    run_start: Any,
    refs: Iterable[str] = (),
    report_refs: Iterable[str] = (),
) -> Touched:
    """The touched nodes of the run (0.7.2) for the kinds *specs*: *run_start* from Neo4j's clock
    (``read_run_start``), *refs* the changed and missing report refs, *report_refs* the refs of the reports whose level
    changed or whose links the run wrote or deleted (kept in the run's memory). Raises on a failed read (the caller
    retries once, then fails the settle and closes nothing, 0.8)."""
    if run_start is None:
        raise ValueError("no run start")
    labels, created_labels = _declared(specs)
    statements = touched_statements(labels, created_labels)
    nodes: Dict[str, set] = {label: set() for label in labels}
    created: Dict[str, set] = {label: set() for label in created_labels}
    removed: Dict[str, set] = {label: set() for label in labels}
    base = {"labels": labels, "run_start": run_start}
    _label_rows(_run(client, statements["written"], base), nodes)
    if labels:
        _label_rows(_run(client, statements["removed"], base), removed)
        for label, ids in removed.items():
            nodes[label].update(ids)
        _label_rows(_run(client, statements["unlisted"], base), nodes)
    ref_list = sorted({str(r) for r in refs if r})
    if ref_list:
        _label_rows(_run(client, statements["refs"], {**base, "refs": ref_list}), nodes)
    report_list = sorted({str(r) for r in report_refs if r})
    reports: set = set()
    if report_list:
        reports = {
            str(r["id"]) for r in _run(client, statements["reports"], {"report_refs": report_list}) if r.get("id")
        }
        for batch in _chunks(sorted(reports), VISIT_BATCH_SIZE):
            _label_rows(_run(client, statements["ends"], {**base, "lc_ids": batch}), nodes)
    if created_labels:
        _label_rows(_run(client, statements["created"], base), created)
    return Touched(
        nodes={k: frozenset(v) for k, v in nodes.items()},
        created={k: frozenset(v) for k, v in created.items()},
        reports=frozenset(reports),
        report_refs=frozenset(report_list),
        removed={k: frozenset(v) for k, v in removed.items() if v},
        sync_run=True,
    )


def _visit_path_statement(spec: LinkKind, line: Reads) -> str:
    """The start nodes a declaration's path reaches from a batch of touched nodes of its label (0.5.10)."""
    return (
        f"UNWIND $lc_ids AS _lc_id MATCH (t:{line.label}) WHERE elementId(t) = _lc_id "
        f"MATCH {line.path} WHERE n:{spec.start} RETURN DISTINCT elementId(n) AS id"
    )


def visit_cited_statement(spec: LinkKind) -> str:
    """The start nodes of the kind's own links that cite a ref of ``$lc_refs`` (in ``source_refs`` or as the key of a
    ``restricted_refs`` entry): a report link the run deleted took its end away, so its pairs are found by the links
    that cite its record (0.7.2)."""
    t, s, end = spec.rel_type, spec.start, spec.end
    listed = ('CASE WHEN {x} IS NULL THEN [] WHEN valueType({x}) STARTS WITH "LIST" THEN {x} ELSE [{x}] END').format
    keys = (
        f"[_lc_k IN {listed(x='_lc_r.source_refs')} WHERE _lc_k IS NOT NULL | toString(_lc_k)] + "
        f"[_lc_k IN [_lc_s IN {listed(x='_lc_r.restricted_refs')} WHERE _lc_s IS NOT NULL | toString(_lc_s)] | "
        'CASE WHEN _lc_k CONTAINS "|" THEN substring(_lc_k, size(split(_lc_k, "|")[0]) + 1) ELSE _lc_k END]'
    )
    return (
        f"MATCH (n:{s})-[_lc_r:{t} {{edgeguard_managed: true}}]->(:{end}) "
        f"WHERE any(_lc_k IN {keys} WHERE _lc_k IN $lc_refs) RETURN DISTINCT elementId(n) AS id"
    )


def red_entries_statement(specs: Sequence[LinkKind]) -> str:
    """The keys of the entries starting with ``$lc_red`` (``"red|"``) on EdgeGuard's links of the kinds' types
    (2026-12-22), one scan of those types; a link without a restricted entry costs two property reads."""
    types = "|".join(sorted({spec.rel_type for spec in specs}))
    return (
        f"MATCH ()-[_lc_r:{types}]->() WHERE _lc_r.restricted_refs IS NOT NULL AND _lc_r.edgeguard_managed = true "
        f"UNWIND {native_as_list('_lc_r.restricted_refs')} AS _lc_e WITH DISTINCT toString(_lc_e) AS _lc_e "
        "WHERE _lc_e STARTS WITH $lc_red RETURN collect(substring(_lc_e, size($lc_red))) AS refs"
    )


def read_unforced_refs(client: Any, specs: Sequence[LinkKind], levels: link_tlp.LinkLevels) -> frozenset:
    """The report refs own links of *specs* still hold at ``MALFORMED_REF_LEVEL`` while the levels map no longer reads
    them so (2026-12-22): a skipped entry had forced them (``LinkLevels.forced``) and is gone, but the write that
    replaced it touched its own node only. A forced ref shows on a link as that entry and in no other way
    (``link_kinds._raised`` reads the other refs unforced), so the links themselves say what to visit and no state is
    kept: a failed settle, or a build before the first settle, loses nothing. A ref that a record states red above its
    report is named too (its links are compiled again to the same value and not written). The refs of a feed without
    report nodes keep their write level and are left out. Raises on a failed read."""
    rows = _run(client, red_entries_statement(specs), {"lc_red": f"{link_tlp.MALFORMED_REF_LEVEL}|"}) if specs else []
    param = levels.as_param()
    feeds = tuple(f"{feed}:" for feed in link_tlp.REPORT_FEEDS if feed not in levels.feeds_without_nodes)
    refs = {str(ref) for row in rows for ref in row.get("refs") or [] if ref}
    return frozenset(r for r in refs if r.startswith(feeds) and param.get(r) != link_tlp.MALFORMED_REF_LEVEL)


def visit_feed_statement(spec: LinkKind) -> str:
    """The start nodes of the kind's own links that carry an assertion of the feed ``$lc_feed``: the feed in
    ``sources``, or a ref of it (``<feed>:...``) in ``source_refs`` or as the key of a ``restricted_refs`` entry (the
    key of a feed assertion is the feed itself). A lookup's superset when its per-run values cannot be read
    (2026-12-19, S2c)."""
    t, s, end = spec.rel_type, spec.start, spec.end
    listed = ('CASE WHEN {x} IS NULL THEN [] WHEN valueType({x}) STARTS WITH "LIST" THEN {x} ELSE [{x}] END').format
    keys = (
        f"[_lc_k IN {listed(x='_lc_r.sources')} + {listed(x='_lc_r.source_refs')} WHERE _lc_k IS NOT NULL | "
        "toString(_lc_k)] + "
        f"[_lc_k IN [_lc_s IN {listed(x='_lc_r.restricted_refs')} WHERE _lc_s IS NOT NULL | toString(_lc_s)] | "
        'CASE WHEN _lc_k CONTAINS "|" THEN substring(_lc_k, size(split(_lc_k, "|")[0]) + 1) ELSE _lc_k END]'
    )
    return (
        f"MATCH (n:{s})-[_lc_r:{t} {{edgeguard_managed: true}}]->(:{end}) "
        f'WHERE any(_lc_k IN {keys} WHERE _lc_k = $lc_feed OR _lc_k STARTS WITH $lc_feed + ":") '
        "RETURN DISTINCT elementId(n) AS id"
    )


def visit_set(
    client: Any,
    kind: Union[link_tlp.Kind, LinkKind],
    touched: Touched,
    values: Optional[Mapping[str, Any]] = None,
) -> List[str]:
    """The settle's start nodes of one kind (0.7.2): the touched nodes of its start label, the start nodes every
    reader declaration's path reaches from the touched nodes of its label (the touched reports for a report label;
    the created nodes too for a line that covers them), the start nodes of own links that cite a ref of
    ``touched.report_refs``, and the kind's lookups (``LinkKind.visit_lookup``) over its per-run *values* (None: they
    could not be read, and the lookups give the superset they can read without them). Sorted element ids. Raises on a
    failed read."""
    spec = get_kind(kind)
    reports = set(link_tlp.REPORT_LABELS.values())
    ids = set(touched.of(spec.start))
    seen: set = set()
    for g in spec.generators:
        for line in g.reads:
            if not line.path or (line.label, line.path, line.created) in seen:
                continue
            seen.add((line.label, line.path, line.created))
            source = touched.reports if line.label in reports else touched.of(line.label, created=line.created)
            statement = _visit_path_statement(spec, line)
            for batch in _chunks(sorted(source), VISIT_BATCH_SIZE):
                ids.update(str(r["id"]) for r in _run(client, statement, {"lc_ids": batch}) if r.get("id"))
    if touched.report_refs:
        rows = _run(client, visit_cited_statement(spec), {"lc_refs": sorted(touched.report_refs)})
        ids.update(str(r["id"]) for r in rows if r.get("id"))
    if spec.visit_lookup is not None:
        ids.update(str(x) for x in spec.visit_lookup(client, touched, values) if x)
    return sorted(ids)


def _visit_without_values(
    client: Any, spec: LinkKind, touched: Touched, values: Optional[Mapping[str, Any]]
) -> List[str]:
    """The visit set of a kind whose visit read failed (2026-12-19, S2c review; 0.8): when it had its per-run values,
    the superset its lookups read without them (``visit_set`` with None); when that fails too, or it had none, the
    touched start nodes alone (the reads that could close more failed)."""
    if values is not None:
        try:
            return visit_set(client, spec, touched, None)
        except Exception:  # noqa: BLE001 - the touched start nodes are what is left
            pass
    return sorted(touched.of(spec.start))


@dataclass
class SettleResult:
    """The settle of the compiled kinds (0.7): ``results`` one ``CompileResult`` per kind (none when the touched
    read failed, ``touched_failed``), ``touched`` the touched nodes, ``visited`` the start nodes visited over the
    kinds; ``ok`` false when the touched read or any kind failed. ``touched_seconds`` (the touched read, its retry
    included) and ``seconds`` (the whole settle of the kinds; 2026-12-19, S2c: the trial reads the settle's cost)."""

    results: List[CompileResult] = field(default_factory=list)
    touched_failed: bool = False
    touched: int = 0
    visited: int = 0
    touched_seconds: float = 0.0
    seconds: float = 0.0
    nodes: Any = None  # the node compile (``node_view.NodeViewResult``); None when no node was touched

    @property
    def ok(self) -> bool:
        nodes_ok = self.nodes is None or self.nodes.ok
        return not self.touched_failed and nodes_ok and all(r.ok for r in self.results)

    @property
    def settled(self) -> int:
        """The links the settle wrote, deleted or closed, over the kinds."""
        return sum(r.stats["written"] + r.stats["deleted"] + r.stats["closed"] for r in self.results)


def _compile_nodes(
    client: Any, levels: Optional[link_tlp.LinkLevels], ids: Mapping[str, Iterable[str]], release: bool = False
) -> Any:
    """The node compile (``node_view.compile_nodes``) of the nodes *ids*, before the link kinds (build spec NV-3)."""
    import node_view  # local: node_view reads the records with ``link_kinds``, which imports this module

    return node_view.compile_nodes(client, levels, ids, release=release)


def _settle_reads(
    client: Any, spec: LinkKind, touched: Touched
) -> Tuple[Optional[Dict[str, Any]], List[str], Optional[BaseException]]:
    """What the settle reads for one kind before its compile: its per-run values (None when they could not be read), its
    visit set (what it could read of it, ``_visit_without_values``) and the first failure of the two reads."""
    values: Optional[Dict[str, Any]] = None
    error: Optional[BaseException] = None
    try:
        values = dict(spec.read_params(client)) if spec.read_params is not None else {}
    except Exception as e:  # noqa: BLE001 - a plan-pass failure of the kind (0.8)
        error = e
    try:
        return values, visit_set(client, spec, touched, values), error
    except Exception as e:  # noqa: BLE001 - the kind closes what it has
        return values, _visit_without_values(client, spec, touched, values), error or e


# What ``settle_kinds`` runs, with the levels map, over the touched nodes (element ids per label) before their compile. It
# returns the nodes it wrote, which are compiled too, and those it closed because it failed, which are not.
ValuesRebuild = Callable[
    [link_tlp.LinkLevels, Mapping[str, frozenset]],
    Tuple[Mapping[str, Iterable[str]], Mapping[str, Iterable[str]]],
]


def settle_kinds(
    client: Any,
    levels: Optional[link_tlp.LinkLevels],
    *,
    run_start: Any,
    refs: Iterable[str] = (),
    report_refs: Iterable[str] = (),
    report_phase_failed: Optional[Mapping[str, bool]] = None,
    kinds: Optional[Sequence[Union[link_tlp.Kind, LinkKind]]] = None,
    rebuild_values: Optional[ValuesRebuild] = None,
) -> SettleResult:
    """The settle of the compiled kinds (0.7; 2026-12-19, S2c, build spec S2-8), run by the sync after its report
    phase. *levels*: the levels map read again after the report phase (None when it could not be read); *run_start*,
    *refs* and *report_refs*: see ``read_touched``; *report_phase_failed*: this run's report phase result per feed
    (input health, 0.6.1). *kinds*: the registered kinds when None, in registration order. *rebuild_values*
    (2026-12-26; not called without a levels map): run over the touched nodes before their compile, so that no node
    opens with a value of a record that is not open and the kinds read the values the nodes keep.

    The touched read is retried once; when it fails again no visit set exists: nothing is compiled or closed, ERROR
    ``[LINK-TLP-FAILED] stage=touched <exception type>``, the settle fails. Without a run start (*run_start* None)
    the read is not tried: the same ERROR (``ValueError``) at once, since a retry cannot read a run start. Then the
    node compile over the touched nodes (``node_view``; without a levels map it closes them). Then per
    kind, independently (a failed kind does not stop the next): its per-run values (``LinkKind.read_params``), its visit
    set (``visit_set``; of a ``visit_first`` kind both are read before the first compile) and ``compile_kind`` over it. A kind that cannot start (no levels map, a per-run value or a visit read that failed)
    closes the own links of the visit set it has (``fail_kind``; without its values, the lookups give the superset they
    can read without them: 0.8, every link whose inputs the run wrote is closed). When
    nothing is touched (no node, no report, no report ref) every visit set is empty: no kind reads its per-run values,
    each logs its ``[LINK-COMPILE]`` line with 0 nodes."""
    specs = registered_kinds() if kinds is None else [get_kind(k) for k in kinds]
    out = SettleResult()
    t0 = time.monotonic()
    touched: Optional[Touched] = None
    if run_start is None:
        # 2026-12-19 (S2c): a retry would read no run start either (the sync ends a run whose start it cannot read
        # before it fetches events; a client without strict reads compiles nothing).
        logger.error("[LINK-TLP-FAILED] stage=touched %s", ValueError.__name__)
        out.touched_failed = True
        out.seconds = time.monotonic() - t0
        return out
    for attempt in (1, 2):
        try:
            touched = read_touched(client, specs, run_start, refs, report_refs)
            break
        except Exception as e:  # noqa: BLE001 - named by its type
            if attempt == 1:
                logger.warning("[LINK-COMPILE-RETRY] touched nodes: %s; retrying the read once", error_for_log(e))
            else:
                logger.error("[LINK-TLP-FAILED] stage=touched %s", error_for_log(e))
                out.touched_failed = True
                out.touched_seconds = out.seconds = time.monotonic() - t0
                return out
    assert touched is not None
    if levels is not None:
        try:
            unforced = read_unforced_refs(client, specs, levels)
            touched = replace(touched, report_refs=touched.report_refs | unforced)
        except Exception as e:  # noqa: BLE001 - named by its type; the links it would name stay too closed
            logger.warning(
                "[LINK-COMPILE] the refs no longer read red could not be read: %s; their links stay red until the next "
                "settle or build",
                error_for_log(e),
            )
    out.touched_seconds = time.monotonic() - t0
    left_out: Mapping[str, Iterable[str]] = {}
    if rebuild_values is not None and levels is not None:
        rebuilt, left_out = rebuild_values(levels, touched.nodes)
        both = {*touched.nodes, *rebuilt}
        touched = replace(
            touched, nodes={label: touched.of(label) | frozenset(rebuilt.get(label, ())) for label in both}
        )
    out.touched = touched.size
    if not out.touched and not touched.reports and not touched.report_refs:
        # Nothing the reader declarations name changed: every visit set is empty, so no per-run value is read.
        for spec in specs:
            out.results.append(_finish(spec, CompileResult(kind=spec.label, pass_name="settle"), time.monotonic()))
        out.seconds = time.monotonic() - t0
        return out
    compiled = {label: ids - frozenset(left_out.get(label, ())) for label, ids in touched.nodes.items()}
    out.nodes = _compile_nodes(client, levels, compiled)
    first = {spec.kind: _settle_reads(client, spec, touched) for spec in specs if spec.visit_first}
    for spec in specs:
        values, visit, failure = first.get(spec.kind) or _settle_reads(client, spec, touched)
        error = failure if levels is not None else ValueError("no levels map")
        out.visited += len(visit)
        if error is not None or values is None:
            out.results.append(fail_kind(client, spec, visit, error or RuntimeError("no values"), pass_name="settle"))
            continue
        out.results.append(
            compile_kind(
                client,
                spec,
                {"link_levels": levels, **values},
                visit,
                report_phase_failed=report_phase_failed,
                pass_name="settle",
            )
        )
    gone = {label: compiled.get(label, frozenset()) & ids for label, ids in touched.removed.items()}
    if out.ok and any(gone.values()):
        # 2026-12-26: only now, with its links settled, a node another system created that lost its last record is its
        # creator's again: until then ``SOURCED_REMOVED_AT`` leads the next settle to it.
        out.nodes.ok &= _compile_nodes(client, levels, gone, release=True).ok
    out.seconds = time.monotonic() - t0
    return out


# --------------------------------------------------------------------------- #
# The alias and twin merges (2026-12-19, S2c, build spec S2-14)
# --------------------------------------------------------------------------- #


def merged_kinds(label: str) -> List[LinkKind]:
    """The registered kinds whose start or end label is *label* (the kinds a merge of *label* nodes touches)."""
    return [spec for spec in registered_kinds() if label in (spec.start, spec.end)]


def own_compiled_link(rel: str, node: str, other: str, direction: str) -> str:
    """Cypher predicate: *rel*, from *node* to *other* (``direction`` ``out``) or from *other* to *node* (``in``), is an
    own link of a compiled kind (``edgeguard_managed`` true, its type and the two end labels a kind's). The merge
    strategies never combine such a link (S2-14)."""
    parts = []
    for spec in registered_kinds():
        start, end = (node, other) if direction == "out" else (other, node)
        parts.append(f'(type({rel}) = "{spec.rel_type}" AND {start}:{spec.start} AND {end}:{spec.end})')
    kinds = " OR ".join(parts) or "false"
    return f"(coalesce({rel}.edgeguard_managed, false) = true AND ({kinds}))"


def merge_close_part(label: str) -> str:
    """Cypher, run in a merge batch's transaction before ``apoc.refactor.mergeNodes`` (S2-14, 0.8), with ``c`` (the
    canonical) and ``dups`` (its duplicates) bound, one row per group: per kind of ``merged_kinds(label)``, the own
    links of the kind that start or end at a node of the group. A duplicate's are deleted; a canonical's own link
    that a partner link of the kind beside it would join after the merge (it yields, O-C8), or that is a second own
    link of its pair (follow-up a), is deleted too; every other canonical own link takes the closed form (0.6.3,
    written only on a change). So the merge finds no own link of a compiled kind to combine. Columns, for the kind at
    index ``i``: ``_mc_s<i>`` (the element ids of the start nodes of the links the part deleted or closed, a
    duplicate's id read as the canonical's: the nodes the compile after the merge visits), ``_mc_d<i>`` (deleted),
    ``_mc_c<i>`` (closed) and ``_mc_y<i>`` (the canonical's own links among the deleted: a yield or a second own link);
    and ``_mc_id``, the canonical's element id (``mergeNodes`` keeps that node).

    The canonical's deleted links are deleted whatever ``EDGEGUARD_LINK_REMOVAL_MAX_SHARE`` says (share 0 or a refusal
    would close them, 0.6.1): a partner's link keeps its pair alone (the merge takes it aside,
    ``enrichment_jobs._partner_links_aside``), and ``mergeNodes`` (``mergeRels``) would combine two own links. They are
    counted (``_mc_y<i>``, the merge job's log line) and the rule is an owner question (2026-12-19, S2c review)."""
    parts = []
    carried: List[str] = []
    for i, spec in enumerate(merged_kinds(label)):
        t = spec.rel_type
        if spec.start == label:
            pattern = f"(_mc_g)-[_lc_r:{t} {{edgeguard_managed: true}}]->(_mc_o:{spec.end})"
            partner = (
                f"EXISTS {{ MATCH (_mc_p:{label})-[_lc_q:{t}]->(_mc_o) WHERE _mc_p IN _mc_all "
                "AND coalesce(_lc_q.edgeguard_managed, false) <> true }"
            )
            twin = (
                f"EXISTS {{ MATCH (c)-[_lc_dup:{t} {{edgeguard_managed: true}}]->(_mc_o) "
                "WHERE elementId(_lc_dup) < elementId(_lc_r) }"
            )
            start_id = "elementId(c)"
        else:
            pattern = f"(_mc_o:{spec.start})-[_lc_r:{t} {{edgeguard_managed: true}}]->(_mc_g)"
            partner = (
                f"EXISTS {{ MATCH (_mc_o)-[_lc_q:{t}]->(_mc_p:{label}) WHERE _mc_p IN _mc_all "
                "AND coalesce(_lc_q.edgeguard_managed, false) <> true }"
            )
            twin = (
                f"EXISTS {{ MATCH (_mc_o)-[_lc_dup:{t} {{edgeguard_managed: true}}]->(c) "
                "WHERE elementId(_lc_dup) < elementId(_lc_r) }"
            )
            start_id = "elementId(_mc_o)"
        parts.append(
            f"CALL (c, dups) {{ WITH c, [c] + dups AS _mc_all UNWIND _mc_all AS _mc_g MATCH {pattern} "
            f"WITH _lc_r, {start_id} AS _mc_s, _mc_g = c AS _mc_own, _mc_g <> c OR {partner} OR {twin} AS _mc_del "
            # Every decision is made before the first write (the eager collect): a deletion cannot change another's.
            f"WITH collect({{r: _lc_r, s: _mc_s, d: _mc_del, y: _mc_own AND _mc_del}}) AS _mc_rows "
            "UNWIND _mc_rows AS _mc_row "
            "WITH _mc_row.r AS _lc_r, _mc_row.s AS _mc_s, _mc_row.d AS _mc_del, _mc_row.y AS _mc_y "
            f"WITH _lc_r, _mc_s, _mc_del, _mc_y, CASE WHEN _mc_del THEN null ELSE {_closed('_lc_r')} END AS _lc_w "
            "CALL (_lc_r, _mc_del) { WITH _lc_r, _mc_del WHERE _mc_del DELETE _lc_r } "
            "CALL (_lc_r, _lc_w) { WITH _lc_r, _lc_w WHERE _lc_w IS NOT NULL SET _lc_r += _lc_w } "
            f"RETURN collect(DISTINCT _mc_s) AS _mc_s{i}, sum(CASE WHEN _mc_del THEN 1 ELSE 0 END) AS _mc_d{i}, "
            f"sum(CASE WHEN _mc_del THEN 0 ELSE 1 END) AS _mc_c{i}, "
            f"sum(CASE WHEN _mc_y THEN 1 ELSE 0 END) AS _mc_y{i} }} "
        )
        carried += [f"_mc_s{i}", f"_mc_d{i}", f"_mc_c{i}", f"_mc_y{i}"]
        parts.append("WITH c, dups, " + ", ".join(carried) + " ")
    return "".join(parts) + "WITH c, dups, elementId(c) AS _mc_id" + "".join(f", {x}" for x in carried) + " "


def merge_close_rows(label: str, rows: Iterable[Mapping[str, Any]]) -> Dict[str, Any]:
    """The rows of a statement that ends with ``merge_close_part(label)`` and returns its columns: ``canonicals``
    (element ids), and per kind label ``starts`` (element ids), ``deleted``, ``closed`` and ``canonical_deleted``."""
    specs = merged_kinds(label)
    out: Dict[str, Any] = {"canonicals": set(), "starts": {s.label: set() for s in specs}}
    out["deleted"] = dict.fromkeys(out["starts"], 0)
    out["closed"] = dict.fromkeys(out["starts"], 0)
    out["canonical_deleted"] = dict.fromkeys(out["starts"], 0)
    for row in rows:
        if row.get("_mc_id"):
            out["canonicals"].add(str(row["_mc_id"]))
        for i, spec in enumerate(specs):
            out["starts"][spec.label].update(str(x) for x in row.get(f"_mc_s{i}") or [] if x)
            out["deleted"][spec.label] += _int(row, f"_mc_d{i}")
            out["closed"][spec.label] += _int(row, f"_mc_c{i}")
            out["canonical_deleted"][spec.label] += _int(row, f"_mc_y{i}")
    return out


def compile_after_merge(
    client: Any, label: str, canonicals: Iterable[str], starts: Mapping[str, Iterable[str]]
) -> List[CompileResult]:
    """The compile after an alias or twin merge of *label* nodes (S2-14, 0.8): per kind of ``merged_kinds(label)``, a
    pass over the merged nodes (*canonicals*, element ids: the visit set of a touched node of *label*, ``visit_set``,
    with the kind's lookups; not a sync run's touched nodes, so ``ATTRIBUTED_TO`` keeps its narrow lookups here, not
    the whole kind of the sync's settle: 2026-12-19, S2c) and the start nodes of their former own links (*starts*, per
    kind label). The levels map and the kind's per-run values are read first; a kind that cannot start closes the own
    links of what it has (``fail_kind``). The pass is named ``settle`` (a pass over a visit set). Never raises for a
    failure of the graph: each result says it (``ok``).

    First the node compile over the merged nodes (``node_view``), so a node's ``tlp`` and lists come from the records it
    now has, not from the merge strategies; a failure of it is a result of its own (``<label> node view``).

    2026-12-21: when the map holds forced refs (``LinkLevels.forced``), every registered kind is compiled, *label* an
    end of it or not, and visits the own links that cite one too (``Touched.report_refs``). A merged edge carries the
    refs of all its nodes' edges, so a corrupt entry one of them held reads more refs red in the whole graph than
    before the merge."""
    nodes = frozenset(str(x) for x in canonicals if x)
    out: List[CompileResult] = []
    levels: Optional[link_tlp.LinkLevels] = None
    levels_error: Optional[BaseException] = None
    try:
        levels = client.read_link_levels()
    except Exception as e:  # noqa: BLE001 - every kind fails its plan (0.8)
        levels_error = e
    forced = frozenset(levels.forced) if levels is not None else frozenset()
    touched = Touched(nodes={label: nodes}, report_refs=forced)
    if nodes and not _compile_nodes(client, levels, {label: nodes}).ok:
        out.append(CompileResult(kind=f"{label} node view", pass_name="settle", ok=False, failed=["nodes"]))
    for spec in registered_kinds() if forced else merged_kinds(label):
        former = {str(x) for x in starts.get(spec.label, ()) if x}
        error: Optional[BaseException] = levels_error
        values: Optional[Dict[str, Any]] = None
        if error is None:
            try:
                values = dict(spec.read_params(client)) if spec.read_params is not None else {}
            except Exception as e:  # noqa: BLE001 - a plan-pass failure of the kind (0.8)
                error = e
        try:
            visit = set(visit_set(client, spec, touched, values)) | former
        except Exception as e:  # noqa: BLE001 - the kind closes what it has
            error = error or e
            visit = set(_visit_without_values(client, spec, touched, values)) | former
        if error is not None or values is None or levels is None:
            out.append(fail_kind(client, spec, sorted(visit), error or RuntimeError("no values"), pass_name="settle"))
            continue
        out.append(compile_kind(client, spec, {"link_levels": levels, **values}, sorted(visit), pass_name="settle"))
    return out


# --------------------------------------------------------------------------- #
# The debug entry (S2-2.3)
# --------------------------------------------------------------------------- #


def debug_kind(
    client: Any,
    kind: Union[link_tlp.Kind, LinkKind],
    params: Mapping[str, Any],
    ids: Optional[Iterable[str]] = None,
) -> List[Dict[str, Any]]:
    """The assertions and the derived fields per stated pair, without writing (S2-2.3: conformance tests, check
    18e). *ids*: start node element ids; None for every outer row of the build. One dict per pair: ``start``,
    ``start_uuid``, ``end``, ``end_uuid`` (null for a sector not in the graph), ``assertions``, ``derived`` (the
    fields of ``link_tlp.DERIVED_FIELDS``), ``unjoined``, ``partner`` (a partner link holds the pair). Raises on a
    failed read."""
    spec = get_kind(kind)
    base = _with_kind_params(client, spec, _cypher_params(spec, params))
    if ids is None:
        ids = [str(r["id"]) for r in _run(client, outer_statement(spec), base) if r.get("id")]
    out: List[Dict[str, Any]] = []
    statement = debug_statement(spec)
    malformed = 0
    for batch in _chunks(sorted({str(x) for x in ids if x}), spec.batch):
        batch_params = _batch_params(client, spec, {**base, "lc_ids": batch})
        rows, skipped = _run_entries(client, spec, statement, batch_params, count=True)
        malformed += skipped
        out.extend(dict(r) for r in rows)
    _note_batch_malformed(spec, malformed)
    return out


# --------------------------------------------------------------------------- #
# Check 18e links_match_their_records (S2-10; 2026-12-19, S2b)
# --------------------------------------------------------------------------- #

LINK_CHECK_DEFECTS: Tuple[str, ...] = link_tlp.LINK_CHECK_DEFECTS
LINK_CHECK_EXAMPLES = 5


def _field_differs(rel: str, new: str, var: str) -> str:
    """Cypher: the derived fields whose stored value on *rel* is not the derived one in *new*, in value or in
    ``valueType`` (the change test of graft 4, per field), as a list of field names."""
    fields = "[" + ", ".join(f'"{f}"' for f in link_tlp.DERIVED_FIELDS) + "]"
    return (
        f"[{var} IN {fields} WHERE NOT coalesce(valueType({rel}[{var}]) = valueType({new}[{var}]) "
        f"AND {rel}[{var}] = {new}[{var}], {rel}[{var}] IS NULL AND {new}[{var}] IS NULL)]"
    )


def check_statement(spec: LinkKind) -> str:
    """Check 18e's read over one batch of start nodes (S2-10, read only): the debug entry's pairs (the generators and
    the derive, ``_pair_rows`` as ``debug_statement`` reads them) compared with the stored links of the kind. Per
    stated pair: ``missing`` when neither an own nor a partner link joins it, ``differs`` when the own link's
    derived fields are not the derive (nulls and value types included; times left out), ``beside_partner`` when an
    own link sits on a pair a partner link holds (it should have yielded, O-C8). Per own link to an end no generator
    states: ``beside_partner`` when a partner link joins the pair, else ``stale``. One row: ``nodes``, ``pairs``,
    ``own_links`` (the own links of the batch's nodes), per class its count and up to ``LINK_CHECK_EXAMPLES``
    examples (``<start uuid> -> <end uuid>``), and ``differs_fields`` (per differing link, the field names)."""
    t, s, end = spec.rel_type, spec.start, spec.end
    ex = 'coalesce(n.uuid, "?") + " -> " + coalesce(_lc_e.uuid, "?")'
    stated = (
        "UNWIND _lc_pairs AS _lc_x "
        "WITH n, _lc_x.e AS _lc_e, _lc_x.v AS _lc_v, _lc_x.h AS _lc_h "
        f"OPTIONAL MATCH (n)-[_lc_r:{t} {{edgeguard_managed: true}}]->(_lc_e) "
        f"WHERE NOT {_second_own(spec, '_lc_r', 'n', '_lc_e')} "
        f"WITH n, _lc_e, _lc_h, _lc_r, CASE WHEN _lc_r IS NULL THEN [] ELSE {_field_differs('_lc_r', '_lc_v', '_lc_f')} "
        "END AS _lc_fs "
        'RETURN CASE WHEN _lc_h AND _lc_r IS NOT NULL THEN "beside_partner" WHEN _lc_h THEN null '
        'WHEN _lc_r IS NULL THEN "missing" WHEN size(_lc_fs) > 0 THEN "differs" ELSE null END AS _lc_d, '
        f"{ex} AS _lc_ex, _lc_fs, CASE WHEN _lc_r IS NULL THEN 0 ELSE 1 END AS _lc_o "
    )
    unstated = (
        f"MATCH (n)-[_lc_r:{t} {{edgeguard_managed: true}}]->(_lc_e:{end}) "
        f"WHERE NOT elementId(_lc_e) IN [_lc_x IN _lc_pairs WHERE _lc_x.e IS NOT NULL | elementId(_lc_x.e)] "
        f"OR {_second_own(spec, '_lc_r', 'n', '_lc_e')} "
        f'RETURN CASE WHEN {_partner_held(spec, "n", "_lc_e")} THEN "beside_partner" ELSE "stale" END AS _lc_d, '
        f"{ex} AS _lc_ex, [] AS _lc_fs, 1 AS _lc_o "
    )
    counts = ", ".join(
        f'size([_lc_y IN _lc_all WHERE _lc_y.d = "{d}"]) AS {d}, '
        f'[_lc_y IN _lc_all WHERE _lc_y.d = "{d}" | _lc_y.x][..{LINK_CHECK_EXAMPLES}] AS {d}_examples'
        for d in LINK_CHECK_DEFECTS
    )
    return (
        f"UNWIND $lc_ids AS _lc_id MATCH (n:{s}) WHERE elementId(n) = _lc_id "
        + _pairs_collect(spec, write=False)
        + "OPTIONAL CALL (n, _lc_pairs) { "
        + stated
        + "UNION ALL "
        + unstated
        + "} "
        "WITH n, size(_lc_pairs) AS _lc_np, sum(coalesce(_lc_o, 0)) AS _lc_no, "
        "collect(CASE WHEN _lc_d IS NOT NULL THEN {d: _lc_d, x: _lc_ex, f: _lc_fs} END) AS _lc_ds "
        "WITH count(n) AS nodes, sum(_lc_np) AS pairs, sum(_lc_no) AS own_links, "
        "reduce(_lc_a = [], _lc_l IN collect(_lc_ds) | _lc_a + _lc_l) AS _lc_all "
        f"RETURN nodes, pairs, own_links, {counts}, "
        '[_lc_y IN _lc_all WHERE _lc_y.d = "differs" | _lc_y.f] AS differs_fields'
    )


def check_kind(client: Any, kind: Union[link_tlp.Kind, LinkKind], params: Mapping[str, Any]) -> Dict[str, Any]:
    """Check 18e for one kind (S2-10, read only): the kind's per-run values (read as a compile reads them), its
    outer rows (every start node with a generator input or an own link), the own links of the kind (one count), then
    ``check_statement`` per batch. Returns ``kind``, ``nodes``, ``pairs``, ``own`` (every own link of the kind),
    ``own_links`` (those the batches saw), per class of ``LINK_CHECK_DEFECTS`` its count and examples (at most
    ``LINK_CHECK_EXAMPLES``), ``differs_fields`` (field -> links) and ``seconds``. Counts, field names and node
    uuids only. Raises on a failed read; the caller judges a missing count."""
    spec = get_kind(kind)
    t0 = time.monotonic()
    base = _with_kind_params(client, spec, _cypher_params(spec, params))
    ids = [str(r["id"]) for r in _run(client, outer_statement(spec), base) if r.get("id")]
    own_rows = _run(client, own_count_statement(spec), {})
    out: Dict[str, Any] = {
        "kind": spec.label,
        "nodes": 0,
        "pairs": 0,
        "own": own_rows[0].get("own") if own_rows else None,
        "own_links": 0,
        **{d: 0 for d in LINK_CHECK_DEFECTS},
        **{f"{d}_examples": [] for d in LINK_CHECK_DEFECTS},
        "differs_fields": {},
    }
    statement = check_statement(spec)
    fields: Dict[str, int] = {}
    malformed = 0
    for batch in _chunks(sorted(set(ids)), spec.batch):
        batch_params = _batch_params(client, spec, {**base, "lc_ids": batch})
        rows, skipped = _run_entries(client, spec, statement, batch_params, count=True)
        malformed += skipped
        row = rows[0] if rows else {}
        for key in ("nodes", "pairs", "own_links", *LINK_CHECK_DEFECTS):
            value = row.get(key)
            if out.get(key) is None or not isinstance(value, int) or isinstance(value, bool):
                out[key] = None
            else:
                out[key] += value
        for d in LINK_CHECK_DEFECTS:
            room = LINK_CHECK_EXAMPLES - len(out[f"{d}_examples"])
            out[f"{d}_examples"].extend([str(x) for x in row.get(f"{d}_examples") or []][: max(room, 0)])
        for names in row.get("differs_fields") or []:
            for name in names or []:
                fields[str(name)] = fields.get(str(name), 0) + 1
    _note_batch_malformed(spec, malformed)
    out["differs_fields"] = dict(sorted(fields.items()))
    out["seconds"] = round(time.monotonic() - t0, 1)
    return out


# The real kinds (2026-12-19, S2b): imported last, so ``link_kinds`` finds every name above when it registers them.
import link_kinds  # noqa: E402,F401
