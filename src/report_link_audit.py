"""Report links against the records MISP holds (2026-11-28): the comparison behind acceptance check 17p
(``scripts/verify_fresh_baseline.py --misp``) and ``scripts/verify_report_links.py`` (build spec PR5-9).

Two independent ways to see whether a report's links are right:

* **The plan** (a ``ThreatReport``'s and a ``VulnerabilityAdvisory``'s links alike). A record read from MISP
  (``misp_report_reader``) is planned again (``report_links.plan_links``, the sync's own rules for the record's label,
  with a link context read from the graph and the node's TLP and MISP events, as the sync plans it) and compared per
  link type with the report's EdgeGuard ``source_report`` links: a planned target that is a node
  but has no link is ``missing``, a link to a target the plan does not name is ``extra``, and a planned and linked
  REPORTS_ACTOR / REPORTS_MALWARE target whose link's ``cited_names`` are not the plan's (the list, its order included;
  none and an empty list alike) is a ``cited_names`` difference (2026-11-28: the names resolve against the graph, so an
  enrichment merge that moved the link must cite what the plan cites after it). Such a link counts as compared
  (``cited_names_compared``) when the plan or the link cites a name; a link where neither does compares none against
  none and is not counted, so a run that compared no name shows 0 (a restricted report's plan cites none: its links
  count only when one holds names, which is also a difference). A link whose ``link_version`` is not
  the plan's is counted (``stale_versions``: the rules or the record moved since the link write; the next sync
  rebuilds it), not judged. ``unresolved`` is counted, not judged: the stated members of the type that none of the
  report's links stands for, counted as the sync counts the node's ``unresolved_<kind>`` (``unresolved_members``:
  ``report_links.linked_counters``). It counts per stated member, not per planned target: a member is resolved when
  one of its planned targets is linked (a family named with its ATT&CK software id plans its name and its base name;
  several stated actor names can resolve to one actor), and a member with no planned target (a placeholder family, an
  actor name no node has) is unresolved. A member whose target is a node without a link is unresolved and ``missing``.
  On links as the last sync wrote them it equals the node's ``unresolved_<kind>``. A planned target without an
  EdgeGuard link that a partner's edge of the type joins to the report (one without ``edgeguard_managed``,
  ``PARTNER_EDGE_QUERIES``) is counted apart (``partner_edge``), not as ``missing``, and not judged: the link writer
  leaves that pair to the partner on purpose, and the sync counts its member unresolved (2026-11-28).
* **The citations** (the oracle; OTX records only). An OTX indicator's ``alienvault_otx`` ``SOURCED_FROM`` cites the pulses whose
  attributes MISP stored for it (``source_refs``, from the items' own sync): a different path from the record's lists.
  Per uncapped report, its REPORTS_INDICATOR / REPORTS_CVE links are compared with the Indicator and CVE nodes that
  cite it, and each difference is explained or is a defect. A linked member the node does not cite: a value MISP held
  already from another pulse or source when this pulse listed it (``cross_event_dedup``: MISP keeps the first
  attribute; an event not synced yet looks the same) or a node citing the most pulses an attribute carries
  (``beyond_cap``, 1 + 500); a linked member the record does not list is a defect. A citing node without a link: a
  member the record lists in another case only (``url_fold``), a revised record that no longer lists it
  (``revision``: MISP keeps the attributes of every version, build spec B3) or a partner's link of the pair
  (``partner_edge``); one the record lists, or an unrevised record that never listed it, is a defect.

Ids, keys and counts only: no stated name, title or text reaches a result. Imports ``report_links`` (``config`` is
read when a record's sectors are planned).
"""

from __future__ import annotations

import hashlib
from typing import Any, Dict, Iterable, List, Mapping, NamedTuple, Optional, Sequence, Set, Tuple

import report_graph_checks as rgc
import report_links
from graph_member_keys import record_cve_key, record_pair_key

# An attribute's OTX_META cites its own pulse and at most 500 more (``misp_writer._MAX_REPORT_IDS``, pinned by a
# test): a node citing this many pulses may lack the citation of a later one.
CITATION_REFS_CAP = 501
# 17p judges every capped and every restricted record and this many others (the first by the sha256 of the ref).
SAMPLE_OTHERS = 50

Key = Tuple[Any, ...]


def sample_order(record_ref: str) -> str:
    """The order 17p samples records in: the sha256 of the record ref (stable, independent of MISP's order)."""
    return hashlib.sha256(record_ref.encode("utf-8")).hexdigest()


def target_key(rel_type: str, row: Mapping[str, Any]) -> Key:
    """The key of a planned row's target, in the order of ``report_graph_checks.LINK_TARGET_KEYS``."""
    return tuple(row.get(field) for _prop, field in report_links.LINK_TARGETS[rel_type].keys)


class TypeDiff(NamedTuple):
    """One link type of one record: planned targets, links, the differences (keys) and the unresolved members."""

    planned: int
    linked: int
    missing: List[Key]
    extra: List[Key]
    # 2026-11-28: the stated members none of the report's links stands for, as the sync counts them
    # (``unresolved_members``: the node's ``unresolved_<kind>``); a count of members, not of planned targets.
    unresolved: int
    stale_versions: int
    # 2026-11-28: the planned and linked targets whose link cites other names than the plan (``CITED_NAME_TYPES``).
    cited_names: Tuple[Key, ...] = ()
    # 2026-11-28: the planned targets without a link that are no node (``verify_report_links.py``'s case-duplicate
    # diagnostic reads the indicator keys among them).
    without_node: Tuple[Key, ...] = ()
    # 2026-11-28: the planned targets without an EdgeGuard link that a partner's edge of the type joins to the report
    # (the link writer leaves the pair to the partner); counted apart from ``missing``, not judged.
    partner_edge: Tuple[Key, ...] = ()
    # 2026-11-29: the planned and linked targets whose ``cited_names`` were compared with names on at least one side
    # (the plan's or the link's; ``CITED_NAME_TYPES`` only): a run that compared no name shows 0.
    cited_names_compared: int = 0


# The link types whose ``cited_names`` 17p and ``verify_report_links.py`` compare with the plan: the stated names a
# link cites depend on the graph the names resolved against (``report_links.MERGED_CITED_TYPES``); the other cited
# lists (``cited_ids``, ``cited_industries``) are in the type's ``link_version`` already.
CITED_NAME_TYPES: Tuple[str, ...] = (report_links.REPORTS_MALWARE, report_links.REPORTS_ACTOR)


def planned_keys(plan: report_links.ReportLinkPlan) -> Dict[str, Set[Key]]:
    return {t: {target_key(t, row) for row in links.rows} for t, links in plan.types.items()}


def links_by_type(rows: Iterable[Mapping[str, Any]]) -> Dict[str, List[Tuple[Key, Any]]]:
    """``RECORD_LINKS_QUERY`` rows of one record -> type -> [(key, link_version)] (a row without a link is skipped)."""
    out: Dict[str, List[Tuple[Key, Any]]] = {}
    for row in rows:
        rel_type = row.get("type")
        key = row.get("key")
        if isinstance(rel_type, str) and isinstance(key, (list, tuple)):
            out.setdefault(rel_type, []).append((tuple(key), row.get("link_version")))
    return out


def cited_names_by_type(rows: Iterable[Mapping[str, Any]]) -> Dict[str, Dict[Key, Any]]:
    """``RECORD_LINKS_QUERY`` rows of one record -> type -> {key: the link's ``cited_names``}, for
    ``CITED_NAME_TYPES``."""
    out: Dict[str, Dict[Key, Any]] = {}
    for row in rows:
        rel_type = row.get("type")
        key = row.get("key")
        if rel_type in CITED_NAME_TYPES and isinstance(key, (list, tuple)):
            out.setdefault(str(rel_type), {})[tuple(key)] = row.get("cited_names")
    return out


def _cited(value: Any) -> Any:
    """A ``cited_names`` value as compared: a list as a list (none and an empty list are both None); any other stored
    value (a scalar APOC's ``combine`` left) as itself, so it differs from every planned list."""
    if value is None or (isinstance(value, (list, tuple)) and not value):
        return None
    return list(value) if isinstance(value, (list, tuple)) else value


def names_compared(stored: Any, planned: Any) -> bool:
    """Whether comparing a link's ``cited_names`` (*stored*) with the plan's (*planned*) compares a name: one side or
    both cite one. Both none (or empty) is no comparison of names, only of none against none."""
    return _cited(stored) is not None or _cited(planned) is not None


def unresolved_members(links: report_links.TypeLinks, linked: Set[Key]) -> int:
    """The sync's ``unresolved_<kind>`` of one type of a record (*links*, the type's part of its plan), read from the
    report's links (*linked*: the target keys it links): ``report_links.linked_counters`` given the members of the
    planned rows whose target is linked, as the link writer gives it the members of the rows it linked. Per stated
    member: a member is resolved when one of its planned targets is linked, and a member with no planned target
    (``TypeLinks.unresolvable``: a placeholder family, an actor name no node has) is unresolved."""
    rel_type = links.rel_type
    members = [row.get("members") for row in links.rows if target_key(rel_type, row) in linked]
    return report_links.linked_counters(links, members, len(members))[report_links.unresolved_key(rel_type)]


def unlinked_planned(
    plans: Iterable[report_links.ReportLinkPlan], links: Mapping[str, Mapping[str, List[Tuple[Key, Any]]]]
) -> Dict[str, Set[Key]]:
    """Per type, the planned targets without a link: whether each is a node is read next (``TARGETS_EXIST_QUERIES``)."""
    out: Dict[str, Set[Key]] = {}
    for plan in plans:
        linked = links.get(plan.record_ref) or {}
        for rel_type, keys in planned_keys(plan).items():
            have = {k for k, _v in linked.get(rel_type) or []}
            out.setdefault(rel_type, set()).update(keys - have)
    return out


def unlinked_node_pairs(
    plans: Iterable[report_links.ReportLinkPlan],
    links: Mapping[str, Mapping[str, List[Tuple[Key, Any]]]],
    existing: Mapping[str, Set[Key]],
) -> Dict[str, List[Dict[str, Any]]]:
    """Per type, the planned targets without a link that are nodes (*existing*), as ``{"ref", "key"}`` pairs: whether
    a partner's edge joins each to its report is read next (``PARTNER_EDGE_QUERIES``). Types without one are left
    out."""
    out: Dict[str, List[Dict[str, Any]]] = {}
    for plan in plans:
        linked = links.get(plan.record_ref) or {}
        for rel_type, keys in planned_keys(plan).items():
            have = {k for k, _v in linked.get(rel_type) or []}
            nodes = existing.get(rel_type) or set()
            pairs = [{"ref": plan.record_ref, "key": list(k)} for k in sorted(keys - have, key=repr) if k in nodes]
            if pairs:
                out.setdefault(rel_type, []).extend(pairs)
    return out


def partner_edges_by_ref(rows_by_type: Mapping[str, Iterable[Mapping[str, Any]]]) -> Dict[str, Dict[str, Set[Key]]]:
    """``PARTNER_EDGE_QUERIES`` rows per type -> record ref -> type -> the target keys a partner's edge joins to it."""
    out: Dict[str, Dict[str, Set[Key]]] = {}
    for rel_type, rows in rows_by_type.items():
        for row in rows:
            ref = row.get("record_ref")
            key = row.get("key")
            if isinstance(ref, str) and isinstance(key, (list, tuple)):
                out.setdefault(ref, {}).setdefault(rel_type, set()).add(tuple(key))
    return out


def compare_plan(
    plan: report_links.ReportLinkPlan,
    links: Mapping[str, List[Tuple[Key, Any]]],
    existing: Mapping[str, Set[Key]],
    cited: Optional[Mapping[str, Mapping[Key, Any]]] = None,
    partner: Optional[Mapping[str, Set[Key]]] = None,
) -> Dict[str, TypeDiff]:
    """The record's links per type against its plan; *existing*: per type, the planned targets that are nodes;
    *cited*: the links' ``cited_names`` (``cited_names_by_type``), compared for ``CITED_NAME_TYPES`` when given;
    *partner*: per type, the targets a partner's edge joins to the report (``partner_edges_by_ref`` of the record),
    counted as ``partner_edge`` and not as ``missing`` when the report has no EdgeGuard link to them.
    ``unresolved``: the type's members no link stands for, as the sync counts them (``unresolved_members``).
    ``cited_names_compared``: the planned and linked targets whose comparison compared a name (``names_compared``)."""
    out: Dict[str, TypeDiff] = {}
    for rel_type, keys in planned_keys(plan).items():
        have = links.get(rel_type) or []
        linked = {k for k, _v in have}
        missing = keys - linked
        joined = (partner or {}).get(rel_type) or set()
        nodes = existing.get(rel_type) or set()
        partner_edge = sorted((k for k in missing if k in joined), key=repr)
        missing_nodes = sorted((k for k in missing if k in nodes and k not in joined), key=repr)
        without_node = sorted((k for k in missing if k not in nodes and k not in joined), key=repr)
        cited_differ: List[Key] = []
        names_seen = 0
        if cited is not None and rel_type in CITED_NAME_TYPES:
            stored = cited.get(rel_type) or {}
            for row in plan.types[rel_type].rows:
                key = target_key(rel_type, row)
                if key not in linked:
                    continue
                if names_compared(stored.get(key), row.get("cited_names")):
                    names_seen += 1
                if _cited(stored.get(key)) != _cited(row.get("cited_names")):
                    cited_differ.append(key)
        out[rel_type] = TypeDiff(
            planned=len(keys),
            linked=len(linked),
            missing=missing_nodes,
            extra=sorted(linked - keys, key=repr),
            unresolved=unresolved_members(plan.types[rel_type], linked),
            stale_versions=sum(1 for _k, v in have if v != plan.version_of(rel_type)),
            cited_names=tuple(sorted(cited_differ, key=repr)),
            without_node=tuple(without_node),
            partner_edge=tuple(partner_edge),
            cited_names_compared=names_seen,
        )
    return out


def differs(per_type: Mapping[str, TypeDiff]) -> bool:
    """Whether a record's links differ from its plan: a missing or an extra link, or a ``cited_names`` difference (a
    target a partner's edge joins, ``partner_edge``, is no difference)."""
    return any(d.missing or d.extra or d.cited_names for d in per_type.values())


def select_sample(
    refs: Iterable[str], nodes: Mapping[str, Mapping[str, Any]], *, others: int = SAMPLE_OTHERS
) -> Dict[str, List[str]]:
    """17p's sample of *refs* (records MISP holds whose EdgeGuard node's links are written; *nodes* by ref): every
    capped record (``indicator_count > indicators_listed``), every restricted one (a node TLP not white, clear or
    green) and the first *others* of the rest by ``sample_order``."""
    capped: List[str] = []
    restricted: List[str] = []
    rest: List[str] = []
    for ref in sorted(set(refs)):
        node = nodes.get(ref) or {}
        if _whole(node.get("indicator_count")) > _whole(node.get("indicators_listed")):
            capped.append(ref)
        elif node.get("tlp") not in rgc.PUBLIC_TLP:
            restricted.append(ref)
        else:
            rest.append(ref)
    return {"capped": capped, "restricted": restricted, "others": sorted(rest, key=sample_order)[: max(0, others)]}


def select_label_samples(
    refs: Iterable[str], nodes: Mapping[str, Mapping[str, Any]], *, others: int = SAMPLE_OTHERS
) -> Dict[str, List[str]]:
    """``select_sample`` per report label (the node's ``label``: ``ThreatReport``, ``VulnerabilityAdvisory``), the
    groups joined: every capped and every restricted record of each label and the first *others* of the rest of each
    label, so that the advisories are sampled however many OTX records there are (2026-11-28)."""
    by_label: Dict[Any, List[str]] = {}
    for ref in refs:
        by_label.setdefault((nodes.get(ref) or {}).get("label"), []).append(ref)
    out: Dict[str, List[str]] = {"capped": [], "restricted": [], "others": []}
    for label in sorted(by_label, key=str):
        for group, chosen in select_sample(by_label[label], nodes, others=others).items():
            out[group].extend(chosen)
    return out


def _whole(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) else 0


def plan_record(
    record: Mapping[str, Any], node: Mapping[str, Any], ctx: report_links.LinkContext
) -> report_links.ReportLinkPlan:
    """The plan the sync makes of *record* for its *node* (the node's TLP and MISP events, ``_write_planned_report_links``)."""
    return report_links.plan_links(record, ctx, tlp=node.get("tlp"), misp_event_ids=node.get("misp_event_ids") or ())


def type_counts(rel_type: str, d: TypeDiff) -> Dict[str, int]:
    """One type of one record as counts: planned targets, links, missing, extra, unresolved members (as the sync
    counts them), stale versions, ``cited_names`` differences, planned targets a partner's edge joins
    (``partner_edge``) and, for ``CITED_NAME_TYPES`` only, the links whose names were compared
    (``cited_names_compared``). Counts only."""
    counts = {
        "planned": d.planned,
        "linked": d.linked,
        "missing": len(d.missing),
        "extra": len(d.extra),
        "unresolved": d.unresolved,
        "stale_versions": d.stale_versions,
        "cited_names": len(d.cited_names),
        "partner_edge": len(d.partner_edge),
    }
    if rel_type in CITED_NAME_TYPES:
        counts["cited_names_compared"] = d.cited_names_compared
    return counts


def cited_names_compared(diffs: Mapping[str, Mapping[str, TypeDiff]]) -> Dict[str, int]:
    """Per ``CITED_NAME_TYPES`` type (each present, 0 when none), the links whose ``cited_names`` were compared with a
    name on one side at least, over every record: 0 means the run compared no name, so its ``cited_names`` of 0 says
    nothing. Never fewer than the ``cited_names`` differences: a difference has a name on one side."""
    out = dict.fromkeys(CITED_NAME_TYPES, 0)
    for per_type in diffs.values():
        for rel_type, d in per_type.items():
            if rel_type in out:
                out[rel_type] += d.cited_names_compared
    return out


def diff_totals(diffs: Mapping[str, Mapping[str, TypeDiff]]) -> Dict[str, Dict[str, int]]:
    """Per type: records compared and the sums of ``type_counts`` (``cited_names_compared`` on ``CITED_NAME_TYPES``
    only)."""
    totals: Dict[str, Dict[str, int]] = {}
    for per_type in diffs.values():
        for rel_type, d in per_type.items():
            counts = type_counts(rel_type, d)
            t = totals.setdefault(rel_type, {"records": 0, **dict.fromkeys(counts, 0)})
            t["records"] += 1
            for name, value in counts.items():
                t[name] += value
    return totals


def records_with_differences(diffs: Mapping[str, Mapping[str, TypeDiff]]) -> List[str]:
    return sorted(ref for ref, per_type in diffs.items() if differs(per_type))


def sample_verdict(
    diffs: Mapping[str, Mapping[str, TypeDiff]],
    sample: Mapping[str, Sequence[str]],
    *,
    not_planned: int = 0,
) -> Tuple[Optional[bool], Dict[str, Any]]:
    """17p, the plan half: fails when a sampled record has a missing or an extra link of a type, or a link citing
    other names than its plan (``cited_names``), or a record could not be planned (*not_planned*); informational when
    nothing was sampled. A planned target a partner's edge joins (``partner_edge``) is counted, not judged.
    ``cited_names_compared`` (before ``by_type``, so the acceptance script's 300-character text line shows it): per
    ``CITED_NAME_TYPES`` type, the links whose names were compared. Ids and counts only."""
    differing = records_with_differences(diffs)
    detail: Dict[str, Any] = {
        "sampled": {group: len(refs) for group, refs in sample.items()},
        "compared": len(diffs),
        "cited_names_compared": cited_names_compared(diffs),
        "by_type": diff_totals(diffs),
        "records_with_differences": len(differing),
        "examples": [
            {
                "record_ref": ref,
                **{
                    t: {"missing": len(d.missing), "extra": len(d.extra), "cited_names": len(d.cited_names)}
                    for t, d in diffs[ref].items()
                    if d.missing or d.extra or d.cited_names
                },
            }
            for ref in differing[:10]
        ],
        "not_planned": not_planned,
    }
    if not diffs and not not_planned:
        detail["note"] = "not exercised: no record of MISP has an EdgeGuard report node whose links are written"
    return rgc.set_verdict(len(differing) + not_planned, len(diffs) + not_planned), detail


# --------------------------------------------------------------------------- #
# The oracle: links against the items' citations
# --------------------------------------------------------------------------- #

ORACLE_REASONS: Tuple[str, ...] = ("cross_event_dedup", "beyond_cap", "url_fold", "revision", "partner_edge")
ORACLE_DEFECTS: Tuple[str, ...] = ("linked_not_listed", "listed_not_linked", "cited_not_listed")


class _Listed(NamedTuple):
    indicators: Set[Key]
    cves: Set[str]
    folded: Set[Key]  # (indicator type, lower-case value) of the keys, and ("*", lower-case value) of the raw values


def _listed(record: Mapping[str, Any]) -> _Listed:
    indicators: Set[Key] = set()
    folded: Set[Key] = set()
    for pair in record.get("indicators") or []:
        if not isinstance(pair, (list, tuple)) or len(pair) != 2 or not isinstance(pair[1], str):
            continue
        misp_type, value = pair
        folded.add(("*", value.strip().lower()))
        if misp_type == "vulnerability":
            continue
        key = record_pair_key(misp_type, value)
        if key is not None:
            indicators.add(tuple(key))
            folded.add((key[0], str(key[1]).lower()))
    cves = {c for c in (record_cve_key(v) for v in record.get("cve_ids") or []) if c}
    return _Listed(indicators, cves, folded)


def _is_listed(member: Mapping[str, Any], listed: _Listed) -> bool:
    key = tuple(member.get("key") or ())
    if member.get("node") == "CVE":
        return bool(key) and key[0] in listed.cves
    return key in listed.indicators


def _folds(member: Mapping[str, Any], listed: _Listed) -> bool:
    key = tuple(member.get("key") or ())
    if member.get("node") == "CVE" or len(key) != 2 or not isinstance(key[1], str):
        return False
    lowered = key[1].lower()
    return (key[0], lowered) in listed.folded or ("*", lowered) in listed.folded


def explain_linked_not_cited(member: Mapping[str, Any], listed: _Listed) -> str:
    """Why a report links a member whose node does not cite it: a reason of ``ORACLE_REASONS`` or a defect."""
    if not _is_listed(member, listed) and not _folds(member, listed):
        return "linked_not_listed"
    if _whole(member.get("refs")) >= CITATION_REFS_CAP:
        return "beyond_cap"
    return "cross_event_dedup"


def explain_cited_not_linked(member: Mapping[str, Any], listed: _Listed, record: Mapping[str, Any]) -> str:
    """Why a node cites a report that does not link it: a reason of ``ORACLE_REASONS`` or a defect."""
    if member.get("partner_edge") is True:
        return "partner_edge"
    if _is_listed(member, listed):
        return "listed_not_linked"
    if _folds(member, listed):
        return "url_fold"
    if _whole(record.get("revision")) > 1:
        return "revision"
    return "cited_not_listed"


def oracle_verdict(
    judged: Iterable[str],
    records: Mapping[str, Mapping[str, Any]],
    linked_rows: Iterable[Mapping[str, Any]],
    cited_rows: Iterable[Mapping[str, Any]],
) -> Tuple[Optional[bool], Dict[str, Any]]:
    """17p, the oracle: *judged* the uncapped EdgeGuard reports whose links are written and whose record MISP holds
    (*records*: ref -> the record), *linked_rows* / *cited_rows* the rows of ``ORACLE_LINKED_QUERY`` /
    ``ORACLE_CITED_QUERY``. Fails on an unexplained difference; informational without a judged report."""
    judged_refs = sorted({r for r in judged if r in records})
    judged_set = set(judged_refs)
    reasons = {name: 0 for name in ORACLE_REASONS}
    defects = {name: 0 for name in ORACLE_DEFECTS}
    differing: Set[str] = set()
    defect_refs: Dict[str, Set[str]] = {name: set() for name in ORACLE_DEFECTS}
    listed_of: Dict[str, _Listed] = {}

    def listed(ref: str) -> _Listed:
        if ref not in listed_of:
            listed_of[ref] = _listed(records[ref])
        return listed_of[ref]

    linked_total = cited_total = 0
    for row in linked_rows:
        ref = row.get("record_ref")
        if ref not in judged_set:
            continue
        linked_total += _whole(row.get("linked"))
        for member in row.get("not_cited") or []:
            differing.add(str(ref))
            why = explain_linked_not_cited(member, listed(str(ref)))
            (defects if why in defects else reasons)[why] += 1
            if why in defect_refs:
                defect_refs[why].add(str(ref))
    for row in cited_rows:
        ref = row.get("record_ref")
        if ref not in judged_set:
            continue
        cited_total += _whole(row.get("cited"))
        for member in row.get("not_linked") or []:
            differing.add(str(ref))
            why = explain_cited_not_linked(member, listed(str(ref)), records[str(ref)])
            (defects if why in defects else reasons)[why] += 1
            if why in defect_refs:
                defect_refs[why].add(str(ref))
    detail: Dict[str, Any] = {
        "judged_records": len(judged_refs),
        "links": linked_total,
        "citations": cited_total,
        "records_matching_exactly": len(judged_refs) - len(differing),
        "records_with_differences": len(differing),
        "explained": reasons,
        "defects": defects,
        "defect_examples": {k: sorted(v)[:10] for k, v in defect_refs.items() if v},
    }
    if not judged_refs:
        detail["note"] = "not exercised: no uncapped report whose record MISP holds has its links written"
    return rgc.set_verdict(sum(defects.values()), len(judged_refs)), detail


__all__ = [
    "CITATION_REFS_CAP",
    "ORACLE_DEFECTS",
    "ORACLE_REASONS",
    "SAMPLE_OTHERS",
    "TypeDiff",
    "compare_plan",
    "diff_totals",
    "cited_names_by_type",
    "cited_names_compared",
    "differs",
    "explain_cited_not_linked",
    "explain_linked_not_cited",
    "links_by_type",
    "names_compared",
    "oracle_verdict",
    "partner_edges_by_ref",
    "plan_record",
    "planned_keys",
    "records_with_differences",
    "sample_order",
    "sample_verdict",
    "select_label_samples",
    "select_sample",
    "target_key",
    "type_counts",
    "unlinked_node_pairs",
    "unlinked_planned",
    "unresolved_members",
]
