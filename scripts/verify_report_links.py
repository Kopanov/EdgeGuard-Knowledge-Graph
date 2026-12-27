"""
Read-only: every report's links, member by member, against the record MISP holds (2026-11-28).

For each report record MISP holds (read and bound as the sync binds it, ``src/misp_report_reader.py``: the named
report index of every report event, ``context:all``) that has its node in the graph (an OTX record's ``ThreatReport``,
a CISA ICS record's ``VulnerabilityAdvisory``), the script plans the record's links again with the sync's own rules
(``report_links.plan_links``, a link context read from the graph, the node's TLP and MISP events) and compares them per
link type with the report's EdgeGuard ``source_report`` links (``src/report_link_audit.py``):

- ``missing``: a planned member whose node exists but has no link from the report;
- ``extra``: a link to a member the record does not state;
- ``cited_names``: a planned and linked malware family or actor whose link cites other names than the plan (the
  names a link cites follow the graph they resolved against, enrichment merges included; 2026-11-28);
- ``cited_names_compared`` (REPORTS_MALWARE and REPORTS_ACTOR only): the planned and linked families or actors whose
  names were compared, the plan or the link citing a name. A link where neither cites one is not counted, so 0 shows
  a run that compared no name (a restricted report's plan cites none). Per record, per type and in all (the JSON's
  top-level ``cited_names_compared``, and a line of its own in the text output);
- ``unresolved``: a stated member that none of the report's links stands for, counted as the sync counts the report
  node's ``unresolved_<kind>`` (``report_link_audit.unresolved_members``): per member, not per planned target, so a
  family named with its ATT&CK software id (two planned names) is resolved when one of them is linked, and a
  placeholder family or an actor name no node has (no planned target) is unresolved; a member whose target is a node
  without a link is also counted as ``missing``. Counted, not judged: on links as the last sync wrote them it equals
  the node's counter;
- ``partner_edge``: a planned member whose node a partner's edge of the type joins to the report (one without
  ``edgeguard_managed``) and that has no EdgeGuard link. The link writer leaves that pair to the partner on purpose,
  so it is counted, not judged, and not counted as ``missing`` (its member counts as unresolved, as the sync counts
  it; 2026-11-28).

The records on the collectors' ``report_pending`` and ``report_not_in_misp`` lists (``--report-state``) are left out.
For a url, filename, registry key or bitcoin member that no node stands for it also counts the Indicator nodes of the
same type whose value equals it in another case and that share a MISP event with the pulse's attributes (the events
of the Indicators the record's links reach, and the report node's own): MISP drops a value from an event that holds it
in another case already, so the record's spelling has no node of its own. The script never links on such a match.
Nothing is written; the output holds record refs, link types and counts only (no member value, name or text).

Env: the Neo4j HTTP Query API of ``scripts/verify_fresh_baseline.py`` (``NEO4J_HTTP_URL``, ``NEO4J_USER``,
``NEO4J_PASSWORD``, ``NEO4J_DATABASE``, ``NEO4J_HTTP_USER_AGENT``) and MISP (``MISP_URL``, ``MISP_API_KEY``,
``MISP_HTTP_USER_AGENT``, ``EDGEGUARD_MISP_HTTP_HOST``, ``EDGEGUARD_SSL_VERIFY``). The sector rule reads the services'
settings module (``config``), which needs ``NEO4J_PASSWORD`` and ``MISP_API_KEY`` set.

Usage:
  set -a; . ./.env; set +a
  python scripts/verify_report_links.py                      # every record
  python scripts/verify_report_links.py --sample 200 --json  # 200 records (by the sha256 of their ref)
  python scripts/verify_report_links.py --record alienvault_otx:67cee3481de685393015d1b3
  python scripts/verify_report_links.py --record cisa_ics:ICSA-26-316-01
  python scripts/verify_report_links.py --report-state checkpoints/baseline_checkpoint.json

Exit code 0 = no record whose links are written (``links_pending`` false) differs from its plan; 1 = at least one
does, or a record could not be planned; 2 = MISP, Neo4j or the ``--report-state`` file could not be read. A record
whose links are pending is reported (``[PENDING]``) and leaves the exit code unchanged: the next sync rebuilds it.
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

_SRC = Path(__file__).resolve().parent.parent / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

import misp_report_reader  # noqa: E402
import neo4j_http_endpoint  # noqa: E402
import report_graph_checks as rgc  # noqa: E402

# The member types MISP compares case-insensitively when it drops a duplicate within an event (build spec PR5-9): their
# graph indicator types (``graph_member_keys.MISP_TO_GRAPH_TYPE`` of url, filename, regkey, btc; pinned by a test).
CASE_FOLD_TYPES: Tuple[str, ...] = ("url", "filename", "registry", "bitcoin")
_REFS_PER_READ = 200
_KEYS_PER_READ = 5000


# How long one read may take (``--query-timeout``); ``main`` sets it on every call.
_query_timeout = neo4j_http_endpoint.QUERY_TIMEOUT_SECONDS


def _post(statement: str, params: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    """One read-only statement over the HTTP Query API (``neo4j_http_endpoint``)."""
    body = json.dumps({"statement": statement, "parameters": params or {}, "accessMode": "Read"}).encode()
    req = neo4j_http_endpoint.query_request(body)
    with urllib.request.urlopen(req, timeout=_query_timeout) as resp:  # noqa: S310 — the configured Neo4j
        payload = json.loads(resp.read().decode())
    if payload.get("errors"):
        raise RuntimeError(f"Neo4j answered an error ({len(payload['errors'])})")
    data = payload["data"]
    return [dict(zip(data["fields"], row, strict=True)) for row in data["values"]]


def _chunks(items: Sequence[Any], size: int) -> List[Sequence[Any]]:
    return [items[i : i + size] for i in range(0, len(items), size)]


def load_report_state(path: str) -> Dict[str, Dict[str, Any]]:
    """``report_graph_checks.report_state_refs`` of a checkpoint JSON. Raises ValueError (naming the file and the error
    type only) when it cannot be read."""
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError) as exc:
        raise ValueError(f"{path}: {type(exc).__name__}") from None
    if not isinstance(data, dict):
        raise ValueError(f"{path}: not a JSON object")
    return rgc.report_state_refs(data)


def choose_records(
    misp: misp_report_reader.MispReports,
    nodes: Mapping[str, Mapping[str, Any]],
    *,
    excluded: Iterable[str] = (),
    records: Sequence[str] = (),
    sample: Optional[int] = None,
) -> Tuple[List[str], Dict[str, int]]:
    """The report records MISP holds (OTX and CISA ICS) that have an EdgeGuard node (*nodes* by ref), without the
    *excluded* refs; only *records* when given; the first *sample* by ``report_link_audit.sample_order`` when given.
    Also the counts left out (no node, excluded, not asked for)."""
    import report_link_audit as audit

    left_out = {"without_node": 0, "excluded": 0, "not_asked": 0}
    excluded_set = set(excluded)
    asked = set(records)
    chosen: List[str] = []
    for ref, rec in sorted(misp.records.items()):
        if rec.source not in rgc.REPORT_LABELS:
            continue
        if asked and ref not in asked:
            left_out["not_asked"] += 1
        elif ref in excluded_set:
            left_out["excluded"] += 1
        elif ref not in nodes:
            left_out["without_node"] += 1
        else:
            chosen.append(ref)
    if sample is not None:
        ordered = sorted(chosen, key=audit.sample_order)
        left_out["not_asked"] += max(0, len(ordered) - sample)
        chosen = sorted(ordered[: max(0, sample)])
    return chosen, left_out


def case_fold_matches(
    unresolved: Mapping[str, Sequence[Tuple[Any, ...]]],
    events: Mapping[str, Sequence[Any]],
    post: Any = None,
) -> Dict[str, int]:
    """Per record ref, its REPORTS_INDICATOR members of ``CASE_FOLD_TYPES`` that no node stands for (*unresolved*:
    ``TypeDiff.without_node``) and that an Indicator node of the same type equals in another case and that shares one
    of the record's attribute events (*events* by ref: ``attribute_events``): MISP's case-insensitive duplicate drop
    within an event. Diagnostic only."""
    post = post or _post
    wanted: Dict[str, List[Tuple[str, str]]] = {}
    for ref, keys in unresolved.items():
        for key in keys:
            if len(key) == 2 and key[0] in CASE_FOLD_TYPES and isinstance(key[1], str):
                wanted.setdefault(f"{key[0]}|{key[1].lower()}", []).append((ref, key[1]))
    if not wanted:
        return {}
    rows = post(rgc.CASE_FOLD_MATCH_QUERY, {"types": list(CASE_FOLD_TYPES), "lowered": dict.fromkeys(wanted, True)})
    out: Dict[str, int] = {}
    for row in rows:
        itype, value = row.get("indicator_type"), row.get("value")
        if not isinstance(itype, str) or not isinstance(value, str):
            continue
        node_events = {str(e) for e in row.get("misp_event_ids") or []}
        for ref, stated in wanted.get(f"{itype}|{value.lower()}", []):
            if value != stated and node_events & {str(e) for e in events.get(ref) or []}:
                out[ref] = out.get(ref, 0) + 1
    return out


def attribute_events(node_events: Optional[Iterable[Any]], link_rows: Iterable[Mapping[str, Any]]) -> Set[str]:
    """The MISP events a record's attributes are in: the report node's own events and the events of the Indicators
    its REPORTS_INDICATOR links reach (``RECORD_LINKS_QUERY``'s ``target_event_ids``). An OTX record sits in a
    companion "-reports" event that holds no attribute; its pulse's attributes are in the OTX day events (2026-11-28)."""
    out = {str(e) for e in node_events or [] if e is not None}
    for row in link_rows:
        if row.get("type") == "REPORTS_INDICATOR":
            out.update(str(e) for e in row.get("target_event_ids") or [] if e is not None)
    return out


def verify(
    misp: misp_report_reader.MispReports,
    *,
    excluded: Iterable[str] = (),
    records: Sequence[str] = (),
    sample: Optional[int] = None,
    post: Any = None,
) -> Dict[str, Any]:
    """The comparison (no output): per record, per link type, the counts; the records that differ; what was left out."""
    import report_link_audit as audit
    import report_links
    from attack_revoked import load_revoked_ids
    from attack_software_names import CYPHER_FOLDED_FAMILIES_READ
    from canonical_threat_actors import ReferenceUnavailable, load_canonical_reference

    post = post or _post
    nodes = {
        str(n["record_ref"]): n
        for n in post(rgc.MISP_MATCH_NODES_QUERY)
        if n.get("label") in rgc.LABEL_SOURCES and n.get("managed") is True and isinstance(n.get("record_ref"), str)
    }
    # a node of the other label under the same ref (none is expected: a record ref names its source) is no node of it
    nodes = {
        ref: n
        for ref, n in nodes.items()
        if ref not in misp.records or rgc.LABEL_SOURCES[n["label"]] == misp.records[ref].source
    }
    chosen, left_out = choose_records(misp, nodes, excluded=excluded, records=records, sample=sample)
    out: Dict[str, Any] = {
        "records": len(chosen),
        "left_out": left_out,
        "results": [],
        "not_planned": 0,
        "cited_names_compared": audit.cited_names_compared({}),
    }
    if not chosen:
        out["differing_written"] = []
        out["differing_pending"] = []
        return out
    try:
        reference = load_canonical_reference()
    except ReferenceUnavailable:
        reference = None
    ctx = report_links.build_link_context(
        reference=reference,
        revoked=load_revoked_ids(),
        malware_rows=post(CYPHER_FOLDED_FAMILIES_READ, {"mitre_source": report_links.MITRE_SOURCE}),
        actor_rows=post(report_links.CYPHER_LINK_ACTORS_READ),
    )
    plans = []
    for ref in chosen:
        try:
            plans.append(audit.plan_record(misp.records[ref].record, nodes[ref], ctx))
        except Exception:  # noqa: BLE001 — counted, never the record's text
            out["not_planned"] += 1
    links: Dict[str, Dict[str, Any]] = {}
    cited: Dict[str, Dict[str, Any]] = {}
    events: Dict[str, Set[str]] = {}
    for chunk in _chunks([p.record_ref for p in plans], _REFS_PER_READ):
        by_ref: Dict[str, List[Dict[str, Any]]] = {}
        for row in post(rgc.RECORD_LINKS_QUERY, rgc.record_links_params(chunk)):
            by_ref.setdefault(str(row.get("record_ref")), []).append(row)
        links.update({ref: audit.links_by_type(rows) for ref, rows in by_ref.items()})
        cited.update({ref: audit.cited_names_by_type(rows) for ref, rows in by_ref.items()})
        events.update({ref: attribute_events(nodes[ref].get("misp_event_ids"), rows) for ref, rows in by_ref.items()})
    existing: Dict[str, Set[Any]] = {}
    for rel_type, keys in audit.unlinked_planned(plans, links).items():
        found: Set[Any] = set()
        for chunk in _chunks(sorted(keys, key=repr), _KEYS_PER_READ):
            rows = post(rgc.TARGETS_EXIST_QUERIES[rel_type], {"keys": [list(k) for k in chunk]})
            found.update(tuple(r["key"]) for r in rows if isinstance(r.get("key"), list))
        existing[rel_type] = found
    partner_rows: Dict[str, List[Dict[str, Any]]] = {}
    for rel_type, pairs in audit.unlinked_node_pairs(plans, links, existing).items():
        for chunk in _chunks(pairs, _KEYS_PER_READ):
            partner_rows.setdefault(rel_type, []).extend(
                post(rgc.PARTNER_EDGE_QUERIES[rel_type], {"pairs": list(chunk)})
            )
    partner = audit.partner_edges_by_ref(partner_rows)
    diffs = {
        p.record_ref: audit.compare_plan(
            p,
            links.get(p.record_ref) or {},
            existing,
            cited.get(p.record_ref) or {},
            partner.get(p.record_ref) or {},
        )
        for p in plans
    }
    folds = case_fold_matches(
        {
            ref: d[report_links.REPORTS_INDICATOR].without_node
            for ref, d in diffs.items()
            if report_links.REPORTS_INDICATOR in d
        },
        {ref: sorted(events.get(ref) or attribute_events(nodes[ref].get("misp_event_ids"), ())) for ref in diffs},
        post,
    )
    written: List[str] = []
    pending: List[str] = []
    for ref, per_type in sorted(diffs.items()):
        is_pending = nodes[ref].get("links_pending") is not False
        if audit.differs(per_type):
            (pending if is_pending else written).append(ref)
        out["results"].append(
            {
                "record_ref": ref,
                "links_pending": is_pending,
                "types": {t: audit.type_counts(t, d) for t, d in per_type.items()},
                "unresolved_case_fold_matches_in_event": folds.get(ref, 0),
            }
        )
    out["by_type"] = audit.diff_totals(diffs)
    out["cited_names_compared"] = audit.cited_names_compared(diffs)
    out["differing_written"] = written
    out["differing_pending"] = pending
    out["case_fold_matches"] = sum(folds.values())
    return out


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.strip().split("\n\n")[0])
    ap.add_argument("--sample", type=int, metavar="N", help="compare N records (the first by the sha256 of their ref)")
    ap.add_argument("--record", action="append", default=[], metavar="REF", help="compare this record (repeatable)")
    ap.add_argument(
        "--report-state",
        metavar="PATH",
        help="the checkpoint JSON: leave out the records on report_pending and report_not_in_misp",
    )
    neo4j_http_endpoint.add_query_timeout_argument(ap)
    ap.add_argument("--json", action="store_true", help="print the full result as JSON")
    args = ap.parse_args(argv)
    global _query_timeout
    _query_timeout = args.query_timeout
    if args.sample is not None and args.sample < 0:
        ap.error("--sample must be 0 or more")
    try:
        state = load_report_state(args.report_state) if args.report_state else None
    except ValueError as exc:
        print(f"ERROR: cannot read {exc}", file=sys.stderr)
        return 2
    try:
        reader = misp_report_reader.MispReportReader(misp_report_reader.settings_from_env())
        misp = misp_report_reader.read_report_records(reader)
    except misp_report_reader.MispReadError as exc:
        print(f"ERROR: cannot read MISP's report records: {exc}", file=sys.stderr)
        return 2
    try:
        result = verify(
            misp,
            excluded=rgc.excluded_refs(state) if state is not None else (),
            records=args.record,
            sample=args.sample,
        )
    except neo4j_http_endpoint.Neo4jHttpEndpointError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except (urllib.error.URLError, OSError, RuntimeError) as exc:
        timed_out = neo4j_http_endpoint.is_timeout(exc)
        reason = neo4j_http_endpoint.timeout_note(_query_timeout) if timed_out else type(exc).__name__
        print(f"ERROR: cannot query Neo4j: {reason}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result, indent=2, default=str))
    else:
        for item in result["results"]:
            differing = {t: c for t, c in item["types"].items() if c["missing"] or c["extra"] or c["cited_names"]}
            if differing or item["unresolved_case_fold_matches_in_event"]:
                mark = "PENDING" if item["links_pending"] else "DIFF"
                print(
                    f"[{mark}] {item['record_ref']}: {json.dumps(differing)} "
                    f"case-fold matches in its event: {item['unresolved_case_fold_matches_in_event']}"
                )
        print(f"\nby type: {json.dumps(result.get('by_type', {}))}")
        print(f"cited_names compared on links: {json.dumps(result['cited_names_compared'])}")
        print(f"left out: {json.dumps(result['left_out'])}; not planned: {result['not_planned']}")
        print(
            f"RESULT: {result['records']} records compared; {len(result['differing_written'])} differ with their links "
            f"written, {len(result['differing_pending'])} with their links pending"
        )
    return 1 if result["differing_written"] or result["not_planned"] else 0


if __name__ == "__main__":
    sys.exit(main())
