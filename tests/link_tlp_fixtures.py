"""Shared fixtures of the feed-link level tests (2026-11-29, ``link_tlp``).

Real report records are white or green only (``tests/fixtures/report_records_live_2026_11_27``); the amber,
amber+strict and red records come from ``tests/fixtures/link_tlp_amber_2026_11_29.json``, where each is a real record
rebuilt with ``report_records.build_record`` at another level, with a new record id and a neutral title and
description (marked ``derived`` in its ``_provenance``). The writer commit of the real records is ``13ec0ee``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

import report_nodes as rn
import report_records as rr

TESTS = Path(__file__).resolve().parent
LIVE = TESTS / "fixtures" / "report_records_live_2026_11_27" / "records"
DERIVED = TESTS / "fixtures" / "link_tlp_amber_2026_11_29.json"

WHITE_OTX = "alienvault_otx_otx_actor_malware_energy"  # white
GREEN_OTX = "alienvault_otx_otx_tlp_green"  # green
WHITE_ICS = "cisa_ics_ics_medical_kind"  # white


def real_record(name: str) -> Tuple[Dict[str, Any], str, int]:
    """A real record, its MISP event id and its report timestamp."""
    fixture = json.loads((LIVE / f"{name}.json").read_text(encoding="utf-8"))
    row = fixture["event_report_index_row"]["EventReport"]
    return rr.record_from_content(row["content"]), str(row["event_id"]), int(row["timestamp"])


def derived_record(key: str) -> Tuple[Dict[str, Any], str, int]:
    """A derived record (``otx_amber``, ``otx_amber_twin``, ``otx_amber_strict``, ``otx_red``, ``ics_amber``)."""
    data = json.loads(DERIVED.read_text(encoding="utf-8"))
    assert data["_provenance"]["derived"] is True
    entry = data["records"][key]
    return dict(entry["record"]), entry["misp_event_id"], int(entry["misp_report_timestamp"])


def node_row(record: Mapping[str, Any], event_id: str, ts: int, tlp: Optional[str] = None) -> rn.NodeRow:
    """The node row the sync writes for *record* at *tlp* (the record's level when None)."""
    level = tlp or record["tlp"]
    return rn.node_row(
        dict(record),
        misp_event_id=event_id,
        misp_report_timestamp=ts,
        tlp=level,
        report_tag_tlp=record["tlp"],
        description_edited=False,
    )


def write_report_nodes(client: Any, raw_driver: Any, label: str, rows: Sequence[rn.NodeRow], test_label: str) -> None:
    """Write report nodes as the sync writes them, then give them the test label."""
    try:
        result = client.merge_reports_batch(label, list(rows))
        assert result.failed == {}, result.failed
    finally:
        with raw_driver.session() as session:
            session.run(
                f"MATCH (n) WHERE (n:ThreatReport OR n:VulnerabilityAdvisory) AND NOT n:{test_label} SET n:{test_label}"
            ).consume()


def link_report(raw_driver: Any, ref: str, rel_type: str, match: str, **params: Any) -> None:
    """An EdgeGuard-managed report link of type *rel_type* from the report *ref* to the node *match* finds."""
    with raw_driver.session() as session:
        session.run(
            f"MATCH (rp {{record_ref: $ref}}) MATCH {match} "
            f"MERGE (rp)-[e:{rel_type}]->(x) SET e.edgeguard_managed = true, e.source_refs = [$ref]",
            ref=ref,
            **params,
        ).consume()


def rel_props(raw_driver: Any, pattern: str, **params: Any) -> List[Dict[str, Any]]:
    """The properties of every relationship ``r`` the *pattern* matches."""
    with raw_driver.session() as session:
        return [dict(r["p"]) for r in session.run(f"MATCH {pattern} RETURN properties(r) AS p", **params)]


def assert_split_invariants(props: Mapping[str, Any]) -> None:
    """The invariants of build spec 0.3 on one link's stored lists."""
    import link_tlp

    open_refs = list(props.get("source_refs") or [])
    entries = list(props.get("restricted_refs") or [])
    assert isinstance(props.get("sources"), list) and isinstance(props.get("source_refs"), list)
    assert isinstance(props.get("misp_event_ids"), list)
    for value in ("restricted_refs", "restricted_event_ids", "claim_tlps"):
        if props.get(value) is not None:
            assert isinstance(props[value], list) and props[value], value
    parsed = [link_tlp.parse_entry(e) for e in entries]
    assert all(p is not None for p in parsed), entries
    keys = [p[1] for p in parsed if p]
    assert all(p[0] in ("amber", "amber+strict", "red") for p in parsed if p), entries
    assert not set(keys) & set(open_refs), (keys, open_refs)
    assert len(keys) == len(set(keys)), keys
    if props.get("restricted_event_ids") is not None:
        assert entries, "restricted_event_ids without restricted_refs"
    assert open_refs == sorted(set(open_refs)) and entries == sorted(set(entries))
    assert props["sources"] == sorted(set(props["sources"]))
    if props.get("tlp") is not None:
        assert props["tlp"] in ("green", "amber", "amber+strict", "red"), props["tlp"]


def link_check_counts(raw_driver: Any, pattern: str, **params: Any) -> Dict[str, Dict[str, Any]]:
    """Checks 17z1, 17z2, 18a and 18b (``link_tlp.CHECK_LINK_LEVELS_QUERY``, the acceptance script's statement) on
    the links ``r`` of *pattern* only: the same rule, with the scan narrowed to their element ids. Returns, per
    check, ``judged`` and ``defects`` summed over the types and the ``examples``."""
    import link_tlp
    import report_graph_checks as rgc

    def run(statement: str, values: Mapping[str, Any]) -> List[Dict[str, Any]]:
        with raw_driver.session() as session:
            return [dict(r) for r in session.run(statement, dict(values))]

    with raw_driver.session() as session:
        ids = [r["id"] for r in session.run(f"MATCH {pattern} RETURN elementId(r) AS id", **params)]
    head = "MATCH ()-[r]->() WHERE "
    statement = link_tlp.CHECK_LINK_LEVELS_QUERY
    assert statement.startswith(head)
    narrowed = head + "elementId(r) IN $only AND " + statement[len(head) :]
    levels = link_tlp.load_link_levels(run)
    values = link_tlp.check_link_levels_params(levels, ["SOURCED_FROM", *rgc.REPORT_REL_TYPES])
    rows = run(narrowed, {**values, "only": ids})
    out: Dict[str, Dict[str, Any]] = {}
    for prefix in ("z1", "z2", "a", "b"):
        out[prefix] = {
            "judged": sum(int(r[f"{prefix}_judged"]) for r in rows),
            "defects": sum(int(r[f"{prefix}_defects"]) for r in rows),
            "examples": [x for r in rows for x in r[f"{prefix}_examples"]],
        }
    return out


def assert_link_checks_pass(raw_driver: Any, pattern: str, **params: Any) -> Dict[str, Dict[str, Any]]:
    """L1-T17: no defect of 17z1, 17z2, 18a or 18b on the links of *pattern*, and at least one check judged them."""
    counts = link_check_counts(raw_driver, pattern, **params)
    assert all(c["defects"] == 0 for c in counts.values()), counts
    assert any(c["judged"] for c in counts.values()), counts
    return counts
