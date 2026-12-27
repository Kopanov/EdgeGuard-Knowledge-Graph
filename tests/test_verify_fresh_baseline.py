"""Unit tests for ``scripts/verify_fresh_baseline.py`` — the read-only acceptance gate that
declares a fresh baseline good (2026-10 fresh-baseline PR).

The script talks to Neo4j over HTTP; here ``_post`` is replaced by a dispatcher keyed on
Cypher fragments, so each check's pass/fail/informational logic is exercised on canned rows.
The point of these tests is the false-positive surface the owner asked about: a check must
not fail when nothing is wrong (short smoke baselines, non-EdgeGuard relationship types,
marker-stamped ResilMesh-model nodes that never carry ``tlp``) and must still fail when the
invariant is really broken.
"""

from __future__ import annotations

import importlib.util
import inspect
import io
import json
import os
import re
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, FrozenSet, List, Optional, Set, Tuple
from unittest.mock import MagicMock

import pytest

_SCRIPT = os.path.join(os.path.dirname(__file__), "..", "scripts", "verify_fresh_baseline.py")
_SRC = Path(__file__).resolve().parent.parent / "src"

# What the writers of the baseline DAG put on each relationship type, read from the code (2026-10
# relationship provenance; ``TestContractIsWhatTheWritersWrite`` derives the same table from their
# Cypher). The scan rows of a correct graph follow it.
_LISTS: FrozenSet[str] = frozenset({"sources", "source_refs", "misp_event_ids"})
_WRITTEN_BY_TYPE: Dict[str, FrozenSet[str]] = {
    **{
        t: _LISTS | {"match_type"}
        for t in (
            "EMPLOYS_TECHNIQUE",
            "IMPLEMENTS_TECHNIQUE",
            "USES_TECHNIQUE",
            "ATTRIBUTED_TO",
            "INDICATES",
            "EXPLOITS",
            "TARGETS",
            "AFFECTS",
            "IN_TACTIC",
            "SUBTECHNIQUE_OF",
            "USES_MALWARE",
            "USES_TOOL",
        )
    },
    # 2026-10-15: the campaign links state their evidence (campaign_grouping); 2026-10-16: and name
    # the relationship types they rest on.
    **{t: _LISTS | {"match_type", "evidence_types"} for t in ("RUNS", "PART_OF_CAMPAIGN")},
    **{t: _LISTS for t in ("REFERS_TO",)},
    **{
        t: frozenset({"sources", "misp_event_ids"})
        for t in ("HAS_CVSS_v2", "HAS_CVSS_v30", "HAS_CVSS_v31", "HAS_CVSS_v40")
    },
    "SOURCED_FROM": frozenset({"source", "source_refs", "misp_event_ids"}),
    # 2026-11-28: a report record's links (``Neo4jClient.write_report_links`` and the capped join) also state the
    # record's confidence, TLP and link version; the advisory links too.
    **{
        t: _LISTS | {"match_type", "confidence_score", "tlp", "link_version"}
        for t in (
            "REPORTS_INDICATOR",
            "REPORTS_MALWARE",
            "REPORTS_ACTOR",
            "REPORTS_CVE",
            "REPORTS_TECHNIQUE",
            "STATES_TARGETED_SECTOR",
            "ADVISES_ON_CVE",
            "STATES_DEPLOYMENT_SECTOR",
        )
    },
}
_SCAN_PROPS = ("sources", "source_refs", "misp_event_ids", "match_type", "source", "evidence_types")
# The scan columns of the report link types (2026-11-28): the 22 other types keep ``_SCAN_PROPS`` (some of their
# writers set ``tlp`` or ``confidence_score`` on some rows only, which no contract promises).
_REPORT_LINK_TYPES = frozenset(t for t, props in _WRITTEN_BY_TYPE.items() if "link_version" in props)
_REPORT_SCAN_PROPS = _SCAN_PROPS + ("confidence_score", "tlp", "link_version")


def _scan_props(rel_type: str):
    return _REPORT_SCAN_PROPS if rel_type in _REPORT_LINK_TYPES else _SCAN_PROPS


def _scan_row(rel_type, edges=10, managed=None, written=None, empty_events=0, legacy=0):
    """One row of the per-type relationship scan (checks 12b / 12c)."""
    managed = edges if managed is None else managed
    written = _WRITTEN_BY_TYPE.get(rel_type, frozenset()) if written is None else written
    row = {"type": rel_type, "edges": edges, "managed": managed, "empty_misp_event_ids": empty_events}
    row.update({f"with_{p}": managed if p in written else 0 for p in _scan_props(rel_type)})
    row["legacy_keys"] = legacy
    return row


def _healthy_scan() -> List[Dict[str, Any]]:
    rows = [_scan_row(t) for t in sorted(_WRITTEN_BY_TYPE)]
    # A campaign link whose ATTRIBUTED_TO links name no MISP event has an empty list: legitimate.
    rows = [dict(r, empty_misp_event_ids=2) if r["type"] == "RUNS" else r for r in rows]
    # ResilMesh's own edges carry no EdgeGuard provenance and are not judged.
    rows.append(_scan_row("ON", edges=3, managed=0))
    return rows


# ``SOURCED_FROM`` count per ``Source`` node on a correct default baseline: the default sources
# (CISA ICS among them) and the keyed sources whose key the deployment holds delivered, VirusTotal
# (no key) and the flag-guarded MalwareBazaar did not, and the alias nodes (``otx``, ``cisa``) never
# receive edges.
# 2026-11-28: with the edges of the items apart from those of the report nodes (3,151 OTX pulses, 1,030 CISA ICS
# advisories, the iMac's records of 2026-11-27).
_REPORT_EDGES = {"alienvault_otx": 3151, "cisa_ics": 1030}
_SOURCE_ROWS = [
    {
        "source_id": sid,
        "sourced_from": items + _REPORT_EDGES.get(sid, 0),
        "item_sourced_from": items,
        "report_sourced_from": _REPORT_EDGES.get(sid, 0),
    }
    for sid, items in (
        ("abuseipdb", 10000),
        ("alienvault_otx", 149000),
        ("cisa_ics", 2400),
        ("cisa_kev", 1500),
        ("feodo_tracker", 7600),
        ("malwarebazaar", 0),
        ("misp", 0),
        ("mitre_attck", 1900),
        ("nvd", 140000),
        ("ssl_blacklist", 11000),
        ("threatfox", 7400),
        ("urlhaus", 34000),
        ("virustotal", 0),
    )
]


@pytest.fixture(scope="module")
def vfb():
    spec = importlib.util.spec_from_file_location("verify_fresh_baseline", _SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules.setdefault("verify_fresh_baseline", mod)
    spec.loader.exec_module(mod)
    return mod


# Check 9b (2026-10, revoked ATT&CK objects): the Technique ids, the ThreatActor nodes and the
# Malware / Tool nodes (canonical name, sources) of a correct graph. The dispatcher answers the three
# queries from these with the ids / names the check passes, as Neo4j would.
_GRAPH_TECHNIQUES = ("T1059", "T1059.001", "T1566.001", "T1574.001", "T1685", "T0800")
_GRAPH_ACTORS = (
    ("apt29", ("mitre_attck", "alienvault_otx")),
    ("oilrig", ("mitre_attck",)),
    ("magic hound", ("mitre_attck",)),
    ("conti team", ("alienvault_otx",)),
)
_GRAPH_SOFTWARE = (
    ("poisonivy", ("mitre_attck",)),
    ("ngrok", ("mitre_attck",)),  # a revoked software's name that its successor also bears
    ("mimikatz", ("mitre_attck", "alienvault_otx")),
    ("darkmoon", ("alienvault_otx",)),  # another source's name: not judged
)


def _revoked_technique_rows(params: Dict[str, Any], techniques=_GRAPH_TECHNIQUES) -> List[Dict[str, Any]]:
    hits = [t for t in techniques if t in set(params["ids"])]
    return [{"techniques": len(techniques), "revoked_ids": len(hits), "examples": hits[:10]}]


def _revoked_group_rows(params: Dict[str, Any], actors=_GRAPH_ACTORS) -> List[Dict[str, Any]]:
    names = set(params["names"])
    revoked = [(n, src) for n, src in actors if n.strip().lower() in names]
    return [
        {
            "mitre_actors": sum(1 for _n, src in actors if "mitre_attck" in src),
            "revoked_groups_from_mitre": sum(1 for _n, src in revoked if "mitre_attck" in src),
            "revoked_names_other_sources": sum(1 for _n, src in revoked if "mitre_attck" not in src),
            "examples_from_mitre": [n for n, src in revoked if "mitre_attck" in src][:10],
            "examples_other_sources": [n for n, src in revoked if "mitre_attck" not in src][:10],
        }
    ]


def _revoked_software_rows(params: Dict[str, Any], software=_GRAPH_SOFTWARE) -> List[Dict[str, Any]]:
    names = set(params["names"])
    mitre = [n for n, src in software if "mitre_attck" in src]  # the query keeps MITRE nodes only
    revoked = [n for n in mitre if n.strip().lower() in names]
    return [{"mitre_software": len(mitre), "revoked_software": len(revoked), "examples": revoked[:10]}]


# Explainability (2026-10): (indicator's cited revoked ids, links to their successors, links that name
# the cited id) — a correct graph records every one.
_GRAPH_CITED = (25135, 24440, 24440)


def _cited_rows(cited=_GRAPH_CITED) -> List[Dict[str, Any]]:
    return [{"cited_revoked_ids": cited[0], "linked": cited[1], "recorded": cited[2]}]


_EPSS_SSVC_ROW = {
    "cves": 141000,
    "with_epss": 139500,
    "epss_score_dates": 1,
    "latest_epss_score_date": "2026-10-11T12:00:25Z",
    "with_ssvc": 61000,
    "ssvc_exploitation_active": 1500,
}


# 2026-10: pulses naming two or more actor nodes. The first are two groups, the second two names of
# one actor (aliases in the canonical reference), so only the first names several actors.
_REPORT_ACTOR_ROWS = [
    {"pid": "68cd617b3eb5b1212d11643d", "names": ["gamaredon", "turla"]},
    {"pid": "6a189defc88ad66cd0a9d87d", "names": ["the gentlemen", "storm-2697"]},
]
# 2026-10: the pulses the OTX collector marked on indicators as naming several actors. The first is
# also on two actor nodes; the second ("Indonesian Banking Sector Threat Landscape", 8 actors) is on no
# actor node as a pulse of several: MISP held its actors already and did not push them again.
_MARKED_PULSES = ["68cd617b3eb5b1212d11643d", "6a4fdf500b5e6dffde939998"]
# 2026-10-16: check 13d on a correct graph: every campaign EdgeGuard built rests on its actor's
# ATTRIBUTED_TO or USES_MALWARE links and has the actor's RUNS.
_CAMPAIGN_EVIDENCE_ROW = {"campaigns": 210, "without_evidence": 0, "without_runs": 0, "runs_without_evidence": 0}
# 2026-11-06: the shared malware (checks 13c, 13d, 13f), the two most shared of the 42 on the 730-day graph of
# 2026-11-03 (the first with a spelling of its own), the list the build recorded on the campaigns (the same),
# and check 13f on a correct graph: every indicator member has a path through evidence that counts for it.
_SHARED_MALWARE = (
    {"name": "cobalt strike", "names": ["cobalt strike", "cobaltstrike"], "actors": 64},
    {"name": "plugx", "names": ["plugx"], "actors": 21},
)
_SHARED_NAMES = ["cobalt strike", "cobaltstrike", "plugx"]
_RECORDED_SHARED = ({"min_actors": 7, "names": list(_SHARED_NAMES), "campaigns": 510},)
_SHARED_DETAIL = {
    "shared_malware_actors": 7,
    "shared_malware": 3,
    "recorded": [{"shared_malware_actors": 7, "shared_malware": 3, "campaigns": 510}],
    "campaigns_without_recorded_list": 0,
}
_INDICATOR_MEMBERSHIP_ROW = {"indicator_links": 34374, "without_evidence": 0, "above_level": 0}
_CAMPAIGN_AGGREGATES_ROW = {"campaigns": 210, "changed_since": 4, "differing": 0, "examples": []}
# 2026-10-25: check 13e on a correct graph: no campaign is first seen after an indicator member's first
# date or last seen before a member's latest dated report; most members are dated by an edge.
_CAMPAIGN_SEEN_DATES_ROW = {
    "campaigns": 210,
    "members": 18400,
    "edge_dated_members": 18350,
    "campaigns_without_edge_dated_member": 0,
    "campaigns_without_edge_dated_member_names": [],
    "first_seen_after_members": 0,
    "last_seen_before_members": 0,
    "examples": [],
}
_ATTRIBUTION_ROW = {
    "links": 3212,
    "resting_on_several_actor_reports": 0,
    "naming_several_actor_reports": 0,
    "without_reports": 129,
}


# Check 10a5 (2026-10, Malware twins): the non-MITRE Malware nodes named with an ATT&CK software id
# and the MITRE Malware nodes with the record MITRE delivered (the ``raw_data`` of their SOURCED_FROM
# edge: the sync item without its key property). On a correct graph the only twin left is one whose
# id no MITRE Malware node has and whose base name no other node carries: Mimikatz S0002 is an ATT&CK
# tool. The MITRE nodes hold the names the twin merge folded (``merged_from``, read for check 10a4).
def _mitre_malware_raw(name: str, attack_id: str) -> str:
    return json.dumps(
        {
            "type": "malware",
            "aliases": [name],
            "malware_types": ["malware"],
            "family": name,
            "description": f"[{name}](https://attack.mitre.org/software/{attack_id}) is malware.",
            "tag": "mitre_attck",
            "source": ["mitre_attck"],
        }
    )


_GRAPH_MALWARE_TWINS = ({"name": "mimikatz - s0002", "aliases": []},)
_GRAPH_MITRE_MALWARE = (
    {"name": "cobalt strike", "attack_raw": _mitre_malware_raw("Cobalt Strike", "S0154")},
    {"name": "poisonivy", "attack_raw": _mitre_malware_raw("PoisonIvy", "S0012")},
    {"name": "agent tesla", "attack_raw": None},
)
_GRAPH_FOLDED_MALWARE = (
    {"name": "cobalt strike", "merged_from": ["cobalt strike - s0154"], "mitre": True},
    {"name": "agent tesla", "merged_from": ["agenttesla"], "mitre": True},
    {"name": "poisonivy", "merged_from": None, "mitre": True},
)


# 2026-10-16 (sector evidence, checks 10d-10j; ranked descriptions and indicator aging, check 16): what a
# correct default baseline answers. CISA ICS is off by default (``_SOURCE_ROWS``), so no link carries
# ``advisory_sector`` and no sector is stated; every SOURCED_FROM edge has ``zones``.
_SOURCED_FROM_ZONES_ROW = {"edges": 380000, "with_zones": 380000, "with_stated_zones": 0, "with_stated_refs": 0}
_SECTOR_LABEL_ROWS = [{"label": "zone_classification", "links": 72500, "other_confidence": 0}]
_SECTOR_BREAKDOWN_ROWS = [
    {"type": "AFFECTS", "label": "CVE", "sector": "energy", "match_type": "zone_classification", "c": 1400},
    {"type": "TARGETS", "label": "Indicator", "sector": "finance", "match_type": "zone_classification", "c": 64000},
]
_OTX_LINKS_ROW = {
    "otx_links": 0,
    "on_affects": 0,
    "misplaced": 0,
    "citing_no_stating_report": 0,
    "examples": [],
    "citing_examples": [],
}
# The OTX records of Indicator / ThreatActor / Malware nodes: many give a sector, none states one (the
# default fixture's graph predates the statement; ``--require-otx-industries`` fails on it).
_OTX_RECORDS_ROW = {"otx_records": 148000, "otx_records_with_a_sector": 54250, "otx_records_stating": 0}
_SECTOR_LABEL_COUNT_ROWS = [
    {"type": "AFFECTS", "match_type": "zone_classification", "links": 8500},
    {"type": "TARGETS", "match_type": "zone_classification", "links": 64000},
]
_DESCRIPTION_ROW = {"described": 150000, "without_source": 0, "example_labels": []}
_AGING_ROW = {"indicators": 217000, "without_aging_basis": 0, "without_source_confidence": 0}


def _sector_evidence_rows(s: str) -> Optional[List[Dict[str, Any]]]:
    """The healthy answer to a statement of checks 10d-10j and 16, or None for any other statement. Asked
    first: these statements carry fragments (``source_id: 'cisa_ics'``, ``apoc.meta.cypher.type(r.sources)``)
    that older matchers below key on."""
    if "AS with_stated_zones" in s:
        return [dict(_SOURCED_FROM_ZONES_ROW)]
    if "NOT s.name IN" in s and "AS source, count(*) AS c" in s:
        return []
    if "AS advisory_links" in s:
        return [{"advisory_links": 0, "misplaced": 0, "examples": []}]
    # 2026-10-18 (checks 10l / 10m): no OTX report stated a sector on the default graph's fixture
    if "AS otx_links" in s:
        return [dict(_OTX_LINKS_ROW)]
    if "AS otx_not_labelled" in s:
        return [{"stated": 0, "otx_not_labelled": 0, "examples": []}]
    if "AS otx_records_with_a_sector" in s:
        return [dict(_OTX_RECORDS_ROW)]
    if "count(*) AS links ORDER BY type, match_type" in s:
        return [dict(x) for x in _SECTOR_LABEL_COUNT_ROWS]
    if "] AS other RETURN" in s:
        return []
    if "AS not_labelled" in s:
        return [{"stated": 0, "not_labelled": 0, "examples": []}]
    if "AS other_confidence" in s:
        return [dict(x) for x in _SECTOR_LABEL_ROWS]
    if "r.match_type AS match_type, count(*) AS c ORDER BY type, label, sector, match_type" in s:
        return [dict(x) for x in _SECTOR_BREAKDOWN_ROWS]
    if "AS cisa_and_inferred" in s:
        return []
    if "AS cisa_global" in s:
        return [{"cisa_records": 0, "cisa_global": 0, "without_zones": 0}]
    if "zone_name AS sector, count(*) AS c" in s:
        return []
    if "WHERE 'global' IN z" in s:
        return []
    if "AS without_source," in s:
        return [dict(_DESCRIPTION_ROW)]
    if "AS without_aging_basis" in s:
        return [dict(_AGING_ROW)]
    return None


# Check 10a6 (2026-10-18) on a correct graph: the same-report links of the OTX reports that list CVEs.
_INDICATOR_CVE_ROW = {
    "indicator_cve_links": 8859,
    "cves": 812,
    "indicators": 4310,
    "not_otx_pulse": 0,
    "without_otx_report": 0,
}


# 2026-11-02, check 10n: the counts of the iMac 730-day graph of 1 Nov 2026 once its campaigns carry their labels
# (the graph as built had the 433 sector-zoned campaigns without; see TestSectorLabelsFollowZones).
_SECTOR_LABELS_ROW = {"nodes": 433284, "missing_label": 0, "stray_label": 0, "examples": []}

# 2026-11-02, the shape checks (``graph_shape_checks``): what each statement returned on the iMac 730-day graph
# of 1 Nov 2026 (read-only, 2 Nov 2026), and the sizes of the sets the older checks judge on that graph.
_GRAPH_SIZE = {"nodeCount": 625335, "relCount": 2934851}
_IN_TACTIC_COMPLETE_ROW = {
    "techniques": 824,
    "with_phases": 824,
    "claims_with_target": 1024,
    "edge_missing": 0,
    "tactic_missing": 0,
    "examples": [],
}
_EMPLOYS_ROW = {
    "claims": 4854,
    "claiming_actors": 177,
    "target_missing": 0,
    "claims_with_target": 4854,
    "edge_missing": 0,
    "examples": [],
    "mitre_nodes": 189,
}
_IMPLEMENTS_ROWS = {
    "Malware": {
        "claims": 10895,
        "claiming_malware": 752,
        "target_missing": 0,
        "claims_with_target": 10895,
        "edge_missing": 0,
        "examples": [],
        "mitre_nodes": 754,
    },
    "Tool": {
        "claims": 869,
        "claiming_tools": 95,
        "target_missing": 0,
        "claims_with_target": 869,
        "edge_missing": 0,
        "examples": [],
        "mitre_nodes": 95,
    },
}
# 21,207 claims name a technique the graph does not hold (the step 8 [SKIP] count of that run): not a defect.
_USES_TECHNIQUE_ROW = {
    "claims": 1587886,
    "claiming_indicators": 130419,
    "target_missing": 21207,
    "claims_with_target": 1566679,
    "edge_missing": 0,
    "examples": [],
}
_SECTOR_LINKS_COMPLETE_ROW = {"zoned_nodes": 61538, "node_sectors": 78262, "sector_link_missing": 0, "examples": []}
_CVE_CVSS_COVERAGE_ROW = {"nvd_cves_not_rejected": 146858, "nvd_cves_with_cvss": 142236}
_SECTOR_LINK_COUNT_ROW = {"sector_links": 78262, "managed_sector_links": 78262}
_CVSS_NODES = {"CVSSv2": 13475, "CVSSv30": 2397, "CVSSv31": 134295, "CVSSv40": 41865}

# 2026-11-02, checks 10a10 / 10a11: the feed family labels, the Malware nodes that decide how they resolve, the
# Tool nodes and the INDICATES counts of the Malware nodes named after a Tool, read from the iMac 730-day graph
# of 1 Nov 2026 (``tests/fixtures/feed_family_labels_2026_11_01.json``), and what
# ``FAMILY_INDICATES_COMPLETE_QUERY`` returned on that graph's labelled indicators and Malware nodes, copied to a
# throwaway Neo4j, once step 9 had run with the resolved labels (before it: the same row with 695 links missing).
_FAMILY_FIXTURE = json.loads(
    (Path(__file__).resolve().parent / "fixtures" / "feed_family_labels_2026_11_01.json").read_text(encoding="utf-8")
)
_FAMILY_INDICATES_ROW = {
    "mapped_families": 108,
    "mapped_indicators": 13873,
    "claims_with_target": 13900,
    "edge_missing": 0,
    "examples": [],
}


# 2026-11-28, checks 17a-17h and 17u on a correct graph: the report nodes of the iMac's records of 2026-11-27 (3,151
# OTX pulses, 3,147 white and 4 green; 1,030 CISA ICS advisories), each with its SOURCED_FROM and no report link yet,
# 3,060 OTX and 99 ICS descriptions cut at 500 characters, every record an item cites resolved. Answered by the
# identity of the statements of ``report_graph_checks``.
import attack_software_names  # noqa: E402
import report_graph_checks as rgc  # noqa: E402
import report_records as _rr  # noqa: E402
from family_resolution import CYPHER_MALWARE_NAMES_READ  # noqa: E402
from report_links import CYPHER_LINK_ACTORS_READ  # noqa: E402

_TR, _VA = rgc.THREAT_REPORT, rgc.VULNERABILITY_ADVISORY
_REPORT_NODES = {_TR: 3151, _VA: 1030}
_UUID_REFS = {
    _TR: ["alienvault_otx:67cee3481de685393015d1b3", "alienvault_otx:5d8dcf197ec3aea4d3e338df"],
    _VA: ["cisa_ics:ICSA-26-295-11", "cisa_ics:ICSA-24-347-02"],
}
_CUT_DESCRIPTIONS = {_TR: 3060, _VA: 99}


def _schema_rows(kind: str) -> List[Dict[str, Any]]:
    table = rgc.REPORT_SCHEMA_INDEXES if kind == "indexes" else rgc.REPORT_SCHEMA_CONSTRAINTS
    return [
        {"name": n, "type": t, "state": "ONLINE", "labels": list(labels), "properties": list(props)}
        for n, (t, labels, props) in sorted(table.items())
    ]


def _report_rows(s: str, params: Dict[str, Any]) -> Optional[List[Dict[str, Any]]]:
    """The healthy answer to a statement of ``report_graph_checks``, or None for any other statement."""
    if s == rgc.SCHEMA_INDEXES_QUERY:
        return _schema_rows("indexes")
    if s == rgc.SCHEMA_CONSTRAINTS_QUERY:
        return _schema_rows("constraints")
    if s == rgc.INVENTORY_NODES_QUERY:
        return [
            {"label": _TR, "tlp": "green", "nodes": 4, "managed": 4, "links_pending": 4, "description_edited": 0},
            {
                "label": _TR,
                "tlp": "white",
                "nodes": 3147,
                "managed": 3147,
                "links_pending": 3147,
                "description_edited": 0,
            },
            {
                "label": _VA,
                "tlp": "white",
                "nodes": 1030,
                "managed": 1030,
                "links_pending": 1030,
                "description_edited": 0,
            },
        ]
    if s == rgc.INVENTORY_LINKS_QUERY:
        return []
    if s == rgc.PULSE_COPIES_QUERY:
        return [{"judged_edges": 0, "with_copies": 0, "examples": []}]
    if s == rgc.REFS_RESOLVE_QUERY:
        return [
            {
                "source": "alienvault_otx",
                "refs": 3151,
                "citing_edges": 160214,
                "resolved": 3151,
                "excluded": 0,
                "unresolved": 0,
                "examples": [],
                "excluded_refs": [],
            },
            {
                "source": "cisa_ics",
                "refs": 1030,
                "citing_edges": 5702,
                "resolved": 1030,
                "excluded": 0,
                "unresolved": 0,
                "examples": [],
                "excluded_refs": [],
            },
        ]
    for label in rgc.REPORT_NODE_LABELS:
        nodes = _REPORT_NODES[label]
        if s == rgc.INVENTORY_COUNTERS_QUERIES[label]:
            return [{"nodes": nodes, "counters": {c: 0 for c in rgc.LINK_COUNTERS[label]}}]
        if s == rgc.NODES_COMPLETE_QUERIES[label]:
            return [{"nodes": nodes, "open_nodes": nodes, **{c: 0 for c in rgc.NODES_COMPLETE_DEFECTS}, "examples": []}]
        if s == rgc.NODE_UUIDS_QUERIES[label]:
            return [{"record_ref": ref, "uuid": _rr.report_uuid(ref, label)} for ref in _UUID_REFS[label]]
        if s == rgc.TEXT_NODES_QUERIES[label]:
            return [
                {
                    "nodes": nodes,
                    "cut_descriptions": _CUT_DESCRIPTIONS[label],
                    "over_cap": 0,
                    "raw_text": 0,
                    "examples": [],
                }
            ]
        if s == rgc.TEXT_EDGES_QUERIES[label]:
            return [{"edges": nodes, "cut_summaries": 0, "over_cap": 0, "raw_text": 0, "examples": []}]
        if s == rgc.RESTRICTED_QUERIES[label]:
            return [
                {
                    "restricted_nodes": 0,
                    "with_other_keys": 0,
                    "with_sector_label": 0,
                    "edges_with_text": 0,
                    "examples": [],
                }
            ]
        if s == rgc.CLOSED_SCHEMA_QUERIES[label]:
            return [{"nodes": nodes, "partner_nodes": 0, "open_schema": 0, "examples": [], "extra_keys": []}]
        if s == rgc.LINKS_FOLLOW_COUNTERS_QUERIES[label]:
            return [dict(_LINKS_FOLLOW_COUNTERS_ROWS[label])]
    # 2026-11-28, checks 17i-17n and 10a3 on a correct graph: the links of §4.2 of the build spec (the iMac's records of
    # 2026-11-27 after a rebuild), none pending, every CVE and name resolved.
    for rel_type in rgc.REPORT_REL_TYPES:
        if s == rgc.LINK_EVIDENCE_QUERIES[rel_type]:
            managed = _REPORT_LINKS.get(rel_type, 0)
            return [{"edges": managed, "managed": managed, **{c: 0 for c in rgc.LINK_EVIDENCE_DEFECTS}, "examples": []}]
    if s == rgc.STATED_SECTORS_QUERY:
        return [
            {
                "nodes": 3151,
                "judged_nodes": 3151,
                "stated_zones": 977,
                "links": 977,
                "zones_without_link": 0,
                "links_without_zone": 0,
                "zones_without_sector_node": 0,
                "examples": [],
            }
        ]
    if s == rgc.OTX_STATED_REFS_QUERY:
        return [{"judged_pairs": 1210, "citing_edges": 41260, "not_stated": 0, "not_stated_revised": 0, "examples": []}]
    if s == rgc.MEMBERS_RESOLVE_QUERY:
        return [
            {
                "nodes": 3151,
                "cves_linked": 2211,
                "unresolved_cves": 0,
                "indicators_linked": 120864,
                "unresolved_indicators": 39,
                "retried_records": 0,
                "cve_examples": [],
                "indicator_examples": [],
            }
        ]
    if s == rgc.NAMES_UNRESOLVED_QUERY:
        return [
            {
                "nodes": 3151,
                "judged_nodes": 2950,
                **{c: 0 for c in rgc.NAMES_UNRESOLVED_COUNTS},
                "records_with_unresolved_malware": 0,
                "records_with_unresolved_actors": 0,
                "records_with_unresolved_techniques": 0,
                "malware_examples": [],
                "actor_examples": [],
                "technique_examples": [],
            }
        ]
    if s == rgc.STATED_GLOBAL_SECTOR_QUERY:
        return [{"stated_links_to_global": 0}]
    # 2026-11-28, the advisory checks (17k's advisory half, 17l, 17q-17t) on a correct graph: the advisories of §4.2 of
    # the build spec (1,030 records, 5,702 ADVISES_ON_CVE on 4,733 CVEs, 677 deployment sector links, the 13 links the
    # CVE items do not cite) and O9 applied (no CVE holds a product name in affected_products).
    advisory = _ADVISORY_CHECK_ROWS.get(s)
    if advisory is not None:
        return [dict(advisory)]
    return None


_REPORT_LINKS = {
    "REPORTS_INDICATOR": 157832,
    "REPORTS_CVE": 2211,
    "REPORTS_MALWARE": 6454,
    "REPORTS_ACTOR": 1278,
    "REPORTS_TECHNIQUE": 40500,
    "STATES_TARGETED_SECTOR": 977,
    "ADVISES_ON_CVE": 5702,
    "STATES_DEPLOYMENT_SECTOR": 677,
}
_ADVISORY_CHECK_ROWS: Dict[str, Dict[str, Any]] = {
    rgc.DEPLOYMENT_SECTORS_QUERY: {
        "nodes": 1030,
        "judged_nodes": 1030,
        "deployment_zones": 677,
        "links": 677,
        "zones_without_link": 0,
        "links_without_zone": 0,
        "global_zones": 0,
        "zones_without_sector_node": 0,
        "examples": [],
    },
    rgc.ICS_STATED_REFS_QUERY: {
        "judged_advisories": 1026,
        "citing_edges": 5689,
        "zones_differ": 0,
        "zones_differ_revised": 0,
        "examples": [],
        "advisories_with_cves": 1030,
    },
    rgc.ADVISORY_SECTOR_LABELS_QUERY: {
        "nodes": 1030,
        "partner_nodes": 0,
        "with_zone": 0,
        "with_sector_label": 0,
        "examples": [],
    },
    rgc.ADVISORY_CVE_LINKS_QUERY: {
        "nodes": 1030,
        "judged_nodes": 1030,
        "pending_nodes": 0,
        "null_counters": 0,
        "cve_count_mismatch": 0,
        "cve_count": 5702,
        "cves_linked": 5702,
        "unresolved_cves": 0,
        "advisories_with_unresolved": 0,
        "examples": [],
        "pending_refs": [],
    },
    rgc.CVE_SIDE_ADVISORY_REFS_QUERY: {
        "pairs": 5689,
        "refs": 1026,
        "linked": 5689,
        "node_missing": 0,
        "node_missing_excluded": 0,
        "link_missing": 0,
        "link_missing_revised": 0,
        "link_missing_pending": 0,
        "examples": [],
        "excluded_refs": [],
    },
    rgc.ADVISORY_LINKS_NOT_CITED_QUERY: {"links": 5702, "links_not_cited": 13, "examples": []},
    rgc.ICS_SECTORS_CANONICAL_QUERY: {
        "nodes": 1030,
        "judged_nodes": 1028,
        "values": 2283,
        "not_strings": 0,
        "outside_with_mapped_word": 0,
        "outside_other": 0,
        "examples": [],
    },
    rgc.CVE_AFFECTED_PRODUCTS_QUERY: {
        "judged_cves": 82617,
        "cves_with_non_cpe": 0,
        "non_cpe_entries": 0,
        "untouched_cves": 0,
        "untouched_cves_with_non_cpe": 0,
        "examples": [],
    },
}
_LINKS_FOLLOW_COUNTERS_ROWS = {
    _TR: {
        "nodes": 3151,
        "links_pending": 0,
        "null_counters": 0,
        "counter_mismatch": 0,
        "links": {"indicators": 120903, "indicators_beyond_list": 36929, "cves": 2211},
        "examples": [],
    },
    _VA: {
        "nodes": 1030,
        "links_pending": 0,
        "null_counters": 0,
        "counter_mismatch": 0,
        "links": {"cves": 5702, "sectors": 677},
        "examples": [],
    },
}


def _shape_rows(s: str, params: Dict[str, Any]) -> Optional[List[Dict[str, Any]]]:
    """The healthy answer to a statement of the 2026-11-02 checks, or None for any other statement. Asked first,
    and keyed on the column only that statement returns: they name relationship types (USES_TECHNIQUE,
    IN_TACTIC) and properties (``mitre_attck`` sources) that older matchers below key on."""
    if "AS tactic_missing" in s:
        return [dict(_IN_TACTIC_COMPLETE_ROW)]
    if "AS claiming_actors" in s:
        return [dict(_EMPLOYS_ROW)]
    if "AS claiming_malware" in s:
        return [dict(_IMPLEMENTS_ROWS["Malware"])]
    if "AS claiming_tools" in s:
        return [dict(_IMPLEMENTS_ROWS["Tool"])]
    if "AS claiming_indicators" in s:
        return [dict(_USES_TECHNIQUE_ROW)]
    if "AS sector_link_missing" in s:
        return [dict(_SECTOR_LINKS_COMPLETE_ROW)]
    if "AS nvd_cves_not_rejected" in s:
        return [dict(_CVE_CVSS_COVERAGE_ROW)]
    if "AS managed_sector_links" in s:
        return [dict(_SECTOR_LINK_COUNT_ROW)]
    if "AS mapped_families" in s:  # before the families read: this statement groups by the label too
        return [dict(_FAMILY_INDICATES_ROW)]
    if "i.malware_family AS family" in s:
        return [dict(r) for r in _FAMILY_FIXTURE["families"]]
    if s == CYPHER_MALWARE_NAMES_READ:
        return [dict(r) for r in _FAMILY_FIXTURE["malware"]]
    if "t.mitre_id AS mitre_id" in s:
        return [dict(r) for r in _FAMILY_FIXTURE["tools"]]
    if "UNWIND $names AS name MATCH (m:Malware {name: name})" in s:
        counts = _FAMILY_FIXTURE["tool_named_indicates"]
        return [{"name": n, "indicates": counts[n]} for n in params["names"] if n in counts]
    return None


def _sized(statement: str, row: Dict[str, Any]) -> Dict[str, Any]:
    """``row`` without the size columns (``judged_edges`` / ``judged_nodes``) the statement does not compute, so a
    size a check reports comes from its statement, not from the test's row."""
    return {k: v for k, v in row.items() if not k.startswith("judged_") or f"AS {k}" in statement}


# 2026-11-28, group 17w: what a graph rebuilt from the test MISP of 2026-11-28 answers (the shares of the live check:
# 139,990 analysed NVD CVEs, 1,808 KEV CVEs, 824 techniques of which 801 have platforms once ``None`` is dropped).
def _cwe_names_of(ids):
    sys.path.insert(0, str(_SRC))
    import cwe_names

    return cwe_names.cwe_names(ids) or None


_SOURCE_FACT_ROWS: Dict[str, Dict[str, Any]] = {
    "AS flags_disagree": {
        "judged_nodes": 157000,
        "without_flags": 0,
        "flags_disagree": 0,
        "nvd_cves": 150000,
        "nvd_cves_truncated": 9832,
        "mitre_nodes": 1889,
        "mitre_nodes_truncated": 1089,
        "example_labels": [],
    },
    "AS with_exploit_urls": {
        "n": 139990,
        "with_nvd_vuln_status": 139990,
        "with_cna_names": 127466,
        "with_exploit_urls": 18639,
    },
    "AS kev_facts_without_kev": {
        "kev_cves": 1808,
        "open_kev_cves": 1808,
        "other_cves": 153310,
        "kev_cves_without_facts": 0,
        "kev_facts_without_kev": 0,
        "examples_without_kev": [],
    },
    "AS scorer_without_nvd": {
        "sub_nodes": 210000,
        "nvd_asserted": 205000,
        "nvd_with_scorer": 205000,
        "scorer_without_nvd": 0,
    },
    "AS attack_facts_without_mitre": {"attack_facts_without_mitre": 0, "example_labels": []},
    "AS attack_url_bad_form": {
        "judged_nodes": 1880,
        "without_attack_url": 0,
        "attack_url_bad_form": 0,
        "techniques": 824,
        "techniques_with_platforms": 801,
        "groups_and_software": 1038,
        "groups_and_software_with_domains": 1038,
        "tools": 95,
        "tools_with_aliases": 88,
        "examples": [],
    },
    "AS stray_revoked_ids": {"stray_revoked_ids": 0},
}


def _cwe_pair_rows() -> List[Dict[str, Any]]:
    return [
        {"cwe": ["CWE-79"], "cwe_names": _cwe_names_of(["CWE-79"]), "cves": 900},
        {"cwe": ["CWE-20", "CWE-79"], "cwe_names": _cwe_names_of(["CWE-20", "CWE-79"]), "cves": 12},
        {"cwe": ["NVD-CWE-noinfo"], "cwe_names": None, "cves": 300},
    ]


def _revoked_ids_rows(params: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The MITRE nodes ``build_relationships`` wrote ``revoked_ids`` on, one per successor of the real map."""
    sys.path.insert(0, str(_SRC))
    import attack_revoked

    revoked = attack_revoked.load_revoked_ids()
    rows = []
    for label, section in (("Technique", "techniques"), ("ThreatActor", "groups"), ("Tool", "software")):
        for successor, ids in revoked.predecessors(section).items():
            if successor != "T1638":  # a Mobile technique: no node
                rows.append({"label": label, "mitre_id": successor, "node_revoked_ids": list(ids)})
    return rows


def _source_fact_rows_of(statement: str, params: Dict[str, Any]) -> Optional[List[Dict[str, Any]]]:
    if "c.cwe_names AS cwe_names, count(*) AS cves" in statement:
        return _cwe_pair_rows()
    if "AS node_revoked_ids" in statement:
        return _revoked_ids_rows(params)
    if "AS over_" in statement:
        return [{"judged_nodes": 1000, **{name: 0 for name in re.findall(r"AS ((?:over|flag)_\w+)", statement)}}]
    for fragment, row in _SOURCE_FACT_ROWS.items():
        if fragment in statement:
            return [dict(row)]
    return None


# Checks 17v / 17x / 17y (2026-11-28): the Indicator SOURCED_FROM edges of each list source on a correct graph (the
# delivering sources of ``_SOURCE_ROWS``); every edge carries every fact of its source, none of a wrong shape.
_LIST_SOURCE_EDGES = {
    "abuseipdb": 10000,
    "feodo_tracker": 7600,
    "ssl_blacklist": 11000,
    "threatfox": 7400,
    "urlhaus": 34000,
}


def _list_source_row(source: str, edges: Optional[int] = None, share: float = 1.0) -> Dict[str, Any]:
    """The 17v / 17x row of ``source``: ``edges`` Indicator edges, each fact on ``share`` of them, no defect."""
    import feed_facts

    edges = _LIST_SOURCE_EDGES.get(source, 0) if edges is None else edges
    row: Dict[str, Any] = {"list_source_edges": edges}
    for fact in feed_facts.facts_for(source):
        row[f"with_{fact.prop}"] = round(edges * share)
        row[f"bad_{fact.prop}"] = 0
        if fact.kind in feed_facts.LIST_KINDS:
            row[f"largest_{fact.prop}"] = 2 if edges else None
    if source == "virustotal":
        row["bad_detection_counts"] = 0
    if feed_facts.VALUES_AS_OF in {f.prop for f in feed_facts.facts_for(source)}:
        row["values_as_of_min"] = "2026-11-08T15:17:27Z" if edges else None
        row["values_as_of_max"] = "2026-11-27T02:00:29Z" if edges else None
    if source == "threatfox":
        row["edges_citing_several_records"] = 300 if edges else 0
    return row


def _feed_fact_rows(s: str, params: Dict[str, Any]) -> Optional[List[Dict[str, Any]]]:
    if "AS list_source_edges" in s:
        return [_list_source_row(params["source"])]
    if "AS scanned_edges" in s:
        edges = next((x["sourced_from"] for x in _SOURCE_ROWS if x["source_id"] == params["source"]), 0)
        with_facts = edges if params["allowed"] else 0
        return [
            {
                "scanned_edges": edges,
                "edges_with_facts": with_facts,
                "foreign_fact_edges": 0,
                "non_indicator_fact_edges": 0,
                "foreign_facts": [],
                "non_indicator_labels": [],
            }
        ]
    if "AS nodes_with_ip_country_code" in s:
        return [{"nodes_with_ip_country_code": 0, "nodes_with_file_facts": 0, "file_facts_off_hash": 0}]
    if "AS abuseipdb_indicators" in s:
        return [{"abuseipdb_indicators": 10000, "abuseipdb_only_with_targeted_countries": 0}]
    if "AS urlhaus_edges" in s:
        return [{"urlhaus_edges": 34000, "url_status_differs": 0}]
    if "AS indicators_with_empty_rule_lists" in s:
        return [{"indicators": 150000, "indicators_with_empty_rule_lists": 0}]
    return None


_VULNERABILITY_INDEX_ROW = {
    "name": "vulnerability_cve",
    "type": "RANGE",
    "state": "ONLINE",
    "labels": ["Vulnerability"],
    "properties": ["cve_id"],
}


# 2026-11-29, checks 17z1, 17z2, 18a and 18b (``link_tlp``): the rebuilt iMac graph of the build spec (N7). The levels
# map holds 3 green OTX records; the scan sees the 545 curated links (341 EMPLOYS_TECHNIQUE: 35 mixed, 234 amber-only,
# 72 white; 145 EXPLOITS, 27 USES_MALWARE, 32 USES_TOOL, all amber-only), no defect.
_GREEN_REFS = ["alienvault_otx:" + c * 24 for c in "abc"]


def _link_level_row(rel_type: str, scanned: int, z1: int, restricted: int, **changes: Any) -> Dict[str, Any]:
    row: Dict[str, Any] = {"type": rel_type, "scanned": scanned}
    for prefix, judged in (("z1", z1), ("z2", restricted), ("a", scanned), ("b", scanned)):
        row.update({f"{prefix}_judged": judged, f"{prefix}_defects": 0, f"{prefix}_examples": []})
    row.update(z2_restricted_refs_named=0, z2_refs_in_both_lists=0)
    for key in (
        "bad_entries",
        "level_mismatch",
        "duplicate_keys",
        "empty_lists",
        "events_without_refs",
        "too_many_events",
        "bad_claims",
        "duplicate_claims",
    ):
        row[f"a_{key}"] = 0
    row.update(b_unclaimed=0, b_misplaced_claims=0, b_curated_sources_disagree=0)
    row.update(changes)
    return row


_LINK_LEVEL_ROWS = [
    _link_level_row("EMPLOYS_TECHNIQUE", 341, 35, 269),
    _link_level_row("EXPLOITS", 145, 0, 145),
    _link_level_row("USES_MALWARE", 27, 0, 27),
    _link_level_row("USES_TOOL", 32, 0, 32),
]


def _link_level_rows(s: str, params: Dict[str, Any]) -> Optional[List[Dict[str, Any]]]:
    """The statements of checks 17z1, 17z2, 18a, 18b and check 12's restricted breakdown, by equality; None for any
    other statement."""
    import link_tlp
    import node_view

    if s == link_tlp.FEEDS_WITH_NODES_QUERY:
        return [{"feed": "alienvault_otx", "nodes": 3089}, {"feed": "cisa_ics", "nodes": 982}]
    if s in link_tlp.MISSING_REFS_QUERIES.values():
        return [{"refs": []}]
    if s == link_tlp.LEVELS_QUERY:
        return [{"record_ref": ref, "tlp": "green"} for ref in _GREEN_REFS]
    if s == link_tlp.CHECK_LINK_LEVELS_QUERY:
        assert params["restricted_keys"] == [] and sorted(params["link_levels"]) == _GREEN_REFS
        return [dict(r) for r in _LINK_LEVEL_ROWS]
    if s == link_tlp.CHECK_RESTRICTED_BREAKDOWN_QUERY:
        return [
            {"type": "EMPLOYS_TECHNIQUE", "feed": "coreideas", "level": "amber", "c": 269},
            {"type": "EXPLOITS", "feed": "coreideas", "level": "amber", "c": 145},
        ]
    # 2026-11-30, checks 19a, 19b and 18c for the two OTX technique kinds (build spec L2, N7): every stated pair has
    # its link, every OTX link rests on a stating report, no node held; 18c sees a green actor link, an amber-only and
    # a mixed curated link.
    for label, pairs in (("ThreatActor", 13138), ("Malware", 70145)):
        if s == link_tlp.otx_technique_complete_query(label):
            assert sorted(params["link_levels"]) == _GREEN_REFS
            return [
                {
                    "report_nodes": 3089,
                    "pairs": pairs,
                    "pairs_without_link": 0,
                    "links_missing_a_stating_record": 0,
                    "examples": [],
                }
            ]
        if s == link_tlp.otx_technique_supported_query(label):
            return [
                {
                    "judged": pairs,
                    "defects": 0,
                    "unsupported": 0,
                    "cites_a_non_stating_record": 0,
                    "sources_disagree": 0,
                    "examples": [],
                    "held_links": 0,
                    "held_defects": 0,
                    "held_examples": [],
                }
            ]
        if s == link_tlp.feed_link_level_rows_query(label):
            if label == "Malware":
                return []
            curated = {"source_refs": [], "attribute_tlp": None, "joined": [], "judged": True}
            return [
                {**curated, "source_refs": [_GREEN_REFS[0]], "tlp": "green", "joined": [_GREEN_REFS[0]], "ex": "a"},
                {
                    **curated,
                    "restricted_refs": ["amber|coreideas:c1"],
                    "claim_tlps": ["amber|coreideas:c1"],
                    "tlp": "amber",
                },
                {
                    **curated,
                    "source_refs": ["misp_galaxy:g1"],
                    "restricted_refs": ["amber|coreideas:c2"],
                    "claim_tlps": ["amber|coreideas:c2", "white|misp_galaxy:g1"],
                    "tlp": None,
                },
            ]
    # 2026-12-11, check 18f (build spec S1-10): no writer stores the record inputs yet, so no edge carries either list
    # ("not exercised"); the pages are not read.
    if s == link_tlp.LINK_INPUTS_COUNT_QUERY:
        return [{"edges": 0, "nodes": 0, "edges_with_record_tlps": 0, "edges_with_link_facts": 0}]
    # 2026-12-24, check 18g (build spec NV-8): as of 18f, no node has records.
    if s in {node_view.check_statement(label) for label in node_view.NODE_LABELS}:
        assert params["link_levels"] and sorted(params["link_levels"]) == _GREEN_REFS
        return [{"nodes": 0, "restricted": 0, "defects": 0, "restricted_open": 0, "fields": {}, "examples": []}]
    if s in {node_view.open_links_statement(label) for label in node_view.NODE_LABELS}:
        return [{"links": 0}]
    # 2026-11-30, check 19c (build spec L4, N7): every node's lists name the recompute's ids; no node held.
    for label, nodes in (("ThreatActor", 619), ("Malware", 3253)):
        if s == link_tlp.otx_node_lists_query(label):
            assert sorted(params["link_levels"]) == _GREEN_REFS
            return [
                {
                    "nodes": nodes,
                    "held": 0,
                    "kept": 0,
                    "stale": 0,
                    "pulse_ids_differ": 0,
                    "reported_techniques_differ": 0,
                    "differ": 0,
                    "examples": [],
                    "held_examples": [],
                    "kept_examples": [],
                }
            ]
    return None


def _compiled_kind_rows(s: str) -> Optional[List[Dict[str, Any]]]:
    """2026-12-19, check 18e (build spec S2-10): the compiled kinds' own reads on a graph whose sync and build have not
    written their inputs yet: no pair table row, no record family label, no start node, no own link ("not
    exercised"). The reads they share with other checks (the actors' pulses, the folded names, the Malware names)
    are answered there."""
    import canonical_threat_actors
    import link_compiler
    import link_kinds

    specs = link_compiler.registered_kinds()
    if s in {link_compiler.outer_statement(k) for k in specs}:
        return []
    if s in {link_compiler.own_count_statement(k) for k in specs}:
        return [{"own": 0}]
    if s == canonical_threat_actors.INDICATOR_MARKED_RECORDS_QUERY:
        # Shared with check 13b (2026-12-19, S2c review: it reads the records' marks too).
        return [{"pulses": list(_MARKED_PULSES), "indicators": 412}]
    if s in (link_kinds.PAIR_TABLE_QUERY, link_kinds.FAMILY_LABELS_QUERY):
        # Each gives a row with the count of the entries it skipped (none here), also when it finds nothing.
        return [{"malware": None, "family": None, "malformed": 0}]
    if s in (
        link_kinds.REPORT_EVENTS_QUERY,
        *map(link_kinds.cited_reports_query, (link_kinds.K6, link_kinds.K7, link_kinds.K12)),
    ):
        return []
    # 2026-12-19 (S2c): a check's batches count the entries they skipped (none here).
    if s == link_compiler.BATCH_MALFORMED_STATEMENT:
        return [{"malformed": 0}]
    return None


def _healthy_rows(statement: str, params: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Rows a correct fresh baseline would return, keyed on fragments of each check's Cypher."""
    s = statement
    # 2026-11-29: the link level statements first, by equality: the scan reads ``apoc.meta.cypher.type(r.sources)``,
    # a fragment answered below.
    link_level_rows = _link_level_rows(s, params)
    if link_level_rows is not None:
        return link_level_rows
    compiled_rows = _compiled_kind_rows(s)
    if compiled_rows is not None:
        return compiled_rows
    # 2026-11-28: the report statements first: ``_report_rows`` answers only a statement equal to one of
    # ``report_graph_checks`` and so shadows nothing, while the 17w fragment ``AS over_`` also occurs in 17e's.
    report_rows = _report_rows(s, params)
    if report_rows is not None:
        return report_rows
    # 2026-11-28: check 8b, the Vulnerability label: the plain index of the new build, no constraint, no finding.
    if "WHERE entityType = 'NODE' AND $label IN labelsOrTypes" in s:
        assert params == {"label": "Vulnerability"}
        return [dict(_VULNERABILITY_INDEX_ROW)]
    if "SHOW CONSTRAINTS YIELD name, type, labelsOrTypes, properties WHERE $label IN labelsOrTypes" in s:
        assert params == {"label": "Vulnerability"}
        return []
    if "AS edgeguard_created" in s:
        return [{"nodes": 0, "edgeguard_created": 0, "edgeguard_enriched": 0}]
    source_fact_rows = _source_fact_rows_of(s, params)
    if source_fact_rows is not None:
        return source_fact_rows
    feed_fact_rows = _feed_fact_rows(s, params)
    if feed_fact_rows is not None:
        return feed_fact_rows
    shape_rows = _shape_rows(s, params)
    if shape_rows is not None:
        return shape_rows
    sector_rows = _sector_evidence_rows(s)
    if sector_rows is not None:
        return sector_rows
    # 2026-10-18: check 10a6, indicators and CVEs named in the same OTX report.
    if "AS indicator_cve_links" in s:
        return [dict(_INDICATOR_CVE_ROW)]
    if "AS indicates_other_targets" in s:
        return [{"indicates_other_targets": 0}]
    if "WITH pid, collect(DISTINCT name) AS names" in s:  # REPORT_ACTORS_QUERY (2026-11-30: two sets)
        return [{"reports": [dict(x) for x in _REPORT_ACTOR_ROWS], "pulses": 1530}]
    if "UNWIND i.several_actor_pulses AS pid" in s:
        return [{"pulses": list(_MARKED_PULSES), "indicators": 412}]
    if "AS resting_on_several_actor_reports" in s:
        return [dict(_ATTRIBUTION_ROW)]
    # 2026-10-16: checks 13c / 13d (campaign evidence). Before the USES_MALWARE branch below: both
    # statements name that relationship.
    if "AS malware_links" in s:
        return [{"malware_links": 1600, "without_evidence": 0}]
    # 2026-11-06: the shared malware and check 13f; before the USES_MALWARE branch below, since both name it.
    if "AS indicator_links" in s:
        return [dict(_INDICATOR_MEMBERSHIP_ROW)]
    if "AS changed_since" in s:
        return [dict(_CAMPAIGN_AGGREGATES_ROW)]
    if "open_names: open_names, actors: actors}) AS malware" in s:
        return [{"malware": [dict(m) for m in _SHARED_MALWARE]}]
    if "c.shared_malware_actors AS min_actors" in s:
        return [dict(r) for r in _RECORDED_SHARED]
    # 2026-10-25: check 13e (campaign seen dates).
    if "AS first_seen_after_members" in s:
        return [dict(_CAMPAIGN_SEEN_DATES_ROW)]
    # 2026-11-02: check 10n (sector labels follow the zones).
    if "AS stray_label" in s:
        return [dict(_SECTOR_LABELS_ROW)]
    if "AS runs_without_evidence" in s:
        return [dict(_CAMPAIGN_EVIDENCE_ROW)]
    if "d.name =~ $suffixed" in s:
        return [dict(r) for r in _GRAPH_MALWARE_TWINS]
    if "AS attack_raw" in s:
        return [dict(r) for r in _GRAPH_MITRE_MALWARE]
    if s == attack_software_names.CYPHER_FOLDED_FAMILIES_READ:
        return [dict(r) for r in _GRAPH_FOLDED_MALWARE]
    if s == CYPHER_LINK_ACTORS_READ:  # K5's pair table (2026-12-24): the actors' folded names
        return [{"name": "turla", "merged_from": ["snake"]}]
    if "b.name IN $bases" in s:
        return []
    if "m.name IN $names RETURN m.name AS name" in s:  # link_kinds.LIVE_MALWARE_NAMES_QUERY: no folded name has a node
        return []
    if "AS ssvc_exploitation_active" in s:
        return [dict(_EPSS_SSVC_ROW)]
    if "AS recorded" in s:
        return _cited_rows()
    if "AS names_folded" in s:
        return [{"actors": 30, "names_folded": 33}]
    if "AS revoked_ids" in s:
        return _revoked_technique_rows(params)
    if "AS revoked_groups_from_mitre" in s:
        return _revoked_group_rows(params)
    if "AS revoked_software" in s:
        return _revoked_software_rows(params)
    if "apoc.meta.stats" in s:
        return [{**_GRAPH_SIZE, "labels": {}, "relTypesCount": {}}]
    if "misp_cooccurrence" in s:
        return [{"c": 0}]
    # 2026-11-02: the size of each judged set (17,124 mitre_explicit links, 2,609 ATTRIBUTED_TO, 1,878
    # attributed malware on the 730-day graph of 1 Nov 2026)
    if "match_type: 'mitre_explicit'" in s:
        return [_sized(s, {"judged_edges": 17124, "c": 0})]
    if "r.match_type IS NULL" in s:
        return [_sized(s, {"judged_edges": 2609, "c": 0})]
    if "percentileCont" in s:
        return [{"malware_with_attribution": 1878, "median_actors": 1.0, "max_actors": 34}]
    if "RETURN type(r) AS rel, r.match_type AS match_type" in s:
        return [{"rel": "INDICATES", "match_type": "otx_pulse", "c": 5}]
    if "AS result_impacts" in s:
        return [{"n": 1000, "cwe": 930, "ref_tags": 570, "cpe_type": 580, "result_impacts": 910}]
    if "OPTIONAL MATCH (t:Technique {mitre_id: id})" in s:
        return [{"id": i, "present": True} for i in params["ids"]]
    if "OPTIONAL MATCH (t:Tool {mitre_id: id})" in s:
        return [{"id": i, "present": True} for i in params["ids"]]
    if "AS with_separator" in s:
        # as the sync names them: a company name with its legal form and one name with "and" in it are one actor
        kept = ["integrity technology group, inc.", "stealth mango and tangelo"]
        return [_sized(s, {"judged_nodes": 762, "with_separator": kept})]
    if "n.tlp IS NULL" in s:
        return [{"total": 500, "missing": 0}]
    if "AS distinct_uuids" in s:
        assert "n.edgeguard_managed = true" in s, "a partner's nodes are not judged"
        return [{"nodes": 40, "with_uuid": 40, "distinct_uuids": 40}]
    if "n.edgeguard_managed IS NULL AND n.edgeguard_enriched IS NULL" in s:
        return [{"label": "Host", "c": 2}, {"label": "Device", "c": 1}]
    if "r.edgeguard_managed IS NULL RETURN type(r)" in s:
        return [{"type": "ON", "c": 3}]
    if "coalesce(t.attack_domain, 'enterprise') <> coalesce(tc.attack_domain, 'enterprise')" in s:
        return [_sized(s, {"judged_edges": 1024, "c": 0})]
    if "AS open_without_domain" in s:
        return [{"c": 0, "closed": 0, "open_without_domain": 0}]
    if "source_id: 'cisa_ics'" in s:
        return [{"present": False, "edges": 0}]
    if "source_id: 'malwarebazaar'" in s:
        return [{"present": False, "indicators": 0, "sha256_indicators": 0}]
    if "db.relationshipTypes" in s:
        return [{"t": t} for t in ("SOURCED_FROM", "INDICATES", "INVOLVES", "ON")]
    if "MATCH (a:ThreatActor) WHERE (('mitre_attck' IN" in s:
        return [{"c": 150}]
    if "(g:Sector {name: 'global'})" in s:
        return [{"c": 0}]
    if "pulse_malware_families" in s:
        return [{"claims": 300, "target_missing": 20, "edge_missing": 0, "not_stated_by_a_report": 2, "linked": 278}]
    if "USES_MALWARE" in s or "USES_TOOL" in s:
        return [{"claims": 120, "target_missing": 3, "edge_missing": 0}]
    if "[:SUBTECHNIQUE_OF]->(p)" in s:
        return [{"subs": 493, "parent_missing": 0, "edge_missing": 0, "without_attack_record": 0}]
    if "[r:TARGETS|AFFECTS]->(s:Sector)" in s:
        return [
            {"sector": "energy", "label": "CVE", "nodes": 5},
            {"sector": "energy", "label": "ThreatActor", "nodes": 2},
        ]
    if "bidirectional" in s:
        return [
            {"label": lbl, "total": _CVSS_NODES[lbl], "bidirectional": _CVSS_NODES[lbl]} for lbl in params["labels"]
        ]
    if "size(coalesce(r.sources, [])) = 0" in s:
        return []
    if "apoc.meta.cypher.type(r.sources)" in s:
        return [{"edges": 0}]
    if "apoc.meta.cypher.type(n.zone)" in s:
        return [{"nodes": 0}]
    if "UNWIND r.sources AS s" in s:
        return [{"type": "INDICATES", "source": "threatfox", "c": 5}]
    if "AS legacy_keys" in s:
        return _healthy_scan()
    if "AS sourced_from" in s:
        return [dict(x) for x in _SOURCE_ROWS]
    if "AS part_of_to_campaign" in s:
        return [{"part_of_to_campaign": 0, "part_of_campaign_misplaced": 0, "part_of_campaign": 1600, "part_of": 0}]
    if "AS unscored_with_score" in s:
        return [
            {
                "cves": 141000,
                "with_cvss": 126500,
                "scored_without_score": 0,
                "score_not_from_cvss": 0,
                "unscored_with_score": 0,
            }
        ]
    raise AssertionError(f"unexpected statement in test dispatcher: {statement[:120]}")


def _run(vfb, monkeypatch, override=None, **kw):
    def fake_post(statement, params=None, timeout=180):
        rows = _healthy_rows(statement, params or {})
        return override(statement, rows) if override else rows

    monkeypatch.setattr(vfb, "_post", fake_post)
    return vfb.run_checks(
        kw.get("require_ics", False),
        kw.get("require_cisa_ics", False),
        kw.get("require_malwarebazaar", False),
        kw.get("require_otx_industries", False),
        kw.get("require_cve_source_facts", False),
        require_otx_reports=kw.get("require_otx_reports", False),
        report_state=kw.get("report_state"),
        sync_cutoff=kw.get("sync_cutoff"),
    )


def _check(rep, name):
    return next(c for c in rep.checks if c["check"] == name)


class TestHealthyBaselinePasses:
    def test_all_mandatory_checks_pass_on_a_correct_graph(self, vfb, monkeypatch):
        rep = _run(vfb, monkeypatch)
        assert rep.failed == [], [c["check"] for c in rep.failed]

    def test_18e_is_not_exercised_before_the_kinds_have_inputs(self, vfb, monkeypatch):
        """2026-12-19 (S2-10): check 18e runs with the other link checks, on every compiled kind; with no input and
        no own link it is informational, never a pass."""
        check = _check(_run(vfb, monkeypatch), "links_match_their_records")
        assert check["ok"] is None and check["mandatory"] is True
        kinds = check["detail"]["kinds"]
        assert set(kinds) == {
            "ATTRIBUTED_TO:Malware->ThreatActor",
            "INDICATES:Indicator->Malware",
            "INDICATES:Indicator->CVE",
            "IN_TACTIC:Technique->Tactic",
            "SUBTECHNIQUE_OF:Technique->Technique",
            "IMPLEMENTS_TECHNIQUE:Tool->Technique",
            "EMPLOYS_TECHNIQUE:ThreatActor->Technique",
            "IMPLEMENTS_TECHNIQUE:Malware->Technique",
            "USES_TECHNIQUE:Indicator->Technique",
            "USES_MALWARE:ThreatActor->Malware",
            "USES_TOOL:ThreatActor->Tool",
            "EXPLOITS:ThreatActor->CVE",
            "EXPLOITS:Malware->CVE",
            "EXPLOITS:Indicator->Vulnerability",
            "EXPLOITS:Indicator->CVE",
            "TARGETS:Indicator->Sector",
            "TARGETS:ThreatActor->Sector",
            "TARGETS:Malware->Sector",
            "REFERS_TO:Vulnerability->CVE",
            "REFERS_TO:CVE->Vulnerability",
            "AFFECTS:CVE->Sector",
            "AFFECTS:Vulnerability->Sector",
        }
        assert all(k["note"].startswith("not exercised") for k in kinds.values())

    def test_the_sector_coverage_is_reported_and_not_judged(self, vfb, monkeypatch):
        """How many nodes each sector has depends on what the sources reported: shown as it is, whatever it says."""
        rows = [
            {"sector": "energy", "label": "CVE", "nodes": 12},
            {"sector": "healthcare", "label": "Malware", "nodes": 0},
        ]
        for answer in (rows, []):
            rep = _run(
                vfb, monkeypatch, lambda st, healthy, a=answer: a if "AS sector, labels(n)[0]" in st else healthy
            )
            coverage = _check(rep, "sector_coverage")
            assert coverage["ok"] is None and coverage["detail"] == answer and rep.failed == []

    def test_19c_judges_the_node_lists_of_a_correct_graph(self, vfb, monkeypatch):
        """2026-11-30 (build spec L4): check 19c runs in a full run, judges the 619 + 3,253 nodes and passes."""
        rep = _run(vfb, monkeypatch)
        main = _check(rep, "otx_node_report_lists")
        assert main["ok"] is True and main["mandatory"] is True and main["detail"]["judged_nodes"] == 3872

    def test_optional_ics_checks_are_informational_unless_required(self, vfb, monkeypatch):
        rep = _run(vfb, monkeypatch)
        assert _check(rep, "ics_techniques_present")["ok"] is None
        assert _check(rep, "cisa_ics_source_present")["ok"] is None
        assert _check(rep, "cisa_stated_sectors_linked_as_advisory_sector")["ok"] is None
        rep = _run(vfb, monkeypatch, require_ics=True, require_cisa_ics=True)
        # no CISA ICS record at all: the presence check fails; the stated-sector check (2026-10-16) has
        # no record that could state a sector and does not judge
        assert {c["check"] for c in rep.failed} == {"ics_techniques_present", "cisa_ics_source_present"}
        assert _check(rep, "cisa_stated_sectors_linked_as_advisory_sector")["ok"] is None

    def test_malwarebazaar_check_is_informational_unless_required(self, vfb, monkeypatch):
        """``--require-malwarebazaar`` (2026-10): off → INFO even with no Source node; on → the Source
        node must exist with at least one sha256 hash indicator sourced from it."""
        rep = _run(vfb, monkeypatch)
        assert _check(rep, "malwarebazaar_source_present")["ok"] is None and rep.failed == []
        rep = _run(vfb, monkeypatch, require_malwarebazaar=True)
        assert [c["check"] for c in rep.failed] == ["malwarebazaar_source_present"]

        def present(statement, rows):
            if "source_id: 'malwarebazaar'" in statement:
                return [{"present": True, "indicators": 812, "sha256_indicators": 812}]
            return rows

        rep = _run(vfb, monkeypatch, override=present, require_malwarebazaar=True)
        assert _check(rep, "malwarebazaar_source_present")["ok"] is True and rep.failed == []

        def source_without_hashes(statement, rows):
            if "source_id: 'malwarebazaar'" in statement:
                return [{"present": True, "indicators": 3, "sha256_indicators": 0}]
            return rows

        rep = _run(vfb, monkeypatch, override=source_without_hashes, require_malwarebazaar=True)
        assert [c["check"] for c in rep.failed] == ["malwarebazaar_source_present"]

    def test_malwarebazaar_check_counts_sha256_hashes_only(self, vfb, monkeypatch):
        seen = {}

        def capture(statement, rows):
            if "source_id: 'malwarebazaar'" in statement:
                seen["stmt"] = statement
            return rows

        _run(vfb, monkeypatch, override=capture)
        assert "i.indicator_type = 'hash'" in seen["stmt"] and "[0-9a-f]{64}" in seen["stmt"]


class TestNoFalsePositives:
    def test_partner_nodes_and_foreign_edges_without_marker_do_not_fail_ownership_checks(self, vfb, monkeypatch):
        """Host / Device nodes and ResilMesh edge types are not EdgeGuard's; unmarked ones are only
        reported. Alert nodes and INVOLVES edges ARE EdgeGuard's since 2026-10 and are policed."""
        rep = _run(vfb, monkeypatch)
        assert _check(rep, "ownership_marker_on_nodes")["ok"] is True
        assert _check(rep, "ownership_marker_on_edges")["ok"] is True
        assert "Alert" in vfb.EDGEGUARD_LABELS and "INVOLVES" in vfb.EDGEGUARD_REL_TYPES
        assert "Host" not in vfb.EDGEGUARD_LABELS

    def test_unmarked_alert_or_involves_fails_ownership_checks(self, vfb, monkeypatch):
        """A node under an EdgeGuard label with neither marker means a writer omitted it (or a
        partner wrote under EdgeGuard's label) — the check must fail, not stay silent."""

        def broken(statement, rows):
            if "n.edgeguard_managed IS NULL AND n.edgeguard_enriched IS NULL" in statement:
                return [{"label": "Alert", "c": 3}]
            if "r.edgeguard_managed IS NULL RETURN type(r)" in statement:
                return [{"type": "INVOLVES", "c": 3}]
            return rows

        rep = _run(vfb, monkeypatch, override=broken)
        assert _check(rep, "ownership_marker_on_nodes")["ok"] is False
        assert _check(rep, "ownership_marker_on_edges")["ok"] is False

    @pytest.mark.parametrize("unmarked, theirs, passes", [(1, 1, True), (3, 3, True), (1, 0, False), (2, 1, False)])
    def test_another_system_s_campaign_needs_no_marker(self, vfb, monkeypatch, unmarked, theirs, passes):
        """2026-12-24: an unmarked campaign without the values EdgeGuard's builder sets (``partner``) is another
        system's; one beside it that has them still fails the check."""
        rows = [{"label": "Campaign", "c": unmarked, "partner": theirs}]
        sent = []

        def unmarked_nodes(st, healthy):
            if "n.edgeguard_managed IS NULL AND n.edgeguard_enriched IS NULL" not in st:
                return healthy
            sent.append(st)
            return rows

        rep = _run(vfb, monkeypatch, override=unmarked_nodes)
        assert _check(rep, "ownership_marker_on_nodes")["ok"] is passes
        assert len(sent) == 1 and "WITH n, n:Campaign AND n.malware_count IS NULL AS partner " in sent[0]

    def test_cve_properties_check_is_informational_on_a_short_smoke_baseline(self, vfb, monkeypatch):
        """7-day window: every NVD CVE is younger than the analysis lag → n below the floor →
        informational, never FAIL (day-old CVEs legitimately have no ref_tags / cpe_type)."""

        def few(statement, rows):
            if "AS result_impacts" in statement:
                return [{"n": 12, "cwe": 2, "ref_tags": 0, "cpe_type": 0, "result_impacts": 3}]
            return rows

        rep = _run(vfb, monkeypatch, override=few)
        c = _check(rep, "cve_resilmesh_properties_present")
        assert c["ok"] is None and "informational" in c["detail"]["note"]
        assert rep.failed == []

    def test_cve_properties_check_scopes_to_analysed_cves(self, vfb, monkeypatch):
        seen = {}

        def capture(statement, rows):
            if "AS result_impacts" in statement:
                seen["stmt"] = statement
            return rows

        _run(vfb, monkeypatch, override=capture)
        assert "duration({days: $lag})" in seen["stmt"] and "c.published IS NOT NULL" in seen["stmt"]
        assert vfb._NVD_ANALYSIS_LAG_DAYS >= 30

    def test_tlp_check_uses_an_allowlist_of_misp_parsed_labels(self, vfb, monkeypatch):
        seen = {}

        def capture(statement, rows):
            if "sum(CASE WHEN n.tlp IS NULL" in statement:
                seen["stmt"] = statement
            return rows

        monkeypatch.setattr(
            vfb, "_post", lambda st, params=None, timeout=180: capture(st, _healthy_rows(st, params or {}))
        )
        # the label list travels as a parameter — assert via the module constant + the query shape
        vfb.run_checks(False, False)
        assert "any(l IN labels(n) WHERE l IN $labels)" in seen["stmt"]
        assert set(vfb._TLP_LABELS) == {
            "Indicator",
            "CVE",
            "Malware",
            "ThreatActor",
            "Technique",
            "Tactic",
            "Tool",
            # 2026-11-28: a report node carries the TLP its record is gated at
            "ThreatReport",
            "VulnerabilityAdvisory",
        }
        # 2026-11-28: nor Vulnerability, ResilMesh's scanner finding (check 8b judges the label)
        for not_required in ("Source", "Sector", "Campaign", "CVSSv31", "Host", "Alert", "IP", "Vulnerability"):
            assert not_required not in vfb._TLP_LABELS


class TestVulnerabilitySchemaCheck:
    """Check 8b (2026-11-28): ``Vulnerability`` is ResilMesh's scanner finding. EdgeGuard's old key on its cve_id is
    gone, a RANGE index on cve_id is ONLINE (any name) and no node is EdgeGuard's. Always judged, mandatory."""

    def test_passes_on_the_new_schema(self, vfb, monkeypatch):
        check = _check(_run(vfb, monkeypatch), "vulnerability_schema")
        assert check["ok"] is True and check["mandatory"] is True
        assert check["detail"]["cve_id_indexes"] == ["vulnerability_cve"]
        assert check["detail"]["judged_nodes"] == 0

    def test_fails_on_the_old_key(self, vfb, monkeypatch):
        def override(st, rows):
            if "SHOW CONSTRAINTS YIELD name, type, labelsOrTypes, properties WHERE $label IN labelsOrTypes" in st:
                return [
                    {
                        "name": "vulnerability_key",
                        "type": "NODE_PROPERTY_UNIQUENESS",
                        "labels": ["Vulnerability"],
                        "properties": ["cve_id"],
                    }
                ]
            return rows

        rep = _run(vfb, monkeypatch, override=override)
        assert [c["check"] for c in rep.failed] == ["vulnerability_schema"]
        assert "create_constraints" in _check(rep, "vulnerability_schema")["detail"]["hint"]

    def test_fails_without_the_index(self, vfb, monkeypatch):
        rep = _run(vfb, monkeypatch, override=lambda st, rows: [] if "entityType = 'NODE'" in st else rows)
        assert [c["check"] for c in rep.failed] == ["vulnerability_schema"]

    def test_fails_on_a_vulnerability_node_edgeguard_created(self, vfb, monkeypatch):
        def override(st, rows):
            if "AS edgeguard_created" in st:
                return [{"nodes": 3, "edgeguard_created": 3, "edgeguard_enriched": 0}]
            return rows

        rep = _run(vfb, monkeypatch, override=override)
        assert [c["check"] for c in rep.failed] == ["vulnerability_schema"]

    def test_partner_findings_and_their_constraint_pass(self, vfb, monkeypatch):
        def override(st, rows):
            if "SHOW CONSTRAINTS YIELD name, type, labelsOrTypes, properties WHERE $label IN labelsOrTypes" in st:
                return [
                    {
                        "name": "finding_key",
                        "type": "NODE_PROPERTY_UNIQUENESS",
                        "labels": ["Vulnerability"],
                        "properties": ["cve_id", "host"],
                    }
                ]
            if "AS edgeguard_created" in st:
                return [{"nodes": 12, "edgeguard_created": 0, "edgeguard_enriched": 0}]
            return rows

        check = _check(_run(vfb, monkeypatch, override=override), "vulnerability_schema")
        assert check["ok"] is True and len(check["detail"]["other_constraints"]) == 1

    def test_the_ownership_checks_no_longer_judge_the_label(self, vfb, monkeypatch):
        """A partner finding has neither marker: check 8 reports it and fails on none of it."""

        def override(st, rows):
            if "n.edgeguard_managed IS NULL AND n.edgeguard_enriched IS NULL" in st:
                return rows + [{"label": "Vulnerability", "c": 4}]
            return rows

        rep = _run(vfb, monkeypatch, override=override)
        assert rep.failed == []
        assert "Vulnerability" not in vfb.EDGEGUARD_LABELS


class TestUsesClaimsAreMandatoryOnceMitreActorsExist:
    """2026-10 audit: `claims == 0` used to be informational, but after the re-feed the MITRE collector
    always runs, so zero claims means the `m` / `s` lists were lost in transit — the exact defect
    the check exists for. The gate must fail, not print INFO."""

    def test_zero_claims_fail_when_mitre_actors_exist(self, vfb, monkeypatch):
        rep = _run(
            vfb,
            monkeypatch,
            override=lambda st, rows: (
                [{"claims": 0, "target_missing": 0, "edge_missing": 0}]
                if ("UNWIND a.uses_malware" in st or "UNWIND a.uses_tools" in st)
                else rows
            ),
        )
        assert {c["check"] for c in rep.failed} == {"uses_malware_complete", "uses_tool_complete"}
        assert _check(rep, "uses_malware_complete")["detail"]["mitre_actors"] == 150

    def test_informational_only_while_no_mitre_actor_exists(self, vfb, monkeypatch):
        def override(st, rows):
            if "MATCH (a:ThreatActor) WHERE (('mitre_attck' IN" in st:
                return [{"c": 0}]
            if "UNWIND a.uses_malware" in st or "UNWIND a.uses_tools" in st:
                return [{"claims": 0, "target_missing": 0, "edge_missing": 0}]
            return rows

        rep = _run(vfb, monkeypatch, override=override)
        assert _check(rep, "uses_malware_complete")["ok"] is None and _check(rep, "uses_tool_complete")["ok"] is None
        assert rep.failed == []


class TestRealBreakageStillFails:
    @pytest.mark.parametrize(
        "fragment, bad_rows, check",
        [
            ("misp_cooccurrence", [{"c": 29901}], "no_cooccurrence_edges"),
            ("match_type: 'mitre_explicit'", [{"c": 7}], "mitre_explicit_only_from_mitre_nodes"),
            ("r.match_type IS NULL", [{"c": 1}], "attributed_to_has_match_type"),
            (
                "AS with_separator",
                [{"judged_nodes": 762, "with_separator": ["apt28, fancy bear"]}],
                "no_composite_actor_names",
            ),
            ("sum(CASE WHEN n.tlp IS NULL", [{"total": 500, "missing": 9}], "tlp_on_every_node"),
            # an answer without its count, or without a judged node, is no proof of a correct graph
            ("misp_cooccurrence", [{}], "no_cooccurrence_edges"),
            ("sum(CASE WHEN n.tlp IS NULL", [{"total": 500}], "tlp_on_every_node"),
            ("sum(CASE WHEN n.tlp IS NULL", [{"total": 0, "missing": 0}], "tlp_on_every_node"),
            ("coalesce(t.attack_domain, 'enterprise') <>", [{"c": 3}], "in_tactic_same_domain"),
            # 2026-10 audit: negative rows for the R6 / sector checks (they only had happy-path coverage)
            (
                "[:SUBTECHNIQUE_OF]->(p)",
                [{"subs": 493, "parent_missing": 0, "edge_missing": 7}],
                "subtechnique_of_complete",
            ),
            (
                "UNWIND a.uses_malware",
                [{"claims": 120, "target_missing": 3, "edge_missing": 2}],
                "uses_malware_complete",
            ),
            ("UNWIND a.uses_tools", [{"claims": 40, "target_missing": 0, "edge_missing": 1}], "uses_tool_complete"),
            ("(g:Sector {name: 'global'})", [{"c": 137948}], "no_global_sector_edges"),
            (
                "size(coalesce(i.pulse_malware_families, [])) > 0",
                [{"claims": 300, "target_missing": 20, "edge_missing": 4}],
                "pulse_indicates_complete",
            ),
            ("bidirectional", [{"label": "CVSSv31", "total": 7, "bidirectional": 6}], "cvss_bidirectional"),
            (
                "percentileCont",
                [{"malware_with_attribution": 50, "median_actors": 40.0, "max_actors": 90}],
                "attributed_to_fanout_plausible",
            ),
            (
                "n.edgeguard_managed IS NULL AND n.edgeguard_enriched IS NULL",
                [{"label": "Malware", "c": 3}],
                "ownership_marker_on_nodes",
            ),
        ],
    )
    def test_each_invariant_breaking_row_fails_its_check(self, vfb, monkeypatch, fragment, bad_rows, check):
        rep = _run(vfb, monkeypatch, override=lambda st, rows: bad_rows if fragment in st else rows)
        assert [c["check"] for c in rep.failed] == [check]

    @pytest.mark.parametrize(
        "name, one_actor",
        [
            ("integrity technology group, inc.", True),
            ("sichuan silence information technology co., ltd.", True),
            ("smith & co.", True),
            ("stealth mango and tangelo", True),
            ("apt28, fancy bear", False),
            ("apt28 and fancy bear", False),
            ("sandworm team & turla", False),
            ("sandworm team && turla", False),
            ("apt28; turla", False),
            ("lazarus group / apt38", False),
            ("apt28 and russian hackers", False),  # one name and a description: the sync writes "apt28"
        ],
    )
    def test_an_actor_name_with_a_separator_is_judged_as_the_sync_names_actors(self, vfb, name, one_actor):
        ok, detail = vfb._actor_names_verdict({"judged_nodes": 9, "with_separator": [name]})
        assert ok is one_actor
        assert detail["examples"] == ([] if one_actor else [name]) and detail["judged_nodes"] == 9
        assert detail["one_name_with_a_separator"] == int(one_actor)
        assert any(s in name for s in vfb._ACTOR_NAME_SEPARATORS), "the statement returns the name"

    def test_the_actor_names_check_fails_without_the_names(self, vfb):
        assert vfb._actor_names_verdict({})[0] is False
        assert vfb._actor_names_verdict({"judged_nodes": 0, "with_separator": []})[0] is True

    @pytest.mark.parametrize("short", [None, "cwe", "result_impacts", "ref_tags", "cpe_type"])
    def test_cve_properties_fail_when_analysed_cves_lack_them(self, vfb, monkeypatch, short):
        """Half of the CVEs NVD analysed have a CWE and impacts, a fifth reference tags and a CPE type. Each share is
        judged alone: one CVE less in one of them fails the check."""
        row = {"n": 1000, "cwe": 500, "result_impacts": 500, "ref_tags": 200, "cpe_type": 200}
        if short:
            row[short] -= 1
        rep = _run(vfb, monkeypatch, _answer({"AS result_impacts": row}))
        assert [c["check"] for c in rep.failed] == (["cve_resilmesh_properties_present"] if short else [])
        assert _check(rep, "cve_resilmesh_properties_present")["ok"] is (short is None)

    @pytest.mark.parametrize(
        "row, key, value",
        [
            ({"nodes": 40, "with_uuid": 39, "distinct_uuids": 39}, "without_uuid", {"Indicator": 1}),
            ({"nodes": 40, "with_uuid": 40, "distinct_uuids": 38}, "sharing_a_uuid", {"Indicator": 2}),
            ({"nodes": 40, "with_uuid": 40}, "count_missing", ["Indicator"]),
            ({}, "count_missing", ["Indicator"]),
        ],
    )
    def test_every_node_has_a_uuid_of_its_own(self, vfb, monkeypatch, row, key, value):
        """2026-12-26, check 8c: STIX ids and consumers name a node by its uuid, so two nodes must not share one."""
        rep = _run(vfb, monkeypatch, lambda st, rows: [row] if st == vfb.NODE_UUID_COUNTS["Indicator"] else rows)
        assert [c["check"] for c in rep.failed] == ["node_uuids_are_unique"]
        assert _check(rep, "node_uuids_are_unique")["detail"][key] == value

    def test_the_uuids_are_judged_per_label_and_not_without_a_node(self, vfb):
        assert set(vfb.NODE_UUID_COUNTS) == set(vfb.EDGEGUARD_LABELS)
        none = {"nodes": 0, "with_uuid": 0, "distinct_uuids": 0}
        assert vfb.node_uuids_verdict({"Alert": none})[0] is None
        assert (
            vfb.node_uuids_verdict({"Alert": none, "CVE": {"nodes": 1, "with_uuid": 1, "distinct_uuids": 1}})[0] is True
        )

    def test_edgeguard_edge_without_marker_fails(self, vfb, monkeypatch):
        rep = _run(
            vfb,
            monkeypatch,
            override=lambda st, rows: (
                [{"type": "SOURCED_FROM", "c": 4}] if "r.edgeguard_managed IS NULL RETURN type(r)" in st else rows
            ),
        )
        assert [c["check"] for c in rep.failed] == ["ownership_marker_on_edges"]

    @pytest.mark.parametrize("own, ok", [(0, True), (1, False)])
    def test_a_partner_s_edge_is_shown_and_not_judged(self, vfb, monkeypatch, own, ok):
        """2026-12-24: a link without the marker and without what every EdgeGuard writer sets is a partner's."""
        rows_of = [{"type": "EMPLOYS_TECHNIQUE", "c": 5, "own": own}, {"type": "SEEN_WITH", "c": 7, "own": 7}]
        rep = _run(
            vfb,
            monkeypatch,
            override=lambda st, rows: rows_of if "r.edgeguard_managed IS NULL RETURN type(r)" in st else rows,
        )
        check = _check(rep, "ownership_marker_on_edges")
        assert check["ok"] is ok
        assert check["detail"]["partner_edges"] == {"EMPLOYS_TECHNIQUE": 5 - own}
        assert check["detail"]["missing_by_type"] == ([] if ok else rows_of[:1])

    def test_mangled_entries_failure_names_the_manual_prerequisite(self, vfb, monkeypatch):
        rep = _run(
            vfb,
            monkeypatch,
            override=lambda st, rows: [{"id": "S0005", "present": False}] if "OPTIONAL MATCH (t:Tool" in st else rows,
        )
        c = _check(rep, "mangled_attack_entries_present")
        assert c["ok"] is False and "Import Regexp" in c["detail"]["hint"]

    def test_relationship_without_sources_fails(self, vfb, monkeypatch):
        rep = _run(
            vfb,
            monkeypatch,
            override=lambda st, rows: (
                [{"type": "USES_TECHNIQUE", "c": 1520714}] if "size(coalesce(r.sources, [])) = 0" in st else rows
            ),
        )
        assert [c["check"] for c in rep.failed] == ["relationships_name_their_source"]
        detail = _check(rep, "relationships_name_their_source")["detail"]
        assert detail["without_sources_by_type"] == [{"type": "USES_TECHNIQUE", "c": 1520714}]

    def test_provenance_scope_excludes_node_and_alert_edges(self, vfb, monkeypatch):
        seen = {}

        def capture(st, rows):
            if "size(coalesce(r.sources, [])) = 0" in st:
                seen["st"] = st
            return rows

        _run(vfb, monkeypatch, override=capture)
        assert "SOURCED_FROM" not in vfb.PROVENANCE_REL_TYPES and "INVOLVES" not in vfb.PROVENANCE_REL_TYPES
        assert "USES_TECHNIQUE" in vfb.PROVENANCE_REL_TYPES and "HAS_CVSS_v31" in vfb.PROVENANCE_REL_TYPES
        # 2026-10: campaign membership is PART_OF_CAMPAIGN; PART_OF is ResilMesh's asset hierarchy.
        assert "PART_OF_CAMPAIGN" in vfb.PROVENANCE_REL_TYPES and "PART_OF" not in vfb.PROVENANCE_REL_TYPES
        assert "$types" in seen["st"]

    @pytest.mark.parametrize("edges, nodes", [(21, 0), (0, 11), (21, 11)])
    def test_scalar_provenance_lists_fail(self, vfb, monkeypatch, edges, nodes):
        # The 730-day graph of 2026-10-14: 21 ATTRIBUTED_TO edges with ``sources`` as a string
        # and 11 merged actors with ``zone`` as a string (APOC ``combine`` of equal values).
        rep = _run(
            vfb,
            monkeypatch,
            override=lambda st, rows: (
                [{"edges": edges}]
                if "apoc.meta.cypher.type(r.sources)" in st and "AS edges" in st
                else [{"nodes": nodes}]
                # check 10n (2026-11-02) reads n.zone as a list too
                if "apoc.meta.cypher.type(n.zone)" in st and "AS nodes" in st and "AS stray_label" not in st
                else rows
            ),
        )
        assert [c["check"] for c in rep.failed] == ["provenance_lists_are_lists"]
        assert _check(rep, "provenance_lists_are_lists")["detail"] == {
            "edges": edges,
            "nodes": nodes,
            "judged_edges": _GRAPH_SIZE["relCount"],
            "judged_nodes": _GRAPH_SIZE["nodeCount"],
        }

    @pytest.mark.parametrize("prop", ["restricted_refs", "restricted_event_ids", "claim_tlps"])
    def test_a_scalar_restricted_list_fails(self, vfb, monkeypatch, prop):
        # 2026-11-29 (build spec L1-10.5): the restricted lists and the claim levels of a link are judged as lists
        # too (APOC ``combine`` of two equal one-entry lists gives a string).
        rep = _run(
            vfb,
            monkeypatch,
            override=lambda st, rows: (
                [{"edges": 4}] if f"apoc.meta.cypher.type(r.{prop})" in st and "AS edges" in st else rows
            ),
        )
        assert [c["check"] for c in rep.failed] == ["provenance_lists_are_lists"]
        assert _check(rep, "provenance_lists_are_lists")["detail"]["edges"] == 4

    def test_the_sources_breakdown_adds_the_restricted_entries(self, vfb, monkeypatch):
        # 2026-11-29 (build spec L1-10.5): the breakdown (INFO) adds the restricted entries by type, feed and level.
        c = _check(_run(vfb, monkeypatch), "relationship_sources_breakdown")
        assert c["ok"] is None and isinstance(c["detail"]["sources"], list)
        assert c["detail"]["restricted_entries"] == [
            {"type": "EMPLOYS_TECHNIQUE", "feed": "coreideas", "level": "amber", "c": 269},
            {"type": "EXPLOITS", "feed": "coreideas", "level": "amber", "c": 145},
        ]

    def test_the_new_link_keys_are_neither_contract_nor_legacy_keys(self, vfb):
        # 2026-11-29 (build spec L1-10.6): 12b and 12c stay as they were. Every writer writes the three lists (possibly
        # empty), so the contract does not ask for a restricted list, a claim level or a level on a feed link; and the
        # new keys are not the keys dropped in 2026-10.
        import link_tlp

        new = ("restricted_refs", "restricted_event_ids", "claim_tlps", "attribute_tlp")
        for rel_type, props in vfb.REL_PROVENANCE_CONTRACT.items():
            assert not set(new) & set(props), rel_type
        for rel_type in link_tlp.FEED_LINK_TYPES:
            assert "tlp" not in vfb.REL_PROVENANCE_CONTRACT[rel_type], rel_type
        legacy = vfb._REL_PROVENANCE_SCAN.split("AS empty_misp_event_ids", 1)[1]
        for key in new + ("tlp",):
            assert f"r.{key}" not in legacy, key


# --------------------------------------------------------------------------- 2026-10 data contracts
def _replace_scan_row(rel_type, **changes):
    """Override for ``_run``: the per-type scan with one row changed (or added)."""

    def override(statement, rows):
        if "AS legacy_keys" not in statement:
            return rows
        out = [dict(r, **changes) if r["type"] == rel_type else r for r in rows]
        if not any(r["type"] == rel_type for r in rows):
            out.append(dict(_scan_row(rel_type), **changes))
        return out

    return override


class TestRelationshipProvenanceContract:
    """Relationship provenance (2026-10): each relationship type carries what its writers guarantee —
    the three lists and ``match_type`` on the evidence links, the lists only on the links the
    enrichment jobs derive, ``sources`` / ``misp_event_ids`` on the CVSS edges, and ``source`` /
    ``source_refs`` / ``misp_event_ids`` on the per-source ``SOURCED_FROM`` edge."""

    def test_correct_graph_passes_including_the_types_without_an_evidence_label(self, vfb, monkeypatch):
        rep = _run(vfb, monkeypatch)
        c = _check(rep, "relationship_provenance_complete")
        assert c["ok"] is True and c["mandatory"] is True
        assert c["detail"]["missing_by_type"] == []
        # REFERS_TO carries no match_type, HAS_CVSS_* no source_refs, SOURCED_FROM no sources and only
        # the campaign links evidence_types: the healthy scan has them all at 0 and the check still passes.
        assert c["detail"]["edges_checked"] == 10 * len(_WRITTEN_BY_TYPE)

    def test_an_empty_misp_event_ids_list_is_reported_never_failed(self, vfb, monkeypatch):
        rep = _run(vfb, monkeypatch, override=_replace_scan_row("PART_OF_CAMPAIGN", empty_misp_event_ids=10))
        c = _check(rep, "relationship_provenance_complete")
        assert c["ok"] is True
        assert {"type": "PART_OF_CAMPAIGN", "edges": 10} in c["detail"]["empty_misp_event_ids_by_type"]

    def test_edges_edgeguard_does_not_manage_are_not_judged(self, vfb, monkeypatch):
        # A partner's REFERS_TO without the marker: the ownership check owns that case.
        rep = _run(vfb, monkeypatch, override=_replace_scan_row("REFERS_TO", edges=14, managed=10))
        assert _check(rep, "relationship_provenance_complete")["ok"] is True

    @pytest.mark.parametrize(
        "rel_type, prop",
        [
            ("INDICATES", "match_type"),
            ("USES_TECHNIQUE", "match_type"),
            ("ATTRIBUTED_TO", "source_refs"),
            ("EXPLOITS", "misp_event_ids"),
            ("IN_TACTIC", "sources"),
            ("RUNS", "misp_event_ids"),
            ("PART_OF_CAMPAIGN", "source_refs"),
            # 2026-10-16: a campaign link that does not name the relationship types it rests on
            ("RUNS", "evidence_types"),
            ("PART_OF_CAMPAIGN", "evidence_types"),
            ("REFERS_TO", "sources"),
            ("HAS_CVSS_v31", "misp_event_ids"),
            ("SOURCED_FROM", "source"),
            ("SOURCED_FROM", "source_refs"),
            ("SOURCED_FROM", "misp_event_ids"),
            # 2026-11-28: the report links
            ("REPORTS_INDICATOR", "link_version"),
            ("REPORTS_ACTOR", "tlp"),
            ("STATES_TARGETED_SECTOR", "confidence_score"),
            ("REPORTS_CVE", "source_refs"),
            ("REPORTS_TECHNIQUE", "match_type"),
        ],
    )
    def test_a_missing_contract_property_fails(self, vfb, monkeypatch, rel_type, prop):
        rep = _run(vfb, monkeypatch, override=_replace_scan_row(rel_type, **{f"with_{prop}": 7}))
        assert [c["check"] for c in rep.failed] == ["relationship_provenance_complete"]
        detail = _check(rep, "relationship_provenance_complete")["detail"]
        assert detail["missing_by_type"] == [{"type": rel_type, "property": prop, "edges": 3}]

    def test_a_list_valued_sourced_from_source_fails(self, vfb, monkeypatch):
        # ``with_source`` counts a string only: the scalar the alias-merge normaliser must leave alone.
        rep = _run(vfb, monkeypatch, override=_replace_scan_row("SOURCED_FROM", with_source=0))
        assert [c["check"] for c in rep.failed] == ["relationship_provenance_complete"]

    def test_informational_on_a_graph_without_edgeguard_edges(self, vfb, monkeypatch):
        rep = _run(vfb, monkeypatch, override=lambda st, rows: [] if "AS legacy_keys" in st else rows)
        assert _check(rep, "relationship_provenance_complete")["ok"] is None

    def test_contract_covers_every_type_built_from_the_sources(self, vfb):
        assert set(vfb.REL_PROVENANCE_CONTRACT) == set(vfb.PROVENANCE_REL_TYPES) | {"SOURCED_FROM"}
        assert "INVOLVES" not in vfb.REL_PROVENANCE_CONTRACT and "PART_OF" not in vfb.REL_PROVENANCE_CONTRACT

    def test_one_pass_over_the_relationships_and_only_presence_is_judged(self, vfb):
        scan = vfb._REL_PROVENANCE_SCAN
        assert scan.count("MATCH ") == 1 and "RETURN type(r) AS type" in scan
        assert "r.misp_event_ids IS NOT NULL" in scan and "size(r.misp_event_ids)" not in scan
        assert "apoc.meta.cypher.type(r.source) WHEN 'STRING'" in scan

    def test_each_scan_column_counts_its_own_property_on_managed_edges(self, vfb):
        columns = {
            name: expr for expr, name in re.findall(r"sum\((CASE WHEN .*?END)\)\s+AS (\w+)", vfb._REL_PROVENANCE_SCAN)
        }
        for prop in (
            "sources",
            "source_refs",
            "misp_event_ids",
            "match_type",
            "evidence_types",
            "confidence_score",
            "tlp",
            "link_version",
        ):
            assert columns[f"with_{prop}"] == (
                f"CASE WHEN r.edgeguard_managed = true AND r.{prop} IS NOT NULL THEN 1 ELSE 0 END"
            ), prop
        assert columns["with_source"].startswith("CASE WHEN r.edgeguard_managed = true AND r.source IS NOT NULL THEN")
        assert columns["managed"] == "CASE WHEN r.edgeguard_managed = true THEN 1 ELSE 0 END"
        assert columns["empty_misp_event_ids"] == (
            "CASE WHEN r.edgeguard_managed = true AND r.misp_event_ids = [] THEN 1 ELSE 0 END"
        )
        # every column the check reads exists in the scan
        for props in vfb.REL_PROVENANCE_CONTRACT.values():
            assert {f"with_{p}" for p in props} <= set(columns)


_REL_MERGE = re.compile(r"MERGE \(\w+\)-\[(\w+):(\w+)(?: \{edgeguard_managed: true\})?\]->\(\w+\)")


class _Record(dict):
    """Every column reads 0; an APOC failure column read with ``get`` is absent (a clean batch)."""

    def __missing__(self, key):
        return 0


class _Result:
    def __init__(self, matched: int = 0, refs: Optional[List[Any]] = None):
        self.matched = matched
        self.refs = refs or []

    def __iter__(self):
        return iter([{"name": "apt29"}])

    def single(self):
        # The curated templates return ``count(r)`` as ``matched``; every row of a batch matches here. The report
        # node writes (2026-11-28) return the ``record_ref`` of every node written: here every row sent.
        return _Record(matched=self.matched, refs=list(self.refs))

    def consume(self):
        # 2026-10-16: the writers read every write result inside their ``try`` (the server reports an
        # execution error with it), so the double needs the method; nothing fails here, and the
        # summary reports one write so the batch counter inspection stays quiet.
        return SimpleNamespace(counters=SimpleNamespace(nodes_created=1))


class _RecordingSession:
    def __init__(self, queries):
        self.queries = queries

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def run(self, query, *args, **kwargs):
        self.queries.append(query)
        rows = kwargs.get("rows")
        rows = rows if isinstance(rows, list) else []
        return _Result(len(rows), [r.get("record_ref") for r in rows if isinstance(r, dict)])

    def begin_transaction(self, timeout=None):
        # 2026-11-28: the report link writer runs its statements in one explicit transaction.
        return _RecordingTransaction(self.queries)


class _TxResult:
    """A transaction statement's result: the records it returns, then its summary."""

    def __init__(self, records: List[Dict[str, Any]]):
        self._records = records

    def __iter__(self):
        return iter(self._records)

    def single(self):
        return _Record(self._records[0]) if self._records else None

    def consume(self):
        return SimpleNamespace(counters=SimpleNamespace(nodes_created=1, relationships_created=len(self._records)))


class _RecordingTransaction:
    """Records the statements of an explicit transaction (``run``, ``commit``, ``rollback``, a context manager);
    each returns what was sent: a link template one row per record of its rows (every target found), the capped join
    and the token delete one row per record, the link state every node it names."""

    def __init__(self, queries):
        self.queries = queries
        self.state = "open"

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        if self.state == "open":
            self.rollback()
        return False

    def commit(self):
        self.state = "committed"

    def rollback(self):
        self.state = "rolled back"

    def run(self, query, parameters=None, **kwargs):
        self.queries.append(query)
        params = dict(parameters or {}, **kwargs)
        refs: Dict[str, Dict[str, Any]] = {}
        for row in params.get("rows") or []:
            out = refs.setdefault(row["record_ref"], {"record_ref": row["record_ref"], "linked": 0, "members": []})
            out["linked"] += 1
            out["members"].append(row.get("members"))
        records: List[Dict[str, Any]] = list(refs.values())
        records += [{"record_ref": ref, "beyond": 1} for ref in params.get("capped") or {}]
        records += [{"record_ref": rep["record_ref"], "deleted": 0} for rep in params.get("reports") or []]
        if "unresolved_total" in query:
            records += [{"record_ref": n["record_ref"], "unresolved_total": 0} for n in params.get("nodes") or []]
        return _TxResult(records)


_LIVE = Path(__file__).resolve().parent / "fixtures" / "report_records_live_2026_11_27"


def _live_record(name: str):
    """A record of the test MISP (``tests/fixtures/report_records_live_2026_11_27``) and its Event Report row."""
    fixture = json.loads((_LIVE / "records" / f"{name}.json").read_text(encoding="utf-8"))
    row = fixture["event_report_index_row"]["EventReport"]
    return _rr.record_from_content(row["content"]), row


def _report_node_rows():
    """One node row per report label (``report_nodes.node_row``) of a white record of the test MISP."""
    import report_nodes

    rows = {}
    for name in ("alienvault_otx_otx_actor_malware_energy", "cisa_ics_ics_medical_kind"):
        record, row = _live_record(name)
        node = report_nodes.node_row(
            record,
            misp_event_id=row["event_id"],
            misp_report_timestamp=int(row["timestamp"]),
            tlp=record["tlp"],
            report_tag_tlp=record["tlp"],
            description_edited=False,
        )
        rows[node.label] = node
    return rows


def _report_link_plans():
    """Three plans of white records of the test MISP (``report_links.plan_links``): an OTX record with exactly one row
    per ThreatReport link type, a capped one (its pulse holds more indicators than it lists), and (2026-11-28) a CISA
    ICS advisory with exactly one row per VulnerabilityAdvisory link type (one CVE, one deployment zone)."""
    import report_links
    from attack_revoked import RevokedAttackIds

    record, _row = _live_record("alienvault_otx_otx_actor_malware_energy")
    given = {k: v for k, v in record.items() if k not in ("schema", "source", "record_ref", "digest")}
    given.update(
        indicators=record["indicators"][:1],
        indicator_count=1,
        cve_ids=["CVE-2024-3400"],
        attack_ids=record["attack_ids"][:1],
        industries=["Energy"],
    )
    one = _rr.build_record("alienvault_otx", given, max_indicators=_rr.INDICATORS_HARD_MAX)
    capped = _rr.build_record(
        "alienvault_otx",
        dict(given, record_id="0" * 23 + "1", indicator_count=40),
        max_indicators=_rr.INDICATORS_HARD_MAX,
    )
    ctx = report_links.build_link_context(
        reference=None, revoked=RevokedAttackIds(), actor_rows=[{"name": "cyberav3ngers", "merged_from": None}]
    )
    plans = [report_links.plan_links(r, ctx, misp_event_ids=["137"]) for r in (one, capped)]
    assert {t: len(links.rows) for t, links in plans[0].types.items()} == dict.fromkeys(
        report_links.THREAT_REPORT_LINK_TYPES, 1
    )
    assert plans[1].capped and not plans[0].capped
    advisory, row = _live_record("cisa_ics_ics_medical_kind")
    plans.append(report_links.plan_advisory_links(advisory, ctx, misp_event_ids=[row["event_id"]]))
    assert {t: len(links.rows) for t, links in plans[2].types.items()} == dict.fromkeys(
        report_links.VULNERABILITY_ADVISORY_LINK_TYPES, 1
    )
    return plans


class TestContractIsWhatTheWritersWrite:
    """The script's contract must equal what the writers of the baseline DAG put on each type:
    stricter fails a correct graph, looser misses a defect. Derived from the writers' own Cypher —
    every ``build_relationships`` step (rendered without a database), the
    campaign job, the CVSS sub-node writer and the ``SOURCED_FROM``
    writers of the items (2026-11-28: no Vulnerability batch writer), and (2026-11-28) the report node writes of both labels, which give a report
    node its ``SOURCED_FROM``. A property counts for a type when every writer of that type assigns it
    after its MERGE. Single-pair writers outside the baseline DAG are left out. The report link types
    join the contract with their writer."""

    def _writer_queries(self, monkeypatch) -> Dict[str, List[str]]:
        """The Cypher each writer sends, by writer, recorded without a database."""
        import build_relationships
        import enrichment_jobs
        from neo4j_client import Neo4jClient

        by_writer: Dict[str, List[str]] = defaultdict(list)

        class _BuildClient:
            def connect(self):
                return True

            def read_link_levels(self):
                # 2026-11-30: the build reads the levels map of feed links before step 1 (``link_tlp``).
                import link_tlp

                return link_tlp.EMPTY_LINK_LEVELS

            def close(self):
                pass

            def run(self, query, **kw):
                return [{"count": 0, "c": 0}]

        def _batched(client, label, outer, inner, stats, key, batch_size=5000, skip_query=None, params=None):
            by_writer["build_relationships"].append(inner)
            return True

        monkeypatch.setattr(build_relationships, "Neo4jClient", _BuildClient)
        monkeypatch.setattr(build_relationships, "_safe_run_batched", _batched)
        monkeypatch.setattr(build_relationships, "query_pause", lambda: None)
        build_relationships.build_relationships()

        writer = ""
        client = Neo4jClient.__new__(Neo4jClient)
        client.driver = MagicMock()
        client.driver.session.side_effect = lambda **kw: _RecordingSession(by_writer[writer])
        client._connection_healthy = True
        writer = "enrichment"
        enrichment_jobs.build_campaign_nodes(client)
        writer = "cvss"
        for rel_type, label in (
            ("HAS_CVSS_v2", "CVSSv2"),
            ("HAS_CVSS_v30", "CVSSv30"),
            ("HAS_CVSS_v31", "CVSSv31"),
            ("HAS_CVSS_v40", "CVSSv40"),
        ):
            assert client._merge_cvss_node("CVE-2024-1", "nvd", label, rel_type, {"base_score": 7.5}, "13")
        writer = "sourced_from"
        key = {"value": "1.2.3.4", "indicator_type": "ipv4"}
        assert client._upsert_sourced_relationship("Indicator", key, "threatfox", "{}", 0.7, misp_event_id="13")
        client.merge_indicators_batch([dict(key, tag="threatfox", misp_event_id="13")], source_id="threatfox")
        # 2026-11-28: the report nodes' SOURCED_FROM, one statement per label, from rows of real records.
        for label, row in _report_node_rows().items():
            assert client.merge_reports_batch(label, [row]).written == {row.record_ref}, label
        # 2026-11-28: the report link writer (one row per link type, and a capped record, whose rebuild runs the
        # capped join), and the capped join outside a rebuild.
        writer = "report_links"
        plans = _report_link_plans()
        links = client.write_report_links(plans)
        assert links.written == {plan.record_ref for plan in plans} and links.failed == {}
        assert client.join_capped_report_indicators(rebuilt=[]).ok
        return by_writer

    @staticmethod
    def _assignments(queries: List[str]) -> Dict[str, List[FrozenSet[str]]]:
        """Per relationship type, the contract properties each MERGE of that type assigns."""
        import neo4j_client as nc

        per_type: Dict[str, List[FrozenSet[str]]] = defaultdict(list)
        for query in queries:
            for merge in _REL_MERGE.finditer(query):
                var, rel_type = merge.groups()
                block = query[merge.end() :].split("MERGE (", 1)[0]
                # 2026-12-20 (S2c follow-up): an item edge's six values are one map item, ``<var> += CASE WHEN <its
                # entries> THEN <their fold> ELSE {<prop>: <rule>, ...} END`` (``neo4j_client._sourced_value_items``);
                # a property is assigned when both branches name it. The fold reads the writer's own row values (its
                # parameters or row fields), so its head is matched on one line up to the rule's opening brace.
                head = re.search(
                    rf"^\s*{re.escape(var)} \+= CASE WHEN {re.escape(var)}\.record_tlps IS NOT NULL THEN .* ELSE \{{$",
                    block,
                    re.M,
                )
                in_map: FrozenSet[str] = frozenset()
                if head is not None:
                    rules = block[head.end() :].split("} END", 1)[0]
                    in_map = frozenset(nc.SOURCED_ENTRY_PROPS) & set(re.findall(r"^\s*(\w+): ", rules, re.M))
                per_type[rel_type].append(
                    frozenset(
                        p
                        for p in _scan_props(rel_type)
                        if p in in_map or re.search(rf"\b{re.escape(var)}\.{p}\s*=(?!=)", block)
                    )
                )
        return per_type

    def test_every_writer_path_was_recorded(self, monkeypatch):
        by_writer = self._writer_queries(monkeypatch)
        merged = {w: set(self._assignments(q)) for w, q in by_writer.items()}
        # no statement of its own: step 2 runs none (no writer produces Malware.attributed_to); the other steps are the link
        # compiler's (``test_the_compiled_kinds_write_the_contract``)
        assert "build_relationships" not in by_writer
        assert "sync" not in by_writer, "the sync writes facts; the link compiler writes their links"
        assert merged["enrichment"] == {"RUNS", "PART_OF_CAMPAIGN"}
        assert merged["cvss"] == {"HAS_CVSS_v2", "HAS_CVSS_v30", "HAS_CVSS_v31", "HAS_CVSS_v40"}
        assert merged["sourced_from"] == {"SOURCED_FROM"}
        assert len(self._assignments(by_writer["sourced_from"])["SOURCED_FROM"]) == 4, (
            "single + the Indicator batch writer + the report node writes of both labels"
        )
        # 2026-11-28: the report link writer, one template per type; REPORTS_INDICATOR also by the two capped joins
        assert merged["report_links"] == set(_REPORT_LINK_TYPES)
        report_links = self._assignments(by_writer["report_links"])
        assert {t: len(v) for t, v in report_links.items()} == {
            t: 3 if t == "REPORTS_INDICATOR" else 1 for t in _REPORT_LINK_TYPES
        }

    def test_contract_equals_what_every_writer_assigns(self, vfb, monkeypatch):
        per_type = self._assignments([q for queries in self._writer_queries(monkeypatch).values() for q in queries])
        guaranteed = {t: frozenset.intersection(*sets) for t, sets in per_type.items()}
        # 2026-12-19 (S2c): the types the link compiler alone writes are checked apart
        # (``test_the_compiled_kinds_write_the_contract``); a type another writer has too stays here.
        import link_tlp

        compiled = {kind[0] for kind in link_tlp.COMPILED_KINDS} - set(guaranteed)
        assert {"EMPLOYS_TECHNIQUE", "IMPLEMENTS_TECHNIQUE", "IN_TACTIC"} <= compiled
        contract = {t: frozenset(p) for t, p in vfb.REL_PROVENANCE_CONTRACT.items() if t not in compiled}
        assert set(contract) <= set(guaranteed), f"no writer found for {set(contract) - set(guaranteed)}"
        assert {t: guaranteed[t] for t in contract} == contract
        # The fixture the check tests run on is the same table.
        assert {t: guaranteed[t] for t in _WRITTEN_BY_TYPE if t not in compiled} == {
            t: v for t, v in _WRITTEN_BY_TYPE.items() if t not in compiled
        }

    def test_the_compiled_kinds_write_the_contract(self, vfb):
        """2026-12-19 (S2c): the link compiler writes its kinds as one map of derived fields (``SET _lc_r += _lc_w``), which carries every property the
        contract names for the type."""
        import link_compiler
        import link_tlp

        for kind in link_tlp.COMPILED_KINDS:
            rel_type = kind[0]
            assert set(vfb.REL_PROVENANCE_CONTRACT[rel_type]) <= set(link_tlp.DERIVED_FIELDS), kind
            statement = link_compiler.compile_statement(link_compiler.get_kind(kind))
            assert f"[_lc_r:{rel_type}" in statement and "SET _lc_r += _lc_w" in statement

    def test_every_relationship_row_of_the_sync_states_its_evidence(self):
        # A fact carries its row's ``match_type`` and the link compiler derives the link's from it: it holds only
        # because every row the sync builds names its evidence.
        import ast

        tree = ast.parse((_SRC / "run_misp_to_neo4j.py").read_text())
        rows = [
            {k.value for k in node.keys if isinstance(k, ast.Constant)}
            for node in ast.walk(tree)
            if isinstance(node, ast.Dict)
            and any(isinstance(k, ast.Constant) and k.value == "rel_type" for k in node.keys)
        ]
        # 7 since 2026-12-23: the rows of the tag facts and of the curated claims (no event-level row is built)
        assert len(rows) >= 7
        assert all("match_type" in keys for keys in rows)


class TestSourceNodesCanonical:
    """2026-10-25: one ``Source`` node per registered source, keyed by its canonical id; an alias of a
    registered source fails the check, an id the registry does not know is reported."""

    @staticmethod
    def _with_source_rows(extra):
        return lambda st, rows: rows + extra if "AS sourced_from" in st else rows

    def test_correct_graph_passes(self, vfb, monkeypatch):
        from source_registry import all_sources

        c = _check(_run(vfb, monkeypatch), "source_nodes_canonical")
        assert c["ok"] is True and c["mandatory"] is True
        assert c["detail"] == {
            "alias_source_nodes": [],
            "unregistered_source_nodes": [],
            "canonical_source_nodes": len(_SOURCE_ROWS),
            "judged_nodes": len(_SOURCE_ROWS),
            "variants": {s.canonical_id: list(s.aliases) for s in all_sources()},
        }

    def test_the_report_lists_which_variants_fold_into_which_source(self, vfb, monkeypatch):
        variants = _check(_run(vfb, monkeypatch), "source_nodes_canonical")["detail"]["variants"]
        assert variants["alienvault_otx"] == ["otx"]
        assert variants["ssl_blacklist"] == ["sslbl", "abusech_ssl"]
        assert variants["nvd"] == [], "a source without variants is listed too"

    def test_a_newly_registered_source_needs_no_change_to_the_check(self, vfb, monkeypatch):
        """The check reads the registry when it runs: a source added there is judged at once, its
        canonical id passing and its variants failing as nodes, without editing the script."""
        import source_registry

        new = source_registry.Source(
            canonical_id="newfeed_2027",
            aliases=("nf27",),
            display_name="New Feed",
            source_type="threat_intel",
            reliability=0.7,
            misp_tag="source:NewFeed-2027",
            reliable_first_seen=False,
        )
        monkeypatch.setattr(source_registry, "_REGISTRY", source_registry._REGISTRY + (new,))

        ok = _check(
            _run(vfb, monkeypatch, override=self._with_source_rows([{"source_id": "newfeed_2027", "sourced_from": 9}])),
            "source_nodes_canonical",
        )
        assert ok["ok"] is True
        assert ok["detail"]["canonical_source_nodes"] == len(_SOURCE_ROWS) + 1
        assert ok["detail"]["variants"]["newfeed_2027"] == ["nf27"]

        rep = _run(vfb, monkeypatch, override=self._with_source_rows([{"source_id": "nf27", "sourced_from": 0}]))
        assert [c["check"] for c in rep.failed] == ["source_nodes_canonical"]
        assert _check(rep, "source_nodes_canonical")["detail"]["alias_source_nodes"] == [
            {"source_id": "nf27", "sourced_from": 0, "canonical_id": "newfeed_2027"}
        ]

    @pytest.mark.parametrize(
        "alias,canonical",
        [
            ("otx", "alienvault_otx"),
            ("cisa", "cisa_kev"),
            ("vt", "virustotal"),
            ("cisa-ics", "cisa_ics"),
            ("mb", "malwarebazaar"),
        ],
    )
    def test_an_alias_node_fails(self, vfb, monkeypatch, alias, canonical):
        rep = _run(vfb, monkeypatch, override=self._with_source_rows([{"source_id": alias, "sourced_from": 0}]))
        assert [c["check"] for c in rep.failed] == ["source_nodes_canonical"]
        assert _check(rep, "source_nodes_canonical")["detail"]["alias_source_nodes"] == [
            {"source_id": alias, "sourced_from": 0, "canonical_id": canonical}
        ]

    def test_every_registered_alias_is_recognised(self, vfb, monkeypatch):
        from source_registry import all_sources

        aliases = [a for s in all_sources() for a in s.aliases]
        extra = [{"source_id": a, "sourced_from": 0} for a in aliases]
        rep = _run(vfb, monkeypatch, override=self._with_source_rows(extra))
        detail = _check(rep, "source_nodes_canonical")["detail"]
        assert [x["source_id"] for x in detail["alias_source_nodes"]] == aliases
        assert detail["unregistered_source_nodes"] == []

    @pytest.mark.parametrize("unregistered", ["partner_feed", "resilmesh"])
    def test_an_unregistered_source_node_is_reported_not_failed(self, vfb, monkeypatch, unregistered):
        rep = _run(vfb, monkeypatch, override=self._with_source_rows([{"source_id": unregistered, "sourced_from": 3}]))
        c = _check(rep, "source_nodes_canonical")
        assert c["ok"] is True and "source_nodes_canonical" not in [x["check"] for x in rep.failed]
        assert c["detail"]["unregistered_source_nodes"] == [{"source_id": unregistered, "sourced_from": 3}]


class TestLegacyRelationshipProperties:
    """The keys dropped in 2026-10 (``source_id``, ``source_ids``, ``report_ids``) stay off EdgeGuard
    relationships; ``Source`` nodes keep ``source_id`` as their key."""

    def test_correct_graph_passes(self, vfb, monkeypatch):
        c = _check(_run(vfb, monkeypatch), "no_legacy_relationship_properties")
        assert c["ok"] is True and c["detail"]["source_nodes"] == len(_SOURCE_ROWS)

    @pytest.mark.parametrize("rel_type", ["INDICATES", "SOURCED_FROM", "HAS_CVSS_v31", "PART_OF"])
    def test_a_legacy_key_on_an_edgeguard_type_fails(self, vfb, monkeypatch, rel_type):
        rep = _run(vfb, monkeypatch, override=_replace_scan_row(rel_type, legacy_keys=4))
        assert [c["check"] for c in rep.failed] == ["no_legacy_relationship_properties"]
        assert {"type": rel_type, "edges": 4} in _check(rep, "no_legacy_relationship_properties")["detail"][
            "legacy_keys_by_type"
        ]

    def test_a_partner_type_is_reported_not_failed(self, vfb, monkeypatch):
        rep = _run(vfb, monkeypatch, override=_replace_scan_row("ON", legacy_keys=2))
        c = _check(rep, "no_legacy_relationship_properties")
        assert c["ok"] is True and c["detail"]["legacy_keys_by_type"] == [{"type": "ON", "edges": 2}]

    def test_a_source_node_without_its_key_fails(self, vfb, monkeypatch):
        rep = _run(
            vfb,
            monkeypatch,
            override=lambda st, rows: (
                rows + [{"source_id": None, "sourced_from": 0}] if "AS sourced_from" in st else rows
            ),
        )
        assert [c["check"] for c in rep.failed] == ["no_legacy_relationship_properties"]
        assert _check(rep, "no_legacy_relationship_properties")["detail"]["source_nodes_without_source_id"] == 1

    def test_the_scan_reads_the_three_legacy_keys_on_every_relationship(self, vfb):
        scan = vfb._REL_PROVENANCE_SCAN
        assert scan.startswith("MATCH ()-[r]->() RETURN")
        for key in ("r.source_id IS NOT NULL", "r.source_ids IS NOT NULL", "r.report_ids IS NOT NULL"):
            assert key in scan


class TestEpssAndSsvc:
    """FIRST EPSS and CISA's SSVC on CVE nodes (2026-10): no EPSS on a graph with CVEs is a warning,
    never a failure (the job skips an unavailable feed); SSVC is reported."""

    def test_a_graph_with_epss_passes_and_the_check_is_never_mandatory(self, vfb, monkeypatch):
        c = _check(_run(vfb, monkeypatch), "cve_epss_and_ssvc")
        assert c["ok"] is True and c["mandatory"] is False
        assert c["detail"]["with_ssvc"] == 61000 and "hint" not in c["detail"]

    def test_cves_without_any_epss_are_a_warning(self, vfb, monkeypatch):
        rep = _run(
            vfb,
            monkeypatch,
            override=lambda st, rows: (
                [dict(rows[0], with_epss=0, epss_score_dates=0, latest_epss_score_date=None)]
                if "AS ssvc_exploitation_active" in st
                else rows
            ),
        )
        assert [c["check"] for c in rep.warnings] == ["cve_epss_and_ssvc"] and rep.failed == []
        assert "EDGEGUARD_ENABLE_EPSS" in _check(rep, "cve_epss_and_ssvc")["detail"]["hint"]

    def test_informational_without_cves(self, vfb, monkeypatch):
        empty = {k: 0 for k in _EPSS_SSVC_ROW}
        rep = _run(vfb, monkeypatch, override=lambda st, rows: [empty] if "AS ssvc_exploitation_active" in st else rows)
        assert _check(rep, "cve_epss_and_ssvc")["ok"] is None and rep.warnings == []

    def test_query_shape(self, vfb, monkeypatch):
        seen = {}

        def capture(st, rows):
            if "AS ssvc_exploitation_active" in st:
                seen["st"] = st
            return rows

        _run(vfb, monkeypatch, override=capture)
        for fragment in (
            "MATCH (c:CVE)",
            "count(c.epss_score) AS with_epss",
            "count(DISTINCT c.epss_score_date)",
            "c.ssvc_technical_impact IS NOT NULL",
        ):
            assert fragment in seen["st"]


class TestAttributionFromSingleActorReports:
    """2026-10: an OTX pulse naming several actors attributes no malware (the aliases of one actor
    count as one), and a malware is part of a campaign only while attributed to its actor or
    (2026-10-16) used by it."""

    def test_a_correct_graph_passes_and_aliases_count_as_one_actor(self, vfb, monkeypatch):
        seen = {}

        def capture(st, rows):
            if "AS resting_on_several_actor_reports" in st:
                seen["st"] = st
            return rows

        monkeypatch.setattr(vfb, "_post", lambda st, params=None, timeout=180: _record(seen, st, params, capture))
        rep = vfb.run_checks(False, False)
        c = _check(rep, "attribution_from_single_actor_reports")
        assert c["ok"] is True and c["mandatory"] is True
        assert c["detail"]["reports_naming_several_actors"] == 2
        assert c["detail"]["pulses_marked_on_indicators"] == 2
        # Storm-2697 is The Gentlemen; the second pulse is marked on indicators only.
        assert seen["params"]["several"] == ["68cd617b3eb5b1212d11643d", "6a4fdf500b5e6dffde939998"]
        assert seen["params"]["feeds"] == ["alienvault_otx", "otx_pulse"]
        assert _check(rep, "campaign_malware_has_evidence")["ok"] is True

    def test_the_marks_are_read_from_the_records_not_the_node_list(self, vfb, monkeypatch):
        """2026-12-19 (S2c review, build spec S2-3.1): check 13b reads the ``sa`` of the Indicator OTX record entries,
        the compiler's read; the node list ``several_actor_pulses`` (of the open records only) is never read. The
        read parses the entries of the entry form only (2026-12-19, S2c: one read, the compiler's filter)."""
        import canonical_threat_actors
        import link_records

        seen: List[str] = []

        def post(st, params=None, timeout=180):
            seen.append(st)
            if st == canonical_threat_actors.INDICATOR_MARKED_RECORDS_QUERY:
                assert params == link_records.ENTRY_PARAMS
                return [{"pulses": ["6a189defc88ad66cd0a9d87d"], "indicators": 1}]
            return _healthy_rows(st, params or {})

        monkeypatch.setattr(vfb, "_post", post)
        assert vfb._marked_records() == {"pulses": ["6a189defc88ad66cd0a9d87d"], "indicators": 1}
        assert seen == [canonical_threat_actors.INDICATOR_MARKED_RECORDS_QUERY]

    def test_the_pulses_are_step_2ds_union_of_the_actor_nodes_and_the_indicator_marks(self, vfb, monkeypatch):
        """2026-10: the set is the one step 2d uses (``canonical_threat_actors.several_actor_reports``).
        A pulse marked only on indicators counts; a mark is the collector's judgement, taken as it is,
        while the pulses on the actor nodes are judged with the reference."""
        import canonical_threat_actors

        seen: dict = {}
        marks = ["6a189defc88ad66cd0a9d87d", " 6a4fdf500b5e6dffde939998 "]

        def marked(st, rows):
            if st == canonical_threat_actors.INDICATOR_MARKED_RECORDS_QUERY:
                seen["read"] = True
                return [{"pulses": marks, "indicators": 3}]
            return rows

        monkeypatch.setattr(vfb, "_post", lambda st, params=None, timeout=180: _record(seen, st, params, marked))
        rep = vfb.run_checks(False, False)
        assert seen["read"] is True
        # The alias pulse is not several on the actor nodes, but the collector marked it: it counts.
        assert seen["params"]["several"] == [
            "68cd617b3eb5b1212d11643d",
            "6a189defc88ad66cd0a9d87d",
            "6a4fdf500b5e6dffde939998",
        ]
        assert _check(rep, "attribution_from_single_actor_reports")["detail"]["pulses_marked_on_indicators"] == 2

    def test_an_actor_left_without_a_source_counts_as_the_compiler_counts_it(self, vfb, monkeypatch):
        """2026-12-25: the check reads the pulses with ``counted_actors``, as the compiler does: a pulse whose second
        actor is gone names one, so the attribution the compiler gives from it is right; a name that leads to another
        actor still counts."""
        import canonical_threat_actors

        seen: dict = {}

        def left(name, stated):
            return {"pid": f"pulse-{stated}", "names": ["turla", name], "left": [{"name": name, "stated": [stated]}]}

        def reports(st, rows):
            if st == canonical_threat_actors.REPORT_ACTORS_QUERY:
                actors = [{"name": "turla", "merged_from": []}, {"name": "the gentlemen", "merged_from": []}]
                return [
                    {"reports": [left("gone", "gone"), left("old", "storm-2697")], "pulses": 2, "actors": actors},
                ]
            if st == canonical_threat_actors.INDICATOR_MARKED_RECORDS_QUERY:
                return [{"pulses": [], "indicators": 0}]
            return rows

        monkeypatch.setattr(vfb, "_post", lambda st, params=None, timeout=180: _record(seen, st, params, reports))
        rep = vfb.run_checks(False, False)
        assert seen["params"]["several"] == ["pulse-storm-2697"]
        assert _check(rep, "attribution_from_single_actor_reports")["detail"]["reports_naming_several_actors"] == 1

    @pytest.mark.parametrize("column", ["resting_on_several_actor_reports", "naming_several_actor_reports"])
    def test_an_attribution_resting_on_or_naming_such_a_pulse_fails(self, vfb, monkeypatch, column):
        rep = _run(
            vfb,
            monkeypatch,
            override=lambda st, rows: (
                [dict(rows[0], **{column: 70})] if "AS resting_on_several_actor_reports" in st else rows
            ),
        )
        assert [c["check"] for c in rep.failed] == ["attribution_from_single_actor_reports"]

    def test_without_the_reference_it_is_informational(self, vfb, monkeypatch):
        import canonical_threat_actors

        def unavailable(*_a, **_k):
            raise canonical_threat_actors.ReferenceUnavailable("test: not found")

        monkeypatch.setattr(vfb, "load_canonical_reference", unavailable)
        rep = _run(
            vfb,
            monkeypatch,
            override=lambda st, rows: (
                [dict(rows[0], resting_on_several_actor_reports=4)]
                if "AS resting_on_several_actor_reports" in st
                else rows
            ),
        )
        c = _check(rep, "attribution_from_single_actor_reports")
        assert c["ok"] is None and "unavailable" in c["detail"]["reference"] and rep.failed == []

    def test_a_malware_member_without_evidence_fails(self, vfb, monkeypatch):
        rep = _run(
            vfb,
            monkeypatch,
            override=lambda st, rows: [dict(rows[0], without_evidence=3)] if "AS malware_links" in st else rows,
        )
        assert [c["check"] for c in rep.failed] == ["campaign_malware_has_evidence"]

    def test_no_pulse_recorded_on_any_actor_and_no_mark_is_informational(self, vfb, monkeypatch):
        # Nothing to judge: a pass would be vacuous.
        import canonical_threat_actors

        def unrecorded(marks):
            def override(st, rows):
                if "WITH pid, collect(DISTINCT name) AS names" in st:  # REPORT_ACTORS_QUERY
                    return [{"reports": [], "pulses": 0}]
                if st == canonical_threat_actors.INDICATOR_MARKED_RECORDS_QUERY:
                    return [{"pulses": marks, "indicators": len(marks)}]
                return rows

            return override

        rep = _run(vfb, monkeypatch, override=unrecorded([]))
        assert _check(rep, "attribution_from_single_actor_reports")["ok"] is None
        # 2026-10: the collector's marks alone are something to judge.
        rep = _run(vfb, monkeypatch, override=unrecorded(["6a4fdf500b5e6dffde939998"]))
        assert _check(rep, "attribution_from_single_actor_reports")["ok"] is True

    def test_no_same_pulse_attribution_is_informational(self, vfb, monkeypatch):
        # 2026-10: with no same-pulse ATTRIBUTED_TO at all the check passed as mandatory; there is nothing
        # to judge (a graph without OTX, or one whose attributions were all removed), as for 13c.
        rep = _run(
            vfb,
            monkeypatch,
            override=lambda st, rows: (
                [dict(rows[0], links=0, without_reports=0)] if "AS resting_on_several_actor_reports" in st else rows
            ),
        )
        c = _check(rep, "attribution_from_single_actor_reports")
        assert c["ok"] is None and c["mandatory"] is True and rep.failed == []
        assert c["detail"]["links"] == 0

    @pytest.mark.parametrize("column", ["resting_on_several_actor_reports", "naming_several_actor_reports"])
    def test_a_missing_count_fails(self, vfb, monkeypatch, column):
        """2026-12-19 (S2c, GC-C1): the verdict is ``== 0`` on both counts, so a count the statement did not return
        (null) fails the check instead of reading as zero."""

        def override(st, rows):
            if "AS resting_on_several_actor_reports" in st:
                return [dict(rows[0], **{column: None})]
            return rows

        rep = _run(vfb, monkeypatch, override=override)
        assert _check(rep, "attribution_from_single_actor_reports")["ok"] is False

    def test_no_malware_member_is_informational(self, vfb, monkeypatch):
        rep = _run(
            vfb,
            monkeypatch,
            override=lambda st, rows: (
                [{"malware_links": 0, "without_evidence": 0}] if "AS malware_links" in st else rows
            ),
        )
        assert _check(rep, "campaign_malware_has_evidence")["ok"] is None

    def test_query_shape(self, vfb, monkeypatch):
        import canonical_threat_actors

        seen = {}

        def capture(st, rows):
            if "AS resting_on_several_actor_reports" in st:
                seen["attribution"] = st
            if "AS malware_links" in st:
                seen["campaign"] = st
            return rows

        _run(vfb, monkeypatch, override=capture)
        # The statement is shared with the Neo4j integration module, which runs it on a real graph.
        assert seen["attribution"] == canonical_threat_actors.ATTRIBUTION_CHECK_QUERY
        assert canonical_threat_actors.attribution_reports_cypher("r") in seen["attribution"]
        # 2026-12-19 (S2c, build spec S2-11, GAP-16): every EdgeGuard attribution is judged (no match_type gate),
        # with the pulses of both lists and the feeds of restricted entries.
        assert "WHERE r.edgeguard_managed = true WITH r" in seen["attribution"]
        assert "match_type" not in seen["attribution"]
        assert "r.restricted_refs" in seen["attribution"]
        assert "THEN r.sources ELSE [r.sources] END WHERE s IN $feeds)" in seen["attribution"]
        # 2026-10-16: the membership check reads the builder's evidence definition: either link, each
        # in the direction its claim is made, between the member and the campaign's actor.
        import campaign_evidence

        assert seen["campaign"] == campaign_evidence.MALWARE_MEMBERSHIP_CHECK_QUERY
        assert "OPTIONAL MATCH (a:ThreatActor {name: c.actor_name})" in seen["campaign"]
        assert "(a)<-[_ev:ATTRIBUTED_TO]-(_em:Malware)" in seen["campaign"]
        assert "(a)-[_ev:USES_MALWARE]->(_em:Malware)" in seen["campaign"]


def _record(seen, statement, params, override):
    if "AS resting_on_several_actor_reports" in statement:
        seen["params"] = dict(params or {})
    rows = _healthy_rows(statement, params or {})
    return override(statement, rows)


class TestCampaignMembership:
    """Campaign membership is ``PART_OF_CAMPAIGN`` (Malware / Indicator → Campaign); ``PART_OF`` stays
    ResilMesh's (IP → Subnet, the OrganizationUnit hierarchy) and never ends at a Campaign."""

    def test_correct_graph_passes_and_resilmesh_part_of_is_left_alone(self, vfb, monkeypatch):
        assert _check(_run(vfb, monkeypatch), "campaign_membership_is_part_of_campaign")["ok"] is True
        rep = _run(
            vfb,
            monkeypatch,
            override=lambda st, rows: [dict(rows[0], part_of=40)] if "AS part_of_to_campaign" in st else rows,
        )
        assert _check(rep, "campaign_membership_is_part_of_campaign")["ok"] is True

    @pytest.mark.parametrize("column", ["part_of_to_campaign", "part_of_campaign_misplaced"])
    def test_campaign_membership_under_another_name_fails(self, vfb, monkeypatch, column):
        rep = _run(
            vfb,
            monkeypatch,
            override=lambda st, rows: [dict(rows[0], **{column: 3})] if "AS part_of_to_campaign" in st else rows,
        )
        assert [c["check"] for c in rep.failed] == ["campaign_membership_is_part_of_campaign"]

    def test_query_shape(self, vfb, monkeypatch):
        seen = {}

        def capture(st, rows):
            if "AS part_of_to_campaign" in st:
                seen["st"] = st
            return rows

        _run(vfb, monkeypatch, override=capture)
        # 2026-12-24: EdgeGuard's own links only; another system may link what it likes to a campaign.
        assert "COUNT { ()-[p:PART_OF]->(:Campaign) WHERE p.edgeguard_managed = true }" in seen["st"]
        misplaced = "WHERE p.edgeguard_managed = true AND (NOT c:Campaign OR NOT (n:Malware OR n:Indicator)) }"
        assert misplaced in seen["st"]


class TestCampaignEvidence:
    """2026-10-16: no campaign without evidence. Every campaign EdgeGuard built rests on an
    ATTRIBUTED_TO or USES_MALWARE link of its actor and has that actor's RUNS; no RUNS comes from an
    actor that is not the campaign's or has no campaign evidence. Informational while there is no campaign."""

    def test_a_correct_graph_passes(self, vfb, monkeypatch):
        c = _check(_run(vfb, monkeypatch), "campaigns_have_evidence")
        assert c["ok"] is True and c["mandatory"] is True
        assert c["detail"] == dict(_CAMPAIGN_EVIDENCE_ROW, **_SHARED_DETAIL)

    @pytest.mark.parametrize("column", ["without_evidence", "without_runs", "runs_without_evidence"])
    def test_each_defect_fails(self, vfb, monkeypatch, column):
        rep = _run(
            vfb,
            monkeypatch,
            override=lambda st, rows: [dict(rows[0], **{column: 2})] if "AS runs_without_evidence" in st else rows,
        )
        assert [c["check"] for c in rep.failed] == ["campaigns_have_evidence"]

    def test_informational_without_campaigns(self, vfb, monkeypatch):
        empty = {k: 0 for k in _CAMPAIGN_EVIDENCE_ROW}
        rep = _run(vfb, monkeypatch, override=lambda st, rows: [empty] if "AS runs_without_evidence" in st else rows)
        assert _check(rep, "campaigns_have_evidence")["ok"] is None and rep.failed == []

    def test_a_runs_without_evidence_fails_without_edgeguard_campaigns(self, vfb, monkeypatch):
        """A RUNS left on a campaign EdgeGuard did not create (a partner's, or one written before), whose
        actor has no evidence, is a defect even when the graph holds no EdgeGuard campaign."""
        row = dict({k: 0 for k in _CAMPAIGN_EVIDENCE_ROW}, runs_without_evidence=1)
        rep = _run(vfb, monkeypatch, override=lambda st, rows: [row] if "AS runs_without_evidence" in st else rows)
        assert _check(rep, "campaigns_have_evidence")["ok"] is False
        assert [c["check"] for c in rep.failed] == ["campaigns_have_evidence"]

    def test_query_reads_the_builders_definition(self, vfb, monkeypatch):
        import campaign_evidence

        seen = {}

        def capture(st, rows):
            if "AS runs_without_evidence" in st:
                seen["st"] = st
            return rows

        _run(vfb, monkeypatch, override=capture)
        assert seen["st"] == campaign_evidence.CAMPAIGN_EVIDENCE_CHECK_QUERY
        # The campaigns EdgeGuard built; the actor by the campaign's name; either link, judged with the shared
        # malware the campaign's build recorded (2026-11-06); RUNS from it.
        assert "MATCH (c:Campaign) WHERE c.edgeguard_managed = true" in seen["st"]
        assert campaign_evidence.has_evidence("a", shared=campaign_evidence.recorded_shared_malware("c")) in seen["st"]
        assert "(:ThreatActor {name: c.actor_name})-[:RUNS]->(c)" in seen["st"]
        assert campaign_evidence.own_campaign_of("a", "rc") in seen["st"]


class TestCampaignSharedMalware:
    """2026-11-06: checks 13c, 13d and 13f judge each campaign with the shared malware its build recorded on
    it (``c.shared_malware``), else with the list of the builder's query and setting computed now
    (``EDGEGUARD_CAMPAIGN_SHARED_MALWARE_ACTORS`` in the script's environment, default 7; 0 = off), and 13f
    fails when an indicator member of a campaign has no path to its actor through evidence that counts for it
    (``campaign_evidence.indicator_paths``). tests/test_campaign_shared_malware_neo4j.py runs the statements on
    campaigns ``build_campaign_nodes`` built, also after a sync linked a seventh actor to a malware."""

    @staticmethod
    def _run_seen(vfb, monkeypatch, override=None):
        seen: Dict[str, Any] = {}

        def fake_post(statement, params=None, timeout=180):
            seen.setdefault(statement, params)
            rows = _healthy_rows(statement, params or {})
            return override(statement, rows) if override else rows

        monkeypatch.setattr(vfb, "_post", fake_post)
        return vfb.run_checks(False, False, False, False), seen

    def test_the_checks_judge_with_the_builders_list(self, vfb, monkeypatch):
        import campaign_evidence as ce

        monkeypatch.delenv(ce.SHARED_MALWARE_ACTORS_SETTING, raising=False)
        rep, seen = self._run_seen(vfb, monkeypatch)
        assert seen[ce.SHARED_MALWARE_QUERY] == {"min_actors": 7}
        assert ce.RECORDED_SHARED_MALWARE_QUERY in seen
        for statement in (
            ce.MALWARE_MEMBERSHIP_CHECK_QUERY,
            ce.CAMPAIGN_EVIDENCE_CHECK_QUERY,
            ce.INDICATOR_MEMBERSHIP_CHECK_QUERY,
            ce.CAMPAIGN_AGGREGATES_CHECK_QUERY,
        ):
            # The list computed now, for the campaigns without a recorded one; each statement reads the
            # campaign's own first (``campaign_evidence.recorded_shared_malware``).
            assert seen[statement] == ce.params(_SHARED_NAMES)
            assert "coalesce(c.shared_malware, $shared_malware)" in statement
        c = _check(rep, "campaign_indicators_have_evidence")
        assert c["ok"] is True and c["mandatory"] is True
        assert c["detail"] == dict(_INDICATOR_MEMBERSHIP_ROW, **_SHARED_DETAIL)
        assert _check(rep, "campaign_malware_has_evidence")["detail"]["shared_malware"] == 3

    @pytest.mark.parametrize("value, expected", [("0", 0), ("1", 2), ("12", 12), ("x", 7), ("", 7), ("-3", 0)])
    def test_the_setting_is_read_as_the_builder_reads_it(self, vfb, monkeypatch, value, expected):
        import campaign_evidence as ce
        import config

        monkeypatch.setenv(ce.SHARED_MALWARE_ACTORS_SETTING, value)
        rep, seen = self._run_seen(vfb, monkeypatch)
        assert (
            seen[ce.SHARED_MALWARE_QUERY]
            == {"min_actors": expected}
            == {"min_actors": config.campaign_shared_malware_actors()}
        )
        assert _check(rep, "campaigns_have_evidence")["detail"]["shared_malware_actors"] == expected

    def test_the_names_shared_since_the_build_are_reported_not_judged(self, vfb, monkeypatch):
        """A sync after the build linked a seventh actor to a malware: the list computed now has a name the
        build did not judge with. The checks still judge with the build's list (they pass), and the detail
        names the difference."""
        import campaign_evidence as ce

        monkeypatch.delenv(ce.SHARED_MALWARE_ACTORS_SETTING, raising=False)
        now = [*_SHARED_MALWARE, {"name": "amadey", "names": ["amadey"], "actors": 7}]
        rep, seen = self._run_seen(
            vfb,
            monkeypatch,
            override=lambda st, rows: [{"malware": now}] if st == ce.SHARED_MALWARE_QUERY else rows,
        )
        assert rep.failed == []
        detail = _check(rep, "campaigns_have_evidence")["detail"]
        assert detail["shared_since_build"] == {"added": ["amadey"], "removed": []}
        assert detail["shared_malware"] == 4 and detail["recorded"][0]["shared_malware"] == 3
        assert seen[ce.CAMPAIGN_EVIDENCE_CHECK_QUERY] == ce.params([*_SHARED_NAMES, "amadey"])

    def test_campaigns_without_a_recorded_list_are_counted(self, vfb, monkeypatch):
        """Campaigns built before 2026-11-06 (or by a run that failed before Step 7) carry no list: they are
        judged with the list computed now and counted; a second recorded rule is listed with its campaigns."""
        import campaign_evidence as ce

        rows = [
            {"min_actors": 7, "names": list(_SHARED_NAMES), "campaigns": 500},
            {"min_actors": None, "names": None, "campaigns": 12},
            {"min_actors": 0, "names": [], "campaigns": 3},
        ]
        rep, _seen = self._run_seen(
            vfb, monkeypatch, override=lambda st, r: rows if st == ce.RECORDED_SHARED_MALWARE_QUERY else r
        )
        detail = _check(rep, "campaign_malware_has_evidence")["detail"]
        assert detail["campaigns_without_recorded_list"] == 12
        assert detail["recorded"] == [
            {"shared_malware_actors": 7, "shared_malware": 3, "campaigns": 500},
            {"shared_malware_actors": 0, "shared_malware": 0, "campaigns": 3},
        ]
        assert "shared_since_build" not in detail

    @pytest.mark.parametrize("change", [{"without_evidence": 3}, {"above_level": 1}, {"above_level": None}])
    def test_an_indicator_member_without_evidence_or_above_the_level_fails(self, vfb, monkeypatch, change):
        rep, _seen = self._run_seen(
            vfb,
            monkeypatch,
            override=lambda st, rows: [dict(rows[0], **change)] if "AS indicator_links" in st else rows,
        )
        assert [c["check"] for c in rep.failed] == ["campaign_indicators_have_evidence"]

    @pytest.mark.parametrize(
        "change, ok",
        [
            ({}, True),
            ({"differing": 1}, False),
            ({"differing": None}, False),
            ({"changed_since": None}, False),
            ({"changed_since": 210}, None),
            ({"changed_since": 210, "differing": 1}, False),
            ({"campaigns": 0, "changed_since": 0}, None),
        ],
    )
    def test_18d_a_campaign_states_what_it_rests_on(self, vfb, monkeypatch, change, ok):
        rep, _seen = self._run_seen(
            vfb,
            monkeypatch,
            override=lambda st, rows: [dict(rows[0], **change)] if "AS changed_since" in st else rows,
        )
        c = _check(rep, "campaigns_state_what_they_rest_on")
        assert c["ok"] is ok and [f["check"] for f in rep.failed] == ([c["check"]] if ok is False else [])

    def test_no_indicator_member_is_informational(self, vfb, monkeypatch):
        rep, _seen = self._run_seen(
            vfb,
            monkeypatch,
            override=lambda st, rows: (
                [{"indicator_links": 0, "without_evidence": 0, "above_level": 0}]
                if "AS indicator_links" in st
                else rows
            ),
        )
        assert _check(rep, "campaign_indicators_have_evidence")["ok"] is None and rep.failed == []


class TestCampaignSeenDates:
    """2026-10-25: no campaign EdgeGuard built is first seen later than an indicator member's first date
    (per edge the source's first-seen claim, else its latest report; never after the member's first
    import) or last seen earlier than a member's latest dated report. A build that dates indicators
    without a first-seen claim by EdgeGuard's import time fails; tests/test_campaign_seen_dates_neo4j.py
    runs the statement on campaigns ``build_campaign_nodes`` built. Informational without a defect while
    no member is dated by an edge."""

    def test_a_correct_graph_passes(self, vfb, monkeypatch):
        c = _check(_run(vfb, monkeypatch), "campaign_seen_dates_cover_members")
        assert c["ok"] is True and c["mandatory"] is True
        assert c["detail"] == _CAMPAIGN_SEEN_DATES_ROW

    @pytest.mark.parametrize("column", ["first_seen_after_members", "last_seen_before_members"])
    def test_each_defect_fails(self, vfb, monkeypatch, column):
        example = {
            "campaign": "x Campaign",
            "first_seen": "2026-10-22T23:05:39Z",
            "earliest_member": "2026-04-15T00:00Z",
        }
        rep = _run(
            vfb,
            monkeypatch,
            override=lambda st, rows: (
                [dict(rows[0], **{column: 3, "examples": [example]})] if "AS first_seen_after_members" in st else rows
            ),
        )
        assert [c["check"] for c in rep.failed] == ["campaign_seen_dates_cover_members"]
        assert _check(rep, "campaign_seen_dates_cover_members")["detail"]["examples"] == [example]

    def test_informational_without_members(self, vfb, monkeypatch):
        empty = dict(_CAMPAIGN_SEEN_DATES_ROW, campaigns=0, members=0, edge_dated_members=0)
        rep = _run(vfb, monkeypatch, override=lambda st, rows: [empty] if "AS first_seen_after_members" in st else rows)
        assert _check(rep, "campaign_seen_dates_cover_members")["ok"] is None and rep.failed == []

    def test_informational_without_members_whatever_the_counts(self, vfb, monkeypatch):
        # Without a member the defect counts are not read: an empty answer (no row) and null sums stay
        # informational (Neo4j returns 0 for a sum over no rows; tests/test_campaign_seen_dates_neo4j.py).
        for empty in (
            {},
            dict(_CAMPAIGN_SEEN_DATES_ROW, campaigns=0, members=0, edge_dated_members=None),
            dict(
                _CAMPAIGN_SEEN_DATES_ROW,
                members=None,
                edge_dated_members=None,
                first_seen_after_members=None,
                last_seen_before_members=None,
            ),
        ):
            rep = _run(
                vfb,
                monkeypatch,
                override=lambda st, rows, e=empty: [e] if "AS first_seen_after_members" in st else rows,
            )
            assert _check(rep, "campaign_seen_dates_cover_members")["ok"] is None and rep.failed == [], empty

    def test_informational_while_no_member_is_dated_by_an_edge(self, vfb, monkeypatch):
        # Every member edge written after the build: a member dates only by its first import, which a
        # campaign dated by the import time also covers, so no defect is no pass either.
        undated = dict(_CAMPAIGN_SEEN_DATES_ROW, edge_dated_members=0)
        rep = _run(
            vfb, monkeypatch, override=lambda st, rows: [undated] if "AS first_seen_after_members" in st else rows
        )
        assert _check(rep, "campaign_seen_dates_cover_members")["ok"] is None and rep.failed == []

    def test_a_defect_fails_while_no_member_is_dated_by_an_edge(self, vfb, monkeypatch):
        row = dict(_CAMPAIGN_SEEN_DATES_ROW, edge_dated_members=0, first_seen_after_members=1)
        rep = _run(vfb, monkeypatch, override=lambda st, rows: [row] if "AS first_seen_after_members" in st else rows)
        assert [c["check"] for c in rep.failed] == ["campaign_seen_dates_cover_members"]

    def test_query_shape(self, vfb, monkeypatch):
        seen = {}

        def capture(st, rows):
            if "AS first_seen_after_members" in st:
                seen["st"] = st
            return rows

        _run(vfb, monkeypatch, override=capture)
        st = seen["st"]
        assert st == vfb.CAMPAIGN_SEEN_DATES_CHECK_QUERY
        # The campaigns EdgeGuard built and their indicator members (linked by the last build).
        assert "MATCH (c:Campaign) WHERE c.edgeguard_managed = true" in st
        assert "MATCH (i:Indicator)-[m:PART_OF_CAMPAIGN]->(c)" in st
        # Only edges no write touched since that build: a later sync cannot fail the check.
        assert "WHERE r.updated_at <= m.updated_at AND r.updated_at <= c.last_updated" in st
        # Per edge the claim, else the latest report; the first date never after the first import.
        assert "coalesce(r.source_reported_first_at, r.last_reported_at)" in st
        assert "+ [i.first_imported_at]" in st
        # 2026-11-02: the last date per edge is the source's own date first: the last-seen claim, the
        # latest report when it is earlier than the record time, the first-seen claim, the record time.
        assert (
            "coalesce(r.source_reported_last_at, "
            "CASE WHEN r.last_reported_at < r.last_recorded_at THEN r.last_reported_at END, "
            "r.source_reported_first_at, r.last_reported_at) AS edge_last"
        ) in st
        # 2026-12-24: a value that is no date with a time zone dates no member, as in the build.
        assert "max(CASE WHEN edge_last IS :: ZONED DATETIME NOT NULL THEN edge_last END) AS member_last" in st
        assert "WHERE d IS :: ZONED DATETIME NOT NULL] AS firsts" in st
        # The node's last write moves with every write, so the check does not read it.
        assert "i.last_updated" not in st
        # A campaign with members and no stored date, or one that does not compare (a String), is a
        # defect, not left out or passed.
        assert "c.first_seen IS NOT NULL" not in st and "c.last_seen IS NOT NULL" not in st
        assert "earliest IS NOT NULL AND NOT coalesce(c.first_seen <= earliest, false) AS first_late" in st
        assert "NOT coalesce(c.last_seen >= datetime.truncate('second', latest), false) AS last_early" in st
        # The members an edge dates: without one the check cannot tell a correct build from an import-time one.
        assert "size(edge_firsts) > 0 OR member_last IS NOT NULL AS edge_dated" in st
        assert "sum(edge_dated_members) AS edge_dated_members" in st
        # Per campaign: the campaigns the import-time comparison does not reach are counted and named.
        assert "sum(CASE WHEN edge_dated_members = 0 THEN 1 ELSE 0 END) AS campaigns_without_edge_dated_member" in st
        # The script states the definition itself instead of importing the one the build reads
        # (``indicator_seen_dates``), so a change to that definition fails the check.
        script = Path(_SCRIPT).read_text(encoding="utf-8")
        assert not re.search(r"^\s*(from|import)\s+indicator_seen_dates\b", script, re.MULTILINE)


class TestCveScoreFromCvss:
    """CVE scores (2026-10): with a CVSS sub-node whose base score is in [0, 10] the CVE has the
    selected sub-node's score and version and a CVSS rating; without one, no score, no version and
    severity UNKNOWN."""

    def test_correct_graph_passes(self, vfb, monkeypatch):
        c = _check(_run(vfb, monkeypatch), "cve_score_from_cvss")
        assert c["ok"] is True and c["mandatory"] is True

    @pytest.mark.parametrize("column", ["scored_without_score", "score_not_from_cvss", "unscored_with_score"])
    def test_each_kind_of_wrong_score_fails(self, vfb, monkeypatch, column):
        rep = _run(
            vfb,
            monkeypatch,
            override=lambda st, rows: [dict(rows[0], **{column: 14451})] if "AS unscored_with_score" in st else rows,
        )
        assert [c["check"] for c in rep.failed] == ["cve_score_from_cvss"]

    def test_informational_without_cves(self, vfb, monkeypatch):
        empty = {"cves": 0, "with_cvss": None, "scored_without_score": None, "score_not_from_cvss": None}
        rep = _run(
            vfb,
            monkeypatch,
            override=lambda st, rows: (
                [dict(empty, unscored_with_score=None)] if "AS unscored_with_score" in st else rows
            ),
        )
        assert _check(rep, "cve_score_from_cvss")["ok"] is None and rep.failed == []

    def test_selection_is_the_writer_selection(self, vfb):
        import cvss_selection
        import neo4j_client

        assert vfb._CVSS_SELECTION_ORDER == tuple(
            (v.rel_type, v.label, v.version) for v in cvss_selection.CVSS_VERSIONS
        )
        assert vfb._CVSS_RATINGS == cvss_selection.QUALITATIVE_SEVERITIES

        def squeeze(text: str) -> str:
            return re.sub(r"\s+", "", text)

        assert squeeze("WITH c, " + vfb._CVE_BEST_CVSS) == squeeze(neo4j_client._cve_cvss_selection_cypher("c"))

    def test_query_judges_edgeguard_cves_against_unknown(self, vfb, monkeypatch):
        import cvss_selection

        seen = {}

        def capture(st, rows):
            if "AS unscored_with_score" in st:
                seen["st"] = st
            return rows

        _run(vfb, monkeypatch, override=capture)
        # 2026-12-24: of the open CVEs; a restricted-only one holds no score (``node_view``).
        assert seen["st"].startswith(
            f"MATCH (c:CVE) WHERE c.edgeguard_managed = true AND {vfb.open_tlp('c')} WITH c, head("
        )
        assert f"coalesce(c.severity, '') <> '{cvss_selection.UNKNOWN_SEVERITY}'" in seen["st"]
        assert "c.cvss_score <> best[0].base_score OR c.cvss_version <> best[1]" in seen["st"]


class TestNodesShowOpenRecordsOnly:
    """Check 18g (2026-12-24, build spec NV-8): every node's public fields are those of its open records."""

    ROW = {
        "nodes": 40,
        "restricted": 3,
        "defects": 0,
        "restricted_open": 0,
        "fields": {},
        "examples": [],
        "open_links": 9,
    }

    @staticmethod
    def _verdict(vfb, **labels):
        return vfb.node_view_verdict(labels)

    def test_a_clean_graph_passes_and_counts_what_no_reader_serves(self, vfb):
        ok, detail = self._verdict(vfb, Indicator=self.ROW, Tool={**self.ROW, "nodes": 0, "restricted": 0})
        assert ok is True
        assert detail["labels"]["Indicator"]["restricted_only"] == 3
        assert detail["labels"]["Indicator"]["open_links_to_restricted_nodes"] == 9, "counted, no defect"
        assert detail["labels"]["Tool"]["note"].startswith("not exercised")

    @pytest.mark.parametrize("defect", ["defects", "restricted_open"])
    def test_one_node_of_one_label_fails_the_check(self, vfb, defect):
        bad = {**self.ROW, defect: 1, "fields": {"zone": 1}, "examples": [f"u{i}" for i in range(9)]}
        ok, detail = self._verdict(vfb, Indicator=self.ROW, CVE=bad)
        assert ok is False
        assert detail["labels"]["CVE"]["fields"] == {"zone": 1} and len(detail["labels"]["CVE"]["examples"]) == 5

    @pytest.mark.parametrize("missing", ["nodes", "restricted", "defects", "restricted_open", "open_links"])
    def test_a_missing_count_or_a_failed_read_fails(self, vfb, missing):
        row = {k: v for k, v in self.ROW.items() if k != missing}
        ok, detail = self._verdict(vfb, Indicator=row, CVE=self.ROW)
        assert ok is False and detail["labels"]["Indicator"]["note"] == "a count is missing"
        ok, detail = self._verdict(vfb, Indicator=None, CVE=self.ROW)
        assert ok is False and detail["labels"]["Indicator"]["note"] == "the read failed"
        assert self._verdict(vfb)[0] is False, "no label judged"

    def test_a_graph_without_records_is_not_exercised(self, vfb, monkeypatch):
        import node_view

        c = _check(_run(vfb, monkeypatch), "nodes_show_open_records_only")
        assert c["ok"] is not False and c["mandatory"] is True
        assert set(c["detail"]["labels"]) == set(node_view.NODE_LABELS)

    def test_a_read_that_raises_names_its_type_and_fails(self, vfb, monkeypatch):
        import node_view

        def raising(st, rows):
            if st == node_view.check_statement("CVE"):
                raise ConnectionError("a text that is not logged")
            return rows

        c = _check(_run(vfb, monkeypatch, override=raising), "nodes_show_open_records_only")
        assert c["ok"] is False and c["detail"]["read_errors"] == {"CVE": "ConnectionError"}
        assert "not logged" not in str(c)


def _silent(row: Dict[str, Any]) -> Dict[str, Any]:
    """A source row of a source that delivered nothing: no item edge and no report edge."""
    return dict(row, sourced_from=0, item_sourced_from=0, report_sourced_from=0)


class TestDefaultSourcesDelivered:
    """Per-source presence (2026-10): the ``SOURCED_FROM`` count of every ``Source`` node; a source
    collected by default that delivered nothing is a warning (exit code unchanged); keyed and
    flag-guarded sources are only listed."""

    def test_correct_graph_passes_and_lists_every_source_node(self, vfb, monkeypatch):
        rep = _run(vfb, monkeypatch)
        c = _check(rep, "default_sources_delivered")
        assert c["ok"] is True and c["mandatory"] is False and rep.warnings == []
        assert c["detail"]["sourced_from_by_source"] == _SOURCE_ROWS
        assert c["detail"]["keyed_sources_without_data"] == ["virustotal"]
        assert c["detail"]["flag_guarded_sources_without_data"] == ["malwarebazaar"]

    @pytest.mark.parametrize("source", ["feodo_tracker", "nvd", "ssl_blacklist", "cisa_ics"])
    def test_a_silent_default_source_warns_without_failing(self, vfb, monkeypatch, source):
        def override(st, rows):
            if "AS sourced_from" in st:
                return [_silent(x) if x["source_id"] == source else x for x in rows]
            return rows

        rep = _run(vfb, monkeypatch, override=override)
        c = _check(rep, "default_sources_delivered")
        assert c["ok"] is False and rep.failed == [] and [w["check"] for w in rep.warnings] == [c["check"]]
        assert c["detail"]["default_sources_without_data"] == [source]

    def test_a_missing_source_node_warns(self, vfb, monkeypatch):
        rep = _run(
            vfb,
            monkeypatch,
            override=lambda st, rows: (
                [x for x in rows if x["source_id"] != "cisa_kev"] if "AS sourced_from" in st else rows
            ),
        )
        assert _check(rep, "default_sources_delivered")["detail"]["default_sources_without_data"] == ["cisa_kev"]

    def test_a_keyed_source_without_data_is_not_a_warning(self, vfb, monkeypatch):
        def override(st, rows):
            if "AS sourced_from" in st:
                silent = ("threatfox", "urlhaus", "abuseipdb")
                return [_silent(x) if x["source_id"] in silent else x for x in rows]
            return rows

        c = _check(_run(vfb, monkeypatch, override=override), "default_sources_delivered")
        assert c["ok"] is True
        assert c["detail"]["keyed_sources_without_data"] == ["virustotal", "threatfox", "urlhaus", "abuseipdb"]
        assert c["detail"]["default_sources_without_data"] == [], "URLhaus needs the abuse.ch key (THREATFOX_API_KEY)"

    def test_classification_follows_the_collectors_keys_and_flags(self, vfb):
        import collector_allowlist
        import source_key_check
        import source_registry

        def canonical(name: str) -> str:
            src = source_registry.get_source(name) or source_registry.get_source(name.split("_enrich")[0])
            assert src is not None, name
            return src.canonical_id

        collectors = {canonical(n) for n in collector_allowlist.COLLECT_SOURCES_CANONICAL}
        needs_key = [s for s in source_key_check.KEYED_SOURCES if s.needs_key]
        # A source behind its own flag stays flag-guarded when it also needs a key (MalwareBazaar uses
        # the abuse.ch key): its flag is off by default.
        primary = {canonical(s.name) for s in needs_key}
        flagged = {s for s in collectors - primary if not source_registry.get_source(s).cli_default_enabled}
        keyed = {canonical(name) for s in needs_key for name in s.sources} - flagged
        assert "urlhaus" in keyed, "the URLhaus export carries the abuse.ch key (THREATFOX_API_KEY)"
        assert set(vfb.KEYED_SOURCES) == keyed
        assert set(vfb.FLAG_GUARDED_SOURCES) == flagged == {"malwarebazaar"}
        assert "cisa_ics" in vfb.DEFAULT_SOURCES, "CISA ICS is on by default (EDGEGUARD_ENABLE_CISA_ICS)"
        assert set(vfb.DEFAULT_SOURCES) == collectors - keyed - flagged
        assert "nvd" in vfb.DEFAULT_SOURCES, "NVD needs no key (needs_key=False): it is collected by default"


class TestTlpCheckDescription:
    def test_the_check_says_where_lost_tags_show(self, vfb, monkeypatch):
        note = _check(_run(vfb, monkeypatch), "tlp_on_every_node")["detail"]["note"]
        assert "[TLP] MISP attribute" in note and "EDGEGUARD_DEFAULT_TLP" in note
        # the sync's own log line, so the note names a message that exists
        assert '"[TLP] MISP attribute %s has no tlp: tag' in (_SRC / "run_misp_to_neo4j.py").read_text()


class TestWarningLevel:
    """A warning is printed as WARN and in the RESULT line, keeps ``ok: false`` / ``mandatory: false`` in
    the JSON, and leaves the exit code at 0."""

    def _main(self, vfb, monkeypatch, capsys, argv, silent_source):
        def override(st, rows):
            if silent_source and "AS sourced_from" in st:
                return [_silent(x) if x["source_id"] == silent_source else x for x in rows]
            return rows

        rep = _run(vfb, monkeypatch, override=override)
        monkeypatch.setattr(vfb, "run_checks", lambda *a, **k: rep)
        monkeypatch.setattr(sys, "argv", ["verify_fresh_baseline.py", *argv])
        code = vfb.main()
        return code, capsys.readouterr().out

    def test_text_output_with_a_warning(self, vfb, monkeypatch, capsys):
        code, out = self._main(vfb, monkeypatch, capsys, [], "feodo_tracker")
        assert code == 0
        assert "[WARN] default_sources_delivered:" in out
        assert "RESULT: PASS; 1 warning(s): default_sources_delivered" in out

    def test_text_output_without_a_warning(self, vfb, monkeypatch, capsys):
        code, out = self._main(vfb, monkeypatch, capsys, [], None)
        assert code == 0 and "[PASS] default_sources_delivered:" in out
        assert out.rstrip().endswith("RESULT: PASS")

    def test_a_failure_still_fails_next_to_a_warning(self, vfb, monkeypatch, capsys):
        def override(st, rows):
            if "AS sourced_from" in st:
                return [_silent(x) if x["source_id"] == "feodo_tracker" else x for x in rows]
            if "AS part_of_to_campaign" in st:
                return [dict(rows[0], part_of_to_campaign=5)]
            return rows

        rep = _run(vfb, monkeypatch, override=override)
        monkeypatch.setattr(vfb, "run_checks", lambda *a, **k: rep)
        monkeypatch.setattr(sys, "argv", ["verify_fresh_baseline.py"])
        assert vfb.main() == 1
        out = capsys.readouterr().out
        assert "[FAIL] campaign_membership_is_part_of_campaign:" in out
        assert "RESULT: FAIL (1 mandatory check(s) failed); 1 warning(s): default_sources_delivered" in out

    def test_json_output(self, vfb, monkeypatch, capsys):
        code, out = self._main(vfb, monkeypatch, capsys, ["--json"], "feodo_tracker")
        result = json.loads(out)
        c = next(x for x in result["checks"] if x["check"] == "default_sources_delivered")
        assert code == 0 and result["passed"] is True and c["ok"] is False and c["mandatory"] is False


# --------------------------------------------------------------------------- 9b. revoked ATT&CK objects
def _run_with_graph(
    vfb,
    monkeypatch,
    techniques=_GRAPH_TECHNIQUES,
    actors=_GRAPH_ACTORS,
    software=_GRAPH_SOFTWARE,
    cited=_GRAPH_CITED,
    seen=None,
):
    """``run_checks`` on the healthy rows, with check 9b answered from ``techniques`` / ``actors`` /
    ``software`` / ``cited``."""

    def fake_post(statement, params=None, timeout=180):
        params = params or {}
        if seen is not None:
            seen.append((statement, params))
        if "AS recorded" in statement:
            return _cited_rows(cited)
        if "AS revoked_ids" in statement:
            return _revoked_technique_rows(params, techniques)
        if "AS revoked_groups_from_mitre" in statement:
            return _revoked_group_rows(params, actors)
        if "AS revoked_software" in statement:
            return _revoked_software_rows(params, software)
        return _healthy_rows(statement, params)

    monkeypatch.setattr(vfb, "_post", fake_post)
    return vfb.run_checks(False, False, False)


class TestRevokedAttackObjects:
    """Check 9b (2026-10): no Technique node carries an id the revoked-id map lists, no ThreatActor node
    from MITRE is a revoked group (mandatory); an actor another source named after a revoked group is a
    warning (the actor alias merge folds it into the successor). Judged with the committed map."""

    def test_a_correct_graph_passes(self, vfb, monkeypatch):
        rep = _run_with_graph(vfb, monkeypatch)
        for name in (
            "no_revoked_attack_techniques",
            "no_revoked_attack_groups",
            "revoked_group_names_folded",
            "no_revoked_attack_software",
            "translated_links_record_cited_ids",
        ):
            assert _check(rep, name)["ok"] is True, name
        assert rep.failed == [] and rep.warnings == []
        merges = _check(rep, "actor_merges_recorded")
        assert merges["ok"] is None and merges["detail"] == {"actors": 30, "names_folded": 33}

    def test_a_translated_link_without_its_cited_id_fails(self, vfb, monkeypatch):
        """The explainability write missing: links to successors exist, but some do not name the id."""
        rep = _run_with_graph(vfb, monkeypatch, cited=(25135, 24440, 24000))
        c = _check(rep, "translated_links_record_cited_ids")
        assert c["ok"] is False and c["mandatory"] is True
        assert [x["check"] for x in rep.failed] == ["translated_links_record_cited_ids"]

    def test_the_cited_ids_check_is_informational_without_translated_links(self, vfb, monkeypatch):
        rep = _run_with_graph(vfb, monkeypatch, cited=(0, 0, 0))
        assert _check(rep, "translated_links_record_cited_ids")["ok"] is None

    def test_the_cited_ids_check_reads_the_open_reports_a_link_cites(self, vfb, monkeypatch):
        seen: List[Any] = []
        _run_with_graph(vfb, monkeypatch, seen=seen)
        ((statement, params),) = [(s, p) for s, p in seen if "AS recorded" in s]
        assert not params, "the reports hold the ids they gave: no map is needed"
        assert "rp.record_ref IN coalesce(r.source_refs, [])" in statement and "attack_ids" not in statement
        assert "cited IN coalesce(r.cited_ids, [])" in statement

    def test_revoked_software_from_mitre_fails(self, vfb, monkeypatch):
        """The hosted graph of 2026-10-15: ``darkmoon`` from MITRE (revoked into PoisonIvy)."""
        rep = _run_with_graph(vfb, monkeypatch, software=_GRAPH_SOFTWARE + (("darkmoon", ("mitre_attck",)),))
        c = _check(rep, "no_revoked_attack_software")
        assert c["ok"] is False and c["mandatory"] is True and c["detail"]["examples"] == ["darkmoon"]
        assert [x["check"] for x in rep.failed] == ["no_revoked_attack_software"]

    def test_a_revoked_technique_node_fails(self, vfb, monkeypatch):
        rep = _run_with_graph(vfb, monkeypatch, techniques=_GRAPH_TECHNIQUES + ("T1086", "T1562.001"))
        c = _check(rep, "no_revoked_attack_techniques")
        assert c["ok"] is False and c["mandatory"] is True
        assert c["detail"]["revoked_ids"] == 2 and set(c["detail"]["examples"]) == {"T1086", "T1562.001"}
        assert [x["check"] for x in rep.failed] == ["no_revoked_attack_techniques"]

    def test_a_revoked_group_from_mitre_fails(self, vfb, monkeypatch):
        """The hosted graph of 2026-10-15: ``unc2452`` from MITRE (and OTX), 31 links."""
        actors = _GRAPH_ACTORS + (("unc2452", ("mitre_attck", "alienvault_otx")),)
        rep = _run_with_graph(vfb, monkeypatch, actors=actors)
        c = _check(rep, "no_revoked_attack_groups")
        assert c["ok"] is False and c["detail"]["revoked_groups_from_mitre"] == 1
        assert [x["check"] for x in rep.failed] == ["no_revoked_attack_groups"]

    def test_an_actor_another_source_named_after_a_revoked_group_is_a_warning(self, vfb, monkeypatch):
        actors = _GRAPH_ACTORS + (("charming kitten", ("alienvault_otx",)),)
        rep = _run_with_graph(vfb, monkeypatch, actors=actors)
        assert _check(rep, "no_revoked_attack_groups")["ok"] is True
        c = _check(rep, "revoked_group_names_folded")
        assert c["ok"] is False and c["mandatory"] is False
        assert c["detail"]["examples_other_sources"] == ["charming kitten"] and not c["detail"]["examples_from_mitre"]
        assert rep.failed == [] and [x["check"] for x in rep.warnings] == ["revoked_group_names_folded"]

    def test_informational_without_attack_data_rather_than_a_vacuous_pass(self, vfb, monkeypatch):
        rep = _run_with_graph(
            vfb,
            monkeypatch,
            techniques=(),
            actors=(("conti team", ("alienvault_otx",)),),
            software=(("darkmoon", ("alienvault_otx",)),),
        )
        for name in (
            "no_revoked_attack_techniques",
            "no_revoked_attack_groups",
            "revoked_group_names_folded",
            "no_revoked_attack_software",
        ):
            assert _check(rep, name)["ok"] is None, name

    def test_the_committed_map_is_what_the_check_asks_for(self, vfb, monkeypatch):
        import attack_revoked

        seen: List[Any] = []
        _run_with_graph(vfb, monkeypatch, seen=seen)
        (tech_stmt, tech_params), (group_stmt, group_params), (soft_stmt, soft_params) = [
            (s, p)
            for s, p in seen
            if "AS revoked_ids" in s or "AS revoked_groups_from_mitre" in s or "AS revoked_software" in s
        ]
        revoked = attack_revoked.load_revoked_ids()
        assert revoked.loaded and tech_params["ids"] == sorted(revoked.techniques)
        assert {"T1086", "T1562", "T1574.002"} <= set(tech_params["ids"])
        assert "t.mitre_id IN $ids" in tech_stmt and "count(t) AS techniques" in tech_stmt
        assert set(group_params["names"]) == {
            "apt34",
            "charming kitten",
            "dragonfly 2.0",
            "monsoon",
            "stolen pencil",
            "unc2452",
        }
        assert "toLower(trim(a.name)) IN $names" in group_stmt
        assert vfb._fed_by("a", "mitre_attck") in group_stmt
        # ngrok is left out: its successor (the tool ngrok) bears the same name
        assert soft_params["names"] == ["darkmoon"]
        assert f"(n:Malware OR n:Tool) AND {vfb._fed_by('n', 'mitre_attck')}" in soft_stmt

    def test_an_unreadable_map_fails_the_checks(self, vfb, monkeypatch, tmp_path):
        import attack_revoked

        missing = tmp_path / "attack_revoked_ids.json"
        monkeypatch.setattr(vfb, "load_revoked_ids", lambda: attack_revoked.load_revoked_ids(missing))
        rep = _run_with_graph(vfb, monkeypatch)
        failed = {c["check"]: c["detail"] for c in rep.failed}
        assert set(failed) == {
            "no_revoked_attack_techniques",
            "no_revoked_attack_groups",
            "no_revoked_attack_software",
            # 2026-11-28 (17w7): the nodes' revoked_ids have no map to be judged by either
            "attack_revoked_ids_match_map",
        }
        assert failed["no_revoked_attack_techniques"]["problem"] == "file not found"
        assert failed["attack_revoked_ids_match_map"]["problem"] == "file not found"


class TestMalwareTwinsFolded:
    """Check 10a5 (2026-10): no Malware node from another source named after an ATT&CK software id
    ("cobalt strike - s0154", the MISP galaxy naming of OTX) remains when the MITRE Malware node of that
    id or base name exists. The decision is the enrichment job's (``plan_twin_folds``)."""

    @staticmethod
    def _run_with(vfb, monkeypatch, twins, seen=None, base_rows=()):
        def override(statement, rows):
            if seen is not None:
                seen.append(statement)
            if "b.name IN $bases" in statement:
                return [dict(b) for b in base_rows]
            return [dict(t) for t in twins] if "d.name =~ $suffixed" in statement else rows

        return _run(vfb, monkeypatch, override)

    def test_a_correct_graph_passes_and_reports_the_twin_without_a_target(self, vfb, monkeypatch):
        rep = _run(vfb, monkeypatch)
        check = _check(rep, "malware_attack_twins_folded")
        assert check["ok"] is True
        assert check["detail"]["without_target"] == 1
        assert check["detail"]["examples_without_target"] == ["mimikatz - s0002"]

    def test_a_twin_without_a_mitre_node_beside_the_node_of_its_base_name_fails(self, vfb, monkeypatch):
        # A later pulse created "mimikatz": the job folds the twin into it (steps 9b / 2d link both).
        rep = self._run_with(
            vfb,
            monkeypatch,
            [dict(t) for t in _GRAPH_MALWARE_TWINS],
            base_rows=[{"name": "mimikatz", "aliases": ["Mimikatz - S0002"]}],
        )
        check = _check(rep, "malware_attack_twins_folded")
        assert check["ok"] is False and check["mandatory"] is True
        assert (check["detail"]["foldable_into_base_name"], check["detail"]["without_target"]) == (1, 0)
        assert check["detail"]["examples_foldable"] == ["mimikatz - s0002 -> mimikatz"]

    @pytest.mark.parametrize(
        "twin, target",
        [
            ({"name": "cobalt strike - s0154", "aliases": []}, "cobalt strike"),  # by the id MITRE delivered
            ({"name": "agent tesla - s0331", "aliases": []}, "agent tesla"),  # by base name, id unreadable
            ({"name": "darkmoon - s0209", "aliases": []}, "poisonivy"),  # a revoked id, by its successor
            ({"name": "cs beacon", "aliases": ["CS Beacon - S0154"]}, "cobalt strike"),  # an alias of its own name
        ],
    )
    def test_a_twin_the_job_folds_fails(self, vfb, monkeypatch, twin, target):
        rep = self._run_with(vfb, monkeypatch, [twin])
        check = _check(rep, "malware_attack_twins_folded")
        assert check["ok"] is False and check["mandatory"] is True
        assert check["detail"]["examples_foldable"] == [f"{twin['name']} -> {target}"]

    @pytest.mark.parametrize("read", ["node", "record"])
    def test_a_twin_of_a_mitre_node_the_sync_wrote_is_found_by_its_id(self, vfb, monkeypatch, read):
        """End to end from the writer: the MITRE node and its SOURCED_FROM record as ``merge_malware`` writes them
        for ATT&CK's Cobalt Strike, whose description has lost its link to S0154 (``test_sync_text_caps``). A
        twin whose base name is no node's ("cobaltstrike", alias "CobaltStrike - S0154") is foldable by the id,
        read from the node's ``mitre_id`` or the record's."""
        from test_sync_text_caps import without_mitre_id, written_attack_record

        node, raw = written_attack_record("malware")
        attack_id, record = (node["mitre_id"], without_mitre_id(raw)) if read == "node" else (None, raw)

        def override(statement, rows):
            if "d.name =~ $suffixed" in statement:
                return [{"name": "cobaltstrike", "aliases": ["CobaltStrike - S0154"]}]
            if "AS attack_raw" in statement:
                assert "c.mitre_id AS attack_id" in statement
                return [{"name": node["name"], "attack_id": attack_id, "attack_raw": record}]
            if "b.name IN $bases" in statement:
                return []
            return rows

        check = _check(_run(vfb, monkeypatch, override), "malware_attack_twins_folded")
        assert check["ok"] is False
        assert check["detail"]["examples_foldable"] == ["cobaltstrike -> cobalt strike"]

    def test_an_ambiguous_twin_fails(self, vfb, monkeypatch):
        # Its id names one MITRE node and its base name another (whose id cannot be read).
        rep = self._run_with(vfb, monkeypatch, [{"name": "agent tesla - s0154", "aliases": []}])
        check = _check(rep, "malware_attack_twins_folded")
        assert check["ok"] is False and check["detail"]["ambiguous"] == 1

    def test_informational_without_a_suffixed_name_and_no_second_read(self, vfb, monkeypatch):
        seen: List[str] = []
        rep = self._run_with(vfb, monkeypatch, [], seen=seen)
        assert _check(rep, "malware_attack_twins_folded")["ok"] is None
        assert not any("AS attack_raw" in st for st in seen)

    def test_query_shape(self, vfb, monkeypatch):
        import link_records
        from attack_software_names import (
            CYPHER_BASE_NODES_READ,
            CYPHER_FOLDED_FAMILIES_READ,
            CYPHER_SOFTWARE_ID_SUFFIX,
            CYPHER_SUFFIXED_NAME,
            cypher_family_name_variants,
        )

        seen: List[Any] = []

        def fake_post(statement, params=None, timeout=180):
            seen.append((statement, params or {}))
            return _healthy_rows(statement, params or {})

        monkeypatch.setattr(vfb, "_post", fake_post)
        vfb.run_checks(False, False)
        ((twin_st, twin_params),) = [(st, p) for st, p in seen if "d.name =~ $suffixed" in st]
        assert twin_params == {"suffixed": CYPHER_SUFFIXED_NAME}
        assert f"NOT {vfb._fed_by('d', 'mitre_attck')}" in twin_st
        ((attack_st, _p),) = [(st, p) for st, p in seen if "AS attack_raw" in st]
        assert "(c)-[sf:SOURCED_FROM]->(:Source {source_id: 'mitre_attck'})" in attack_st
        ((_base_st, base_params),) = [(st, p) for st, p in seen if st == CYPHER_BASE_NODES_READ]
        assert base_params == {"bases": ["mimikatz"], "mitre_source": "mitre_attck"}
        # Check 10a4 looks a family up as step 9b does: as given and without the ATT&CK software id,
        # each through the names the twin merge folded (the same expression, the same map).
        # 2026-12-19: check 18e reads the map too, once per kind that looks names up (K5's pair table, K6's g9b, K3's
        # claims)
        folded_reads = [p for st, p in seen if st == CYPHER_FOLDED_FAMILIES_READ]
        assert len(folded_reads) == 4 and all(p == {"mitre_source": "mitre_attck"} for p in folded_reads)
        ((pulse_st, pulse_params),) = [
            (st, p) for st, p in seen if "size(coalesce(i.pulse_malware_families, [])) > 0" in st
        ]
        assert pulse_params == {
            "software_id_suffix": CYPHER_SOFTWARE_ID_SUFFIX,
            "folded_families": {"agenttesla": "agent tesla", "cobalt strike - s0154": "cobalt strike"},
            **link_records.ENTRY_PARAMS,
        }
        assert "OPTIONAL MATCH (m:Malware) WHERE m.name IN " + cypher_family_name_variants("f") + " " in pulse_st


# --------------------------------------------------------------------------- 10d-10j. sector evidence
class TestSectorEvidence:
    """2026-10-16: a link to a Sector names only the feeds whose SOURCED_FROM zones give its sector, its
    confidence is the table's value of its label, and ``advisory_sector`` (CISA's ICS statement) sits on
    AFFECTS links to sectors CISA stated, and on every one of them. A graph without per-source zones
    (built before) is not judged: the checks report instead of passing vacuously."""

    # A graph with CISA ICS: the 2026-10-16 hosted figures (energy 2,052, finance 955, healthcare 1,119;
    # 4,164 CISA ICS records, 1,978 of them with no tracked sector).
    @staticmethod
    def _cisa_graph(st, rows):
        if "AS with_stated_zones" in st:
            return [
                {
                    "edges": 380000,
                    "with_zones": 380000,
                    "with_stated_zones": 2186,
                    "with_stated_refs": 2186,
                    "stating_feed_edges_with_stated_refs": 2186,
                }
            ]
        if "AS cisa_global" in st:
            return [{"cisa_records": 4164, "cisa_global": 1978, "without_zones": 0}]
        if "AS advisory_links" in st:
            return [{"advisory_links": 4126, "misplaced": 0, "examples": []}]
        if "AS not_labelled" in st:
            return [{"stated": 4126, "not_labelled": 0, "examples": []}]
        if "AS other_confidence" in st:
            return [
                {"label": "advisory_sector", "links": 4126, "other_confidence": 0},
                {"label": "zone_classification", "links": 68400, "other_confidence": 0},
            ]
        return rows

    def test_a_correct_default_graph_passes_and_reports(self, vfb, monkeypatch):
        rep = _run(vfb, monkeypatch)
        assert _check(rep, "sector_links_name_only_feeds_that_gave_the_sector")["ok"] is True
        assert _check(rep, "sector_confidence_follows_label")["ok"] is True
        # no CISA ICS on a default graph: nothing to judge, not a vacuous pass
        assert _check(rep, "advisory_sector_only_where_cisa_stated")["ok"] is None
        assert _check(rep, "cisa_stated_sectors_linked_as_advisory_sector")["ok"] is None
        for name in ("sector_evidence_breakdown", "cisa_ics_contribution", "node_sectors_without_a_feed"):
            assert _check(rep, name)["ok"] is None and _check(rep, name)["mandatory"] is True
        assert _check(rep, "sector_evidence_breakdown")["detail"] == _SECTOR_BREAKDOWN_ROWS

    def test_a_graph_with_cisa_ics_passes_with_the_flag(self, vfb, monkeypatch):
        rep = _run(vfb, monkeypatch, override=self._cisa_graph, require_cisa_ics=True)
        for name in (
            "sector_links_name_only_feeds_that_gave_the_sector",
            "advisory_sector_only_where_cisa_stated",
            "cisa_stated_sectors_linked_as_advisory_sector",
            "sector_links_cite_only_records_that_gave_the_sector",
            "sector_confidence_follows_label",
        ):
            assert _check(rep, name)["ok"] is True, name

    def test_a_link_naming_a_feed_that_did_not_give_the_sector_fails(self, vfb, monkeypatch):
        # The 2026-10-16 hosted graph: NVD energy guesses on CVEs CISA left global named cisa_ics.
        wrong = [{"type": "AFFECTS", "label": "CVE", "source": "cisa_ics", "c": 420}]

        def override(st, rows):
            return wrong if "NOT s.name IN" in st else rows

        rep = _run(vfb, monkeypatch, override=override)
        assert [c["check"] for c in rep.failed] == ["sector_links_name_only_feeds_that_gave_the_sector"]
        assert (
            _check(rep, "sector_links_name_only_feeds_that_gave_the_sector")["detail"][
                "naming_a_feed_that_did_not_give_the_sector"
            ]
            == wrong
        )

    def test_a_graph_without_per_source_zones_is_not_judged(self, vfb, monkeypatch):
        def override(st, rows):
            if "AS with_stated_zones" in st:
                return [{"edges": 374342, "with_zones": 0, "with_stated_zones": 0}]
            return rows

        rep = _run(vfb, monkeypatch, override=override)
        assert _check(rep, "sector_links_name_only_feeds_that_gave_the_sector")["ok"] is None

    def test_advisory_sector_outside_a_cisa_statement_fails(self, vfb, monkeypatch):
        def override(st, rows):
            if "AS advisory_links" in st:
                return [{"advisory_links": 4127, "misplaced": 1, "examples": ["TARGETS Indicator -> energy"]}]
            return self._cisa_graph(st, rows)

        rep = _run(vfb, monkeypatch, override=override)
        assert [c["check"] for c in rep.failed] == ["advisory_sector_only_where_cisa_stated"]

    def test_a_stated_sector_not_labelled_advisory_sector_fails(self, vfb, monkeypatch):
        def override(st, rows):
            if "AS not_labelled" in st:
                return [{"stated": 4126, "not_labelled": 3, "examples": ["CVE-2025-7639 energy"]}]
            return self._cisa_graph(st, rows)

        rep = _run(vfb, monkeypatch, override=override)
        assert [c["check"] for c in rep.failed] == ["cisa_stated_sectors_linked_as_advisory_sector"]

    def test_cisa_ics_records_without_zones_are_not_judged(self, vfb, monkeypatch):
        """The hosted graph of 2026-10-14/16: 4,164 CISA ICS records, none with ``zones`` or
        ``stated_zones`` (written before 2026-10-16; on a kept graph unchanged attributes are not re-read).
        No record can state a sector, so ``--require-cisa-ics`` does not fail the stated-sector check by
        construction."""

        def override(st, rows):
            if "AS with_stated_zones" in st:
                return [{"edges": 374342, "with_zones": 0, "with_stated_zones": 0, "with_stated_refs": 0}]
            if "AS cisa_global" in st:
                return [{"cisa_records": 4164, "cisa_global": 0, "without_zones": 4164}]
            if "AS not_labelled" in st:
                return [{"stated": 0, "not_labelled": 0, "examples": []}]
            if "OPTIONAL MATCH (s:Source {source_id: 'cisa_ics'})" in st:
                return [{"present": True, "edges": 4164}]
            return rows

        rep = _run(vfb, monkeypatch, override=override, require_cisa_ics=True)
        assert _check(rep, "cisa_ics_source_present")["ok"] is True
        check = _check(rep, "cisa_stated_sectors_linked_as_advisory_sector")
        assert check["ok"] is None and check["detail"]["cisa_records_with_zones"] == 0
        assert "cisa_stated_sectors_linked_as_advisory_sector" not in {c["check"] for c in rep.failed}

    def test_cisa_ics_records_with_zones_but_no_statement(self, vfb, monkeypatch):
        """CISA ICS records written by the current code (``zones`` set) and still no stated sector: with
        ``--require-cisa-ics`` that fails."""

        def override(st, rows):
            if "AS cisa_global" in st:
                return [{"cisa_records": 12, "cisa_global": 0, "without_zones": 0}]
            if "AS not_labelled" in st:
                return [{"stated": 0, "not_labelled": 0, "examples": []}]
            return rows

        rep = _run(vfb, monkeypatch, override=override, require_cisa_ics=True)
        assert _check(rep, "cisa_stated_sectors_linked_as_advisory_sector")["ok"] is False

    def test_a_sector_link_citing_an_advisory_of_another_sector_fails(self, vfb, monkeypatch):
        """CVE-2026-32645: ICSA-26-281-01 names Energy, ICSMA-26-283-01 names Healthcare; a healthcare link
        that cites ICSA-26-281-01 sends a STIX reader to an advisory that does not name Healthcare."""
        wrong = [
            {
                "type": "AFFECTS",
                "source": "cisa_ics",
                "c": 1,
                "examples": ["healthcare cisa_ics:ICSA-26-281-01"],
            }
        ]

        def override(st, rows):
            if "] AS other RETURN" in st:
                return wrong
            return self._cisa_graph(st, rows)

        rep = _run(vfb, monkeypatch, override=override)
        assert [c["check"] for c in rep.failed] == ["sector_links_cite_only_records_that_gave_the_sector"]
        detail = _check(rep, "sector_links_cite_only_records_that_gave_the_sector")["detail"]
        assert detail["citing_a_record_of_another_sector"] == wrong

    def test_no_per_sector_references_is_not_judged(self, vfb, monkeypatch):
        rep = _run(vfb, monkeypatch)
        assert _check(rep, "sector_links_cite_only_records_that_gave_the_sector")["ok"] is None

    def test_a_confidence_other_than_the_labels_fails(self, vfb, monkeypatch):
        # The old graph: zone_classification links at 1.0
        def override(st, rows):
            if "AS other_confidence" in st:
                return [{"label": "zone_classification", "links": 72500, "other_confidence": 270000}]
            return rows

        rep = _run(vfb, monkeypatch, override=override)
        assert [c["check"] for c in rep.failed] == ["sector_confidence_follows_label"]

    def test_no_sector_link_is_not_judged(self, vfb, monkeypatch):
        rep = _run(vfb, monkeypatch, override=lambda st, rows: [] if "AS other_confidence" in st else rows)
        assert _check(rep, "sector_confidence_follows_label")["ok"] is None

    def test_queries_read_the_table_and_the_per_source_zones(self, vfb, monkeypatch):
        seen: Dict[str, Any] = {}

        def capture(st, rows):
            for key in ("AS other_confidence", "NOT s.name IN", "zone_name AS sector", "AS advisory_links"):
                if key in st:
                    seen[key] = st
            return rows

        def fake_post(statement, params=None, timeout=180):
            if "AS other_confidence" in statement:
                seen["params"] = params
            if "] AS other RETURN" in statement:
                seen["other"] = (statement, params)
            return capture(statement, _healthy_rows(statement, params or {}))

        monkeypatch.setattr(vfb, "_post", fake_post)
        vfb.run_checks(False, False, False)
        assert seen["params"] == {
            "labels": ["advisory_sector", "otx_industries", "zone_classification"],
            "conf": {"zone_classification": 0.5, "otx_industries": 0.6, "advisory_sector": 0.9},
        }
        assert "MATCH (o)-[sf:SOURCED_FROM]->(:Source {source_id: f})" in seen["NOT s.name IN"]
        assert "WHERE sf.zones IS NOT NULL" in seen["NOT s.name IN"]
        # the node sectors no feed gave: those the zones of no source edge of the node hold
        assert (
            "WHERE NOT EXISTS { MATCH (o)-[sf:SOURCED_FROM]->(:Source) WHERE zone_name IN "
            in seen["zone_name AS sector"]
        )
        assert "type(r) = 'AFFECTS' AND s:Sector AND (n:CVE OR n:Vulnerability)" in seen["AS advisory_links"]
        assert "sf.stated_zones" in seen["AS advisory_links"]
        # the records of a sector are read with the writer's format, "<zone>|<source>:<id>"
        other, params = seen["other"]
        # judged only for the feeds whose records state every zone they give (2026-10-18)
        assert params == {"sep": "|", "ref_sep": ":", "stating_feeds": ["cisa_ics"]}
        assert "STARTS WITH s.name + $sep" in other and "STARTS WITH src.source_id + $ref_sep" in other
        assert "src.source_id IN $stating_feeds" in other


# --------------------------------------------------------------------------- 10k-10m. OTX industries
class TestOtxIndustriesLabel:
    """2026-10-18: an OTX report's own industries are the statement ``otx_industries`` (0.6) on TARGETS
    links from an Indicator, ThreatActor or Malware to the sectors they map to. The label sits only on
    such a link to a sector an OTX record stated (the alienvault_otx ``SOURCED_FROM`` ``stated_zones``),
    never on AFFECTS; the link cites a report that stated it; every stated sector is linked so. Check 10k
    judges only the feeds whose records state every zone they give: an OTX record also gives zones by
    keyword, which its per-sector references do not record."""

    # A graph after a baseline with the 2026-10-18 code: 41,200 OTX statements (figures illustrative).
    @staticmethod
    def _otx_graph(st, rows):
        if "AS otx_links" in st:
            return [
                {"otx_links": 41200, "on_affects": 0, "misplaced": 0, "citing_no_stating_report": 0, "examples": []}
            ]
        if "AS otx_not_labelled" in st:
            return [{"stated": 41200, "otx_not_labelled": 0, "examples": []}]
        if "AS other_confidence" in st:
            return [
                {"label": "otx_industries", "links": 41200, "other_confidence": 0},
                {"label": "zone_classification", "links": 31300, "other_confidence": 0},
            ]
        if "AS with_stated_zones" in st:
            # stated_refs on OTX edges only: none of a feed that states every zone
            return [
                {
                    "edges": 380000,
                    "with_zones": 380000,
                    "with_stated_zones": 40100,
                    "with_stated_refs": 40100,
                    "stating_feed_edges_with_stated_refs": 0,
                }
            ]
        return rows

    def test_a_default_graph_without_statements_is_not_judged(self, vfb, monkeypatch):
        rep = _run(vfb, monkeypatch)
        assert _check(rep, "otx_industries_only_where_otx_stated")["ok"] is None
        assert _check(rep, "otx_stated_sectors_linked_as_otx_industries")["ok"] is None
        assert _check(rep, "sector_links_by_evidence_label")["detail"] == _SECTOR_LABEL_COUNT_ROWS

    def test_a_graph_with_otx_statements_passes(self, vfb, monkeypatch):
        rep = _run(vfb, monkeypatch, override=self._otx_graph)
        assert rep.failed == [], [c["check"] for c in rep.failed]
        for name in (
            "otx_industries_only_where_otx_stated",
            "otx_stated_sectors_linked_as_otx_industries",
            "sector_confidence_follows_label",
        ):
            assert _check(rep, name)["ok"] is True, name
        # OTX's per-sector references are no judgement of 10k: reported, not a vacuous pass
        assert _check(rep, "sector_links_cite_only_records_that_gave_the_sector")["ok"] is None

    @pytest.mark.parametrize(
        "row",
        [
            # on a sector no OTX record stated
            {"otx_links": 41201, "on_affects": 0, "misplaced": 1, "citing_no_stating_report": 0},
            # on AFFECTS: a targeted industry is no deployment statement
            {"otx_links": 41201, "on_affects": 1, "misplaced": 1, "citing_no_stating_report": 0},
            # a stated link that cites none of the reports that stated its sector
            {"otx_links": 41200, "on_affects": 0, "misplaced": 0, "citing_no_stating_report": 2},
        ],
    )
    def test_a_misplaced_label_fails(self, vfb, monkeypatch, row):
        def override(st, rows):
            if "AS otx_links" in st:
                return [dict(row, examples=["AFFECTS CVE -> energy"])]
            return self._otx_graph(st, rows)

        rep = _run(vfb, monkeypatch, override=override)
        assert [c["check"] for c in rep.failed] == ["otx_industries_only_where_otx_stated"]

    def test_a_stated_sector_not_labelled_otx_industries_fails(self, vfb, monkeypatch):
        def override(st, rows):
            if "AS otx_not_labelled" in st:
                return [{"stated": 41200, "otx_not_labelled": 7, "examples": ["Malware examplelocker energy"]}]
            return self._otx_graph(st, rows)

        rep = _run(vfb, monkeypatch, override=override)
        assert [c["check"] for c in rep.failed] == ["otx_stated_sectors_linked_as_otx_industries"]

    def test_a_link_citing_none_of_its_stating_reports_is_named(self, vfb, monkeypatch):
        """A stated link that cites none of the pulses its sector's ``stated_refs`` record fails with the
        node and sector to trace (``citing_examples``), not with an empty example list."""

        def override(st, rows):
            if "AS otx_links" in st:
                assert "AS citing_examples" in st
                return [
                    {
                        "otx_links": 41200,
                        "on_affects": 0,
                        "misplaced": 0,
                        "citing_no_stating_report": 1,
                        "examples": [],
                        "citing_examples": ["Indicator 198.51.100.23 -> energy"],
                    }
                ]
            return self._otx_graph(st, rows)

        rep = _run(vfb, monkeypatch, override=override)
        check = _check(rep, "otx_industries_only_where_otx_stated")
        assert check["ok"] is False and check["detail"]["citing_examples"] == ["Indicator 198.51.100.23 -> energy"]

    def test_the_citing_examples_name_the_links_the_count_counts(self, vfb, monkeypatch):
        seen: Dict[str, str] = {}

        def fake_post(statement, params=None, timeout=180):
            if "AS otx_links" in statement:
                seen["links"] = statement
            return _healthy_rows(statement, params or {})

        monkeypatch.setattr(vfb, "_post", fake_post)
        vfb.run_checks(False, False, False)
        counted, examples = seen["links"].split("AS citing_no_stating_report", 1)
        condition = "stated AND size(stating_refs) > 0 AND NONE(_x IN stating_refs WHERE _x IN "
        assert condition in counted and condition in examples.split("AS citing_examples", 1)[0]

    def test_require_otx_industries_fails_when_otx_records_give_sectors_but_state_none(self, vfb, monkeypatch):
        """A run that lost the pulses' industries before the sync (a regression in MISPWriter or the parser)
        leaves a graph without statements, which the two OTX checks do not judge. With
        ``--require-otx-industries`` the stated-sector check fails once OTX records give a sector."""
        rep = _run(vfb, monkeypatch)
        assert _check(rep, "otx_stated_sectors_linked_as_otx_industries")["ok"] is None
        rep = _run(vfb, monkeypatch, require_otx_industries=True)
        assert [c["check"] for c in rep.failed] == ["otx_stated_sectors_linked_as_otx_industries"]
        detail = _check(rep, "otx_stated_sectors_linked_as_otx_industries")["detail"]
        assert detail["otx_records_with_a_sector"] == 54250 and detail["otx_records_stating"] == 0

    @pytest.mark.parametrize(
        "records",
        [
            # no OTX record gives a sector (OTX off, or a graph written before the per-source zones)
            {"otx_records": 0, "otx_records_with_a_sector": 0, "otx_records_stating": 0},
            {"otx_records": 148000, "otx_records_with_a_sector": 0, "otx_records_stating": 0},
        ],
    )
    def test_require_otx_industries_does_not_judge_without_an_otx_sector(self, vfb, monkeypatch, records):
        def override(st, rows):
            if "AS otx_records_with_a_sector" in st:
                return [dict(records)]
            return rows

        rep = _run(vfb, monkeypatch, override=override, require_otx_industries=True)
        assert _check(rep, "otx_stated_sectors_linked_as_otx_industries")["ok"] is None
        assert rep.failed == []

    def test_require_otx_industries_passes_a_graph_with_statements(self, vfb, monkeypatch):
        def override(st, rows):
            if "AS otx_records_with_a_sector" in st:
                return [{"otx_records": 148000, "otx_records_with_a_sector": 54250, "otx_records_stating": 40100}]
            return self._otx_graph(st, rows)

        rep = _run(vfb, monkeypatch, override=override, require_otx_industries=True)
        assert rep.failed == [] and _check(rep, "otx_stated_sectors_linked_as_otx_industries")["ok"] is True

    def test_queries_read_the_table(self, vfb, monkeypatch):
        seen: Dict[str, Any] = {}

        def fake_post(statement, params=None, timeout=180):
            for key in ("AS otx_links", "AS otx_not_labelled", "AS with_stated_zones", "AS otx_records_with_a_sector"):
                if key in statement:
                    seen[key] = (statement, params)
            return _healthy_rows(statement, params or {})

        monkeypatch.setattr(vfb, "_post", fake_post)
        vfb.run_checks(False, False, False)
        links, params = seen["AS otx_links"]
        import link_records

        assert params == {"label": "otx_industries", "feeds": ["alienvault_otx"], "sep": "|"}
        assert "type(r) = 'TARGETS' AND s:Sector AND (n:Indicator OR n:ThreatActor OR n:Malware)" in links
        assert "sf.stated_zones" in links and "sf.stated_refs" in links and "r.source_refs" in links
        stated, params = seen["AS otx_not_labelled"]
        assert params == {
            "label": "otx_industries",
            "feeds": ["alienvault_otx"],
            "labels": ["advisory_sector", "otx_industries", "zone_classification"],
            "sep": "|",
            **link_records.ENTRY_PARAMS,  # it reads whether every entry of the OTX edge can be read
        }
        assert "(n:Indicator OR n:ThreatActor OR n:Malware)" in stated and "OPTIONAL MATCH (n)-[r:TARGETS]->" in stated
        zoned, params = seen["AS with_stated_zones"]
        assert params == {"stating_feeds": ["cisa_ics"]}
        records, params = seen["AS otx_records_with_a_sector"]
        assert params == {"feeds": ["alienvault_otx"]}
        assert "(n:Indicator OR n:ThreatActor OR n:Malware)" in records and "_z <> 'global'" in records


# --------------------------------------------------------------------------- 16. descriptions and aging
class TestRankedDescriptionsAndAging:
    """2026-10-16: every ranked description names its source and every Indicator has an aging basis and a
    source confidence; both are judged whenever the graph holds such nodes."""

    def test_a_correct_graph_passes(self, vfb, monkeypatch):
        rep = _run(vfb, monkeypatch)
        assert _check(rep, "descriptions_name_their_source")["ok"] is True
        assert _check(rep, "indicators_have_aging_basis")["ok"] is True

    def test_a_description_without_its_source_fails(self, vfb, monkeypatch):
        def override(st, rows):
            if "AS without_source," in st:
                return [{"described": 860, "without_source": 859, "example_labels": ["ThreatActor"]}]
            return rows

        rep = _run(vfb, monkeypatch, override=override)
        assert [c["check"] for c in rep.failed] == ["descriptions_name_their_source"]
        assert _check(rep, "descriptions_name_their_source")["detail"]["without_source"] == 859

    @pytest.mark.parametrize("missing", ["without_aging_basis", "without_source_confidence"])
    def test_an_indicator_without_aging_fails(self, vfb, monkeypatch, missing):
        def override(st, rows):
            if "AS without_aging_basis" in st:
                return [dict(_AGING_ROW, **{missing: 217247})]
            return rows

        rep = _run(vfb, monkeypatch, override=override)
        assert [c["check"] for c in rep.failed] == ["indicators_have_aging_basis"]

    def test_an_empty_graph_is_not_judged(self, vfb, monkeypatch):
        def override(st, rows):
            if "AS without_source," in st:
                return [{"described": 0, "without_source": 0, "example_labels": []}]
            if "AS without_aging_basis" in st:
                return [{"indicators": 0, "without_aging_basis": 0, "without_source_confidence": 0}]
            return rows

        rep = _run(vfb, monkeypatch, override=override)
        assert _check(rep, "descriptions_name_their_source")["ok"] is None
        assert _check(rep, "indicators_have_aging_basis")["ok"] is None

    def test_the_labels_come_from_the_description_ranking(self, vfb):
        from description_ranking import ranking_for_label

        assert set(vfb._RANKED_DESCRIPTION_LABELS) == {
            "CVE",
            "Malware",
            "ThreatActor",
            "Tool",
            "Technique",
            "Tactic",
        }
        assert all(ranking_for_label(label) for label in vfb._RANKED_DESCRIPTION_LABELS)

    def test_the_cli_judges_every_graph_alike(self, vfb, monkeypatch, capsys):
        """Each ``--require-*`` flag of the CLI reaches ``run_checks`` as the requirement it names and as no other;
        there is no option that reports instead of judging the description-source, aging or stated-sector checks."""
        seen = {}
        named = inspect.signature(vfb.run_checks)

        def fake_run_checks(*args, **kwargs):
            seen.clear()
            seen.update(named.bind(*args, **kwargs).arguments)
            rep = vfb.Report()
            rep.add("x", True, {})
            return rep

        monkeypatch.setattr(vfb, "run_checks", fake_run_checks)
        flags = ["ics", "cisa_ics", "malwarebazaar", "otx_industries", "cve_source_facts", "otx_reports"]
        off = {
            **{f"require_{flag}": False for flag in flags},
            # what the report and event checks read, each with an option of its own
            **{"report_state": None, "sync_cutoff": None, "misp": None, "sync_event_reads": None},
        }
        monkeypatch.setattr(sys, "argv", ["verify_fresh_baseline.py"])
        assert vfb.main() == 0 and seen == off
        for flag in flags:
            monkeypatch.setattr(sys, "argv", ["verify_fresh_baseline.py", f"--require-{flag.replace('_', '-')}"])
            assert vfb.main() == 0 and seen == {**off, f"require_{flag}": True}
        monkeypatch.setattr(sys, "argv", ["verify_fresh_baseline.py", "--legacy-graph"])
        with pytest.raises(SystemExit) as exc:
            vfb.main()
        assert exc.value.code == 2


class TestTheCommand:
    """The command a baseline is accepted with, from its options to its exit code; only Neo4j's answers are given."""

    def _main(self, vfb, monkeypatch, capsys, *argv, post=_healthy_rows):
        monkeypatch.setattr(vfb, "_post", lambda statement, params=None, timeout=180: post(statement, params or {}))
        monkeypatch.setattr(sys, "argv", ["verify_fresh_baseline.py", "--json", *argv])
        code = vfb.main()
        return code, {c["check"]: c for c in json.loads(capsys.readouterr().out)["checks"]}

    @pytest.mark.parametrize(
        "flag, check",
        [
            ("--require-ics", "ics_techniques_present"),
            ("--require-cisa-ics", "cisa_ics_source_present"),
            ("--require-malwarebazaar", "malwarebazaar_source_present"),
        ],
    )
    def test_a_graph_without_a_required_source_is_not_accepted(self, vfb, monkeypatch, capsys, flag, check):
        code, checks = self._main(vfb, monkeypatch, capsys)
        assert code == 0 and checks[check]["ok"] is None
        code, checks = self._main(vfb, monkeypatch, capsys, flag)
        assert code == 1 and [name for name, c in checks.items() if c["mandatory"] and c["ok"] is False] == [check]

    def test_an_incomplete_sync_and_a_deleted_event_are_warnings(self, vfb, monkeypatch, capsys, tmp_path):
        """``--sync-state`` says how completely the last sync read MISP's events, ``--misp`` which events MISP still
        lists. Unplugged, both checks would print "not run" on a graph that lacks data or holds what MISP dropped."""
        import link_records
        import link_tlp

        records = _live_records()
        graph = _LinkedGraph(vfb, records)
        entries = [
            link_records.encode({"a": f"00000000-0000-4000-8000-00000000000{n}", "e": event, "l": "white", "r": []})
            for n, event in enumerate(("52", "77"))
        ]

        def post(statement, params):
            if statement == link_tlp.LINK_INPUTS_COUNT_QUERY:
                return [{"edges": 1, "nodes": 1, "edges_with_record_tlps": 1, "edges_with_link_facts": 0}]
            if statement == link_tlp.LINK_INPUTS_PAGE_QUERY:
                edge = {"place": "item", "record_tlps": entries, "link_facts": None}
                return [{"node": "4:db:1", "ex": "u-1", "edges": [edge]}]
            return graph(statement, params)

        state = tmp_path / "state.json"
        state.write_text(
            json.dumps({"last_sync": "2026-12-01T00:00:00+00:00", "event_reads": {"read": 100, "incomplete": 5}})
        )
        misp = _misp_reports(records)
        misp.event_ids = frozenset({"52"})
        monkeypatch.setattr(vfb, "read_misp_reports", lambda: misp)
        code, checks = self._main(vfb, monkeypatch, capsys, "--sync-state", str(state), "--misp", post=post)
        assert code == 0
        for name, found in (
            ("sync_read_events_completely", {"judged_events": 100, "incomplete": 5}),
            ("link_input_events_in_misp", {"events_named": 2, "gone_events": 1, "examples": ["77"]}),
        ):
            assert (checks[name]["ok"], checks[name]["mandatory"]) == (False, False), checks[name]
            assert found.items() <= checks[name]["detail"].items()

    def test_an_error_of_neo4j_is_no_answer_and_every_request_is_read_only(self, vfb, monkeypatch, capsys):
        """An answer with ``errors`` belongs to a failed statement. Read as rows, it would let a graph pass that was not
        read."""
        sent = []

        def refused(request, timeout=None):
            sent.append(json.loads(request.data))
            error = {"code": "Neo.ClientError.Statement.SyntaxError", "message": "Invalid input"}
            return io.BytesIO(json.dumps({"data": {"fields": ["c"], "values": [[0]]}, "errors": [error]}).encode())

        monkeypatch.setattr(vfb.urllib.request, "urlopen", refused)
        monkeypatch.setattr(sys, "argv", ["verify_fresh_baseline.py"])
        assert vfb.main() == 2
        assert "Neo.ClientError.Statement.SyntaxError" in capsys.readouterr().err
        assert [body["accessMode"] for body in sent] == ["Read"]

    @pytest.mark.parametrize("wrapped", [False, True])
    def test_a_read_waits_as_long_as_the_option_says(self, vfb, monkeypatch, capsys, wrapped):
        """A read of every link of a large graph takes minutes when the page cache is small. Without an answer in time
        the script exits 2 and names the option, whether ``urllib`` raises the timeout as it is or in a ``URLError``."""
        waited = []

        def silent(request, timeout=None):
            waited.append(timeout)
            raise vfb.urllib.error.URLError(TimeoutError("timed out")) if wrapped else TimeoutError("timed out")

        monkeypatch.setattr(vfb.urllib.request, "urlopen", silent)
        for argv, seconds in (([], 180), (["--query-timeout", "900"], 900), ([], 180)):
            monkeypatch.setattr(sys, "argv", ["verify_fresh_baseline.py", *argv])
            assert vfb.main() == 2
            err = capsys.readouterr().err
            assert waited[-1] == seconds
            assert f"no answer within {seconds} s" in err and "--query-timeout" in err

    @pytest.mark.parametrize(("option", "seconds"), [(None, 600), ("60", 600), ("900", 900)])
    def test_the_link_reads_never_wait_shorter_than_their_own_limit(self, vfb, monkeypatch, option, seconds):
        """18e reads one kind of link per statement and has a limit of its own; a higher option raises it."""
        waited = []

        def answer(request, timeout=None):
            waited.append(timeout)
            return io.BytesIO(json.dumps({"data": {"fields": ["c"], "values": [[1]]}}).encode())

        monkeypatch.setattr(vfb.urllib.request, "urlopen", answer)
        monkeypatch.setattr(vfb, "_query_timeout", int(option) if option else vfb._query_timeout)
        assert vfb._HttpLinkClient().run_strict("RETURN 1 AS c") == [{"c": 1}]
        assert waited == [seconds]

    @pytest.mark.parametrize("value", ["0", "-5", "soon"])
    def test_a_time_that_is_no_time_is_refused(self, vfb, monkeypatch, capsys, value):
        monkeypatch.setattr(sys, "argv", ["verify_fresh_baseline.py", "--query-timeout", value])
        with pytest.raises(SystemExit) as stopped:
            vfb.main()
        assert stopped.value.code == 2 and "--query-timeout" in capsys.readouterr().err


class TestIndicatorCveReportLinks:
    """Check 10a6 (2026-10-18): ``(Indicator)-[:INDICATES]->(CVE)`` says "named in the same OTX report"
    and nothing else: every such link is labelled ``otx_pulse`` and cites the report
    (``alienvault_otx:<pulse id>``). The counts are reported; a graph without such a link is not judged."""

    def test_a_correct_graph_passes_and_the_counts_are_reported(self, vfb, monkeypatch):
        rep = _run(vfb, monkeypatch)
        assert _check(rep, "indicator_cve_links_are_same_report")["ok"] is True
        info = _check(rep, "indicator_cve_report_links")
        assert info["ok"] is None
        assert info["detail"] == dict(_INDICATOR_CVE_ROW, indicates_other_targets=0)

    @pytest.mark.parametrize("defect", ["not_otx_pulse", "without_otx_report"])
    def test_an_unlabelled_or_unsourced_link_fails(self, vfb, monkeypatch, defect):
        def broken(statement, rows):
            if "AS indicator_cve_links" in statement:
                return [dict(_INDICATOR_CVE_ROW, **{defect: 3})]
            return rows

        rep = _run(vfb, monkeypatch, override=broken)
        assert [c["check"] for c in rep.failed] == ["indicator_cve_links_are_same_report"]
        assert _check(rep, "indicator_cve_links_are_same_report")["detail"][defect] == 3

    def test_a_graph_without_such_links_is_not_judged(self, vfb, monkeypatch):
        def none(statement, rows):
            if "AS indicator_cve_links" in statement:
                return [
                    {"indicator_cve_links": 0, "cves": 0, "indicators": 0, "not_otx_pulse": 0, "without_otx_report": 0}
                ]
            return rows

        rep = _run(vfb, monkeypatch, override=none)
        assert _check(rep, "indicator_cve_links_are_same_report")["ok"] is None
        assert rep.failed == []

    def test_the_statements_read_the_link_label_and_the_report(self, vfb, monkeypatch):
        seen = []

        def capture(statement, rows):
            if "INDICATES]->(c:CVE)" in statement or "AS indicates_other_targets" in statement:
                seen.append(" ".join(statement.split()))
            return rows

        _run(vfb, monkeypatch, override=capture)
        links, others = seen
        assert links.startswith("MATCH (i:Indicator)-[r:INDICATES]->(c:CVE)")
        assert "r.match_type = 'otx_pulse'" in links and "toString(x) STARTS WITH 'alienvault_otx:'" in links
        assert "valueType(r.source_refs)" in links, "a scalar source_refs is read as a list"
        # 2026-12-19 (S2c, build spec S2-11, GC-R4): a report that is not open is the key of a restricted entry.
        assert links == " ".join(vfb.INDICATOR_CVE_LINKS_QUERY.split())
        assert "valueType(r.restricted_refs)" in links
        assert "WHERE NOT x:Malware AND NOT x:CVE" in others

    def test_informational_other_targets_never_fail(self, vfb, monkeypatch):
        def legacy(statement, rows):
            if "AS indicates_other_targets" in statement:
                return [{"indicates_other_targets": 12}]
            return rows

        rep = _run(vfb, monkeypatch, override=legacy)
        assert _check(rep, "indicator_cve_report_links")["detail"]["indicates_other_targets"] == 12
        assert rep.failed == []


class TestSectorLabelsFollowZones:
    """Check 10n (2026-11-02): every EdgeGuard node of the labelled kinds carries the sector labels of its
    zones and none its zones do not give (``sector_labels``). The iMac 730-day graph of 1 Nov 2026 had 433
    sector-zoned campaigns without a label: the sync labelled before the campaigns were built."""

    # The check's answer on that graph (read-only, 2026-11-02), with its first example.
    IMAC_ROW = {
        "nodes": 433284,
        "missing_label": 433,
        "stray_label": 0,
        "examples": [{"label": "Campaign", "missing": ["Energy", "Finance", "Healthcare"], "stray": []}],
    }

    @staticmethod
    def _with(row):
        def override(statement, rows):
            return [dict(row)] if "AS stray_label" in statement else rows

        return override

    def test_runs_the_shared_query_with_its_parameters(self, vfb, monkeypatch):
        import sector_labels

        seen = []

        def fake_post(statement, params=None, timeout=180):
            if "AS stray_label" in statement:
                seen.append((statement, params))
            return _healthy_rows(statement, params or {})

        monkeypatch.setattr(vfb, "_post", fake_post)
        rep = vfb.run_checks(False, False, False, False)
        assert seen == [(sector_labels.SECTOR_LABELS_CHECK_QUERY, sector_labels.check_params())]
        assert _check(rep, "sector_labels_follow_zones")["ok"] is True

    def test_campaigns_without_their_labels_fail(self, vfb, monkeypatch):
        rep = _run(vfb, monkeypatch, self._with(self.IMAC_ROW))
        assert [c["check"] for c in rep.failed] == ["sector_labels_follow_zones"]
        assert _check(rep, "sector_labels_follow_zones")["detail"]["examples"] == self.IMAC_ROW["examples"]

    def test_a_stray_label_fails(self, vfb, monkeypatch):
        row = {
            "nodes": 10,
            "missing_label": 0,
            "stray_label": 1,
            "examples": [{"label": "Campaign", "missing": [], "stray": ["Energy"]}],
        }
        rep = _run(vfb, monkeypatch, self._with(row))
        assert [c["check"] for c in rep.failed] == ["sector_labels_follow_zones"]

    def test_informational_without_zoned_nodes(self, vfb, monkeypatch):
        row = {"nodes": 0, "missing_label": 0, "stray_label": 0, "examples": []}
        rep = _run(vfb, monkeypatch, self._with(row))
        assert _check(rep, "sector_labels_follow_zones")["ok"] is None and rep.failed == []


# --------------------------------------------------------------------------- 2026-11-02 graph shape
# What the 2026-11-02 statements returned on the iMac 730-day graph of 1 Nov 2026 with IN_TACTIC,
# EMPLOYS_TECHNIQUE, IMPLEMENTS_TECHNIQUE and every HAS_CVSS_* read as absent (the statements rewritten,
# read-only), with their first examples: the shape of a run that lost those writer steps. Before these checks
# the acceptance passed that graph with the verdicts of the real one (49 PASS / 11 INFO, no failure).
_MASKED_SHAPE = {
    "AS tactic_missing": dict(_IN_TACTIC_COMPLETE_ROW, edge_missing=1024, examples=["T1055.011", "T1053.005"]),
    "AS claiming_actors": dict(_EMPLOYS_ROW, edge_missing=4854, examples=["apt38 -> T1486", "apt38 -> T1055"]),
    "AS claiming_malware": dict(
        _IMPLEMENTS_ROWS["Malware"], edge_missing=10895, examples=["hdoor -> T1046", "trickbot -> T1082"]
    ),
    "AS claiming_tools": dict(_IMPLEMENTS_ROWS["Tool"], edge_missing=869, examples=["Net -> T1201", "Net -> T1124"]),
    "AS nvd_cves_not_rejected": {"nvd_cves_not_rejected": 146858, "nvd_cves_with_cvss": 0},
    # the IN_TACTIC domain check judges no link on that graph
    "coalesce(t.attack_domain, 'enterprise') <>": {"judged_edges": 0, "c": 0},
}
# The reduced graph the in-process CLI baseline built on 31 Oct 2026 (its log: 'Techniques: 718, Actors: 187,
# Malware: 748, Tools: 95'): the ATT&CK nodes came through the STIX path without their claims, and none of its
# 152,359 CVEs had a CVSS sub-node.
_CLI_SHAPE = {
    "AS tactic_missing": {
        "techniques": 718,
        "with_phases": 0,
        "claims_with_target": 0,
        "edge_missing": 0,
        "tactic_missing": 0,
        "examples": [],
    },
    "AS claiming_actors": {
        "claims": 0,
        "claiming_actors": 0,
        "target_missing": 0,
        "claims_with_target": 0,
        "edge_missing": 0,
        "examples": [],
        "mitre_nodes": 187,
    },
    "AS claiming_malware": {
        "claims": 0,
        "claiming_malware": 0,
        "target_missing": 0,
        "claims_with_target": 0,
        "edge_missing": 0,
        "examples": [],
        "mitre_nodes": 748,
    },
    "AS claiming_tools": {
        "claims": 0,
        "claiming_tools": 0,
        "target_missing": 0,
        "claims_with_target": 0,
        "edge_missing": 0,
        "examples": [],
        "mitre_nodes": 95,
    },
    "AS nvd_cves_not_rejected": {"nvd_cves_not_rejected": 152359, "nvd_cves_with_cvss": 0},
}
# The first examples of check 10o on the 730-day graph with TARGETS and AFFECTS read as absent.
_SECTOR_LINK_EXAMPLES = ["Indicator wizardexpensive.com -> energy", "Indicator 96.62.218.59 -> energy"]
_SHAPE_CHECKS = (
    "in_tactic_complete",
    "employs_technique_complete",
    "implements_technique_complete",
    "uses_technique_complete",
    "sector_links_complete",
    "cve_cvss_coverage",
)


def _answer(rows_by_fragment):
    """Override for ``_run``: the statement containing a fragment returns its row."""

    def override(statement, rows):
        for fragment, row in rows_by_fragment.items():
            if fragment in statement:
                return [dict(row)]
        return rows

    return override


class TestGraphShape:
    """2026-11-02: the links the writers build from the claims on the nodes, judged against those claims
    (``graph_shape_checks``), and the CVE score coverage."""

    def test_the_730_day_graph_passes_every_shape_check(self, vfb, monkeypatch):
        rep = _run(vfb, monkeypatch)
        for name in _SHAPE_CHECKS:
            c = _check(rep, name)
            assert c["ok"] is True and c["mandatory"] is True, name
        assert rep.failed == []

    def test_a_graph_that_lost_the_writer_links_fails(self, vfb, monkeypatch):
        rep = _run(vfb, monkeypatch, _answer(_MASKED_SHAPE))
        assert [c["check"] for c in rep.failed] == [
            "in_tactic_complete",
            "employs_technique_complete",
            "implements_technique_complete",
            "cve_cvss_coverage",
        ]
        # what passed that graph before: the domain check now judges nothing and says so
        assert _check(rep, "in_tactic_same_domain")["ok"] is None
        assert _check(rep, "employs_technique_complete")["detail"]["examples"] == ["apt38 -> T1486", "apt38 -> T1055"]

    def test_the_cli_shaped_graph_fails(self, vfb, monkeypatch):
        rep = _run(vfb, monkeypatch, _answer(_CLI_SHAPE))
        assert [c["check"] for c in rep.failed] == [
            "in_tactic_complete",
            "employs_technique_complete",
            "implements_technique_complete",
            "cve_cvss_coverage",
        ]

    def test_the_script_runs_the_shared_statements_with_their_parameters(self, vfb, monkeypatch):
        import graph_shape_checks as gsc
        from attack_revoked import technique_successors

        seen: Dict[str, Any] = {}

        def fake_post(statement, params=None, timeout=180):
            seen[statement] = params
            return _healthy_rows(statement, params or {})

        monkeypatch.setattr(vfb, "_post", fake_post)
        vfb.run_checks(False, False, False, False)
        revoked = {"revoked": technique_successors()}
        assert revoked["revoked"], "the committed map lists revoked techniques"
        assert seen[gsc.IN_TACTIC_COMPLETE_QUERY] in (None, {})
        assert seen[gsc.EMPLOYS_TECHNIQUE_COMPLETE_QUERY] == revoked
        assert seen[gsc.IMPLEMENTS_TECHNIQUE_COMPLETE_QUERIES["Malware"]] == revoked
        assert seen[gsc.IMPLEMENTS_TECHNIQUE_COMPLETE_QUERIES["Tool"]] == revoked
        assert seen[gsc.USES_TECHNIQUE_COMPLETE_QUERY] == revoked
        assert seen[gsc.SECTOR_LINKS_COMPLETE_QUERY] == {
            "sector_zones": ["energy", "finance", "healthcare"],
            **gsc.ENTRY_PARAMS,
        }
        assert seen[gsc.CVE_CVSS_COVERAGE_QUERY] in (None, {})

    def test_the_script_reads_the_source_rows_the_baseline_postcheck_reads(self, vfb, monkeypatch):
        """2026-11-02: checks 12c, 12d and 15 read the SOURCED_FROM edges per Source node with the statement the
        baseline DAG's postcheck (INV-6) runs, ``graph_shape_checks.SOURCE_SOURCED_FROM_QUERY``."""
        import graph_shape_checks as gsc

        seen: List[str] = []

        def fake_post(statement, params=None, timeout=180):
            seen.append(statement)
            return _healthy_rows(statement, params or {})

        monkeypatch.setattr(vfb, "_post", fake_post)
        rep = vfb.run_checks(False, False, False, False)
        assert seen.count(gsc.SOURCE_SOURCED_FROM_QUERY) == 1
        assert _check(rep, "default_sources_delivered")["detail"]["sourced_from_by_source"] == _SOURCE_ROWS


class TestInTacticComplete:
    def test_a_phase_without_its_link_fails_and_names_the_technique(self, vfb, monkeypatch):
        rep = _run(vfb, monkeypatch, _answer({"AS tactic_missing": _MASKED_SHAPE["AS tactic_missing"]}))
        c = _check(rep, "in_tactic_complete")
        assert [x["check"] for x in rep.failed] == ["in_tactic_complete"]
        assert c["detail"]["examples"] == ["T1055.011", "T1053.005"]

    def test_techniques_whose_phases_reach_no_tactic_fail(self, vfb, monkeypatch):
        # the 730-day techniques with the Tactic nodes gone
        row = dict(_IN_TACTIC_COMPLETE_ROW, claims_with_target=0, tactic_missing=824)
        rep = _run(vfb, monkeypatch, _answer({"AS tactic_missing": row}))
        assert [x["check"] for x in rep.failed] == ["in_tactic_complete"]

    def test_informational_without_a_technique(self, vfb, monkeypatch):
        row = {"techniques": 0, "with_phases": 0, "claims_with_target": 0, "edge_missing": 0, "tactic_missing": 0}
        rep = _run(vfb, monkeypatch, _answer({"AS tactic_missing": dict(row, examples=[])}))
        assert _check(rep, "in_tactic_complete")["ok"] is None and rep.failed == []


class TestTechniqueClaimsComplete:
    """Checks 10a7-10a9: EMPLOYS_TECHNIQUE / IMPLEMENTS_TECHNIQUE ``mitre_explicit`` from the MITRE claims
    (``uses_techniques``), USES_TECHNIQUE from an indicator's OTX ``attack_ids``."""

    def test_claims_without_their_technique_are_counted_not_failed(self, vfb, monkeypatch):
        # 21,207 of the indicator claims name a technique the 730-day graph does not hold
        c = _check(_run(vfb, monkeypatch), "uses_technique_complete")
        assert c["ok"] is True and c["detail"]["target_missing"] == 21207

    @pytest.mark.parametrize(
        "fragment, check",
        [
            ("AS claiming_actors", "employs_technique_complete"),
            ("AS claiming_malware", "implements_technique_complete"),
            ("AS claiming_tools", "implements_technique_complete"),
            ("AS claiming_indicators", "uses_technique_complete"),
        ],
    )
    def test_a_claim_whose_technique_exists_without_its_link_fails(self, vfb, monkeypatch, fragment, check):
        healthy = _shape_rows(fragment, {})
        assert healthy is not None
        rep = _run(vfb, monkeypatch, _answer({fragment: dict(healthy[0], edge_missing=3)}))
        assert [x["check"] for x in rep.failed] == [check]

    def test_mitre_nodes_without_a_claim_fail(self, vfb, monkeypatch):
        cli = _CLI_SHAPE["AS claiming_actors"]
        rep = _run(vfb, monkeypatch, _answer({"AS claiming_actors": cli}))
        assert [x["check"] for x in rep.failed] == ["employs_technique_complete"]

    @pytest.mark.parametrize(
        "fragment, check",
        [
            ("AS claiming_actors", "employs_technique_complete"),
            ("AS claiming_malware", "implements_technique_complete"),
            ("AS claiming_tools", "implements_technique_complete"),
            ("AS claiming_indicators", "uses_technique_complete"),
        ],
    )
    def test_claims_none_of_which_reaches_a_technique_judge_nothing(self, vfb, monkeypatch, fragment, check):
        """Every claim names a Technique the graph does not hold (the 730-day claims without their Technique
        nodes): no link is judged, so informational, not a PASS; ``claims_with_target`` says so."""
        healthy = _shape_rows(fragment, {})
        assert healthy is not None
        row = dict(healthy[0], target_missing=healthy[0]["claims"], claims_with_target=0)
        rows = {fragment: row}
        if check == "implements_technique_complete":  # the other label's statement judges nothing either
            other = "AS claiming_tools" if fragment == "AS claiming_malware" else "AS claiming_malware"
            other_row = _shape_rows(other, {})
            assert other_row is not None
            rows[other] = dict(other_row[0], target_missing=other_row[0]["claims"], claims_with_target=0)
        c = _check(_run(vfb, monkeypatch, _answer(rows)), check)
        assert c["ok"] is None
        details = (
            [c["detail"][k] for k in ("Malware", "Tool")] if check == "implements_technique_complete" else [c["detail"]]
        )
        assert all(d["claims_with_target"] == 0 and d["claims"] > 0 for d in details)
        # one claim reaching its Technique is judged again
        rows[fragment] = dict(row, target_missing=row["claims"] - 1, claims_with_target=1)
        assert _check(_run(vfb, monkeypatch, _answer(rows)), check)["ok"] is True

    def test_informational_without_mitre_nodes_and_claims(self, vfb, monkeypatch):
        none = {"claims": 0, "target_missing": 0, "edge_missing": 0, "examples": [], "mitre_nodes": 0}
        rows = {
            "AS claiming_actors": dict(none, claiming_actors=0),
            "AS claiming_malware": dict(none, claiming_malware=0),
            "AS claiming_tools": dict(none, claiming_tools=0),
            "AS claiming_indicators": {"claims": 0, "claiming_indicators": 0, "target_missing": 0, "edge_missing": 0},
        }
        rep = _run(vfb, monkeypatch, _answer(rows))
        for name in ("employs_technique_complete", "implements_technique_complete", "uses_technique_complete"):
            assert _check(rep, name)["ok"] is None, name
        assert rep.failed == []

    def test_one_label_judged_is_enough_for_implements(self, vfb, monkeypatch):
        # a graph without MITRE tools: the Tool statement judges nothing, the Malware one passes
        tools = {"claims": 0, "claiming_tools": 0, "target_missing": 0, "edge_missing": 0, "mitre_nodes": 0}
        c = _check(_run(vfb, monkeypatch, _answer({"AS claiming_tools": tools})), "implements_technique_complete")
        assert c["ok"] is True and set(c["detail"]) == {"Malware", "Tool", "revoked_map"}

    def test_an_unreadable_map_translates_nothing_and_says_so(self, vfb, monkeypatch, tmp_path):
        import attack_revoked

        missing = tmp_path / "attack_revoked_ids.json"
        monkeypatch.setattr(vfb, "load_revoked_ids", lambda: attack_revoked.load_revoked_ids(missing))
        seen = []

        def capture(statement, rows):
            if "AS claiming_" in statement:
                seen.append(seen_params.get(statement))
            return rows

        seen_params: Dict[str, Any] = {}

        def fake_post(statement, params=None, timeout=180):
            seen_params[statement] = params
            return capture(statement, _healthy_rows(statement, params or {}))

        monkeypatch.setattr(vfb, "_post", fake_post)
        rep = vfb.run_checks(False, False, False, False)
        assert seen == [{"revoked": {}}] * 4
        assert _check(rep, "employs_technique_complete")["detail"]["revoked_map"] == "unavailable (file not found)"


class TestSectorLinksComplete:
    def test_a_node_sector_without_its_link_fails(self, vfb, monkeypatch):
        row = dict(_SECTOR_LINKS_COMPLETE_ROW, sector_link_missing=2, examples=_SECTOR_LINK_EXAMPLES)
        rep = _run(vfb, monkeypatch, _answer({"AS sector_link_missing": row}))
        assert [x["check"] for x in rep.failed] == ["sector_links_complete"]
        assert _check(rep, "sector_links_complete")["detail"]["examples"] == _SECTOR_LINK_EXAMPLES

    def test_informational_without_a_node_sector(self, vfb, monkeypatch):
        row = {"zoned_nodes": 0, "node_sectors": 0, "sector_link_missing": 0, "examples": []}
        rep = _run(vfb, monkeypatch, _answer({"AS sector_link_missing": row}))
        assert _check(rep, "sector_links_complete")["ok"] is None and rep.failed == []


class TestCveCvssCoverage:
    """Check 14c: of NVD's non-rejected CVEs at least half have a CVSS sub-node; informational under 100."""

    @pytest.mark.parametrize(
        "judged, scored, ok",
        [
            (146858, 142236, True),  # the 730-day graph of 1 Nov 2026: 0.969
            (5228, 4439, True),  # the 7-day graph of 31 Oct 2026: 0.849
            (81, 49, None),  # the CVEs of the newest day of the 730-day graph alone: too few to judge
            (99, 0, None),
            (100, 50, True),
            (100, 49, False),
            (152359, 0, False),  # the CLI graph of 31 Oct 2026
        ],
    )
    def test_the_share_decides(self, vfb, monkeypatch, judged, scored, ok):
        row = {"nvd_cves_not_rejected": judged, "nvd_cves_with_cvss": scored}
        rep = _run(vfb, monkeypatch, _answer({"AS nvd_cves_not_rejected": row}))
        c = _check(rep, "cve_cvss_coverage")
        assert c["ok"] is ok and c["mandatory"] is True
        assert c["detail"]["share_with_cvss"] == round(scored / judged, 3)

    def test_the_score_check_alone_passes_an_unscored_graph(self, vfb, monkeypatch):
        # the masked 730-day graph: every CVE unscored and consistently so
        unscored = {
            "cves": 152530,
            "with_cvss": 0,
            "scored_without_score": 0,
            "score_not_from_cvss": 0,
            "unscored_with_score": 0,
        }
        rows = {
            "AS unscored_with_score": unscored,
            "AS nvd_cves_not_rejected": _MASKED_SHAPE["AS nvd_cves_not_rejected"],
        }
        rep = _run(vfb, monkeypatch, _answer(rows))
        assert _check(rep, "cve_score_from_cvss")["ok"] is True
        assert [x["check"] for x in rep.failed] == ["cve_cvss_coverage"]


class TestEmptySetsAreInformational:
    """2026-11-02: a check that looks for defects in a set a correct graph may leave empty reports the set's
    size and is informational on an empty set without a defect; a defect fails whatever the size. A check for
    what must never exist passes on an empty set and reports its size."""

    @pytest.mark.parametrize(
        "fragment, empty, check",
        [
            ("match_type: 'mitre_explicit'", {"judged_edges": 0, "c": 0}, "mitre_explicit_only_from_mitre_nodes"),
            ("r.match_type IS NULL", {"judged_edges": 0, "c": 0}, "attributed_to_has_match_type"),
            (
                "percentileCont",
                {"malware_with_attribution": 0, "median_actors": None, "max_actors": None},
                "attributed_to_fanout_plausible",
            ),
            ("coalesce(t.attack_domain, 'enterprise') <>", {"judged_edges": 0, "c": 0}, "in_tactic_same_domain"),
        ],
    )
    def test_an_empty_set_is_informational(self, vfb, monkeypatch, fragment, empty, check):
        rep = _run(vfb, monkeypatch, _answer({fragment: empty}))
        assert _check(rep, check)["ok"] is None and rep.failed == []

    @pytest.mark.parametrize(
        "check, judged",
        [
            ("mitre_explicit_only_from_mitre_nodes", 17124),
            ("attributed_to_has_match_type", 2609),
            ("in_tactic_same_domain", 1024),
        ],
    )
    def test_a_judged_set_passes_and_reports_its_size(self, vfb, monkeypatch, check, judged):
        c = _check(_run(vfb, monkeypatch), check)
        assert c["ok"] is True and c["detail"]["judged_edges"] == judged

    @pytest.mark.parametrize(
        "fragment, check",
        [
            ("match_type: 'mitre_explicit'", "mitre_explicit_only_from_mitre_nodes"),
            ("r.match_type IS NULL", "attributed_to_has_match_type"),
            ("coalesce(t.attack_domain, 'enterprise') <>", "in_tactic_same_domain"),
        ],
    )
    def test_a_defect_fails_whatever_the_size_says(self, vfb, monkeypatch, fragment, check):
        rep = _run(vfb, monkeypatch, _answer({fragment: {"judged_edges": 0, "c": 3}}))
        assert [x["check"] for x in rep.failed] == [check]

    def test_a_missing_defect_count_fails(self, vfb, monkeypatch):
        rep = _run(vfb, monkeypatch, _answer({"r.match_type IS NULL": {"judged_edges": 2609}}))
        assert [x["check"] for x in rep.failed] == ["attributed_to_has_match_type"]

    def test_cvss_bidirectional_covers_every_version_and_judges_none_without_sub_nodes(self, vfb, monkeypatch):
        seen = {}

        def fake_post(statement, params=None, timeout=180):
            if "bidirectional" in statement:
                seen["params"] = params
            return _healthy_rows(statement, params or {})

        monkeypatch.setattr(vfb, "_post", fake_post)
        c = _check(vfb.run_checks(False, False, False, False), "cvss_bidirectional")
        assert seen["params"] == {"labels": ["CVSSv2", "CVSSv30", "CVSSv31", "CVSSv40"]}
        assert c["ok"] is True and c["detail"]["judged_nodes"] == sum(_CVSS_NODES.values())

        def rows(totals):
            return lambda st, r: (
                [{"label": lbl, "total": t, "bidirectional": b} for lbl, (t, b) in totals.items()]
                if "bidirectional" in st
                else r
            )

        none = {lbl: (0, 0) for lbl in _CVSS_NODES}
        assert _check(_run(vfb, monkeypatch, rows(none)), "cvss_bidirectional")["ok"] is None
        # a version a short window did not deliver leaves the others judged
        no_v30 = {lbl: (n, n) for lbl, n in _CVSS_NODES.items()} | {"CVSSv30": (0, 0)}
        assert _check(_run(vfb, monkeypatch, rows(no_v30)), "cvss_bidirectional")["ok"] is True
        one_way_v2 = {lbl: (n, n) for lbl, n in _CVSS_NODES.items()} | {"CVSSv2": (13475, 13474)}
        rep = _run(vfb, monkeypatch, rows(one_way_v2))
        assert [x["check"] for x in rep.failed] == ["cvss_bidirectional"]

    def test_the_sector_provenance_checks_judge_nothing_without_a_sector_link(self, vfb, monkeypatch):
        none = {"sector_links": 0, "managed_sector_links": 0}
        rep = _run(vfb, monkeypatch, _answer({"AS managed_sector_links": none}))
        for name in (
            "sector_links_name_only_feeds_that_gave_the_sector",
            "sector_links_cite_only_records_that_gave_the_sector",
        ):
            assert _check(rep, name)["ok"] is None, name
        # with them: judged, and the size reported
        rep = _run(vfb, monkeypatch)
        c = _check(rep, "sector_links_name_only_feeds_that_gave_the_sector")
        assert c["ok"] is True and c["detail"]["judged_edges"] == 78262
        # never on a graph whose links name a feed that did not give the sector, whatever the count says
        wrong = [{"type": "TARGETS", "label": "Indicator", "source": "threatfox", "c": 4}]

        def override(st, rows):
            if "AS managed_sector_links" in st:
                return [dict(none)]
            return wrong if "NOT s.name IN" in st and "AS source, count(*) AS c" in st else rows

        rep = _run(vfb, monkeypatch, override)
        assert [x["check"] for x in rep.failed] == ["sector_links_name_only_feeds_that_gave_the_sector"]

    def test_the_cited_records_check_judges_nothing_without_a_sector_link(self, vfb, monkeypatch):
        # the CISA ICS edges of the 730-day graph record their references per sector (3,002 edges)
        stating = {
            "edges": 439346,
            "with_zones": 439346,
            "with_stated_zones": 39270,
            "with_stated_refs": 39270,
            "stating_feed_edges_with_stated_refs": 3002,
        }
        name = "sector_links_cite_only_records_that_gave_the_sector"
        assert _check(_run(vfb, monkeypatch, _answer({"AS with_stated_zones": stating})), name)["ok"] is True
        none = {"sector_links": 0, "managed_sector_links": 0}
        rows = {"AS with_stated_zones": stating, "AS managed_sector_links": none}
        assert _check(_run(vfb, monkeypatch, _answer(rows)), name)["ok"] is None

    def test_each_statement_counts_the_set_it_judges(self, vfb, monkeypatch):
        """The defect is counted inside the set (a CASE), not by filtering it away, so the set's size comes back."""
        seen: Dict[str, str] = {}
        keys = {
            "match_type: 'mitre_explicit'": "RETURN count(r) AS judged_edges, sum(CASE WHEN NOT ('mitre_attck' IN",
            "r.match_type IS NULL": "RETURN count(r) AS judged_edges, sum(CASE WHEN r.match_type IS NULL",
            "coalesce(t.attack_domain, 'enterprise') <>": "RETURN count(*) AS judged_edges, sum(CASE WHEN coalesce(",
            "AS with_separator": "RETURN count(a) AS judged_nodes, collect(CASE WHEN any(s IN $separators WHERE",
            "AS managed_sector_links": "MATCH ()-[r:AFFECTS|TARGETS]->(:Sector) RETURN count(r) AS sector_links, ",
        }

        def capture(statement, rows):
            for key in keys:
                if key in statement:
                    seen[key] = statement
            return rows

        _run(vfb, monkeypatch, capture)
        for key, counted in keys.items():
            assert counted in seen[key], key
            assert " WHERE " not in seen[key].split("RETURN")[0].split("MATCH", 2)[1], key

    def test_the_checks_for_what_must_never_exist_pass_and_report_their_set(self, vfb, monkeypatch):
        rep = _run(vfb, monkeypatch)
        # the edges of EdgeGuard's types: the scan's rows without ResilMesh's ``ON`` (3 edges)
        edgeguard_edges = sum(r["edges"] for r in _healthy_scan() if r["type"] in vfb.EDGEGUARD_REL_TYPES)
        assert edgeguard_edges == sum(r["edges"] for r in _healthy_scan()) - 3
        sizes = {
            "no_cooccurrence_edges": ("judged_edges", _GRAPH_SIZE["relCount"]),
            # every node is scanned, EdgeGuard's labels are judged
            "ownership_marker_on_nodes": ("examined_nodes", _GRAPH_SIZE["nodeCount"]),
            "ownership_marker_on_edges": ("judged_edges", edgeguard_edges),
            "no_composite_actor_names": ("judged_nodes", 762),
            "no_global_sector_edges": ("judged_edges", 78262),
            "relationships_name_their_source": (
                "judged_edges",
                sum(r["managed"] for r in _healthy_scan() if r["type"] in vfb.PROVENANCE_REL_TYPES),
            ),
            "provenance_lists_are_lists": ("judged_edges", _GRAPH_SIZE["relCount"]),
            "no_legacy_relationship_properties": ("judged_edges", edgeguard_edges),
            "source_nodes_canonical": ("judged_nodes", len(_SOURCE_ROWS)),
        }
        for name, (key, size) in sizes.items():
            c = _check(rep, name)
            assert c["ok"] is True and c["detail"][key] == size, name
        assert "judged_nodes" not in _check(rep, "ownership_marker_on_nodes")["detail"]
        # an empty set: still a pass (nothing that must not exist)
        rep = _run(
            vfb, monkeypatch, _answer({"AS managed_sector_links": {"sector_links": 0, "managed_sector_links": 0}})
        )
        assert _check(rep, "no_global_sector_edges")["ok"] is True

    def test_the_relationship_types_list_the_edgeguard_types_absent(self, vfb, monkeypatch):
        detail = _check(_run(vfb, monkeypatch), "relationship_types")["detail"]
        present = {"SOURCED_FROM", "INDICATES", "INVOLVES"}
        assert detail["edgeguard_types_absent"] == sorted(t for t in vfb.EDGEGUARD_REL_TYPES if t not in present)

    def test_informational_checks_leave_the_exit_code_at_zero(self, vfb, monkeypatch, capsys):
        empty = {
            "match_type: 'mitre_explicit'": {"judged_edges": 0, "c": 0},
            "coalesce(t.attack_domain, 'enterprise') <>": {"judged_edges": 0, "c": 0},
        }
        rep = _run(vfb, monkeypatch, _answer(empty))
        monkeypatch.setattr(vfb, "run_checks", lambda *a, **k: rep)
        monkeypatch.setattr(sys, "argv", ["verify_fresh_baseline.py"])
        assert vfb.main() == 0
        out = capsys.readouterr().out
        assert "[INFO] in_tactic_same_domain:" in out and "[INFO] mitre_explicit_only_from_mitre_nodes:" in out
        assert out.rstrip().endswith("RESULT: PASS")


class TestFeedFamilyIndicates:
    """2026-11-02, check 10a10 ``family_indicates_complete``: every indicator whose feed family label names
    Malware nodes, as ``build_relationships`` step 9 resolves the labels (``family_resolution``), has its
    INDICATES labelled ``malware_family`` to each; and the informational check 10a11
    ``attack_tool_named_malware``. Rows of the 730-day graph of 1 Nov 2026."""

    @staticmethod
    def _seen_run(vfb, monkeypatch, answers=None):
        seen: Dict[str, Any] = {}

        def fake_post(statement, params=None, timeout=180):
            seen[statement] = params
            for fragment, rows in (answers or {}).items():
                if fragment in statement:
                    return [dict(r) for r in rows]
            return _healthy_rows(statement, params or {})

        monkeypatch.setattr(vfb, "_post", fake_post)
        return vfb.run_checks(False, False, False, False), seen

    def test_passes_once_step_9_linked_every_label_that_names_a_node(self, vfb, monkeypatch):
        import graph_shape_checks as gsc
        from family_resolution import resolve_feed_families

        rep, seen = self._seen_run(vfb, monkeypatch)
        c = _check(rep, "family_indicates_complete")
        assert c["ok"] is True and c["mandatory"] is True
        labels = [r["family"] for r in _FAMILY_FIXTURE["families"]]
        # the statement judges the map of the same resolver step 9 runs with
        expected = resolve_feed_families(labels, _FAMILY_FIXTURE["malware"]).targets
        assert seen[gsc.FAMILY_INDICATES_COMPLETE_QUERY] == {"family_targets": expected}
        detail = c["detail"]
        assert {
            k: detail[k] for k in ("claims", "target_missing", "placeholder_indicators", "unresolved_families")
        } == {
            "claims": 16560,
            "target_missing": 2687,
            "placeholder_indicators": 1202,
            "unresolved_families": 47,
        }
        assert {k: detail[k] for k in _FAMILY_INDICATES_ROW} == _FAMILY_INDICATES_ROW
        assert detail["separator_free_matches"]["SalatStealer"] == "salat stealer"
        assert list(detail["unresolved"].items())[:2] == [("IClickFix", 2296), ("php.shin_webshell", 140)]

    def test_a_label_of_an_attack_node_and_its_otx_only_twin_is_judged_against_the_attack_node(self, vfb, monkeypatch):
        """2026-11-08: the acceptance check resolves "RedLineStealer" as step 9 does, to the ATT&CK node "redline
        stealer" (the 1 Nov rows with the ``mitre_id`` the read returns, constructed: S1240), and lists it."""
        import graph_shape_checks as gsc

        malware = [dict(m) for m in _FAMILY_FIXTURE["malware"]]
        for m in malware:
            if m["name"] == "redline stealer":
                m["mitre_id"] = "S1240"
        families = [*_FAMILY_FIXTURE["families"], {"family": "RedLineStealer", "indicators": 1}]
        rep, seen = self._seen_run(
            vfb,
            monkeypatch,
            {"i.malware_family AS family": families, CYPHER_MALWARE_NAMES_READ: malware},
        )
        assert seen[gsc.FAMILY_INDICATES_COMPLETE_QUERY]["family_targets"]["RedLineStealer"] == ["redline stealer"]
        detail = _check(rep, "family_indicates_complete")["detail"]
        assert detail["attack_preferred"] == {
            "RedLineStealer": {"indicators": 1, "node": "redline stealer", "passed_over": ["red line stealer"]}
        }
        assert detail["separator_free_matches"]["RedLineStealer"] == "redline stealer"
        assert "RedLineStealer" not in detail["ambiguous"]

    def test_a_missing_link_fails(self, vfb, monkeypatch):
        """The 730-day graph as step 9 left it before 2026-11-02: the 695 indicators of the labels found without
        separators had no link."""
        before = dict(
            _FAMILY_INDICATES_ROW,
            edge_missing=695,
            examples=["3f54539bac31d1d38602fb01b5377d71ab8b46b1efa174ee3dd8bfad6a2703b3 -> salat stealer"],
        )
        rep, _ = self._seen_run(vfb, monkeypatch, {"AS mapped_families": [before]})
        assert [c["check"] for c in rep.failed] == ["family_indicates_complete"]
        assert _check(rep, "family_indicates_complete")["detail"]["edge_missing"] == 695

    def test_informational_without_a_label_that_names_a_node(self, vfb, monkeypatch):
        import graph_shape_checks as gsc

        empty = {"mapped_families": 0, "mapped_indicators": 0, "claims_with_target": 0, "edge_missing": 0}
        # no feed family at all
        rep, seen = self._seen_run(
            vfb, monkeypatch, {"AS mapped_families": [dict(empty, examples=[])], "i.malware_family AS family": []}
        )
        c = _check(rep, "family_indicates_complete")
        assert c["ok"] is None and seen[gsc.FAMILY_INDICATES_COMPLETE_QUERY] == {"family_targets": {}}
        assert (c["detail"]["claims"], c["detail"]["unresolved_families"]) == (0, 0)
        # labels that name no node: reported with their indicators, not judged
        labels = [{"family": "Unknown malware", "indicators": 876}, {"family": "IClickFix", "indicators": 2296}]
        rep, seen = self._seen_run(
            vfb, monkeypatch, {"AS mapped_families": [dict(empty, examples=[])], "i.malware_family AS family": labels}
        )
        c = _check(rep, "family_indicates_complete")
        assert c["ok"] is None and seen[gsc.FAMILY_INDICATES_COMPLETE_QUERY] == {"family_targets": {}}
        assert c["detail"]["unresolved"] == {"IClickFix": 2296}
        assert (c["detail"]["claims"], c["detail"]["target_missing"], c["detail"]["placeholder_indicators"]) == (
            2296,
            2296,
            876,
        )
        assert rep.failed == []

    def test_a_missing_count_fails(self, vfb, monkeypatch):
        rep, _ = self._seen_run(
            vfb, monkeypatch, {"AS mapped_families": [dict(_FAMILY_INDICATES_ROW, edge_missing=None)]}
        )
        assert [c["check"] for c in rep.failed] == ["family_indicates_complete"]

    def test_the_malware_named_after_attack_tools_are_listed(self, vfb, monkeypatch):
        import graph_shape_checks as gsc

        rep, seen = self._seen_run(vfb, monkeypatch)
        c = _check(rep, "attack_tool_named_malware")
        assert c["ok"] is None
        detail = c["detail"]
        assert {k: detail[k] for k in ("nodes", "indicates", "exact_name_nodes", "exact_name_indicates")} == {
            "nodes": 26,
            "indicates": 12807,
            "exact_name_nodes": 23,
            "exact_name_indicates": 11646,
        }
        assert detail["malware"][0] == {
            "malware": "asyncrat",
            "tool": "AsyncRAT",
            "tool_id": "S1087",
            "exact_name": True,
            "indicates": 3304,
        }
        assert {"malware": "quasar rat", "tool": "QuasarRAT", "tool_id": "S0262", "exact_name": False} in [
            {k: v for k, v in m.items() if k != "indicates"} for m in detail["malware"]
        ]
        assert len(seen[gsc.MALWARE_INDICATES_COUNTS_QUERY]["names"]) == 26
        # without such a node the counts are not read
        rep, seen = self._seen_run(vfb, monkeypatch, {"t.mitre_id AS mitre_id": []})
        assert _check(rep, "attack_tool_named_malware")["detail"]["nodes"] == 0
        assert gsc.MALWARE_INDICATES_COUNTS_QUERY not in seen


# --------------------------------------------------------------------------- 17w. CVE and ATT&CK source facts
_SOURCE_FACT_CHECKS = {
    # check -> mandatory without --require-cve-source-facts
    "description_flags_consistent": True,
    "cve_cwe_names_follow_cwe": True,
    "cve_nvd_source_facts": False,
    "cve_kev_source_facts": False,
    "cve_kev_source_facts_only_on_kev": True,
    "cvss_scorer_attribution": False,
    "cvss_scorer_coverage": False,
    "attack_node_properties": True,
    "attack_url_on_mitre_nodes": True,
    "attack_platforms_and_domains_present": False,
    "attack_tool_aliases_present": False,
    "attack_revoked_ids_match_map": True,
    "cve_attack_values_within_caps": True,
}


def _with(fragment: str, **changes):
    """Override for ``_run``: the row of the statement holding ``fragment`` with ``changes``."""

    def override(statement, rows):
        if fragment in statement:
            return [dict(rows[0], **changes)]
        return rows

    return override


class TestCveAttackSourceFacts:
    """Group 17w (2026-11-28): PASS on a correct graph, FAIL on each defect, INFO on an empty set; the KEV and scorer
    clauses that hold only on a freshly built graph fail only with ``--require-cve-source-facts``."""

    def test_a_correct_graph_passes_every_check(self, vfb, monkeypatch):
        rep = _run(vfb, monkeypatch)
        for name, mandatory in _SOURCE_FACT_CHECKS.items():
            c = _check(rep, name)
            assert c["ok"] is True and c["mandatory"] is mandatory, (name, c)
        rep = _run(vfb, monkeypatch, require_cve_source_facts=True)
        assert _check(rep, "cve_kev_source_facts")["mandatory"] and _check(rep, "cvss_scorer_attribution")["mandatory"]
        assert rep.failed == []

    @pytest.mark.parametrize(
        "changes",
        [{"without_flags": 3}, {"flags_disagree": 1}, {"nvd_cves_truncated": 0}, {"mitre_nodes_truncated": 0}],
    )
    def test_17w1_fails_on_each_defect_and_when_vacuous(self, vfb, monkeypatch, changes):
        rep = _run(vfb, monkeypatch, _with("AS flags_disagree", **changes))
        assert [c["check"] for c in rep.failed] == ["description_flags_consistent"]

    def test_17w1_is_informational_without_descriptions(self, vfb, monkeypatch):
        rep = _run(vfb, monkeypatch, _with("AS flags_disagree", judged_nodes=0, nvd_cves=0, mitre_nodes=0))
        assert _check(rep, "description_flags_consistent")["ok"] is None and rep.failed == []

    def test_17w1_compares_with_size_in_its_statement(self, vfb, monkeypatch):
        seen = []
        rep = _run(vfb, monkeypatch, lambda st, rows: (seen.append(st), rows)[1])
        assert rep.failed == []
        (statement,) = [s for s in seen if "AS flags_disagree" in s]
        assert "n.description_length > size(n.description)" in statement
        assert "n.description_length <> size(n.description)" in statement

    def test_17w2_fails_on_names_an_nvd_placeholder_does_not_have(self, vfb, monkeypatch):
        """The B50(a) drift case: NVD's ``["NVD-CWE-noinfo"]`` with the names an ICS record gave."""

        def drift(statement, rows):
            if "c.cwe_names AS cwe_names, count(*) AS cves" in statement:
                return rows + [{"cwe": ["NVD-CWE-noinfo"], "cwe_names": _cwe_names_of(["CWE-79"]), "cves": 4}]
            return rows

        rep = _run(vfb, monkeypatch, drift)
        assert [c["check"] for c in rep.failed] == ["cve_cwe_names_follow_cwe"]
        assert _check(rep, "cve_cwe_names_follow_cwe")["detail"]["mismatched_cves"] == 4

    def test_17w2_fails_on_missing_names_and_is_informational_without_named_ids(self, vfb, monkeypatch):
        def missing(statement, rows):
            if "c.cwe_names AS cwe_names, count(*) AS cves" in statement:
                return [{"cwe": ["CWE-79"], "cwe_names": None, "cves": 7}]
            return rows

        assert [c["check"] for c in _run(vfb, monkeypatch, missing).failed] == ["cve_cwe_names_follow_cwe"]

        def unnamed(statement, rows):
            if "c.cwe_names AS cwe_names, count(*) AS cves" in statement:
                return [{"cwe": ["NVD-CWE-Other"], "cwe_names": None, "cves": 7}]
            return rows

        rep = _run(vfb, monkeypatch, unnamed)
        assert _check(rep, "cve_cwe_names_follow_cwe")["ok"] is None and rep.failed == []

    def test_17w2_fails_when_the_pinned_list_cannot_be_read(self, vfb, monkeypatch):
        """Nothing to judge the names by: a failure, never an INFO on a graph whose names the list would not know."""
        monkeypatch.setattr(vfb.cwe_names, "_loaded", {"version": "", "names": {}})

        def unnamed(statement, rows):
            if "c.cwe_names AS cwe_names, count(*) AS cves" in statement:
                return [{"cwe": ["CWE-79"], "cwe_names": None, "cves": 7}]
            return rows

        rep = _run(vfb, monkeypatch, unnamed)
        assert [c["check"] for c in rep.failed] == ["cve_cwe_names_follow_cwe"]
        assert "cannot be read" in _check(rep, "cve_cwe_names_follow_cwe")["detail"]["problem"]

    @pytest.mark.parametrize(
        "changes", [{"with_nvd_vuln_status": 100000}, {"with_cna_names": 90000}, {"with_exploit_urls": 10}]
    )
    def test_17w3_warns_below_its_shares(self, vfb, monkeypatch, changes):
        rep = _run(vfb, monkeypatch, _with("AS with_exploit_urls", **changes))
        assert rep.failed == [] and [c["check"] for c in rep.warnings] == ["cve_nvd_source_facts"]

    def test_17w3_is_informational_on_a_short_baseline(self, vfb, monkeypatch):
        rep = _run(vfb, monkeypatch, _with("AS with_exploit_urls", n=40, with_exploit_urls=0))
        assert _check(rep, "cve_nvd_source_facts")["ok"] is None

    def test_17w4_kev_facts_missing_warn_and_fail_only_when_required(self, vfb, monkeypatch):
        override = _with("AS kev_facts_without_kev", kev_cves_without_facts=12)
        rep = _run(vfb, monkeypatch, override)
        assert rep.failed == [] and [c["check"] for c in rep.warnings] == ["cve_kev_source_facts"]
        rep = _run(vfb, monkeypatch, override, require_cve_source_facts=True)
        assert [c["check"] for c in rep.failed] == ["cve_kev_source_facts"]

    def test_17w4_is_informational_when_no_kev_record_is_open(self, vfb, monkeypatch):
        rep = _run(vfb, monkeypatch, _with("AS kev_facts_without_kev", open_kev_cves=0), require_cve_source_facts=True)
        assert _check(rep, "cve_kev_source_facts")["ok"] is None and rep.failed == []

    def test_17w4_a_kev_fact_without_kev_always_fails(self, vfb, monkeypatch):
        rep = _run(
            vfb,
            monkeypatch,
            _with("AS kev_facts_without_kev", kev_facts_without_kev=1, examples_without_kev=["CVE-1999-0524"]),
        )
        assert [c["check"] for c in rep.failed] == ["cve_kev_source_facts_only_on_kev"]

    def test_17w5_a_scorer_nvd_left_warns_and_fails_only_when_required(self, vfb, monkeypatch):
        override = _with("AS scorer_without_nvd", scorer_without_nvd=3)
        rep = _run(vfb, monkeypatch, override)
        assert rep.failed == [] and [c["check"] for c in rep.warnings] == ["cvss_scorer_attribution"]
        rep = _run(vfb, monkeypatch, override, require_cve_source_facts=True)
        assert [c["check"] for c in rep.failed] == ["cvss_scorer_attribution"]

    def test_17w5_warns_below_the_scorer_share(self, vfb, monkeypatch):
        rep = _run(vfb, monkeypatch, _with("AS scorer_without_nvd", nvd_with_scorer=100000))
        assert rep.failed == [] and [c["check"] for c in rep.warnings] == ["cvss_scorer_coverage"]

    def test_17w5_judges_the_cve_to_sub_node_edges(self, vfb, monkeypatch):
        seen = []
        _run(vfb, monkeypatch, lambda st, rows: (seen.append(st), rows)[1])
        (statement,) = [s for s in seen if "AS scorer_without_nvd" in s]
        assert "MATCH (c:CVE)-[r:HAS_CVSS_v40|HAS_CVSS_v31|HAS_CVSS_v30|HAS_CVSS_v2]->(s)" in statement

    @pytest.mark.parametrize(
        "fragment, changes, check",
        [
            ("AS attack_facts_without_mitre", {"attack_facts_without_mitre": 2}, "attack_node_properties"),
            ("AS attack_url_bad_form", {"without_attack_url": 1}, "attack_url_on_mitre_nodes"),
            ("AS attack_url_bad_form", {"attack_url_bad_form": 1}, "attack_url_on_mitre_nodes"),
        ],
    )
    def test_17w6_fails_on_each_defect(self, vfb, monkeypatch, fragment, changes, check):
        rep = _run(vfb, monkeypatch, _with(fragment, **changes))
        assert [c["check"] for c in rep.failed] == [check]

    @pytest.mark.parametrize(
        "changes, check",
        [
            ({"techniques_with_platforms": 700}, "attack_platforms_and_domains_present"),
            ({"groups_and_software_with_domains": 900}, "attack_platforms_and_domains_present"),
            ({"tools_with_aliases": 0}, "attack_tool_aliases_present"),
        ],
    )
    def test_17w6_warns_on_the_shares_and_aliases(self, vfb, monkeypatch, changes, check):
        rep = _run(vfb, monkeypatch, _with("AS attack_url_bad_form", **changes))
        assert rep.failed == [] and [c["check"] for c in rep.warnings] == [check]

    def test_17w6_a_missing_count_fails(self, vfb, monkeypatch):
        rep = _run(vfb, monkeypatch, _with("AS attack_facts_without_mitre", attack_facts_without_mitre=None))
        assert [c["check"] for c in rep.failed] == ["attack_node_properties"]

    def test_17w6_the_form_is_attacks_own(self, vfb):
        form = re.compile(vfb._ATTACK_URL_FORM)
        assert form.match("https://attack.mitre.org/techniques/T1059/001")
        assert form.match("https://attack.mitre.org/tactics/TA0004")
        assert not form.match("https://attack.mitre.org/techniques/T1059/001/")
        assert not form.match("https://attack.mitre.org/techniques/T1059.001")
        assert not form.match("https://collaborate.mitre.org/attackics/index.php/Software/S0004")

    @pytest.mark.parametrize("change", ["differ", "missing", "elsewhere"])
    def test_17w7_fails_when_the_nodes_and_the_map_disagree(self, vfb, monkeypatch, change):
        def override(statement, rows):
            if "AS node_revoked_ids" in statement:
                if change == "differ":
                    return [dict(rows[0], node_revoked_ids=rows[0]["node_revoked_ids"] + ["T0001"])] + rows[1:]
                if change == "missing":
                    return [dict(rows[0], node_revoked_ids=None)] + rows[1:]
            if change == "elsewhere" and "AS stray_revoked_ids" in statement:
                return [{"stray_revoked_ids": 1}]
            return rows

        rep = _run(vfb, monkeypatch, override)
        assert [c["check"] for c in rep.failed] == ["attack_revoked_ids_match_map"]

    def test_17w7_is_informational_without_such_nodes(self, vfb, monkeypatch):
        def override(statement, rows):
            return [] if "AS node_revoked_ids" in statement else rows

        rep = _run(vfb, monkeypatch, override)
        assert _check(rep, "attack_revoked_ids_match_map")["ok"] is None and rep.failed == []

    @pytest.mark.parametrize(
        "name",
        [
            "over_cisa_notes",
            "over_exploit_urls",
            "over_reference_urls",
            "flag_patch_urls_truncated",
            "over_platforms",
            "over_tool_aliases",
            "over_scored_by",
        ],
    )
    def test_17w8_fails_on_a_value_over_its_bound(self, vfb, monkeypatch, name):
        def override(statement, rows):
            if f"AS {name}" in statement:
                return [dict(rows[0], **{name: 1})]
            return rows

        rep = _run(vfb, monkeypatch, override)
        assert [c["check"] for c in rep.failed] == ["cve_attack_values_within_caps"]

    def test_17w8_a_missing_count_fails(self, vfb, monkeypatch):
        def override(statement, rows):
            if "AS over_cisa_notes" in statement:
                return [{k: v for k, v in rows[0].items() if k != "over_cisa_notes"}]
            return rows

        rep = _run(vfb, monkeypatch, override)
        assert [c["check"] for c in rep.failed] == ["cve_attack_values_within_caps"]

    @pytest.mark.parametrize(
        "name", ["flag_reference_urls_truncated", "over_score_type", "over_revoked_ids", "over_tool_aliases"]
    )
    def test_17w8_a_missing_flag_or_sub_node_count_fails(self, vfb, monkeypatch, name):
        def override(statement, rows):
            if f"AS {name}" in statement:
                return [{k: v for k, v in rows[0].items() if k != name}]
            return rows

        rep = _run(vfb, monkeypatch, override)
        assert [c["check"] for c in rep.failed] == ["cve_attack_values_within_caps"]

    def test_17w8_is_informational_on_a_graph_without_such_nodes(self, vfb, monkeypatch):
        def override(statement, rows):
            return [dict(rows[0], judged_nodes=0)] if "AS over_" in statement else rows

        rep = _run(vfb, monkeypatch, override)
        assert _check(rep, "cve_attack_values_within_caps")["ok"] is None and rep.failed == []

    @pytest.mark.parametrize(
        "fragment, changes, check",
        [
            ("AS kev_facts_without_kev", {"other_cves": 0}, "cve_kev_source_facts_only_on_kev"),
            ("AS scorer_without_nvd", {"nvd_asserted": 210000, "nvd_with_scorer": 210000}, "cvss_scorer_attribution"),
            ("AS attack_url_bad_form", {"tools": 0, "tools_with_aliases": 0}, "attack_tool_aliases_present"),
        ],
    )
    def test_a_no_stray_clause_is_informational_without_its_judged_set(
        self, vfb, monkeypatch, fragment, changes, check
    ):
        """Not a vacuous pass: a clause that says no node of a set carries a fact reports INFO when the set is
        empty (no CVE without KEV, every CVSS sub-node NVD's, no ATT&CK Tool)."""
        rep = _run(vfb, monkeypatch, _with(fragment, **changes), require_cve_source_facts=True)
        assert _check(rep, check)["ok"] is None and rep.failed == [] and rep.warnings == []

    def test_17w6_no_attack_fact_off_mitre_judges_every_node_of_the_graph(self, vfb, monkeypatch):
        """The first clause of 17w6 judges every node (the inventory's ``nodeCount``): INFO on an empty graph, its
        set reported; a missing count on a graph with nodes fails."""
        c = _check(_run(vfb, monkeypatch), "attack_node_properties")
        assert c["ok"] is True and c["detail"]["judged_nodes"] == _GRAPH_SIZE["nodeCount"]
        rep = _run(vfb, monkeypatch, _with("apoc.meta.stats", nodeCount=0))
        c = _check(rep, "attack_node_properties")
        assert c["ok"] is None and c["detail"]["judged_nodes"] == 0
        assert "attack_node_properties" not in [x["check"] for x in rep.failed]
        rep = _run(vfb, monkeypatch, _with("apoc.meta.stats", nodeCount=None))
        assert _check(rep, "attack_node_properties")["ok"] is None
        rep = _run(vfb, monkeypatch, _with("AS attack_facts_without_mitre", attack_facts_without_mitre=1))
        assert _check(rep, "attack_node_properties")["ok"] is False

    def test_17w8_statements_name_every_bound(self, vfb, monkeypatch):
        seen = []
        _run(vfb, monkeypatch, lambda st, rows: (seen.append(st), rows)[1])
        text = "\n".join(s for s in seen if "AS over_" in s)
        assert "size(c.cisa_notes) > 1200" not in text  # a scalar's length is read through toString
        assert "size(toString(c.cisa_notes)) > 1200" in text and "size(c.exploit_urls) > 5" in text
        assert "c.patch_urls_truncated = true AND size(coalesce(c.patch_urls, [])) <> 5" in text
        assert "size(n.revoked_ids) > 16" in text and "size(toString(s.scored_by)) > 128" in text
        # a Tool's aliases only (an actor's or a malware's alias list may grow past 50 through the alias merges)
        assert (
            "n:Tool AND n.aliases IS NOT NULL AND (size(n.aliases) > 50 OR "
            "any(_x IN n.aliases WHERE size(toString(_x)) > 200))"
        ) in text
        assert text.count("n.aliases IS NOT NULL") == 1 and "AS over_aliases" not in text

    def test_the_bounds_are_the_writers(self, vfb):
        sys.path.insert(0, str(_SRC))
        import cve_source_facts as f
        import neo4j_client as nc
        from attack_urls import ATTACK_URL_MAX_CHARS
        from text_caps import CISA_NOTES_CAP, CISA_SHORT_DESCRIPTION_CAP

        cve = vfb._SOURCE_FACT_BOUNDS["CVE"]
        assert cve["exploit_urls"] == cve["patch_urls"] == cve["advisory_urls"] == (f.TAGGED_URLS_CAP, f.URL_MAX_CHARS)
        assert cve["reference_urls"] == (f.REFERENCE_URLS_CAP, f.URL_MAX_CHARS)
        assert cve["cna_vendors"] == cve["cna_products"] == (f.CNA_NAMES_CAP, f.CNA_NAME_MAX_CHARS)
        assert cve["cwe_names"] == (f.CWE_NAMES_CAP, f.CWE_NAME_MAX_CHARS)
        assert cve["cisa_cwes"] == (f.CISA_CWES_CAP, f.CISA_CWE_MAX_CHARS)
        assert cve["cisa_notes"] == (None, CISA_NOTES_CAP) and cve["cisa_short_description"] == (
            None,
            CISA_SHORT_DESCRIPTION_CAP,
        )
        assert cve["nvd_vuln_status"] == (None, f.NVD_VULN_STATUS_MAX_CHARS)
        assert cve["cisa_forensic_triage"] == (None, f.CISA_FORENSIC_TRIAGE_MAX_CHARS)
        assert cve["cisa_vendor_project"] == cve["cisa_product"] == (None, f.CISA_NAME_MAX_CHARS)
        assert cve["cvss_scored_by"] == vfb._SOURCE_FACT_BOUNDS["CVSS"]["scored_by"] == (None, f.SCORED_BY_MAX_CHARS)
        assert vfb._SOURCE_FACT_BOUNDS["CVSS"]["score_type"] == (None, f.SCORE_TYPE_MAX_CHARS)
        attack = vfb._SOURCE_FACT_BOUNDS["ATTACK"]
        assert attack["platforms"] == (nc._ATTACK_PLATFORMS_MAX_ITEMS, nc._ATTACK_PLATFORM_MAX_CHARS)
        assert attack["attack_url"] == (None, ATTACK_URL_MAX_CHARS)
        assert attack["attack_domains"][0] == len(nc._ATTACK_DOMAIN_NAMES)
        import build_relationships as br

        assert attack["revoked_ids"] == (br._REVOKED_IDS_MAX_ITEMS, br._REVOKED_IDS_MAX_CHARS)
        assert vfb._KEV_ONLY_PROPS == nc._KEV_ONLY_CVE_PROPS
        assert set(vfb._TRUNCATED_LISTS) == {p for p in nc._NVD_ONLY_CVE_PROPS if p.endswith("_truncated")}
        assert vfb._TOOL_ALIASES_BOUND == (nc._MAX_ARRAY_ITEMS, nc._MAX_ARRAY_ITEM_LEN)

    def test_the_tool_aliases_bound_is_what_merge_tool_writes(self, vfb):
        """``merge_tool`` through ``merge_node_with_source`` keeps 50 aliases of at most 200 characters (constructed
        input: 60 aliases, the first 250 characters long), the bound 17w8 holds a Tool's ``aliases`` to."""
        from unittest.mock import MagicMock

        sys.path.insert(0, str(_SRC))
        import neo4j_client as nc

        client = nc.Neo4jClient.__new__(nc.Neo4jClient)
        client.driver = MagicMock()
        client._connection_healthy = True
        session = MagicMock()
        session.run.return_value.single.return_value = None
        client.driver.session.return_value.__enter__ = MagicMock(return_value=session)
        client.driver.session.return_value.__exit__ = MagicMock(return_value=False)
        aliases = ["x" * 250] + [f"tool-alias-{i}" for i in range(59)]
        client.merge_tool(
            {
                "name": "Cobalt Strike",
                "mitre_id": "S0154",
                "aliases": aliases,
                "tag": "mitre_attck",
                "zone": ["global"],
            },
            source_id="mitre_attck",
        )
        (written,) = [c.kwargs["aliases"] for c in session.run.call_args_list if "aliases" in c.kwargs]
        items, chars = vfb._TOOL_ALIASES_BOUND
        assert len(written) == items and max(len(a) for a in written) == chars


class TestListSourceFacts:
    """Checks 17v ``list_source_edge_facts``, 17x ``feed_fact_shapes`` and 17y ``feed_fact_precision``
    (2026-11-28, mandatory), on mocked answers. Each verdict is also run on a passing set whose judged count is
    above 0. What the statements count on a real graph: ``tests/test_feed_facts_neo4j.py``."""

    @staticmethod
    def _run(vfb, monkeypatch, override=None):
        return _run(vfb, monkeypatch, override)

    def test_a_correct_graph_passes_and_judges_something(self, vfb, monkeypatch):
        rep = _run(vfb, monkeypatch)
        for name in ("list_source_edge_facts", "feed_fact_shapes", "feed_fact_precision"):
            c = _check(rep, name)
            assert c["ok"] is True and c["mandatory"] is True, name
        detail = _check(rep, "list_source_edge_facts")["detail"]
        assert detail["judged_edges"] == sum(_LIST_SOURCE_EDGES.values())
        assert detail["by_source"]["virustotal"] == {"edges": 0, "exercised": False}
        assert detail["by_source"]["threatfox"]["edges_citing_several_records"] == 300
        assert detail["by_source"]["feodo_tracker"]["always_given_shares"] == {
            "edge.ports": 1.0,
            "edge.values_as_of": 1.0,
        }
        assert _check(rep, "feed_fact_precision")["detail"]["judged"]["edges_with_facts"] > 0

    def test_the_always_given_facts_are_the_confirmed_list(self, vfb):
        """The facts 17v requires per source: the spec's list, VirusTotal's two candidates kept mandatory
        (every VirusTotal attribute of the test instance's MISP carried both on 2026-11-28), each a registry
        fact of its source at its place."""
        import feed_facts

        assert vfb.LIST_SOURCE_ALWAYS_GIVEN == {
            "threatfox": (("edge", "threat_type"),),
            "ssl_blacklist": (("edge", "listing_reason"), ("edge", "reference")),
            "feodo_tracker": (("edge", "ports"), ("edge", "values_as_of")),
            "urlhaus": (("edge", "url_status"), ("edge", "values_as_of")),
            "abuseipdb": (("edge", "abuse_confidence_score"), ("edge", "values_as_of")),
            "malwarebazaar": (("edge", "reference"), ("node", "file_sha1")),
            "virustotal": (("edge", "values_as_of"), ("node", "file_sha1")),
        }
        assert vfb.LIST_SOURCE_MIN_SHARE == 0.99
        for source, facts in vfb.LIST_SOURCE_ALWAYS_GIVEN.items():
            for place, prop in facts:
                assert prop in {f.prop for f in feed_facts.facts_for(source, place)}, (source, place, prop)
        assert set(vfb.LIST_SOURCE_ALWAYS_GIVEN) == set(feed_facts.LIST_SOURCES)

    def test_not_exercised_without_list_source_edges(self, vfb, monkeypatch):
        def empty(statement, rows):
            if "AS list_source_edges" in statement:
                return [{"list_source_edges": 0}]
            if "AS scanned_edges" in statement:
                return [dict(rows[0], edges_with_facts=0)]
            if "AS abuseipdb_indicators" in statement:
                return [{"abuseipdb_indicators": 0, "abuseipdb_only_with_targeted_countries": 0}]
            if "AS urlhaus_edges" in statement:
                return [{"urlhaus_edges": 0, "url_status_differs": 0}]
            if "AS indicators_with_empty_rule_lists" in statement:
                return [{"indicators": 0, "indicators_with_empty_rule_lists": 0}]
            return rows

        rep = _run(vfb, monkeypatch, empty)
        assert [
            _check(rep, n)["ok"] for n in ("list_source_edge_facts", "feed_fact_shapes", "feed_fact_precision")
        ] == [
            None,
            None,
            None,
        ]

    @pytest.mark.parametrize("share,ok", [(0.995, True), (0.99, True), (0.98, False)])
    def test_the_share_of_an_always_given_fact_decides(self, vfb, monkeypatch, share, ok):
        def short(statement, rows):
            if "AS list_source_edges" in statement and rows[0]["list_source_edges"] == 7600:  # feodo_tracker
                row = dict(rows[0])
                row["with_ports"] = round(7600 * share)
                return [row]
            return rows

        rep = _run(vfb, monkeypatch, short)
        c = _check(rep, "list_source_edge_facts")
        assert c["ok"] is ok
        if not ok:
            assert c["detail"]["short"] == ["feodo_tracker.ports"] and "2026-11-07" in c["detail"]["hint"]
            assert [x["check"] for x in rep.failed] == ["list_source_edge_facts"]

    @pytest.mark.parametrize(
        "edges,with_fact,ok",
        [
            (34000, 33659, False),  # 0.98997: reported as 0.99, still short
            (100000, 98996, False),  # 0.98996
            (100000, 98995, False),  # 0.98995, which rounds up to 0.99
            (100000, 99000, True),  # exactly 0.99
        ],
    )
    def test_the_share_is_compared_unrounded(self, vfb, edges, with_fact, ok):
        rows = {"urlhaus": {"list_source_edges": edges, "with_url_status": with_fact, "with_values_as_of": edges}}
        verdict, detail = vfb.list_source_edge_facts_verdict(rows)
        assert verdict is ok, detail
        assert detail["short"] == ([] if ok else ["urlhaus.url_status"])
        assert detail["by_source"]["urlhaus"]["always_given_shares"]["edge.url_status"] == round(with_fact / edges, 4)

    @pytest.mark.parametrize(
        "closed,with_sha1,ok",
        [(1, 59, True), (1, 58, False), (0, 59, False), (60, 0, True)],
    )
    def test_a_closed_edge_gives_its_node_no_value(self, vfb, closed, with_sha1, ok):
        """A node's fact is counted on the edges that are not closed; an edge's own fact on every edge."""
        row = {"list_source_edges": 60, "closed_edges": closed, "with_values_as_of": 60, "with_file_sha1": with_sha1}
        verdict, detail = vfb.list_source_edge_facts_verdict({"virustotal": row})
        assert (verdict, detail["short"]) == (ok, [] if ok else ["virustotal.file_sha1"])
        statement = vfb.list_source_facts_statement("virustotal")
        assert "END) AS with_file_sha1" in statement and "count(r.values_as_of) AS with_values_as_of" in statement

    def test_a_missing_count_fails(self, vfb, monkeypatch):
        def missing(statement, rows):
            if "AS list_source_edges" in statement and rows[0]["list_source_edges"] == 34000:  # urlhaus
                return [{k: v for k, v in rows[0].items() if k not in ("with_url_status", "bad_feed_tags")}]
            return rows

        rep = _run(vfb, monkeypatch, missing)
        assert _check(rep, "list_source_edge_facts")["ok"] is False
        assert _check(rep, "feed_fact_shapes")["detail"]["missing_counts"] == ["urlhaus.bad_feed_tags"]

    @pytest.mark.parametrize(
        "source,bad",
        [
            ("threatfox", "bad_ports"),  # [] or '443' or LIST OF STRING ports (counted by the statement)
            ("urlhaus", "bad_values_as_of"),  # not a DATE_TIME
            ("abuseipdb", "bad_ip_country_code"),
            ("feodo_tracker", "bad_malware_families"),
        ],
    )
    def test_a_value_of_a_wrong_shape_fails(self, vfb, monkeypatch, source, bad):
        def wrong(statement, rows):
            if "AS list_source_edges" in statement and rows[0]["list_source_edges"] == _LIST_SOURCE_EDGES[source]:
                return [dict(rows[0], **{bad: 3})]
            return rows

        rep = _run(vfb, monkeypatch, wrong)
        c = _check(rep, "feed_fact_shapes")
        assert c["ok"] is False and c["detail"]["defects"] == {f"{source}.{bad[len('bad_') :]}": 3}

    @pytest.mark.parametrize(
        "fragment,patch,defect",
        [
            (
                "AS scanned_edges",
                {"foreign_fact_edges": 2, "foreign_facts": ["listing_reason"]},
                "a_foreign_fact_edges",
            ),
            (
                "AS scanned_edges",
                {"non_indicator_fact_edges": 1, "non_indicator_labels": ["CVE"]},
                "b_non_indicator_fact_edges",
            ),
            ("AS nodes_with_ip_country_code", {"file_facts_off_hash": 1}, "d_file_facts_off_hash"),
            ("AS nodes_with_ip_country_code", {"nodes_with_ip_country_code": 1}, "c_nodes_with_ip_country_code"),
            ("AS urlhaus_edges", {"url_status_differs": 4}, "e_url_status_differs"),
            (
                "AS indicators_with_empty_rule_lists",
                {"indicators_with_empty_rule_lists": 7},
                "f_indicators_with_empty_rule_lists",
            ),
            (
                "AS abuseipdb_indicators",
                {"abuseipdb_only_with_targeted_countries": 1},
                "c_abuseipdb_only_with_targeted_countries",
            ),
        ],
    )
    def test_a_fact_in_the_wrong_place_fails(self, vfb, monkeypatch, fragment, patch, defect):
        def misplaced(statement, rows):
            # the edge statement: on the threatfox edges (7,400 on this graph) only
            if fragment in statement and (fragment != "AS scanned_edges" or rows[0]["scanned_edges"] == 7400):
                return [dict(rows[0], **patch)]
            return rows

        rep = _run(vfb, monkeypatch, misplaced)
        c = _check(rep, "feed_fact_precision")
        assert c["ok"] is False and c["detail"]["defects"][defect] > 0
        assert [x["check"] for x in rep.failed] == ["feed_fact_precision"]

    @pytest.mark.parametrize(
        "dropped,defect",
        [("foreign_fact_edges", "a_foreign_fact_edges"), ("non_indicator_fact_edges", "b_non_indicator_fact_edges")],
    )
    def test_a_missing_precision_count_fails(self, vfb, monkeypatch, dropped, defect):
        def missing(statement, rows):
            if "AS scanned_edges" in statement and rows[0]["scanned_edges"] == 7400:  # threatfox
                return [{k: v for k, v in rows[0].items() if k != dropped}]
            return rows

        rep = _run(vfb, monkeypatch, missing)
        c = _check(rep, "feed_fact_precision")
        assert c["ok"] is False and c["detail"]["missing_counts"] == [defect], c["detail"]
        assert [x["check"] for x in rep.failed] == ["feed_fact_precision"]

    def test_empty_rule_lists_name_the_remedy(self, vfb, monkeypatch):
        """17y(f): a full sync removes no stored ``[]``, and a graph kept from an earlier release is not supported, so
        the hint names the wipe and fresh baseline of checklist step 0 (S2c, 2026-12-19)."""

        def empty_lists(statement, rows):
            if "AS indicators_with_empty_rule_lists" in statement:
                return [dict(rows[0], indicators_with_empty_rule_lists=3)]
            return rows

        assert "hint" not in _check(_run(vfb, monkeypatch), "feed_fact_precision")["detail"]
        c = _check(_run(vfb, monkeypatch, empty_lists), "feed_fact_precision")
        assert c["ok"] is False and "full sync keeps them" in c["detail"]["hint"]
        assert vfb.rgc.KEPT_GRAPH_REMEDY in c["detail"]["hint"]
        runbook = (_SRC.parent / "docs" / "RUNBOOK.md").read_text()
        assert "Empty rule lists" not in runbook.split("## History")[0]

    def test_the_precision_statement_names_the_allowed_facts_per_source(self, vfb, monkeypatch):
        import feed_facts

        seen: Dict[str, Dict[str, Any]] = {}

        def fake_post(statement, params=None, timeout=180):
            if "AS scanned_edges" in statement:
                seen[params["source"]] = params
            return _healthy_rows(statement, params or {})

        monkeypatch.setattr(vfb, "_post", fake_post)
        vfb.run_checks(False, False)
        assert set(seen) == {x["source_id"] for x in _SOURCE_ROWS if x["sourced_from"]}
        assert seen["nvd"]["allowed"] == [] and seen["threatfox"]["edge_props"] == list(feed_facts.edge_props())
        assert "listing_reason" not in seen["threatfox"]["allowed"] and "ports" in seen["threatfox"]["allowed"]


# ---------------------------------------------------------------------------------------------- report nodes (17)

_REPORT_CHECKS = (
    "report_schema_present",
    "report_nodes_inventory",
    "report_nodes_complete",
    "report_uuids_follow_record_ref",
    "report_text_within_cap",
    "restricted_reports_carry_no_text",
    "restricted_pulse_copies_withheld",
    "report_refs_resolve",
    "report_closed_schema",
)


def _by_statement(answers: Dict[str, Any]):
    """Override for ``_run``: the statement *equal* to a key returns its rows (a dict is one row)."""

    def override(statement, rows):
        if statement in answers:
            answer = answers[statement]
            return [dict(answer)] if isinstance(answer, dict) else [dict(r) for r in answer]
        return rows

    return override


def _healthy(statement: str) -> Dict[str, Any]:
    rows = _report_rows(statement, {})
    assert rows, statement
    return dict(rows[0])


class TestReportNodeChecks:
    """Checks 17a-17h and 17u (2026-11-28): the report nodes on the statements' rows. Each check passes on the
    iMac's records, fails on a planted defect and on a missing count, and is informational on an empty set."""

    def test_a_correct_graph_passes_every_report_check(self, vfb, monkeypatch):
        rep = _run(vfb, monkeypatch)
        assert rep.failed == [] and rep.warnings == []
        verdicts = {name: _check(rep, name)["ok"] for name in _REPORT_CHECKS}
        assert verdicts == {
            "report_schema_present": True,
            "report_nodes_inventory": None,
            "report_nodes_complete": True,
            "report_uuids_follow_record_ref": True,
            "report_text_within_cap": True,
            "restricted_reports_carry_no_text": None,
            "restricted_pulse_copies_withheld": None,
            "report_refs_resolve": True,
            "report_closed_schema": True,
        }
        for name in _REPORT_CHECKS:
            assert _check(rep, name)["mandatory"] is True, name
        assert "not exercised" in _check(rep, "restricted_reports_carry_no_text")["detail"]["note"]
        assert "not exercised" in _check(rep, "restricted_pulse_copies_withheld")["detail"]["note"]
        text = _check(rep, "report_text_within_cap")["detail"]
        assert text["nodes_exercised"] is True and text["edges_exercised"] is False and "edges_note" in text
        inventory = _check(rep, "report_nodes_inventory")["detail"]
        assert inventory["sync_cutoff"] == "not given (--sync-state)" and inventory["links"] == []

    def test_the_statements_receive_their_parameters(self, vfb, monkeypatch):
        seen: Dict[str, Any] = {}

        def fake_post(statement, params=None, timeout=180):
            seen[statement] = params
            return _healthy_rows(statement, params or {})

        monkeypatch.setattr(vfb, "_post", fake_post)
        vfb.run_checks(False, False, False, False)
        for label in rgc.REPORT_NODE_LABELS:
            for queries in (
                rgc.NODES_COMPLETE_QUERIES,
                rgc.TEXT_NODES_QUERIES,
                rgc.TEXT_EDGES_QUERIES,
                rgc.RESTRICTED_QUERIES,
                rgc.CLOSED_SCHEMA_QUERIES,
            ):
                assert seen[queries[label]] == rgc.node_params(label)
        assert seen[rgc.SCHEMA_INDEXES_QUERY] == {"names": sorted(rgc.REPORT_SCHEMA_INDEXES)}
        assert seen[rgc.PULSE_COPIES_QUERY] == rgc.pulse_copies_params()
        assert seen[rgc.REFS_RESOLVE_QUERY] == {"sources": ["alienvault_otx", "cisa_ics"], "excluded": []}
        assert seen[rgc.INVENTORY_LINKS_QUERY] == {"types": list(rgc.REPORT_REL_TYPES)}

    # 17a
    @pytest.mark.parametrize(
        "kind, name, change",
        [
            ("indexes", "report_text", None),  # missing
            ("indexes", "threatreport_uuid", {"state": "POPULATING"}),
            ("indexes", "entity_text", {"type": "RANGE"}),
            ("indexes", "vulnerabilityadvisory_published", {"properties": ["last_modified"]}),
            ("constraints", "threatreport_key", None),
            ("constraints", "vulnerabilityadvisory_key", {"labels": ["ThreatReport"]}),
        ],
    )
    def test_a_missing_or_wrong_schema_entry_fails(self, vfb, monkeypatch, kind, name, change):
        rows = [r for r in _schema_rows(kind) if r["name"] != name or change is not None]
        rows = [dict(r, **change) if r["name"] == name and change else r for r in rows]
        statement = rgc.SCHEMA_INDEXES_QUERY if kind == "indexes" else rgc.SCHEMA_CONSTRAINTS_QUERY
        rep = _run(vfb, monkeypatch, _by_statement({statement: rows}))
        assert [c["check"] for c in rep.failed] == ["report_schema_present"]
        assert any(p.startswith(f"{name}:") for p in _check(rep, "report_schema_present")["detail"]["problems"])

    # 17c
    @pytest.mark.parametrize("column", rgc.NODES_COMPLETE_DEFECTS)
    @pytest.mark.parametrize("label", rgc.REPORT_NODE_LABELS)
    def test_each_completeness_defect_fails(self, vfb, monkeypatch, label, column):
        statement = rgc.NODES_COMPLETE_QUERIES[label]
        rep = _run(vfb, monkeypatch, _by_statement({statement: dict(_healthy(statement), **{column: 1})}))
        assert [c["check"] for c in rep.failed] == ["report_nodes_complete"]

    def test_a_missing_completeness_count_fails(self, vfb, monkeypatch):
        statement = rgc.NODES_COMPLETE_QUERIES[_VA]
        row = {k: v for k, v in _healthy(statement).items() if k != "wrong_sourced_from"}
        rep = _run(vfb, monkeypatch, _by_statement({statement: row}))
        assert [c["check"] for c in rep.failed] == ["report_nodes_complete"]

    def test_items_without_their_report_nodes_fail(self, vfb, monkeypatch):
        """OTX's items reached the graph (149,000 item edges) and not one ThreatReport: the records were lost."""
        statement = rgc.NODES_COMPLETE_QUERIES[_TR]
        empty = dict(_healthy(statement), nodes=0, open_nodes=0)
        rep = _run(vfb, monkeypatch, _by_statement({statement: empty}))
        c = _check(rep, "report_nodes_complete")
        assert [x["check"] for x in rep.failed] == ["report_nodes_complete"]
        assert c["detail"]["labels_without_nodes"] == [_TR]
        assert c["detail"][_TR]["item_sourced_from"] == 149000

    def test_a_graph_without_report_nodes_or_their_sources_is_informational_unless_required(self, vfb, monkeypatch):
        answers: Dict[str, Any] = {}
        for label in rgc.REPORT_NODE_LABELS:
            answers[rgc.NODES_COMPLETE_QUERIES[label]] = dict(
                _healthy(rgc.NODES_COMPLETE_QUERIES[label]), nodes=0, open_nodes=0
            )

        def override(statement, rows):
            if statement == vfb.SOURCE_SOURCED_FROM_QUERY:
                return [_silent(r) if r["source_id"] in rgc.REPORT_LABELS else r for r in rows]
            return _by_statement(answers)(statement, rows)

        rep = _run(vfb, monkeypatch, override)
        assert _check(rep, "report_nodes_complete")["ok"] is None
        rep = _run(vfb, monkeypatch, override, require_otx_reports=True)
        assert _check(rep, "report_nodes_complete")["ok"] is False
        assert _check(rep, "report_nodes_complete")["detail"]["labels_without_nodes"] == [_TR]
        monkeypatch.setattr(
            vfb, "_post", lambda st, params=None, timeout=180: override(st, _healthy_rows(st, params or {}))
        )
        rep = vfb.run_checks(False, True, False, False)
        assert _check(rep, "report_nodes_complete")["detail"]["labels_without_nodes"] == [_VA]

    # 17d
    def test_a_uuid_not_of_the_record_ref_fails(self, vfb, monkeypatch):
        statement = rgc.NODE_UUIDS_QUERIES[_TR]
        rows = [dict(r) for r in _report_rows(statement, {})]
        rows[0]["uuid"] = _rr.report_uuid(rows[1]["record_ref"], _TR)  # the other record's uuid: also shared
        rep = _run(vfb, monkeypatch, _by_statement({statement: rows}))
        detail = _check(rep, "report_uuids_follow_record_ref")["detail"][_TR]
        assert [c["check"] for c in rep.failed] == ["report_uuids_follow_record_ref"]
        assert detail["uuid_not_of_record_ref"] == 1 and detail["nodes_sharing_a_uuid"] == 1

    def test_uuids_are_informational_without_report_nodes(self, vfb, monkeypatch):
        answers = {rgc.NODE_UUIDS_QUERIES[label]: [] for label in rgc.REPORT_NODE_LABELS}
        rep = _run(vfb, monkeypatch, _by_statement(answers))
        assert _check(rep, "report_uuids_follow_record_ref")["ok"] is None

    # 17e
    @pytest.mark.parametrize("queries", ["nodes", "edges"])
    @pytest.mark.parametrize("column", rgc.TEXT_DEFECTS)
    def test_text_over_its_cap_or_raw_text_fails(self, vfb, monkeypatch, queries, column):
        statement = (rgc.TEXT_NODES_QUERIES if queries == "nodes" else rgc.TEXT_EDGES_QUERIES)[_VA]
        rep = _run(vfb, monkeypatch, _by_statement({statement: dict(_healthy(statement), **{column: 2})}))
        assert [c["check"] for c in rep.failed] == ["report_text_within_cap"]

    def test_text_is_not_exercised_without_a_cut_description(self, vfb, monkeypatch):
        answers = {
            rgc.TEXT_NODES_QUERIES[label]: dict(_healthy(rgc.TEXT_NODES_QUERIES[label]), cut_descriptions=0)
            for label in rgc.REPORT_NODE_LABELS
        }
        rep = _run(vfb, monkeypatch, _by_statement(answers))
        c = _check(rep, "report_text_within_cap")
        assert c["ok"] is None and "not exercised" in c["detail"]["nodes_note"]

    def test_a_cut_advisory_summary_exercises_the_edges(self, vfb, monkeypatch):
        statement = rgc.TEXT_EDGES_QUERIES[_VA]
        rep = _run(vfb, monkeypatch, _by_statement({statement: dict(_healthy(statement), cut_summaries=1575)}))
        c = _check(rep, "report_text_within_cap")
        assert c["ok"] is True and c["detail"]["edges_exercised"] is True

    def test_a_missing_text_count_fails(self, vfb, monkeypatch):
        statement = rgc.TEXT_EDGES_QUERIES[_TR]
        row = {k: v for k, v in _healthy(statement).items() if k != "raw_text"}
        rep = _run(vfb, monkeypatch, _by_statement({statement: row}))
        assert [c["check"] for c in rep.failed] == ["report_text_within_cap"]

    # 17f
    @pytest.mark.parametrize("column", rgc.RESTRICTED_DEFECTS)
    def test_text_on_a_restricted_report_fails(self, vfb, monkeypatch, column):
        statement = rgc.RESTRICTED_QUERIES[_TR]
        row = dict(_healthy(statement), restricted_nodes=1, **{column: 1})
        rep = _run(vfb, monkeypatch, _by_statement({statement: row}))
        assert [c["check"] for c in rep.failed] == ["restricted_reports_carry_no_text"]

    def test_a_clean_restricted_report_passes(self, vfb, monkeypatch):
        statement = rgc.RESTRICTED_QUERIES[_VA]
        rep = _run(vfb, monkeypatch, _by_statement({statement: dict(_healthy(statement), restricted_nodes=2)}))
        c = _check(rep, "restricted_reports_carry_no_text")
        assert c["ok"] is True and "note" not in c["detail"]

    # 17g
    def test_pulse_text_copied_from_a_pulse_that_is_not_public_fails(self, vfb, monkeypatch):
        row = {"judged_edges": 12, "with_copies": 1, "examples": [{"pulse_tlp": "amber", "keys": ["pulse_name"]}]}
        rep = _run(vfb, monkeypatch, _by_statement({rgc.PULSE_COPIES_QUERY: row}))
        assert [c["check"] for c in rep.failed] == ["restricted_pulse_copies_withheld"]
        rep = _run(vfb, monkeypatch, _by_statement({rgc.PULSE_COPIES_QUERY: dict(row, with_copies=0, examples=[])}))
        assert _check(rep, "restricted_pulse_copies_withheld")["ok"] is True

    # 17h
    def test_a_cited_record_without_its_node_fails(self, vfb, monkeypatch):
        rows = [dict(r) for r in _report_rows(rgc.REFS_RESOLVE_QUERY, {})]
        rows[1].update(resolved=1029, unresolved=1, examples=["cisa_ics:ICSA-26-300-01"])
        rep = _run(vfb, monkeypatch, _by_statement({rgc.REFS_RESOLVE_QUERY: rows}))
        c = _check(rep, "report_refs_resolve")
        assert [x["check"] for x in rep.failed] == ["report_refs_resolve"]
        assert "--report-state" in c["detail"]["note"]

    def test_the_record_lists_are_excluded_with_the_state_file(self, vfb, monkeypatch):
        state = rgc.report_state_refs(
            {
                "otx": {"incremental": {"report_pending": [{"record_ref": "alienvault_otx:aa"}]}},
                "cisa_ics": {
                    "incremental": {
                        "report_not_in_misp": [
                            {
                                "record_ref": "cisa_ics:ICSA-26-300-01",
                                "reason": "given_up",
                                "at": "2026-11-20T00:00:00+00:00",
                            }
                        ]
                    }
                },
            }
        )
        seen: Dict[str, Any] = {}

        def fake_post(statement, params=None, timeout=180):
            seen[statement] = params
            return _healthy_rows(statement, params or {})

        monkeypatch.setattr(vfb, "_post", fake_post)
        rep = vfb.run_checks(False, False, False, False, report_state=state)
        assert seen[rgc.REFS_RESOLVE_QUERY]["excluded"] == ["alienvault_otx:aa", "cisa_ics:ICSA-26-300-01"]
        detail = _check(rep, "report_refs_resolve")["detail"]
        assert detail["excluded_lists"] == {
            "alienvault_otx": {"pending": 1, "not_in_misp": 0},
            "cisa_ics": {"pending": 0, "not_in_misp": 1},
        }
        assert "note" not in detail

    def test_refs_are_informational_when_no_item_cites_a_record(self, vfb, monkeypatch):
        rep = _run(vfb, monkeypatch, _by_statement({rgc.REFS_RESOLVE_QUERY: []}))
        assert _check(rep, "report_refs_resolve")["ok"] is None

    def test_a_missing_ref_count_fails(self, vfb, monkeypatch):
        rows = [{k: v for k, v in r.items() if k != "unresolved"} for r in _report_rows(rgc.REFS_RESOLVE_QUERY, {})]
        rep = _run(vfb, monkeypatch, _by_statement({rgc.REFS_RESOLVE_QUERY: rows}))
        assert [c["check"] for c in rep.failed] == ["report_refs_resolve"]

    # 17u
    def test_a_key_outside_the_schema_fails_and_partner_nodes_are_not_judged(self, vfb, monkeypatch):
        statement = rgc.CLOSED_SCHEMA_QUERIES[_TR]
        row = dict(_healthy(statement), open_schema=1, extra_keys=["legacy_prop"], examples=["alienvault_otx:aa"])
        rep = _run(vfb, monkeypatch, _by_statement({statement: row}))
        assert [c["check"] for c in rep.failed] == ["report_closed_schema"]
        rep = _run(vfb, monkeypatch, _by_statement({statement: dict(_healthy(statement), partner_nodes=3)}))
        assert _check(rep, "report_closed_schema")["ok"] is True

    def test_no_edgeguard_report_node_is_informational(self, vfb, monkeypatch):
        answers = {
            rgc.CLOSED_SCHEMA_QUERIES[label]: dict(_healthy(rgc.CLOSED_SCHEMA_QUERIES[label]), nodes=0)
            for label in rgc.REPORT_NODE_LABELS
        }
        assert _check(_run(vfb, monkeypatch, _by_statement(answers)), "report_closed_schema")["ok"] is None


class TestDeliveryCountsItemEdges:
    """§3.9 (2026-11-28): checks 10, 10i and 15 count the edges of a source's items; a report node's own
    SOURCED_FROM (one per record) must not stand for the items it describes."""

    def test_check_10_and_10i_count_the_cve_and_vulnerability_edges_only(self, vfb, monkeypatch):
        seen: List[str] = []

        def fake_post(statement, params=None, timeout=180):
            seen.append(statement)
            return _healthy_rows(statement, params or {})

        monkeypatch.setattr(vfb, "_post", fake_post)
        vfb.run_checks(False, True, False, False)
        (check_10,) = [s for s in seen if "AS present" in s and "cisa_ics" in s]
        assert "COUNT { (s)<-[:SOURCED_FROM]-(c) WHERE c:CVE OR c:Vulnerability } AS edges" in check_10
        (records,) = [s for s in seen if "AS cisa_global" in s]
        assert "(:Source {source_id: 'cisa_ics'}) WHERE c:CVE OR c:Vulnerability RETURN" in records

    def test_a_default_source_with_report_edges_only_warns(self, vfb, monkeypatch):
        def override(statement, rows):
            if statement == vfb.SOURCE_SOURCED_FROM_QUERY:
                return [
                    dict(r, sourced_from=1030, item_sourced_from=0, report_sourced_from=1030)
                    if r["source_id"] == "cisa_ics"
                    else r
                    for r in rows
                ]
            return rows

        rep = _run(vfb, monkeypatch, override)
        assert _check(rep, "default_sources_delivered")["detail"]["default_sources_without_data"] == ["cisa_ics"]
        # and 17c: CISA ICS's advisories are in the graph without the CVE items they describe: no failure there
        assert _check(rep, "report_nodes_complete")["ok"] is True


class TestReportStateOptions:
    """``--report-state`` and ``--sync-state`` (2026-11-28): read before any statement; an unreadable file exits 2."""

    def _main(self, vfb, monkeypatch, argv):
        seen: Dict[str, Any] = {}

        def fake_run_checks(*args, **kwargs):
            seen.update(kwargs)
            rep = vfb.Report()
            rep.add("x", True, {})
            return rep

        monkeypatch.setattr(vfb, "run_checks", fake_run_checks)
        monkeypatch.setattr(sys, "argv", ["verify_fresh_baseline.py", *argv])
        return vfb.main(), seen

    def test_the_files_are_read_into_the_checks(self, vfb, monkeypatch, tmp_path, capsys):
        checkpoint = tmp_path / "baseline_checkpoint.json"
        checkpoint.write_text(
            json.dumps(
                {
                    "otx": {
                        "incremental": {
                            "report_pending": [{"record_ref": "alienvault_otx:bb", "attempts": 2}],
                            "report_not_in_misp": [
                                {
                                    "record_ref": "alienvault_otx:cc",
                                    "reason": "deleted_in_misp",
                                    "at": "2026-11-27T00:00:00Z",
                                }
                            ],
                        }
                    }
                }
            )
        )
        sync_state = tmp_path / "sync_state.json"
        sync_state.write_text(json.dumps({"last_sync": "2026-11-26T23:55:00+00:00"}))
        code, seen = self._main(
            vfb,
            monkeypatch,
            ["--require-otx-reports", "--report-state", str(checkpoint), "--sync-state", str(sync_state)],
        )
        assert code == 0
        assert seen["require_otx_reports"] is True and seen["sync_cutoff"] == "2026-11-26T23:55:00+00:00"
        assert seen["report_state"]["alienvault_otx"] == {
            "pending": ["alienvault_otx:bb"],
            "not_in_misp": [{"record_ref": "alienvault_otx:cc", "reason": "deleted_in_misp"}],
            "given_up": [],
            "retry": [],
        }
        assert rgc.excluded_refs(seen["report_state"]) == ["alienvault_otx:bb", "alienvault_otx:cc"]

    @pytest.mark.parametrize(
        "flag, content",
        [
            ("--report-state", None),
            ("--report-state", "not json"),
            ("--report-state", "[1, 2]"),
            ("--sync-state", None),
            ("--sync-state", '{"last_sync": "yesterday"}'),
            ("--sync-state", '{"last_sync": "2026-11-26T23:55:00"}'),
        ],
    )
    def test_an_unreadable_file_exits_2_before_any_check(self, vfb, monkeypatch, tmp_path, capsys, flag, content):
        path = tmp_path / "state.json"
        if content is not None:
            path.write_text(content)
        code, seen = self._main(vfb, monkeypatch, [flag, str(path)])
        assert code == 2 and seen == {}
        err = capsys.readouterr().err
        assert err.startswith("ERROR: cannot read ") and str(path) in err


def test_the_script_imports_without_secrets_or_config():
    """T4-34: the acceptance script imports in an isolated interpreter (``python -I``) with no MISP or Neo4j
    setting, and without the package's settings module (``config`` reads them at import)."""
    import subprocess

    scripts = Path(__file__).resolve().parent.parent / "scripts"
    code = (
        "import sys; sys.dont_write_bytecode = True; sys.path.insert(0, sys.argv[1]); import verify_fresh_baseline; "
        "print(sorted(m for m in ('config', 'neo4j', 'requests', 'report_nodes') if m in sys.modules))"
    )
    env = {k: v for k, v in os.environ.items() if not k.startswith(("MISP_", "NEO4J_", "EDGEGUARD_"))}
    done = subprocess.run(
        [sys.executable, "-I", "-c", code, str(scripts)], capture_output=True, text=True, env=env, timeout=60
    )
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == "[]"


# ---------------------------------------------------------------------------------------------- report links (17i-17p)

_LINK_CHECKS = (
    "report_links_follow_counters",
    "report_links_state_their_evidence",
    "report_stated_sectors_follow_zones",
    "report_stated_sectors_of_revised_reports",
    "advisories_carry_no_sector_label",
    "report_members_resolve",
    "report_indicator_members_resolve",
    "report_names_unresolved",
    "advisory_cve_links_complete",
    "advisory_cves_resolved",
    "cve_side_advisory_refs_linked",
    "cve_side_advisory_refs_of_revised_advisories",
    "ics_deployment_sectors_canonical",
    "ics_deployment_sectors_other_values",
    "cve_affected_products_are_cpe",
    "report_records_match_misp",
    "report_links_match_misp_sample",
)


class TestReportLinkChecks:
    """Checks 17i-17p and 10a3 (2026-11-28): each passes on the links of a correct graph, fails (or warns) on a planted
    defect and on a missing count; 17o and 17p are informational ("not run") without --misp."""

    def test_a_correct_graph_passes_every_report_link_check(self, vfb, monkeypatch):
        rep = _run(vfb, monkeypatch)
        assert rep.failed == [] and rep.warnings == []
        assert {name: _check(rep, name)["ok"] for name in _LINK_CHECKS} == {
            "report_links_follow_counters": True,
            "report_links_state_their_evidence": True,
            "report_stated_sectors_follow_zones": True,
            "report_stated_sectors_of_revised_reports": None,
            "advisories_carry_no_sector_label": True,
            "report_members_resolve": True,
            "report_indicator_members_resolve": True,
            "report_names_unresolved": True,
            "advisory_cve_links_complete": True,
            "advisory_cves_resolved": True,
            "cve_side_advisory_refs_linked": True,
            "cve_side_advisory_refs_of_revised_advisories": None,
            "ics_deployment_sectors_canonical": True,
            "ics_deployment_sectors_other_values": True,
            "cve_affected_products_are_cpe": True,
            "report_records_match_misp": None,
            "report_links_match_misp_sample": None,
        }
        assert "--misp" in _check(rep, "report_records_match_misp")["detail"]["note"]
        names = [c["check"] for c in rep.checks]
        assert names.index("report_refs_resolve") < names.index("report_links_follow_counters")
        assert names.index("report_links_match_misp_sample") < names.index("report_closed_schema")
        # 2026-11-28: 17l after 17k; 17q-17t after 17n and before 17o
        assert names.index("report_stated_sectors_of_revised_reports") < names.index("advisories_carry_no_sector_label")
        assert names.index("report_names_unresolved") < names.index("advisory_cve_links_complete")
        assert names.index("cve_affected_products_are_cpe") < names.index("report_records_match_misp")
        detail = _check(rep, "report_stated_sectors_follow_zones")["detail"]
        assert detail["advisories"]["item_statements"]["advisories_no_item_cites"] == 4
        assert _check(rep, "cve_side_advisory_refs_linked")["detail"]["advisory_side"]["links_not_cited"] == 13
        detail = _check(rep, "no_global_sector_edges")["detail"]
        assert (
            detail["stated_links_to_global"] == 0 and detail["judged_edges"] == _SECTOR_LINK_COUNT_ROW["sector_links"]
        )

    @pytest.mark.parametrize(
        "statement, changes, check",
        [
            (rgc.LINKS_FOLLOW_COUNTERS_QUERIES[_TR], {"counter_mismatch": 1}, "report_links_follow_counters"),
            (rgc.LINKS_FOLLOW_COUNTERS_QUERIES[_TR], {"null_counters": 2}, "report_links_follow_counters"),
            (rgc.LINKS_FOLLOW_COUNTERS_QUERIES[_VA], {"links_pending": 1030}, "report_links_follow_counters"),
            (rgc.LINK_EVIDENCE_QUERIES["REPORTS_INDICATOR"], {"wrong_tlp": 1}, "report_links_state_their_evidence"),
            (
                rgc.LINK_EVIDENCE_QUERIES["REPORTS_INDICATOR"],
                {"beyond_list_from_uncapped": 1},
                "report_links_state_their_evidence",
            ),
            (rgc.LINK_EVIDENCE_QUERIES["REPORTS_ACTOR"], {"dropped_keys": 3}, "report_links_state_their_evidence"),
            (rgc.STATED_SECTORS_QUERY, {"zones_without_link": 1}, "report_stated_sectors_follow_zones"),
            (rgc.STATED_SECTORS_QUERY, {"links_without_zone": 1}, "report_stated_sectors_follow_zones"),
            (rgc.OTX_STATED_REFS_QUERY, {"not_stated": 1}, "report_stated_sectors_follow_zones"),
            (rgc.MEMBERS_RESOLVE_QUERY, {"cves_linked": 1000, "unresolved_cves": 1211}, "report_members_resolve"),
            (rgc.STATED_GLOBAL_SECTOR_QUERY, {"stated_links_to_global": 2}, "no_global_sector_edges"),
            # 2026-11-28: the advisory checks
            (rgc.LINKS_FOLLOW_COUNTERS_QUERIES[_VA], {"counter_mismatch": 1}, "report_links_follow_counters"),
            (rgc.DEPLOYMENT_SECTORS_QUERY, {"zones_without_link": 1}, "report_stated_sectors_follow_zones"),
            (rgc.DEPLOYMENT_SECTORS_QUERY, {"global_zones": 1}, "report_stated_sectors_follow_zones"),
            (rgc.ICS_STATED_REFS_QUERY, {"zones_differ": 1}, "report_stated_sectors_follow_zones"),
            (rgc.ADVISORY_SECTOR_LABELS_QUERY, {"with_sector_label": 1}, "advisories_carry_no_sector_label"),
            (rgc.ADVISORY_CVE_LINKS_QUERY, {"cve_count_mismatch": 1}, "advisory_cve_links_complete"),
            (rgc.CVE_SIDE_ADVISORY_REFS_QUERY, {"node_missing": 1}, "cve_side_advisory_refs_linked"),
            (rgc.CVE_SIDE_ADVISORY_REFS_QUERY, {"link_missing": 1}, "cve_side_advisory_refs_linked"),
            (rgc.ICS_SECTORS_CANONICAL_QUERY, {"outside_with_mapped_word": 1}, "ics_deployment_sectors_canonical"),
            (rgc.CVE_AFFECTED_PRODUCTS_QUERY, {"cves_with_non_cpe": 2637}, "cve_affected_products_are_cpe"),
        ],
    )
    def test_each_defect_fails_its_check_alone(self, vfb, monkeypatch, statement, changes, check):
        healthy = _report_rows(statement, {})
        assert healthy, statement
        rep = _run(vfb, monkeypatch, _by_statement({statement: dict(healthy[0], **changes)}))
        assert [c["check"] for c in rep.failed] == [check]

    @pytest.mark.parametrize(
        "statement, changes, check",
        [
            (rgc.OTX_STATED_REFS_QUERY, {"not_stated_revised": 4}, "report_stated_sectors_of_revised_reports"),
            (
                rgc.MEMBERS_RESOLVE_QUERY,
                {"indicators_linked": 10, "unresolved_indicators": 120893},
                "report_indicator_members_resolve",
            ),
            (rgc.NAMES_UNRESOLVED_QUERY, {"unresolved_techniques": 53}, "report_names_unresolved"),
            # 2026-11-28: the advisory warnings
            (rgc.ICS_STATED_REFS_QUERY, {"zones_differ_revised": 2}, "report_stated_sectors_of_revised_reports"),
            (rgc.ADVISORY_CVE_LINKS_QUERY, {"cves_linked": 5700, "unresolved_cves": 2}, "advisory_cves_resolved"),
            (
                rgc.CVE_SIDE_ADVISORY_REFS_QUERY,
                {"link_missing_revised": 3},
                "cve_side_advisory_refs_of_revised_advisories",
            ),
            (rgc.ICS_SECTORS_CANONICAL_QUERY, {"outside_other": 1}, "ics_deployment_sectors_other_values"),
        ],
    )
    def test_the_warnings_leave_the_exit_code(self, vfb, monkeypatch, statement, changes, check):
        healthy = _report_rows(statement, {})
        rep = _run(vfb, monkeypatch, _by_statement({statement: dict(healthy[0], **changes)}))
        assert rep.failed == [] and [c["check"] for c in rep.warnings] == [check]

    @pytest.mark.parametrize(
        "statement, column",
        [
            (rgc.LINKS_FOLLOW_COUNTERS_QUERIES[_TR], "links_pending"),
            (rgc.LINK_EVIDENCE_QUERIES["STATES_TARGETED_SECTOR"], "wrong_source_refs"),
            (rgc.STATED_SECTORS_QUERY, "judged_nodes"),
            (rgc.MEMBERS_RESOLVE_QUERY, "unresolved_cves"),
            (rgc.STATED_GLOBAL_SECTOR_QUERY, "stated_links_to_global"),
            (rgc.DEPLOYMENT_SECTORS_QUERY, "links_without_zone"),
            (rgc.ICS_STATED_REFS_QUERY, "advisories_with_cves"),
            (rgc.ADVISORY_SECTOR_LABELS_QUERY, "with_zone"),
            (rgc.ADVISORY_CVE_LINKS_QUERY, "null_counters"),
            (rgc.CVE_SIDE_ADVISORY_REFS_QUERY, "pairs"),
            (rgc.ADVISORY_LINKS_NOT_CITED_QUERY, "links_not_cited"),
            (rgc.ICS_SECTORS_CANONICAL_QUERY, "not_strings"),
            (rgc.CVE_AFFECTED_PRODUCTS_QUERY, "judged_cves"),
        ],
    )
    def test_a_missing_count_fails(self, vfb, monkeypatch, statement, column):
        row = {k: v for k, v in _report_rows(statement, {})[0].items() if k != column}
        rep = _run(vfb, monkeypatch, _by_statement({statement: row}))
        assert rep.failed, column

    def test_an_unresolved_advisory_cve_fails_17q_with_require_cisa_ics(self, vfb, monkeypatch):
        """17q (2026-11-28): with --require-cisa-ics an unresolved CVE of an advisory fails the run; the warning row is
        then informational and says where it was judged."""
        healthy = _report_rows(rgc.ADVISORY_CVE_LINKS_QUERY, {})[0]
        unresolved = _by_statement({rgc.ADVISORY_CVE_LINKS_QUERY: dict(healthy, cves_linked=5700, unresolved_cves=2)})
        before = {c["check"] for c in _run(vfb, monkeypatch, require_cisa_ics=True).failed}
        rep = _run(vfb, monkeypatch, unresolved, require_cisa_ics=True)
        assert {c["check"] for c in rep.failed} - before == {"advisory_cve_links_complete"}
        assert "advisory_cve_links_complete" not in before
        assert _check(rep, "advisory_cves_resolved")["ok"] is None
        assert "--require-cisa-ics" in _check(rep, "advisory_cves_resolved")["detail"]["note"]

    def test_the_report_state_excludes_advisories_from_17r(self, vfb, monkeypatch):
        state = rgc.report_state_refs(
            {"cisa_ics": {"incremental": {"report_pending": [{"record_ref": "cisa_ics:ICSA-26-330-01"}]}}}
        )
        params: Dict[str, Any] = {}
        original = _healthy_rows

        def fake_post(statement, p=None, timeout=180):
            if statement == rgc.CVE_SIDE_ADVISORY_REFS_QUERY:
                params.update(p or {})
            return original(statement, p or {})

        monkeypatch.setattr(vfb, "_post", fake_post)
        rep = vfb.run_checks(False, False, False, False, report_state=state)
        assert params == {"excluded": rgc.cve_side_refs_params(rgc.excluded_refs(state))["excluded"]}
        assert "note" not in _check(rep, "cve_side_advisory_refs_linked")["detail"]

    def test_the_retry_list_of_the_report_state_reaches_17m(self, vfb, monkeypatch):
        state = rgc.report_state_refs({"otx": {"incremental": {"otx_retry_pulses": [{"id": "6a" + "0" * 22}]}}})
        params: Dict[str, Any] = {}
        original = _healthy_rows

        def fake_post(statement, p=None, timeout=180):
            if statement == rgc.MEMBERS_RESOLVE_QUERY:
                params.update(p or {})
            return original(statement, p or {})

        monkeypatch.setattr(vfb, "_post", fake_post)
        rep = vfb.run_checks(False, False, False, False, report_state=state)
        assert params == {"retry": ["alienvault_otx:6a" + "0" * 22]}
        assert "note" not in _check(rep, "report_indicator_members_resolve")["detail"]


# 17o / 17p with --misp: the records of the test MISP read as the MISP reader reads them, the graph answering as the
# sync left it (every record a node, every planned link written); then one record changed at a time.
def _misp_reports(records):
    import misp_report_reader as mrr

    out = mrr.MispReports(
        unbound={s: [] for s in _rr.REPORT_SOURCES},
        rows={s: {} for s in _rr.REPORT_SOURCES},
        events={s: [] for s in _rr.REPORT_SOURCES},
    )
    for record, event, ts in records:
        ref = record["record_ref"]
        out.records[ref] = mrr.MispRecord(
            record_ref=ref,
            source=record["source"],
            uuid=_rr.record_uuid(record),
            event_id=event,
            event_ids=(event,),
            timestamp=ts,
            tlp=record["tlp"],
            digest=record["digest"],
            record=record,
        )
        out.events[record["source"]].append(event)
    return out


class _LinkedGraph:
    """The graph side of 17o / 17p for *records*: their nodes, and the links their plans name (every target a node), a
    ThreatReport's and a VulnerabilityAdvisory's alike."""

    def __init__(self, vfb, records, *, drop_link=None, extra_link=None, node_changes=None, cited=None, partner=False):
        """*partner*: a partner's edge of the type (no ``edgeguard_managed``) joins the report to the target of the
        dropped link (*drop_link*), which the link writer then leaves to the partner."""
        import report_link_audit as audit
        import report_links as rl
        from attack_revoked import load_revoked_ids
        from canonical_threat_actors import load_canonical_reference

        ctx = rl.build_link_context(reference=load_canonical_reference(), revoked=load_revoked_ids())
        self.nodes = []
        self.links: Dict[str, List[Dict[str, Any]]] = {}
        self.partner: Set[Tuple[str, str, Tuple[Any, ...]]] = set()
        self.partner_asked: List[Dict[str, Any]] = []
        for record, event, ts in records:
            ref = record["record_ref"]
            node = {
                "label": _rr.report_label(record["source"]),
                "record_ref": ref,
                "uuid": _rr.record_uuid(record),
                "managed": True,
                "record_digest": record["digest"],
                "misp_report_timestamp": ts,
                "tlp": record["tlp"],
                "links_pending": False,
                "misp_event_ids": [event],
                "indicator_count": record.get("indicator_count"),
                "indicators_listed": len(record.get("indicators") or []),
                **((node_changes or {}).get(ref) or {}),
            }
            self.nodes.append(node)
            plan = audit.plan_record(record, node, ctx)
            rows = [
                {
                    "record_ref": ref,
                    "type": t,
                    "key": list(audit.target_key(t, row)),
                    "link_version": links.link_version,
                    # as the writer sets them; ``cited``: (ref, type) -> the names the link holds instead
                    "cited_names": (cited or {}).get((ref, t), row.get("cited_names")),
                }
                for t, links in plan.types.items()
                for row in links.rows
            ]
            if drop_link and drop_link[0] == ref:
                dropped = next(r for r in rows if r["type"] == drop_link[1])
                rows = [r for r in rows if r is not dropped]
                if partner:
                    self.partner.add((dropped["type"], ref, tuple(dropped["key"])))
            if extra_link and extra_link[0] == ref:
                rows.append({"record_ref": ref, "type": extra_link[1], "key": extra_link[2], "link_version": "x"})
            self.links[ref] = rows
        self.calls: List[str] = []

    def __call__(self, statement, params=None, timeout=180):
        params = params or {}
        if statement == rgc.MISP_MATCH_NODES_QUERY:
            return [dict(n) for n in self.nodes]
        if statement == rgc.RECORD_LINKS_QUERY:
            self.calls.append("links")
            return [dict(r) for ref in params["refs"] for r in self.links.get(ref) or []]
        if statement in rgc.TARGETS_EXIST_QUERIES.values():
            self.calls.append("exist")
            return [{"key": k} for k in params["keys"]]
        for rel_type, query in rgc.PARTNER_EDGE_QUERIES.items():
            if statement == query:
                self.calls.append("partner")
                self.partner_asked.extend({"type": rel_type, **p} for p in params["pairs"])
                return [
                    {"record_ref": p["ref"], "key": p["key"]}
                    for p in params["pairs"]
                    if (rel_type, p["ref"], tuple(p["key"])) in self.partner
                ]
        if statement == rgc.ORACLE_REPORTS_QUERY:
            return [{"refs": [n["record_ref"] for n in self.nodes if n["label"] == _TR]}]
        if statement in (rgc.ORACLE_LINKED_QUERY, rgc.ORACLE_CITED_QUERY):
            return []
        if "MATCH (m:Malware)" in statement or "MATCH (a:ThreatActor) RETURN a.name" in statement:
            return []
        return _healthy_rows(statement, params)


def _live_records():
    rows = []
    for name in (
        "alienvault_otx_otx_actor_malware_energy",
        "alienvault_otx_otx_tlp_green",
        "cisa_ics_ics_medical_kind",
    ):
        record, row = _live_record(name)
        rows.append((record, str(row["event_id"]), int(row["timestamp"])))
    return rows


class TestReportMispChecks:
    """17o and 17p with --misp (2026-11-28) on the records of the test MISP."""

    def _run(self, vfb, monkeypatch, graph, misp, sync_cutoff=None):
        monkeypatch.setattr(vfb, "_post", graph)
        return vfb.run_checks(False, False, False, False, misp=misp, sync_cutoff=sync_cutoff)

    def test_a_graph_that_holds_what_misp_holds_passes(self, vfb, monkeypatch):
        records = _live_records()
        graph = _LinkedGraph(vfb, records)
        rep = self._run(vfb, monkeypatch, graph, _misp_reports(records))
        assert rep.failed == [], [c["check"] for c in rep.failed]
        assert _check(rep, "report_records_match_misp")["ok"] is True
        sample = _check(rep, "report_links_match_misp_sample")
        assert sample["ok"] is True
        # 2026-11-28: the advisory is sampled and compared too (its own label's sample)
        assert sample["detail"]["plan"]["sampled"] == {"capped": 0, "restricted": 0, "others": 3}
        assert sample["detail"]["plan"]["compared"] == 3 and "links" in graph.calls
        by_type = sample["detail"]["plan"]["by_type"]
        assert by_type["ADVISES_ON_CVE"]["records"] == 1 and by_type["ADVISES_ON_CVE"]["linked"] > 0, by_type
        assert sample["detail"]["citations"]["judged_records"] == 2, "the oracle judges the OTX reports only"
        assert _check(rep, "report_records_match_misp")["detail"]["items_unreadable"] == {}

    def test_items_that_are_no_report_rows_are_listed_apart_never_as_rows(self, vfb, monkeypatch):
        """2026-11-28, as the sync counts them (``report_items_unreadable``): the reader's ``items_unreadable`` is in
        17o's detail, and the rows' kinds stay those of the rows (no ``invalid`` for an item)."""
        records = _live_records()
        graph = _LinkedGraph(vfb, records)
        misp = _misp_reports(records)
        misp.items_unreadable = {"alienvault_otx": 2, "cisa_ics": 0}
        rep = self._run(vfb, monkeypatch, graph, misp)
        detail = _check(rep, "report_records_match_misp")["detail"]
        assert detail["items_unreadable"] == {"alienvault_otx": 2, "cisa_ics": 0}
        assert detail["rows"] == {"alienvault_otx": {}, "cisa_ics": {}}
        assert _check(rep, "report_records_match_misp")["ok"] is True, "every node's record is among MISP's"

    def test_a_report_newer_than_its_event_fails_17o(self, vfb, monkeypatch):
        """2026-11-30 (build spec L2-12): 17o's clause ``report_event_timestamps``. A report row newer than its
        event's index timestamp fails 17o (an incremental sync would miss that edit); rows at the event's timestamp
        pass."""
        records = _live_records()
        graph = _LinkedGraph(vfb, records)
        misp = _misp_reports(records)
        misp.rows_timed = {"alienvault_otx": 2, "cisa_ics": 1}
        misp.rows_newer_than_event = {"alienvault_otx": [], "cisa_ics": []}
        misp.rows_untimed = {"alienvault_otx": 0, "cisa_ics": 0}
        rep = self._run(vfb, monkeypatch, graph, misp)
        check = _check(rep, "report_records_match_misp")
        assert check["ok"] is True
        assert check["detail"]["report_event_timestamps"]["ok"] is True
        assert check["detail"]["report_event_timestamps"]["alienvault_otx"]["rows_compared"] == 2
        misp.rows_newer_than_event = {"alienvault_otx": [{"event_id": "362", "uuid": "u-1"}], "cisa_ics": []}
        rep = self._run(vfb, monkeypatch, graph, misp)
        check = _check(rep, "report_records_match_misp")
        assert check["ok"] is False and [c["check"] for c in rep.failed] == ["report_records_match_misp"]
        clause = check["detail"]["report_event_timestamps"]
        assert clause["ok"] is False and clause["alienvault_otx"]["examples"] == [{"event_id": "362", "uuid": "u-1"}]

    def test_a_record_without_its_node_fails_17o_unless_newer_than_the_last_sync(self, vfb, monkeypatch):
        records = _live_records()
        graph = _LinkedGraph(vfb, records)
        graph.nodes = [n for n in graph.nodes if n["label"] != _VA]
        rep = self._run(vfb, monkeypatch, graph, _misp_reports(records))
        assert [c["check"] for c in rep.failed] == ["report_records_match_misp"]
        assert _check(rep, "report_records_match_misp")["detail"]["cisa_ics"]["missing"] == 1
        # the advisory was written after the last sync: listed, not judged
        cutoff = datetime.fromtimestamp(records[2][2] - 1, tz=timezone.utc).isoformat()
        rep = self._run(vfb, monkeypatch, graph, _misp_reports(records), sync_cutoff=cutoff)
        assert "report_records_match_misp" not in [c["check"] for c in rep.failed]

    def test_a_missing_or_an_extra_link_fails_17p(self, vfb, monkeypatch):
        records = _live_records()
        ref = records[0][0]["record_ref"]
        ics = records[2][0]["record_ref"]
        for kwargs in (
            {"drop_link": (ref, "REPORTS_INDICATOR")},
            {"extra_link": (ref, "REPORTS_CVE", ["CVE-2026-99999"])},
            # 2026-11-28: an advisory's links are compared with its record too
            {"drop_link": (ics, "ADVISES_ON_CVE")},
            {"extra_link": (ics, "ADVISES_ON_CVE", ["CVE-2026-99999"])},
            {"extra_link": (ics, "STATES_DEPLOYMENT_SECTOR", ["finance"])},
        ):
            ref = kwargs.get("drop_link", kwargs.get("extra_link"))[0]
            graph = _LinkedGraph(vfb, records, **kwargs)
            rep = self._run(vfb, monkeypatch, graph, _misp_reports(records))
            assert [c["check"] for c in rep.failed] == ["report_links_match_misp_sample"], kwargs
            plan = _check(rep, "report_links_match_misp_sample")["detail"]["plan"]
            assert plan["records_with_differences"] == 1 and plan["examples"][0]["record_ref"] == ref
            assert "CVE-2026-99999" not in json.dumps(plan), "counts only"

    def test_a_planned_target_a_partners_edge_joins_is_counted_apart_and_passes_17p(self, vfb, monkeypatch):
        """2026-11-28: a partner's edge of the type (no ``edgeguard_managed``) joins the report to a planned target, so
        the link writer leaves the pair to the partner. 17p counts the target as ``partner_edge``, not as missing, and
        passes, for a ThreatReport's and an advisory's link types alike; only the planned targets that are nodes
        without a link are asked about. The same graph without the partner's edge fails."""
        records = _live_records()
        otx, ics = records[0][0]["record_ref"], records[2][0]["record_ref"]
        for ref, rel_type in ((otx, "REPORTS_INDICATOR"), (ics, "ADVISES_ON_CVE")):
            graph = _LinkedGraph(vfb, records, drop_link=(ref, rel_type), partner=True)
            ((_t, _r, key),) = graph.partner
            check = _check(self._run(vfb, monkeypatch, graph, _misp_reports(records)), "report_links_match_misp_sample")
            plan = check["detail"]["plan"]
            assert check["ok"] is True and plan["records_with_differences"] == 0, check
            assert plan["by_type"][rel_type]["partner_edge"] == 1 and plan["by_type"][rel_type]["missing"] == 0
            assert plan["by_type"][rel_type]["unresolved"] == 1, "the sync counts the member unresolved"
            assert graph.partner_asked == [{"type": rel_type, "ref": ref, "key": list(key)}]
            assert "hint" not in check["detail"]
            without = _LinkedGraph(vfb, records, drop_link=(ref, rel_type))
            check = _check(
                self._run(vfb, monkeypatch, without, _misp_reports(records)), "report_links_match_misp_sample"
            )
            assert check["ok"] is False and check["detail"]["plan"]["by_type"][rel_type]["missing"] == 1
        clean = _LinkedGraph(vfb, records)
        self._run(vfb, monkeypatch, clean, _misp_reports(records))
        assert "partner" not in clean.calls, "no planned target without a link: nothing is asked"

    def test_a_link_citing_other_names_than_the_plan_fails_17p(self, vfb, monkeypatch):
        """D1 (2026-11-28): 17p compares the names a malware family / actor link cites with the plan (a link an
        enrichment merge moved must cite what the plan cites after the merge); counts only, never a name."""
        import report_links as rl

        records = _live_records()
        ref = records[0][0]["record_ref"]
        graph = _LinkedGraph(vfb, records, cited={(ref, rl.REPORTS_MALWARE): ["PlantedName"]})
        rep = self._run(vfb, monkeypatch, graph, _misp_reports(records))
        assert [c["check"] for c in rep.failed] == ["report_links_match_misp_sample"]
        plan = _check(rep, "report_links_match_misp_sample")["detail"]["plan"]
        assert plan["records_with_differences"] == 1 and plan["by_type"][rl.REPORTS_MALWARE]["cited_names"] == 1
        assert plan["examples"] == [
            {"record_ref": ref, rl.REPORTS_MALWARE: {"missing": 0, "extra": 0, "cited_names": 1}}
        ]
        # 2026-11-29: the plan cites no name, the link one: one link's names compared
        assert plan["cited_names_compared"] == {rl.REPORTS_MALWARE: 1, rl.REPORTS_ACTOR: 0}
        assert "PlantedName" not in json.dumps(_check(rep, "report_links_match_misp_sample")), "counts only"
        clean = self._run(vfb, monkeypatch, _LinkedGraph(vfb, records), _misp_reports(records))
        assert _check(clean, "report_links_match_misp_sample")["ok"] is True
        clean_plan = _check(clean, "report_links_match_misp_sample")["detail"]["plan"]
        assert clean_plan["cited_names_compared"] == {rl.REPORTS_MALWARE: 0, rl.REPORTS_ACTOR: 0}, "no name cited"

    def test_17p_counts_the_links_whose_names_were_compared(self, vfb, monkeypatch, capsys):
        """2026-11-29 (the iMac run of 2026-11-27, whose capped and green runs compared no name): 17p's plan detail
        counts per REPORTS_MALWARE / REPORTS_ACTOR type the links whose names were compared, right after
        ``compared`` so the text line shows it. A family stated with its ATT&CK software id: its base name's link
        cites the stated spelling, 1. The same record amber (sampled as restricted): its plan cites no name, 0. The
        verdict is unchanged."""
        import report_links as rl

        base, event, ts = _live_records()[0]
        fields = {k: v for k, v in base.items() if k not in ("schema", "source", "record_ref", "digest")}
        twin = _rr.build_record(_rr.SOURCE_OTX, {**fields, "malware_families": ["IOCONTROL - S1234"]})
        amber = _rr.build_record(
            _rr.SOURCE_OTX,
            {**fields, "malware_families": ["IOCONTROL - S1234"], "tlp": "amber", "record_id": f"{0xA3:024x}"},
        )
        assert amber["tlp"] == "amber" and amber["record_ref"] != twin["record_ref"]
        records = [(twin, event, ts), (amber, event, ts), _live_records()[2]]
        rep = self._run(vfb, monkeypatch, _LinkedGraph(vfb, records), _misp_reports(records))
        check = _check(rep, "report_links_match_misp_sample")
        plan = check["detail"]["plan"]
        assert check["ok"] is True and plan["records_with_differences"] == 0, check["detail"]
        assert plan["sampled"] == {"capped": 0, "restricted": 1, "others": 2}, plan["sampled"]
        assert plan["cited_names_compared"] == {rl.REPORTS_MALWARE: 1, rl.REPORTS_ACTOR: 0}
        malware = plan["by_type"][rl.REPORTS_MALWARE]
        assert (malware["records"], malware["linked"], malware["cited_names"], malware["cited_names_compared"]) == (
            2,
            4,
            0,
            1,
        ), malware
        assert "cited_names_compared" not in plan["by_type"]["ADVISES_ON_CVE"]
        assert "IOCONTROL" not in json.dumps(check, default=str), "counts only"
        # the acceptance script's text line (the first 300 characters of the detail) shows the count

        def fake_run_checks(*args, **kwargs):
            return rep

        monkeypatch.setattr(vfb, "run_checks", fake_run_checks)
        monkeypatch.setattr(sys, "argv", ["verify_fresh_baseline.py"])
        vfb.main()
        line = next(
            ln for ln in capsys.readouterr().out.splitlines() if ln.startswith("[PASS] report_links_match_misp_sample:")
        )
        assert '"cited_names_compared": {"REPORTS_MALWARE": 1, "REPORTS_ACTOR": 0}' in line, line

    def test_17ps_hint_names_the_causes_of_the_label_whose_links_differ(self, vfb, monkeypatch):
        """Review fix 2026-11-28: 17p's hint gives the ThreatReport causes (the enrichment merges, ``cited_names``) only
        when a ThreatReport link type differs, and the advisory causes when an ``ADVISES_ON_CVE`` or
        ``STATES_DEPLOYMENT_SECTOR`` link does (no enrichment merge folds a CVE or Sector node); the per-record listing
        ends every hint, and is all of it when only a record the rules could not plan fails."""
        import report_link_audit as audit

        records = _live_records()
        otx, ics = records[0][0]["record_ref"], records[2][0]["record_ref"]
        merges, advisory = "after a DAG run's enrichment task", "which no enrichment merge folds"
        listing = "scripts/verify_report_links.py --record <ref> lists the differing members"

        def hint(graph):
            check = _check(self._run(vfb, monkeypatch, graph, _misp_reports(records)), "report_links_match_misp_sample")
            assert check["ok"] is False
            text = check["detail"]["hint"]
            assert text.endswith(listing) and text.count(listing) == 1, text
            return text

        for kwargs in (
            {"drop_link": (ics, "ADVISES_ON_CVE")},
            {"extra_link": (ics, "ADVISES_ON_CVE", ["CVE-2026-99999"])},
            {"extra_link": (ics, "STATES_DEPLOYMENT_SECTOR", ["finance"])},
        ):
            text = hint(_LinkedGraph(vfb, records, **kwargs))
            assert advisory in text and "links_retry_after" in text, kwargs
            assert merges not in text and "cited_names" not in text and "alias or twin merge" not in text, kwargs
        for kwargs in (
            {"drop_link": (otx, "REPORTS_INDICATOR")},
            {"extra_link": (otx, "REPORTS_CVE", ["CVE-2026-99999"])},
        ):
            text = hint(_LinkedGraph(vfb, records, **kwargs))
            assert merges in text and "cited_names" in text and advisory not in text, kwargs
        import report_links as rl

        text = hint(_LinkedGraph(vfb, records, cited={(otx, rl.REPORTS_MALWARE): ["PlantedName"]}))
        assert merges in text and advisory not in text and "PlantedName" not in text
        # both labels differ: both causes, the ThreatReport's first, the listing once at the end
        text = hint(
            _LinkedGraph(
                vfb,
                records,
                drop_link=(otx, "REPORTS_INDICATOR"),
                extra_link=(ics, "ADVISES_ON_CVE", ["CVE-2026-99999"]),
            )
        )
        assert merges in text and advisory in text and text.index(merges) < text.index(advisory)
        # only a record the rules could not plan: no cause of either label, the listing alone
        graph = _LinkedGraph(vfb, records)
        real_plan = audit.plan_record

        def plan_or_fail(record, node, ctx):
            if record["record_ref"] == ics:
                raise ValueError("a record the rules cannot plan")
            return real_plan(record, node, ctx)

        monkeypatch.setattr(audit, "plan_record", plan_or_fail)
        check = _check(self._run(vfb, monkeypatch, graph, _misp_reports(records)), "report_links_match_misp_sample")
        assert check["ok"] is False and check["detail"]["plan"]["not_planned"] == 1
        assert check["detail"]["hint"] == listing

    def test_17p_samples_fifty_others_of_each_label_through_the_checks(self, vfb, monkeypatch):
        """Review fix 2026-11-28: 17p draws its sample per report label (``report_link_audit.select_label_samples``), so
        the advisories are compared however many OTX records there are. 60 public, uncapped OTX records and 4 public
        advisories give 50 OTX others and all 4 advisories; one sample over both labels would give 50 others in all."""
        base, event, ts = _live_records()[1]
        assert base["tlp"] == "green" and base["indicator_count"] == len(base["indicators"]), "public and uncapped"
        fields = {k: v for k, v in base.items() if k not in ("schema", "source", "record_ref", "digest")}
        otx = [
            (_rr.build_record(_rr.SOURCE_OTX, {**fields, "record_id": f"{0x5A << 88 | i:024x}"}), event, ts)
            for i in range(60)
        ]
        advisories = []
        for name in (
            "cisa_ics_ics_dotted_version",
            "cisa_ics_ics_medical_kind",
            "cisa_ics_ics_multi_cve_remediations",
            "cisa_ics_ics_sector_multiple",
        ):
            record, row = _live_record(name)
            assert record["tlp"] == "white", name
            advisories.append((record, str(row["event_id"]), int(row["timestamp"])))
        records = otx + advisories
        assert len({r["record_ref"] for r, _e, _t in records}) == 64
        rep = self._run(vfb, monkeypatch, _LinkedGraph(vfb, records), _misp_reports(records))
        sample = _check(rep, "report_links_match_misp_sample")
        assert sample["ok"] is True, sample["detail"]
        plan = sample["detail"]["plan"]
        assert plan["sampled"] == {"capped": 0, "restricted": 0, "others": 54}, plan["sampled"]
        assert plan["compared"] == 54
        assert (
            plan["by_type"]["ADVISES_ON_CVE"]["records"] == 4 and plan["by_type"]["REPORTS_INDICATOR"]["records"] == 50
        )

    def test_a_report_with_pending_links_is_not_sampled(self, vfb, monkeypatch):
        records = _live_records()
        ref = records[0][0]["record_ref"]
        graph = _LinkedGraph(
            vfb, records, drop_link=(ref, "REPORTS_INDICATOR"), node_changes={ref: {"links_pending": True}}
        )
        rep = self._run(vfb, monkeypatch, graph, _misp_reports(records))
        # the other OTX report and the advisory (2026-11-28) are compared, the pending report is not
        assert _check(rep, "report_links_match_misp_sample")["detail"]["plan"]["compared"] == 2
        # 17i judges a pending report (its statement is answered healthy here)
        assert "report_links_match_misp_sample" not in [c["check"] for c in rep.failed]

    def test_main_reads_misp_only_with_the_flag_and_exits_2_when_it_cannot(self, vfb, monkeypatch, capsys):
        import misp_report_reader as mrr

        seen: Dict[str, Any] = {}

        def fake_run_checks(*args, **kwargs):
            seen.update(kwargs)
            rep = vfb.Report()
            rep.add("x", True, {})
            return rep

        monkeypatch.setattr(vfb, "run_checks", fake_run_checks)
        monkeypatch.setattr(vfb, "read_misp_reports", lambda: "MISP")
        monkeypatch.setattr(sys, "argv", ["verify_fresh_baseline.py"])
        assert vfb.main() == 0 and seen["misp"] is None
        monkeypatch.setattr(sys, "argv", ["verify_fresh_baseline.py", "--misp"])
        assert vfb.main() == 0 and seen["misp"] == "MISP"

        def refused():
            raise mrr.MispReadError("GET /users/view/me: HTTP 403")

        monkeypatch.setattr(vfb, "read_misp_reports", refused)
        seen.clear()
        assert vfb.main() == 2 and seen == {}
        assert capsys.readouterr().err.strip() == (
            "ERROR: cannot read MISP's report records: GET /users/view/me: HTTP 403"
        )
