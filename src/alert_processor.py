#!/usr/bin/env python3
"""
EdgeGuard - ResilMesh Alert Processor
Processes incoming alerts from ResilMesh and returns enriched threat intelligence.

This module aligns EdgeGuard's Neo4j schema with ResilMesh alert format:
- Receives alerts on NATS topics: resilmesh.alerts.zone.<zone_id>
- Queries Neo4j for enrichment data
- Builds the enriched response; publishing it on resilmesh.enriched.alerts is planned and not
  wired (the handler returns it to its caller)

``AlertProcessor.enrich_alert_read_only`` (2026-10) computes the same enrichment without writing
to the graph; ``demo/alert_enrichment_demo.py`` uses it to demonstrate the enrichment against a
deployment.
"""

import copy
import json
import logging
import os
import sys
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from neo4j import READ_ACCESS
from neo4j import exceptions as neo4j_exceptions

# Add src to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import indicator_seen_dates
import link_tlp
from campaign_evidence import open_tlp
from ioc_normalize import canonicalize_lookup
from link_records import ENTRY_PARAMS
from neo4j_client import ALERT_CONFIDENCE, Neo4jClient, _neo4j_unreachable, _normalise_zone_list
from package_meta import package_version

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


# PR (S5) (bugbot LOW): consolidated to source_truthful_timestamps.iso_str
# to kill the duplication with stix_exporter. Single source of truth.
from source_truthful_timestamps import iso_str as _iso_str  # noqa: E402


@dataclass
class ResilMeshAlert:
    """
    ResilMesh alert schema: the payload ``process_alert`` accepts. ``_invalid_payload_reason``
    names what is rejected (no non-empty ``alert_id``, a ``threat`` that is not an object); every
    other field is optional.

    {
      "alert_id": "wazuh-001",
      "source": "wazuh",
      "zone": "healthcare",
      "timestamp": "...",
      "tags": ["healthcare", "finance"],  # Optional, for multi-zone
      "threat": {
        "indicator": "192.168.1.100",
        "type": "ip",                    # ip, domain, file_hash
        "malware": "TrickBot",
        "cve": "CVE-2021-43297",
        "description": "...",
        "severity": 9,                     # 1-10 scale
        "source_ip": "192.168.1.100",
        "dest_ip": "185.220.101.45",
        "hostname": "hospital-server-01",
        "user": "admin",
        # Zone-specific fields:
        "device_type": "MRI Scanner",      # healthcare
        "protocol": "IEC61850",            # energy
        "transaction_id": "TXN-001",       # finance
        "affected_files": 15000,           # ransomware
      }
    }
    """

    alert_id: str
    source: str
    zone: str
    timestamp: str
    threat: Dict[str, Any]
    tags: Optional[List[str]] = None

    @classmethod
    def from_dict(cls, data: Dict) -> "ResilMeshAlert":
        """Parse ResilMesh alert from dict"""
        return cls(
            alert_id=data.get("alert_id", "unknown"),
            source=data.get("source", "unknown"),
            zone=data.get("zone", "global"),
            timestamp=data.get("timestamp", datetime.now(timezone.utc).isoformat()),
            threat=data.get("threat", {}),
            tags=data.get("tags"),
        )


def _invalid_payload_reason(alert_data: Dict) -> Optional[str]:
    """Why an inbound alert payload cannot be processed, or ``None`` when it can.

    2026-10 readiness review: a payload without ``alert_id`` used to be processed under the
    id ``"unknown"`` and answered ``enriched=true``; a non-object ``threat`` raised inside the
    handler and the message was lost. Both are rejected here, before any database access.
    ``threat`` may be absent (an alert without an indicator is a supported case).
    """
    alert_id = alert_data.get("alert_id")
    if not isinstance(alert_id, str) or not alert_id.strip():
        return "alert_id missing or not a non-empty string"
    threat = alert_data.get("threat", {})
    if threat is not None and not isinstance(threat, dict):
        return "threat is not an object"
    return None


def _failed_query_reason(exc: BaseException) -> str:
    """``query_metadata.error`` for an enrichment query that raised *exc*: fixed text, with Neo4j's status code when
    the server gave one.

    The answer is meant for partners. The driver's own text names the server's host and port and can quote the
    statement, so it goes to the log only.
    """
    if _neo4j_unreachable(exc) or isinstance(exc, neo4j_exceptions.SessionExpired):
        return "Graph database unavailable"
    code = getattr(exc, "code", None)
    return f"Enrichment query failed ({code})" if isinstance(code, str) and code else "Enrichment query failed"


# What each link from an indicator to a CVE says (2026-10-18), by (relationship type, ``match_type``):
# the indicator's own CVE tag (the sync's ``exploits:`` tag), or
# the indicator and the CVE named in the same OTX report (the sync's report-scoped rows).
CVE_EVIDENCE_MEANINGS: Dict[Tuple[str, str], str] = {
    ("EXPLOITS", "cve_tag"): "the indicator's own CVE tag",
    ("INDICATES", "otx_pulse"): "named in the same OTX report as the indicator",
}
# The order of the evidence of one CVE: the indicator's own claim first.
_CVE_EVIDENCE_ORDER = {"EXPLOITS": 0, "INDICATES": 1}


def _graph_cves(rows: List[Optional[Dict[str, Any]]]) -> List[Dict[str, Any]]:
    """One ``{cve_id, cvss_score, severity, evidence}`` entry per CVE id the graph links the indicator to.

    The links (2026-10-18): ``(Indicator)-[:EXPLOITS]->`` a ``CVE`` or ``Vulnerability`` node (the
    indicator's own CVE tag, ``cve_tag``) and ``(Indicator)-[:INDICATES]->(CVE)`` (named in the same
    OTX report, ``otx_pulse``). ``evidence`` lists each distinct (``relationship``, ``match_type``) of
    the CVE's links with its ``meaning`` (``CVE_EVIDENCE_MEANINGS``; null for a pair outside the table),
    the indicator's own claim first; a row without a relationship type adds none.

    The graph can link an indicator to two nodes of one id, the ``CVE`` node (NVD's record; its
    score and severity come from the CVSS sub-nodes, ``merge_cve``) and a ``Vulnerability`` node.
    The score and severity are taken as a pair from one node, never field by field: from the
    ``CVE`` node whenever it states either, including the null score and ``UNKNOWN`` severity of a
    CVE without CVSS; from the ``Vulnerability`` node only when no ``CVE`` node of that id states
    them. Mixing the two would print a pair no node holds, e.g. a score the ``CVE`` node dropped
    (a ``Vulnerability`` node, ResilMesh's finding, carries a score of its own)
    beside the ``CVE`` node's ``UNKNOWN``. Entries are ordered by CVE id.
    """

    def _states(row: Dict[str, Any]) -> bool:
        return row.get("cvss_score") is not None or row.get("severity") is not None

    chosen: Dict[str, Dict[str, Any]] = {}
    evidence: Dict[str, set] = {}
    for row in rows:
        if not row or not row.get("cve_id"):
            continue
        current = chosen.get(row["cve_id"])
        rank = (_states(row), row.get("node_label") == "CVE")
        if current is None or rank > (_states(current), current.get("node_label") == "CVE"):
            chosen[row["cve_id"]] = row
        relationship = row.get("relationship")
        if isinstance(relationship, str) and relationship:
            match_type = row.get("match_type") if isinstance(row.get("match_type"), str) else None
            evidence.setdefault(row["cve_id"], set()).add((relationship, match_type))
    return [
        {
            "cve_id": cve_id,
            "cvss_score": chosen[cve_id].get("cvss_score"),
            "severity": chosen[cve_id].get("severity"),
            "evidence": [
                {
                    "relationship": relationship,
                    "match_type": match_type,
                    "meaning": CVE_EVIDENCE_MEANINGS.get((relationship, match_type or "")),
                }
                for relationship, match_type in sorted(
                    evidence.get(cve_id, ()),
                    key=lambda pair: (_CVE_EVIDENCE_ORDER.get(pair[0], 9), pair[0], pair[1] or ""),
                )
            ],
        }
        for cve_id in sorted(chosen)
    ]


def _only_same_report(cve: Dict[str, Any]) -> bool:
    """True when every link of a graph CVE entry is a same-report link (no claim of the indicator's own)."""
    evidence = cve.get("evidence") if isinstance(cve, dict) else None
    return bool(evidence) and all(
        isinstance(e, dict) and e.get("relationship") == "INDICATES" and e.get("match_type") == "otx_pulse"
        for e in evidence
    )


@dataclass
class EnrichedAlert:
    """
    EdgeGuard enriched response: what ``process_alert`` and ``enrich_alert_read_only`` return.

    The shape, with placeholders in angle brackets (2026-10: the list entries are objects, as
    ``_enrich_indicator`` builds them; the sample here showed plain strings and invented values).
    docs/TECHNICAL_SPEC.md § Output and docs/DEMO.md § Output shape describe each field.

    {
      "alert_id": "<the alert's id>",
      "enriched": <true | false>,
      "edgeguard_version": "<CalVer from pyproject.toml>",
      "latency_ms": <milliseconds>,
      "query_metadata": {
        "indicator_found": <true | false>, "malware_found": <true | false>,
        "actor_found": <true | false>, "techniques_found": <count>, "cves_found": <count>,
        "assets_found": 0, "users_found": 0,
        "error": "<the reason, only when enriched is false>"
      },
      "enrichment": {
        "indicator": "<canonical value>", "indicator_type": "<graph type>",
        "known_malware": [{"name": ..., "family": ..., "malware_types": [...], "description": ...}],
        "threat_actors": [{"name": ..., "aliases": [...], "description": ...}],
        "techniques": [{"mitre_id": ..., "name": ..., "description": ...}],
        "cves": [{"cve_id": ..., "cvss_score": ..., "severity": ...,
                  "evidence": [{"relationship": ..., "match_type": ..., "meaning": ...}]}],
        "assets": [], "users": [],
        "confidence": <the indicator's confidence_score>,
        "first_seen": "<ISO-8601 or null>", "last_updated": "<ISO-8601 or null>",
        "sectors_affected": ["<zone>", ...], "cross_zone_detected": <true | false>,
        "recommendations": ["<generated from the fields above>", ...]
      },
      "original_alert": { ... }  # copy of the incoming alert
    }
    """

    alert_id: str
    enriched: bool
    edgeguard_version: str
    latency_ms: float
    query_metadata: Dict[str, Any]
    enrichment: Dict[str, Any]
    original_alert: Dict[str, Any]

    def to_dict(self) -> Dict:
        """Convert to dictionary for JSON serialization"""
        return asdict(self)


class AlertProcessor:
    """
    Processes ResilMesh alerts and returns enriched threat intelligence.

    Schema Alignment:
    -----------------
    ResilMesh sends:
      - alert_id, source, zone, timestamp
      - threat.indicator (IP/domain/hash)
      - threat.type (ip|domain|file_hash)
      - threat.malware, threat.cve
      - Network context: source_ip, dest_ip, hostname
      - User context: user
      - Asset context: hostname, device_type
      - Multi-zone: tags array

    What ``process_alert`` writes (``Neo4jClient.process_complete_resilmesh_alert``):
      - the Alert node (alert fields as properties; ``enriched`` and the enrichment once done,
        ``enriched`` false with the reason in it when a query failed)
      - the alert's Indicator node (MERGE on ``indicator_type`` + ``value``; the alert's zones)
      - (Alert)-[:INVOLVES]->(Indicator)

    What ``_enrich_indicator`` reads (2026-10: every pattern checked against the relationships
    the MISP → Neo4j sync and ``build_relationships`` write):
      - (Indicator)-[:SOURCED_FROM]->(Source): first / last seen as the sources report them
      - (Indicator)-[:INDICATES]->(Malware)
      - (Malware)-[:ATTRIBUTED_TO]->(ThreatActor)
      - (ThreatActor)-[:EMPLOYS_TECHNIQUE]->(Technique)
      - (Indicator)-[:EXPLOITS]->(CVE) and (Indicator)-[:EXPLOITS]->(Vulnerability): the CVE
        the indicator's own CVE tag names (the query read ``INDICATES`` to a
        ``Vulnerability``, which no code path writes, and found no CVE before 2026-10)
      - (Indicator)-[:INDICATES]->(CVE): a CVE named in the same OTX report as the indicator
        (2026-10-18, the sync's report-scoped rows, ``match_type`` ``otx_pulse``); each CVE entry
        says which links it has (``evidence``)
      - the indicator's ``zone`` list
      - (Alert)-[:TARGETS]->(Asset) and (Alert)-[:INVOLVES_USER]->(User): no code path writes
        these, so ``assets`` and ``users`` are always empty

    2026-11-29: the INDICATES, ATTRIBUTED_TO, EMPLOYS_TECHNIQUE and EXPLOITS links count only when
    they are open (``campaign_evidence.open_tlp``: no ``tlp``, or white, clear or green). A
    restricted link (one that only records or curated claims at amber, amber+strict or red
    assert) adds no malware, actor, technique or CVE, and so no count: the enriched alert goes
    to partners.
    """

    VERSION = package_version()

    def __init__(self, neo4j_client: Optional[Neo4jClient] = None):
        self.neo4j = neo4j_client or Neo4jClient()
        self._connected = False

    def connect(self) -> bool:
        """Connect to Neo4j"""
        if not self._connected:
            self._connected = self.neo4j.connect()
        return self._connected

    def process_alert(self, alert_data: Dict) -> EnrichedAlert:
        """
        Main entry point: Process a ResilMesh alert and return enrichment.

        This method:
        1. Records the alert: the Alert node, the alert's Indicator and
           (Alert)-[:INVOLVES]->(Indicator)
        2. Performs enrichment queries
        3. Updates the Alert with enrichment results
        4. Returns the enriched alert response

        ``enrich_alert_read_only`` runs steps 2 and 4 only (2026-10).

        ``enriched`` is true only when every enrichment query answered. When one failed, the answer
        and the Alert node both say false: ``_enrich_indicator`` then returns its defaults for every
        part it had not read yet, which would otherwise read as "the graph holds nothing on this
        indicator". ``query_metadata.error`` gives the reason (``_failed_query_reason``).

        Args:
            alert_data: Raw alert JSON from ResilMesh

        Returns:
            EnrichedAlert with full threat intelligence
        """
        start_time = datetime.now(timezone.utc)

        # Snapshot the RAW alert before any normalization mutates it — the
        # response's original_alert must be the verbatim incoming payload
        # (e.g. the defanged "hxxp://evil[.]com" the sensor sent), not the
        # canonicalized form this method writes back into alert_data below.
        original_alert_snapshot = copy.deepcopy(alert_data)

        # Parse alert
        alert = ResilMeshAlert.from_dict(alert_data)
        if alert.threat is None:
            alert.threat = {}
        if alert_data.get("threat") is None:
            alert_data["threat"] = {}  # the write path (process_complete_resilmesh_alert) reads alert_data
        invalid = _invalid_payload_reason(alert_data)
        if invalid:
            logger.warning("[ALERT-REJECTED] %s", invalid)  # reason only, never payload values
            return self._create_error_response(alert, f"invalid payload: {invalid}", original_alert_snapshot)
        logger.info(f"🚨 Processing alert: {alert.alert_id} (zone: {alert.zone})")

        # Ensure connection
        if not self.connect():
            logger.error("[ERR] Cannot process alert - Neo4j not connected")
            return self._create_error_response(alert, "Neo4j connection failed", original_alert_snapshot)

        # Canonicalize the indicator ONCE, BEFORE the write — refang + NFC +
        # case-fold (src/ioc_normalize.py, write-side parity). This must run
        # before process_complete_resilmesh_alert so the WRITE path
        # (create_indicator_from_alert MERGEs (:Indicator {value:$value}))
        # and the READ path (enrichment MATCH below) agree on the same
        # canonical value. Normalizing only the read key (the earlier
        # 2026-06 version) created a read-after-write split: a defanged or
        # uppercase alert value was persisted raw, then looked up canonical,
        # so the enrichment never found the node it had just written.
        # Resolve the indicator type, INFERRING it from the value shape when
        # the alert gives none ("unknown"/missing — the ResilMesh default).
        # Without inference, a typeless domain alert persists as
        # (indicator_type="unknown", value="EvIl.CoM") while MISP sync stores
        # the same host as (domain, "evil.com") — two nodes, and a
        # type=domain search misses the alert one. canonicalize_lookup (the
        # SAME shared read-side path used by /search/indicator and STIX
        # export) infers "domain" and folds the value, giving both the right
        # MERGE-key type AND case-folding parity. An empty/whitespace result
        # is coerced to "" so the indicator MERGE no-ops (guarded by
        # ``if indicator:`` in create_indicator_from_alert) while the Alert
        # node is STILL written. Propagate value + resolved type into
        # alert_data["threat"] (consumed by the write) and alert.threat
        # (consumed by enrichment).
        resolved_type, indicator = canonicalize_lookup(alert.threat.get("type"), alert.threat.get("indicator"))
        indicator_type = resolved_type or "unknown"
        alert.threat["indicator"] = indicator
        alert.threat["type"] = indicator_type
        if isinstance(alert_data.get("threat"), dict):
            alert_data["threat"]["indicator"] = indicator
            alert_data["threat"]["type"] = indicator_type

        # Step 1-7: Process complete ResilMesh alert (create all nodes and
        # relationships). This ALWAYS runs — even for a host-only / CVE-only
        # alert with no IOC indicator — so the Alert node, zone link, and
        # forensic context are recorded (create_alert_node is unconditional;
        # the indicator MERGE inside no-ops on the empty value). Moving the
        # empty-indicator guard ahead of this write (an earlier 2026-06
        # draft) silently dropped legitimate indicatorless alerts.
        self.neo4j.process_complete_resilmesh_alert(alert_data)

        # Enrichment requires a concrete indicator — a whitespace/zero-width
        # or absent value normalizes to "" and has no graph key to look up.
        # The Alert node is already persisted above, so this is a degraded
        # (un-enriched) response, not a lost alert.
        if not indicator:
            return self._create_error_response(alert, "No indicator in alert", original_alert_snapshot)

        # Step 8: Query Neo4j for enrichment
        enrichment_data = self._enrich_indicator(indicator, indicator_type, alert)

        # Calculate latency
        latency_ms = (datetime.now(timezone.utc) - start_time).total_seconds() * 1000

        # Step 9: Update Alert with enrichment status
        enriched = "error" not in enrichment_data["metadata"]
        self.neo4j.update_alert_enrichment_status(
            alert_id=alert.alert_id, enrichment_data=enrichment_data, latency_ms=latency_ms, enriched=enriched
        )

        # Build response
        return EnrichedAlert(
            alert_id=alert.alert_id,
            enriched=enriched,
            edgeguard_version=self.VERSION,
            latency_ms=round(latency_ms, 2),
            query_metadata=enrichment_data["metadata"],
            enrichment=enrichment_data["enrichment"],
            original_alert=original_alert_snapshot,
        )

    def enrich_alert_read_only(self, alert_data: Dict) -> EnrichedAlert:
        """The response ``process_alert`` builds, computed without writing to the graph (2026-10).

        ``process_alert`` records the alert before it reads (the Alert node, the alert's Indicator,
        ``INVOLVES``) and stores the enrichment on the Alert node afterwards. This method validates
        and canonicalizes the alert the same way and runs only ``_enrich_indicator``, whose
        statements are MATCH / RETURN, in sessions opened in read access mode; the caller's payload
        is not modified. ``demo/alert_enrichment_demo.py`` uses it so that a demonstration against
        a deployment leaves the graph as it was.

        Because nothing is recorded, the response describes the graph as it stands. A
        ``process_alert`` response for the same alert can differ where its writes change what is
        read (``Neo4jClient.create_indicator_from_alert``): an indicator the graph does not hold is
        ``indicator_found: false`` here (``process_alert`` creates it first and then finds it); the
        indicator's ``confidence`` is the stored one here, while ``process_alert`` first raises it to
        at least 0.8, for a known open indicator too; ``last_updated``, for an indicator no source dated
        (one an alert created), is the stored value here and the time of the write there
        (``first_seen`` too, for an indicator ``process_alert`` creates); and ``sectors_affected``
        comes from the indicator's stored zones, to which ``process_alert`` first adds the alert's
        zones when no source record names the indicator (2026-12-24).

        ``enriched`` is false when an enrichment query failed, with the reason in
        ``query_metadata.error``, as in ``process_alert``.

        A client that already holds a driver (``neo4j.driver``) is used as it is; otherwise the
        processor connects as ``process_alert`` does.
        """
        start_time = datetime.now(timezone.utc)
        original_alert_snapshot = copy.deepcopy(alert_data)
        alert_data = copy.deepcopy(alert_data)
        alert = ResilMeshAlert.from_dict(alert_data)
        if alert.threat is None:
            alert.threat = {}
        invalid = _invalid_payload_reason(alert_data)
        if invalid:
            logger.warning("[ALERT-REJECTED] %s", invalid)  # reason only, never payload values
            return self._create_error_response(alert, f"invalid payload: {invalid}", original_alert_snapshot)

        if getattr(self.neo4j, "driver", None) is None and not self.connect():
            logger.error("[ERR] Cannot enrich alert - Neo4j not connected")
            return self._create_error_response(alert, "Neo4j connection failed", original_alert_snapshot)

        # The same canonical lookup key as process_alert (see the comment there).
        resolved_type, indicator = canonicalize_lookup(alert.threat.get("type"), alert.threat.get("indicator"))
        indicator_type = resolved_type or "unknown"
        alert.threat["indicator"] = indicator
        alert.threat["type"] = indicator_type
        if not indicator:
            return self._create_error_response(alert, "No indicator in alert", original_alert_snapshot)

        enrichment_data = self._enrich_indicator(indicator, indicator_type, alert, read_only=True)
        latency_ms = (datetime.now(timezone.utc) - start_time).total_seconds() * 1000
        return EnrichedAlert(
            alert_id=alert.alert_id,
            enriched="error" not in enrichment_data["metadata"],
            edgeguard_version=self.VERSION,
            latency_ms=round(latency_ms, 2),
            query_metadata=enrichment_data["metadata"],
            enrichment=enrichment_data["enrichment"],
            original_alert=original_alert_snapshot,
        )

    def _enrich_indicator(
        self, indicator: str, indicator_type: str, alert: ResilMeshAlert, *, read_only: bool = False
    ) -> Dict:
        """
        Query Neo4j to enrich an indicator.

        Query strategy:
        1. Find the Indicator node
        2. Find related Malware (via INDICATES)
        3. Find related ThreatActors (via ATTRIBUTED_TO from Malware)
        4. Find Techniques (via EMPLOYS_TECHNIQUE from Actor)
        5. Find CVEs (named in the alert, or linked in the graph: the indicator EXPLOITS them, or
           they are named in the same OTX report, INDICATES)
        6. Find related Assets and Users from Alert context

        Every statement here only reads. ``read_only`` (2026-10, ``enrich_alert_read_only``) also
        opens the session in read access mode. Steps 2-5 follow open links only (2026-11-29,
        ``campaign_evidence.open_tlp``).
        """
        enrichment = {
            "indicator": indicator,
            "indicator_type": indicator_type,
            "known_malware": [],
            "threat_actors": [],
            "techniques": [],
            "cves": [],
            "assets": [],
            "users": [],
            "confidence": 0.0,
            "first_seen": None,
            "last_updated": None,
            "sectors_affected": list(alert.zone) if isinstance(alert.zone, list) else [alert.zone],
            "cross_zone_detected": False,
            "recommendations": [],
        }

        metadata = {
            "indicator_found": False,
            "malware_found": False,
            "actor_found": False,
            "techniques_found": 0,
            "cves_found": 0,
            "assets_found": 0,
            "users_found": 0,
        }

        session_kwargs: Dict[str, Any] = {"default_access_mode": READ_ACCESS} if read_only else {}
        try:
            with self.neo4j.driver.session(**session_kwargs) as session:
                # PR (S5) (architecture redesign): per-source
                # timestamps live on ``(i)-[r:SOURCED_FROM]->(:Source)``
                # edges, NOT on the node. For the alert enrichment
                # payload we still want a single value per indicator,
                # aggregated across all source edges.
                # 2026-10-25: the seen dates of ``indicator_seen_dates`` (shared with the campaign
                # build): per edge the source's claim, else the source's latest report, so an indicator
                # only OTX reported (no claims) is dated by its reports, not EdgeGuard's import time;
                # the first seen never later than the first import; ``first_imported_at`` /
                # ``last_updated`` when no edge dates it. 2026-11-02: the last date of an edge is the
                # source's own date first (its first-seen claim before the MISP record time).
                # 2026-12-24 (S5): every node the enrichment reads is one EdgeGuard serves
                # (``link_tlp.node_served``), so an indicator only restricted records report answers as an
                # unknown one, and the dates are those of the open records (``indicator_seen_dates.served_dates``).
                indicator_result = session.run(
                    f"""
                    MATCH (i:Indicator {{value: $indicator}})
                    WHERE {link_tlp.node_served("i")}
                    WITH i, {indicator_seen_dates.served_dates("i")} AS dates
                    CALL (dates) {{
                        UNWIND dates AS d
                        RETURN min(d.f) AS edges_first, max(d.l) AS edges_last
                    }}
                    RETURN i {{
                        .value, .indicator_type, .zone, .source,
                        .confidence_score,
                        .first_imported_at, .last_updated
                    }} as indicator,
                    {indicator_seen_dates.first_seen("edges_first", "i")} AS first_seen,
                    {indicator_seen_dates.last_seen("edges_last", "i")} AS last_seen
                """,
                    indicator=indicator,
                    **ENTRY_PARAMS,
                )

                indicator_record = indicator_result.single()
                if indicator_record:
                    ind_data = indicator_record["indicator"]
                    metadata["indicator_found"] = True
                    enrichment["confidence"] = ind_data.get("confidence_score", 0.0)
                    # The seen dates (the statement already falls back to ``first_imported_at`` /
                    # ``last_updated`` when no edge dates the indicator). ``_iso_str`` wraps each
                    # value so neo4j.time.DateTime values become plain ISO-8601 strings (NATS
                    # payload is JSON).
                    enrichment["first_seen"] = _iso_str(indicator_record.get("first_seen"))
                    enrichment["last_updated"] = _iso_str(indicator_record.get("last_seen"))

                    # Add zone from indicator if different from alert
                    stored = ind_data.get("zone") or []
                    for ind_zone in stored if isinstance(stored, list) else [str(stored)]:
                        if ind_zone not in enrichment["sectors_affected"]:
                            enrichment["sectors_affected"].append(ind_zone)
                elif not read_only:
                    # 2026-12-24 (S5): ``process_alert`` has just recorded the alert, so a value no source reported
                    # is found: the indicator the alert created. One EdgeGuard holds from restricted records only
                    # gets the same answer, from its alerts alone; "not found" would say that it exists.
                    recorded = session.run(
                        """
                        MATCH (a:Alert)-[:INVOLVES]->(:Indicator {value: $indicator})
                        RETURN min(a.received_at) AS first_seen, max(a.last_updated) AS last_seen
                    """,
                        indicator=indicator,
                    ).single()
                    if recorded and recorded.get("first_seen"):
                        metadata["indicator_found"] = True
                        enrichment["confidence"] = ALERT_CONFIDENCE
                        enrichment["first_seen"] = _iso_str(recorded.get("first_seen"))
                        enrichment["last_updated"] = _iso_str(recorded.get("last_seen"))
                        enrichment["sectors_affected"] = _normalise_zone_list(alert.tags or alert.zone)

                # Query 2: Find malware via ATTRIBUTED_TO relationship
                # Also check if malware name matches the one in the alert
                alert_malware = alert.threat.get("malware")

                # 2026-11-29: every link the enrichment follows counts only when it is open
                # (``campaign_evidence.open_tlp``: no ``tlp``, or white, clear or green); an enriched
                # alert goes to partners, so a restricted link is neither listed nor counted.
                malware_result = session.run(
                    f"""
                    MATCH (i:Indicator {{value: $indicator}})
                    WHERE {link_tlp.node_served("i")}
                    OPTIONAL MATCH (i)-[_im:INDICATES]->(m:Malware)
                      WHERE {open_tlp("_im")} AND {link_tlp.node_served("m")}
                    RETURN collect(DISTINCT m {{
                        .name, .family, .malware_types, .description
                    }}) as malware_list
                """,
                    indicator=indicator,
                )

                malware_record = malware_result.single()
                if malware_record:
                    malware_list = [m for m in malware_record["malware_list"] if m]

                    # Add alert malware if provided but not in graph
                    if alert_malware and not any(m.get("name") == alert_malware for m in malware_list):
                        malware_list.append(
                            {
                                "name": alert_malware,
                                "family": None,
                                "malware_types": [],
                                "description": "From alert (not in graph)",
                            }
                        )

                    enrichment["known_malware"] = malware_list
                    metadata["malware_found"] = len(malware_list) > 0

                # Query 3: Find threat actors via malware.
                # PR-N1 §9-A2: dropped legacy ``|USES`` alternation. The
                # generic ``USES`` edge type was retired in 2026-04
                # (PR #41) — fresh-start writes only the specialized
                # ``EMPLOYS_TECHNIQUE`` (attribution: ThreatActor →
                # Technique). Keeping the alternation as defensive
                # fallback was dead code that masked schema-drift
                # regressions: if a future write path accidentally
                # re-introduced ``USES``, this query would silently
                # re-include it and the operator wouldn't catch it.
                # 2026-11-29: open links only (``open_tlp``): a restricted ATTRIBUTED_TO or curated
                # EMPLOYS_TECHNIQUE adds no actor and no technique.
                actors_result = session.run(
                    f"""
                    MATCH (i:Indicator {{value: $indicator}})
                    WHERE {link_tlp.node_served("i")}
                    OPTIONAL MATCH (i)-[_im:INDICATES]->(m:Malware)
                      WHERE {open_tlp("_im")} AND {link_tlp.node_served("m")}
                    OPTIONAL MATCH (m)-[_ma:ATTRIBUTED_TO]->(a:ThreatActor)
                      WHERE {open_tlp("_ma")} AND {link_tlp.node_served("a")}
                    OPTIONAL MATCH (a)-[_at:EMPLOYS_TECHNIQUE]->(t:Technique)
                      WHERE {open_tlp("_at")} AND {link_tlp.node_served("t")}
                    RETURN collect(DISTINCT a {{
                        .name, .aliases, .description
                    }}) as actors,
                    collect(DISTINCT t {{
                        .mitre_id, .name, .description
                    }}) as techniques
                """,
                    indicator=indicator,
                )

                actors_record = actors_result.single()
                if actors_record:
                    actors = [a for a in actors_record["actors"] if a]
                    techniques = [t for t in actors_record["techniques"] if t]

                    enrichment["threat_actors"] = actors
                    enrichment["techniques"] = techniques
                    metadata["actor_found"] = len(actors) > 0
                    metadata["techniques_found"] = len(techniques)

                # Query 4: Find CVEs
                # First check if alert mentions a CVE
                alert_cve = alert.threat.get("cve")
                cves = []

                if alert_cve:
                    cves.append({"cve_id": alert_cve, "source": "alert"})

                # Also query for CVEs linked to this indicator. 2026-10: the graph links an
                # indicator to the CVE its own CVE tag names as (Indicator)-[:EXPLOITS]->, to the
                # ``CVE`` node and, where one exists, the ``Vulnerability`` node of that id
                # (the link compiler, from the tag's fact). 2026-10-18: and to
                # a CVE named in the same OTX report as (Indicator)-[:INDICATES]->(CVE) (the sync's
                # report-scoped rows, ``otx_pulse``). No writer links an indicator to a
                # ``Vulnerability`` by INDICATES (2026-12-19, S1b: the single-item writer is gone).
                # ``_graph_cves`` gives one entry per CVE id, with the links it has (``evidence``).
                cve_result = session.run(
                    f"""
                    MATCH (i:Indicator {{value: $indicator}})
                    WHERE {link_tlp.node_served("i")}
                    OPTIONAL MATCH (i)-[r:EXPLOITS|INDICATES]->(v)
                    WHERE ((type(r) = "EXPLOITS" AND (v:CVE OR v:Vulnerability))
                       OR (type(r) = "INDICATES" AND v:CVE))
                      AND {open_tlp("r")} AND {link_tlp.node_served("v")}
                    RETURN collect(DISTINCT v {{
                        .cve_id, .cvss_score, .severity,
                        node_label: CASE WHEN v:CVE THEN "CVE" ELSE "Vulnerability" END,
                        relationship: type(r), match_type: r.match_type
                    }}) as cves
                """,
                    indicator=indicator,
                )

                cve_record = cve_result.single()
                if cve_record:
                    db_cves = _graph_cves(cve_record["cves"])
                    # Merge alert CVE with DB CVEs
                    db_cve_ids = {c["cve_id"] for c in cves if c.get("cve_id")}
                    for cve in db_cves:
                        if cve.get("cve_id") not in db_cve_ids:
                            cves.append(cve)

                enrichment["cves"] = cves
                metadata["cves_found"] = len(cves)

                # Query 5: Find related Assets and Users from THIS Alert.
                #
                # PR-N1 §9-A1 (Tier-A production blocker, Logic Tracker
                # found): the previous query bound ``alert_id`` as a
                # parameter but the Cypher had NO ``WHERE`` filter
                # using it. The variable ``a`` matched ALL ``:Alert``
                # nodes in the graph and the query returned the
                # cartesian product of every alert's assets + users.
                # Every alert enrichment payload published to NATS /
                # ResilMesh carried unrelated alerts' assets + users —
                # healthcare-zone alerts mis-routed to finance-zone
                # users, etc. On a graph with N alerts, every
                # enrichment payload's ``assets`` list was N× too
                # large (DoS-shaped if N grows).
                #
                # Fix: bind on ``Alert {alert_id: $alert_id}`` (matches
                # the natural-key constraint at neo4j_client.py:794:
                # ``CREATE CONSTRAINT alert_key IF NOT EXISTS FOR
                # (n:Alert) REQUIRE (n.alert_id) IS UNIQUE``). Use
                # ``OPTIONAL MATCH`` for assets / users so an alert
                # with no associations still returns a single row with
                # empty lists — preserving the original return shape
                # the downstream code expects.
                context_result = session.run(
                    """
                    MATCH (a:Alert {alert_id: $alert_id})
                    OPTIONAL MATCH (a)-[:TARGETS]->(asset:Asset)
                    OPTIONAL MATCH (a)-[:INVOLVES_USER]->(u:User)
                    RETURN collect(DISTINCT asset {
                        .hostname, .asset_type, .device_type, .zone
                    }) as assets,
                    collect(DISTINCT u {
                        .username, .domain
                    }) as users
                """,
                    alert_id=alert.alert_id,
                )

                context_record = context_result.single()
                if context_record:
                    assets = [asset for asset in context_record["assets"] if asset]
                    users = [u for u in context_record["users"] if u]
                    enrichment["assets"] = assets
                    enrichment["users"] = users
                    metadata["assets_found"] = len(assets)
                    metadata["users_found"] = len(users)

                # Query 6: Multi-zone detection
                # Check if indicator affects multiple zones
                zones_result = session.run(
                    f"""
                    MATCH (i:Indicator {{value: $indicator}})
                    WHERE {link_tlp.node_served("i")}
                    RETURN i.zone as zone
                """,
                    indicator=indicator,
                )

                zones_record = zones_result.single()
                if zones_record:
                    zone = zones_record["zone"]
                    if zone:
                        # PR #33 round 14 (bugbot LOW): defensive isinstance
                        # guard. Pre-release fresh start expects ``zone`` to
                        # always be a list (post-zone-array model), but this
                        # path reads from EXISTING Neo4j data via Cypher —
                        # any out-of-band write or schema-drift could deliver
                        # a scalar string. Without the guard, ``len(zone)``
                        # would count characters and the later
                        # ``sectors_affected.append(tag)`` would crash with
                        # AttributeError on the str.
                        if isinstance(zone, list):
                            enrichment["sectors_affected"] = list(zone)
                        else:
                            enrichment["sectors_affected"] = [str(zone)]
                        enrichment["cross_zone_detected"] = len(enrichment["sectors_affected"]) > 1

                # Add alert tags if present
                if alert.tags:
                    for tag in alert.tags:
                        if tag not in enrichment["sectors_affected"]:
                            enrichment["sectors_affected"].append(tag)
                    enrichment["cross_zone_detected"] = len(enrichment["sectors_affected"]) > 1

        except Exception as e:
            logger.error(f"Error enriching indicator {indicator}: {e}")
            metadata["error"] = _failed_query_reason(e)

        # Generate recommendations
        enrichment["recommendations"] = self._generate_recommendations(indicator, indicator_type, alert, enrichment)

        return {"metadata": metadata, "enrichment": enrichment}

    def _generate_recommendations(
        self, indicator: str, indicator_type: str, alert: ResilMeshAlert, enrichment: Dict
    ) -> List[str]:
        """Generate security recommendations based on enrichment"""
        recommendations = []

        # Base recommendation: block the indicator. Accept BOTH the legacy
        # ResilMesh alert labels (ip / file_hash) AND the canonical
        # write-side / inferred type names (ipv4 / ipv6 / hash) — since
        # typeless alerts now resolve their type via infer_indicator_type
        # (e.g. "ipv4", "hash"), this block must recognize those or an
        # inferred IP/hash alert would silently lose its primary guidance.
        if indicator_type in ("ip", "ipv4", "ipv6"):
            recommendations.append(f"Block IP {indicator} at perimeter firewall")
        elif indicator_type in ("domain", "hostname"):
            recommendations.append(f"Block domain {indicator} via DNS sinkhole")
        elif indicator_type in ("file_hash", "hash"):
            recommendations.append(f"Block file hash {indicator} on endpoints")
        elif indicator_type == "url":
            recommendations.append(f"Block URL {indicator} at web proxy / gateway")

        # Host-based recommendations
        hostname = alert.threat.get("hostname")
        if hostname:
            recommendations.append(f"Isolate host {hostname} for forensic analysis")
            recommendations.append(f"Check {hostname} for persistence mechanisms")

        # User-based recommendations
        user = alert.threat.get("user")
        if user:
            recommendations.append(f"Review activity for user '{user}'")
            recommendations.append(f"Force password reset for user '{user}'")

        # Malware-specific recommendations
        malware_list = enrichment.get("known_malware", [])
        for malware in malware_list:
            name = malware.get("name", "Unknown")
            recommendations.append(f"Deploy signatures for {name}")

        # CVE-specific recommendations. 2026-10-18: a CVE the graph links to the indicator only as
        # named in the same OTX report says so.
        cves = enrichment.get("cves", [])
        for cve in cves:
            cve_id = cve.get("cve_id") if isinstance(cve, dict) else cve
            if cve_id and cve_id.startswith("CVE-"):
                if _only_same_report(cve):
                    recommendations.append(f"Apply patch for {cve_id} (named in the same OTX report as the indicator)")
                else:
                    recommendations.append(f"Apply patch for {cve_id}")

        # Network recommendations
        dest_ip = alert.threat.get("dest_ip")
        if dest_ip:
            recommendations.append(f"Investigate outbound connections to {dest_ip}")

        # Cross-zone recommendations
        if enrichment.get("cross_zone_detected"):
            affected = enrichment.get("sectors_affected", [])
            recommendations.append(f"⚠️ Cross-zone threat detected - alert {', '.join(affected)} teams")

        return recommendations

    def _create_error_response(
        self, alert: ResilMeshAlert, error_message: str, original_alert: Optional[Dict] = None
    ) -> EnrichedAlert:
        """Create an error/degraded response when enrichment fails.

        ``original_alert`` should be the RAW pre-normalization snapshot when
        the caller has one — degraded responses (e.g. an indicatorless alert
        whose Alert node WAS persisted) carry the same verbatim payload the
        success path returns, not an empty dict.
        """
        return EnrichedAlert(
            alert_id=alert.alert_id,
            enriched=False,
            edgeguard_version=self.VERSION,
            latency_ms=0.0,
            query_metadata={"error": error_message},
            enrichment={},
            original_alert=original_alert if original_alert is not None else {},
        )

    def close(self):
        """Close Neo4j connection"""
        if self.neo4j:
            self.neo4j.close()


# Convenience functions for NATS integration


async def handle_resilmesh_alert(subject: str, data: dict, processor: AlertProcessor) -> dict:
    """
    NATS message handler for ResilMesh alerts.

    Usage with NATSClient:
        processor = AlertProcessor()
        await nats_client.subscribe("resilmesh.alerts.zone.*",
            lambda s, d: handle_resilmesh_alert(s, d, processor))
    """
    logger.info(f"[FETCH] Received alert on {subject}")

    result = processor.process_alert(data)
    return result.to_dict()


def create_nats_callback(processor: AlertProcessor):
    """
    Create a callback function for NATS subscription.

    Returns an async function suitable for nats_client.subscribe()
    """

    async def callback(subject: str, data: dict):
        return await handle_resilmesh_alert(subject, data, processor)

    return callback


# Example usage
if __name__ == "__main__":
    # Test with sample alert
    sample_alert = {
        "alert_id": "wazuh-test-001",
        "source": "wazuh",
        "zone": "healthcare",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "tags": ["healthcare", "finance"],
        "threat": {
            "indicator": "192.168.1.100",
            "type": "ip",
            "malware": "TrickBot",
            "cve": "CVE-2021-43297",
            "description": "Test alert with full ResilMesh schema",
            "severity": 9,
            "source_ip": "192.168.1.100",
            "dest_ip": "185.220.101.45",
            "hostname": "hospital-server-01",
            "user": "admin",
            "device_type": "MRI Scanner",
        },
    }

    processor = AlertProcessor()
    result = processor.process_alert(sample_alert)

    print("\n" + "=" * 60)
    print("ENRICHED ALERT RESPONSE (Full ResilMesh Integration)")
    print("=" * 60)
    print(json.dumps(result.to_dict(), indent=2))

    processor.close()
