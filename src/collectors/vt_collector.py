#!/usr/bin/env python3
"""
EdgeGuard - VirusTotal MISP Collector (free-tier lookup enrichment)

Enriches hashes that other EdgeGuard sources already pushed to MISP (ThreatFox,
MalwareBazaar, OTX, ...) with VirusTotal's file analysis and pushes the result to
MISP under ``source:VirusTotal``. The MISP→Neo4j sync then merges the VirusTotal
attribute into the same Indicator node (second SOURCED_FROM edge, VirusTotal
confidence, threat label, first-submission date).

Why lookups and not a feed: the public (free) VirusTotal API v3 offers single-object
lookups only (``GET /files/{hash}``). Feed and Intelligence-search endpoints require
a premium licence, so a "recent malware" query returns nothing on a free key.

Rate limits (free tier) and how the collector respects them:
- 4 lookups/minute  — ``RateLimiter(requests_per_minute=4)`` (in-process)
- 500 lookups/day   — ``virustotal_budget.VirusTotalBudget`` ledger in the shared
                      state directory (default budget 400/day, 60 per run); all
                      quota messages are prefixed ``[VT-QUOTA]``
- HTTP 429          — marks the day exhausted; the run stops and returns what it
                      has; the Airflow task stays green (optional source)
- quota exhausted   — the task is skipped with ``skip_reason_class=virustotal_daily_budget``

Knobs: ``EDGEGUARD_VIRUSTOTAL_DAILY_BUDGET`` (400), ``EDGEGUARD_VIRUSTOTAL_MAX_LOOKUPS_PER_RUN``
(60), ``EDGEGUARD_VIRUSTOTAL_CANDIDATE_DAYS`` (30), ``EDGEGUARD_VIRUSTOTAL_BUDGET_PATH``.

TLP: only hashes MISP holds at an open level (white, clear, green) are sent to VirusTotal; a hash held
only by amber, amber+strict or red attributes, or by attributes without a ``tlp:`` tag, is skipped and
counted (``_attribute_open_level``). The enrichment item carries the level of the open record that
named the hash, never the deployment default.
"""

import json
import logging
import os
import sys
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import requests

import report_records
from collector_failure_alerts import is_transient_external_error
from collectors.collector_utils import (
    VIRUSTOTAL_API_KEY_PLACEHOLDERS,
    RateLimiter,
    TransientServerError,
    is_auth_or_access_denied,
    make_skipped_optional_source,
    make_status,
    optional_api_key_effective,
    request_with_rate_limit_retries,
    retry_with_backoff,
    status_after_misp_push,
)

# Import MISP writer
from collectors.misp_writer import MISPWriter
from collectors.virustotal_budget import (
    KEY_CHECK_OVERLAP_SEC,
    QUOTA_LOG_PREFIX,
    VirusTotalBudget,
    candidate_days,
    max_lookups_per_run,
)
from config import SOURCE_TAGS, SSL_VERIFY, VIRUSTOTAL_API_KEY, detect_zones_from_text, resolve_collection_limit

logger = logging.getLogger(__name__)

# Configuration constants
VT_CONNECT_TIMEOUT = 30  # Connection timeout (seconds)
VT_REQUEST_TIMEOUT = 60  # Read timeout (seconds)
MAX_RETRIES = 3
RETRY_DELAY_BASE = 2  # seconds

# VirusTotal API v3 base URL
VT_BASE_URL = "https://www.virustotal.com/api/v3"

# MISP candidate paging (hashes awaiting enrichment)
MISP_CANDIDATE_PAGE_SIZE = 1000
MISP_CANDIDATE_MAX_PAGES = 25
# 2026-12-24: the OTX pulses whose current level a run reads from MISP, one request each and one more for each event they
# are in (``_level_with_pulses``).
MAX_PULSE_READS = 300
# No pulse read starts later than this after the run's first one: a MISP that hangs costs up to two read timeouts (10
# minutes) a request, 20 minutes a pulse, and the task ends after an hour.
PULSE_READ_SECONDS = 600

# Consecutive transport/server errors after which a run stops early (transient outage).
MAX_CONSECUTIVE_LOOKUP_ERRORS = 3

# The ledger is written every this many lookups, so a task killed mid-run (execution timeout,
# worker restart) leaves at most this many lookups unaccounted for the next attempt.
LEDGER_SAVE_EVERY = 10

_HEX = frozenset("0123456789abcdef")


def _is_sha256(value: str) -> bool:
    return len(value) == 64 and set(value) <= _HEX


def _is_hex(value: object, length: int) -> bool:
    """True for a lower-case hex string of *length* characters (an md5 or sha1 digest)."""
    return isinstance(value, str) and len(value) == length and set(value) <= _HEX


# Verdict categories of ``last_analysis_stats`` that count as an engine's answer (the denominator of
# ``_calculate_confidence``); ``type-unsupported``, ``timeout``, ``confirmed-timeout`` and ``failure`` are
# no answer.
_VERDICT_KEYS = ("malicious", "suspicious", "harmless", "undetected")


def _detection_counts(stats: object) -> dict:
    """``{"detection_malicious": n, "detection_total": m}`` from ``last_analysis_stats`` (2026-11-07).

    ``detection_total`` counts the engines that gave a verdict (malicious, suspicious, harmless,
    undetected). ``{}`` when the stats are missing, or one of those four counts is missing or not a
    non-negative int, so no count is invented. Time-variant: the values of the analysis VirusTotal held
    at the lookup.
    """
    if not isinstance(stats, dict):
        return {}
    counts = {}
    for key in _VERDICT_KEYS:
        value = stats.get(key)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            return {}
        counts[key] = value
    return {"detection_malicious": counts["malicious"], "detection_total": sum(counts.values())}


def _tag_names(tags: object) -> List[str]:
    """The names of a MISP tag list as ``attributes/restSearch`` answers it (dicts with ``name``, bare strings,
    or a single dict)."""
    if isinstance(tags, (dict, str)):
        tags = [tags]
    if not isinstance(tags, list):
        return []
    names: List[str] = []
    for tag in tags:
        name = tag.get("name") if isinstance(tag, dict) else tag
        if isinstance(name, str) and name.strip():
            names.append(name.strip())
    return names


def _otx_meta(comment: object) -> Dict[str, Any]:
    """The ``OTX_META`` block of an attribute's comment; empty when the comment holds no readable one."""
    if not isinstance(comment, str) or not comment.startswith("OTX_META:"):
        return {}
    try:
        meta = json.loads(comment[len("OTX_META:") :])
    except ValueError:
        return {}
    return meta if isinstance(meta, dict) else {}


def _otx_pulses(comment: object) -> List[str]:
    """The report refs (``alienvault_otx:<pulse id>``) of the pulses an OTX attribute's comment names, each once."""
    meta = _otx_meta(comment)
    listed = meta.get("report_ids")
    ids = [meta.get("pulse_id"), *(listed if isinstance(listed, list) else [])]
    return list(
        dict.fromkeys(
            report_records.format_record_ref("alienvault_otx", str(pid).strip())
            for pid in ids
            if str(pid or "").strip()
        )
    )


def _otx_pulse_tlp(comment: object) -> Optional[str]:
    """The level of the ``pulse_tlp`` an OTX attribute's ``OTX_META`` comment states, or None when the comment is no
    readable ``OTX_META`` block or states none.

    The value is read as the sync reads it (``report_records.tlp_level``: case and a ``tlp:`` prefix ignored), so
    ``TLP:GREEN`` gives ``green``. A non-empty value of no known level gives ``unknown``, which the caller's
    ``tlp:unknown`` tag counts as amber (fail closed)."""
    value = _otx_meta(comment).get("pulse_tlp")
    if value is None or str(value).strip() == "":
        return None
    return report_records.tlp_level(str(value)) or "unknown"


def _attribute_open_level(row: Dict[str, Any]) -> Optional[str]:
    """The TLP level of one ``attributes/restSearch`` row when it is open (white, clear or green); None otherwise.

    The sync's rule for an attribute's level (``run_misp_to_neo4j``, the item's F level): the most restrictive
    ``tlp:`` tag of the attribute and of its event (``report_records.most_restrictive_tlp_tag``; a ``tlp:`` tag
    of no known level counts as amber), with an OTX attribute's ``pulse_tlp`` counted as one more tag. The
    request asks for ``includeEventTags``, so MISP lists the event's tags inside the attribute's ``Tag`` list
    (MISP 2.5: tag dicts with an ``inherited`` key, no ``Event.Tag``); an ``Event.Tag`` or ``Event.EventTag``
    list in the row is read as well, for other MISP versions. Fail closed: a row without any
    ``tlp:`` tag gives None (the sync would apply ``EDGEGUARD_DEFAULT_TLP``, but such an attribute may have
    come from an amber pulse whose tags were lost), and so does a restricted level.
    """
    names = _tag_names(row.get("Tag"))
    event = row.get("Event")
    if isinstance(event, dict):
        names += _tag_names(event.get("Tag"))
        event_tags = event.get("EventTag")
        for event_tag in event_tags if isinstance(event_tags, list) else []:
            if isinstance(event_tag, dict):
                names += _tag_names(event_tag.get("Tag"))
    pulse_tlp = _otx_pulse_tlp(row.get("comment"))
    if pulse_tlp is not None:
        names.append(f"tlp:{pulse_tlp}")
    level = report_records.most_restrictive_tlp_tag(names)
    return level if level in report_records.PUBLIC_TLP else None


def _stricter_level(a: str, b: str) -> str:
    """The more restrictive of two known levels (``report_records.TLP_RANK``); of two of the same rank, *a*."""
    return b if report_records.TLP_RANK[b] > report_records.TLP_RANK[a] else a


class VTCollector:
    """
    VirusTotal lookup-enrichment collector for MISP.

    One run: list the SHA-256 attributes other sources pushed to MISP (newest
    ``EDGEGUARD_VIRUSTOTAL_CANDIDATE_DAYS`` days; VirusTotal's own attributes are excluded
    by tag), keep the hashes at least one attribute holds at an open TLP level (restricted
    and untagged ones are skipped and counted), drop the hashes the ledger remembers as
    already looked up, look the rest up
    with ``GET /files/{sha256}`` within the per-run cap and the daily budget, and push the
    enriched items to MISP.

    Features:
    - Rate limiting (4 requests/min free tier) and a persisted daily budget
    - Hashes are looked up once (ledger memory, including hashes unknown to VirusTotal)
    - Automatic zone detection from file names, tags and sandbox verdicts
    - Proper MISP tagging (source:VirusTotal, zone tags)
    - Never blocks the workflow: quota, 429 and auth problems are skips, not failures
    """

    # Class-level rate limiter (shared across instances)
    _rate_limiter = None

    def __init__(self, misp_writer: MISPWriter = None):
        self.base_url = VT_BASE_URL
        self.api_key = optional_api_key_effective(VIRUSTOTAL_API_KEY, VIRUSTOTAL_API_KEY_PLACEHOLDERS)
        self.tag = SOURCE_TAGS.get("virustotal", "virustotal")
        self.misp_tag = MISPWriter.SOURCE_TAGS.get(self.tag, f"source:{self.tag}")
        self.misp_writer = misp_writer or MISPWriter()
        self.source_name = "virustotal"
        # The open TLP level of each candidate of the current run (``_candidate_hashes``) and the number of
        # hashes skipped there because MISP holds them only at a restricted or unknown level.
        self._candidate_levels: Dict[str, str] = {}
        self._skipped_restricted = 0

        # Create a session for better connection handling
        self.session = requests.Session()
        self.session.headers.update({"x-apikey": self.api_key or "", "Accept": "application/json"})
        self.session.verify = SSL_VERIFY

        # Initialize rate limiter
        if VTCollector._rate_limiter is None:
            VTCollector._rate_limiter = RateLimiter(requests_per_minute=4)
        self.rate_limiter = VTCollector._rate_limiter

    def health_check(self) -> Dict[str, Any]:
        """
        Check VirusTotal API health.

        Returns:
            Dict with health status
        """
        try:
            start_time = time.time()

            # Rate limit check
            self.rate_limiter.wait_if_needed()

            response = self.session.get(
                f"{self.base_url}/domains/google.com",  # Use a known domain for health check
                timeout=(VT_CONNECT_TIMEOUT, VT_REQUEST_TIMEOUT),
            )
            response_time = time.time() - start_time

            if response.status_code == 200:
                return {
                    "healthy": True,
                    "response_time_ms": round(response_time * 1000, 2),
                    "status_code": response.status_code,
                }
            elif response.status_code == 401:
                return {
                    "healthy": False,
                    "error": "Invalid API key",
                    "response_time_ms": round(response_time * 1000, 2),
                    "status_code": response.status_code,
                }
            else:
                return {
                    "healthy": False,
                    "error": f"HTTP {response.status_code}",
                    "response_time_ms": round(response_time * 1000, 2),
                    "status_code": response.status_code,
                }
        except requests.exceptions.Timeout as e:
            return {"healthy": False, "error": f"Timeout: {e}"}
        except requests.exceptions.ConnectionError as e:
            return {"healthy": False, "error": f"Connection error: {e}"}
        except Exception as e:
            return {"healthy": False, "error": f"{type(e).__name__}: {e}"}

    def _detect_zones_from_attributes(self, attrs: Dict) -> List[str]:
        """
        Detect ALL sectors from file names, tags, and sandbox verdicts.

        Args:
            attrs: VirusTotal attributes dict

        Returns:
            List of zone names (e.g., ['finance', 'healthcare'] or ['global'] if no match)
        """
        text_parts = []

        # Add meaningful name
        if attrs.get("meaningful_name"):
            text_parts.append(str(attrs["meaningful_name"]))

        # Add names list
        if attrs.get("names"):
            names = attrs["names"]
            if isinstance(names, list):
                # Ensure all names are strings
                text_parts.extend([str(n) for n in names[:5] if n])
            else:
                text_parts.append(str(names))

        # Add tags
        if attrs.get("tags"):
            tags = attrs["tags"]
            if isinstance(tags, list):
                # Ensure all tags are strings
                text_parts.extend([str(t) for t in tags if t])
            else:
                text_parts.append(str(tags))

        # Add sandbox verdicts
        sandbox_results = attrs.get("sandbox_verdicts", {})
        for _sandbox, verdict in sandbox_results.items():
            if isinstance(verdict, dict):
                mc = verdict.get("malware_classification", "")
                mf = verdict.get("malware_family", "")
                if mc:
                    text_parts.append(str(mc) if mc else "")
                if mf:
                    text_parts.append(str(mf) if mf else "")

        # Add popular threat label
        suggested_label = (attrs.get("popular_threat_classification") or {}).get("suggested_threat_label")
        if suggested_label:
            text_parts.append(str(suggested_label))

        # Combine all text
        combined_text = " ".join(filter(None, text_parts))

        return detect_zones_from_text(combined_text)

    def _calculate_confidence(self, attrs: Dict) -> float:
        """
        Calculate confidence score based on VT analysis stats.

        Args:
            attrs: VirusTotal attributes dict

        Returns:
            Confidence score between 0.0 and 1.0
        """
        stats = attrs.get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        harmless = stats.get("harmless", 0)
        undetected = stats.get("undetected", 0)

        total = malicious + suspicious + harmless + undetected
        if total == 0:
            return 0.5

        # Weight malicious higher than suspicious
        score = (malicious * 1.0 + suspicious * 0.5) / total

        # Scale to 0.5-0.95 range
        confidence = 0.5 + (score * 0.45)
        return round(min(confidence, 0.95), 2)

    def _process_file(self, file_data: Dict) -> Optional[Dict]:
        """
        Process a VirusTotal file entry into EdgeGuard format.

        Args:
            file_data: VT file data dict

        Returns:
            Processed indicator dict or None
        """
        try:
            attrs = file_data.get("attributes", {})
            file_id = file_data.get("id", "")

            # Get the hash (prefer SHA256)
            sha256 = attrs.get("sha256", "")
            md5 = attrs.get("md5", "")
            sha1 = attrs.get("sha1", "")

            # Use SHA256 as primary value, fall back to file_id
            value = sha256 or file_id
            if not value:
                return None

            # Detect zones
            zones = self._detect_zones_from_attributes(attrs)

            # Calculate confidence
            confidence = self._calculate_confidence(attrs)

            # PR-M2 §4-F4 (HIGH): VirusTotal is on
            # ``_RELIABLE_FIRST_SEEN_SOURCES`` so MISP's ``Attribute.first_seen``
            # propagates into ``r.source_reported_first_at`` (concept 1 in
            # docs/TIMESTAMPS.md).  The previous wall-clock-NOW fallback for
            # records missing ``first_submission_date`` (or having epoch 0)
            # poisoned the source-truthful chronology forever via the MIN-CASE
            # — every such VT record permanently anchored its
            # ``MIN(source_reported_first_at)`` at baseline day 1.
            #
            # Honest-NULL pattern (mirrors AbuseIPDB blacklist): omit
            # ``first_seen`` from the item when the source field is absent
            # so MISP's attribute carries no claim and the MIN-CASE
            # preserves any prior real value.  ``coerce_iso(None)`` → None
            # downstream.
            first_seen_ts = attrs.get("first_submission_date", 0)
            first_seen = datetime.fromtimestamp(first_seen_ts, tz=timezone.utc).isoformat() if first_seen_ts else None
            # PR-M2: also propagate last_submission_date → last_seen
            # (concept 2 in docs/TIMESTAMPS.md). Same honest-NULL pattern.
            last_seen_ts = attrs.get("last_submission_date", 0)
            last_seen = datetime.fromtimestamp(last_seen_ts, tz=timezone.utc).isoformat() if last_seen_ts else None

            # File type and size as VirusTotal gives them (2026-11-07: empty / None when absent; they were
            # "unknown" and 0, values VirusTotal never reported).
            file_type = str(attrs.get("type_description") or "").strip()
            size = attrs.get("size")
            if isinstance(size, bool) or not isinstance(size, int) or size < 0:
                size = None

            # Build description
            names = attrs.get("names", [])
            meaningful_name = attrs.get("meaningful_name", "")
            # ``popular_threat_classification.suggested_threat_label`` is the label the API returns;
            # there is no ``popular_threat_label`` attribute.
            popular_threat = (attrs.get("popular_threat_classification") or {}).get("suggested_threat_label", "")

            description_parts = []
            if meaningful_name:
                description_parts.append(f"Name: {meaningful_name}")
            if popular_threat:
                description_parts.append(f"Threat: {popular_threat}")
            if file_type:
                description_parts.append(f"Type: {file_type}")
            if size:
                description_parts.append(f"Size: {size} bytes")

            description = (
                " | ".join(description_parts) if description_parts else "Malicious file detected by VirusTotal"
            )

            # YARA rule matches
            yara_rules = [r.get("rule_name", "") for r in attrs.get("crowdsourced_yara_results", [])[:10]]

            # Sigma detection rules
            sigma_rules = [r.get("rule_title", "") for r in attrs.get("sigma_analysis_results", [])[:10]]

            # Sandbox verdicts (capped at 5)
            sandbox_verdicts = {k: v.get("category", "") for k, v in attrs.get("sandbox_verdicts", {}).items()}

            # Popular threat classification
            threat_class = attrs.get("popular_threat_classification", {})
            threat_label = threat_class.get("suggested_threat_label", "")
            threat_category = (
                threat_class.get("popular_threat_category", [{}])[0].get("value", "")
                if threat_class.get("popular_threat_category")
                else ""
            )

            # PR-M2 honest-NULL: omit ``first_seen`` entirely when None
            # rather than serializing a None value into the item dict.
            # MISP writer's ``_apply_source_truthful_timestamps`` only
            # writes the MISP-native ``Attribute.first_seen`` field when
            # the key is non-empty, so omission is the right signal.
            # 2026-11-07: the facts of the file and the detection counts as TF_META keys (``file_md5``,
            # ``file_sha1``, ``file_size``, ``file_type``, ``meaningful_name``, ``threat_category``,
            # ``detection_malicious``, ``detection_total``). The counts are those of VirusTotal's last
            # analysis at the time of the lookup; the writer records that time as ``as_of``.
            item: Dict[str, Any] = {
                "indicator_type": "hash",
                "value": value,
                "zone": zones,
                "tag": self.tag,
                "source": [self.tag],
                "confidence_score": confidence,
                "description": description[:500],
                "file_md5": md5 if _is_hex(md5, 32) else "",
                "file_sha1": sha1 if _is_hex(sha1, 40) else "",
                "sha256": sha256,
                "file_type": file_type,
                "file_size": size,
                "meaningful_name": str(meaningful_name or "").strip(),
                "vt_reputation": attrs.get("reputation"),
                "vt_names": names[:5] if isinstance(names, list) else [str(names)],
                "yara_rules": yara_rules,
                "sigma_rules": sigma_rules,
                "sandbox_verdicts": dict(list(sandbox_verdicts.items())[:5]),
                "threat_label": threat_label,
                "threat_category": threat_category,
            }
            item.update(_detection_counts(attrs.get("last_analysis_stats")))
            if first_seen is not None:
                item["first_seen"] = first_seen
            if last_seen is not None:
                item["last_seen"] = last_seen
            return item

        except Exception as e:
            logger.warning(f"Error processing VT file: {e}")
            return None

    # ------------------------------------------------------------------
    # Candidate selection (MISP) and lookups (VirusTotal)
    # ------------------------------------------------------------------

    @retry_with_backoff(max_retries=MAX_RETRIES, base_delay=RETRY_DELAY_BASE)
    def _fetch_candidate_page(self, url: str, payload: Dict[str, Any]) -> Any:
        """One ``attributes/restSearch`` page from MISP, retried with backoff on transport errors and 5xx/429.

        Other HTTP errors raise ``requests.HTTPError`` immediately; the caller turns any
        failure that survives the retries into a skipped run.
        """
        response = self.misp_writer.session.post(
            url,
            json=payload,
            verify=self.misp_writer.verify_ssl,
            timeout=(VT_CONNECT_TIMEOUT, VT_REQUEST_TIMEOUT * 2),
        )
        if response.status_code in (429, 500, 502, 503, 504):
            raise TransientServerError(f"MISP attributes/restSearch HTTP {response.status_code}", response=response)
        response.raise_for_status()
        return response.json()

    def _level_with_pulses(
        self,
        row: Dict[str, Any],
        level: str,
        pulses: Dict[str, Optional[str]],
        event_tags: Dict[str, Optional[List[str]]],
    ) -> Optional[str]:
        """*level*, the open level of the attribute *row*, or the stricter one of the OTX pulses it cites; None when one
        of them is restricted now, or when MISP does not give its report record (2026-12-24, the sync's rule: a record is
        open only when every report it cites is). *pulses* holds the levels read in this run, and
        *event_tags* the tags of the events those pulses are in: each is read once, at
        most ``MAX_PULSE_READS`` of them within ``PULSE_READ_SECONDS``. An attribute that cites more pulses than the run
        may still read costs none of those reads; one that cites more than a run may read is never looked up by itself."""
        refs = _otx_pulses(row.get("comment"))
        if len({*pulses, *refs}) > MAX_PULSE_READS:
            return None
        for ref in refs:
            if ref not in pulses:
                if not pulses:
                    self._pulse_reads_until = time.monotonic() + PULSE_READ_SECONDS
                if time.monotonic() >= self._pulse_reads_until:
                    return None
                pulses[ref] = self.misp_writer.report_level(ref, event_tags)
            now = pulses[ref]
            if now not in report_records.PUBLIC_TLP:
                return None
            level = _stricter_level(level, str(now))
        return level

    def _candidate_hashes(self, wanted: int, budget: VirusTotalBudget) -> List[str]:
        """Return up to *wanted* SHA-256 values MISP holds at an open level that have not been looked up yet.

        Uses ``attributes/restSearch`` on the collector's MISP instance: type ``sha256``,
        attribute timestamp within ``EDGEGUARD_VIRUSTOTAL_CANDIDATE_DAYS`` days, and not
        tagged with the VirusTotal source tag (so the collector never re-reads its own
        output). MISP does not tell which of the other sources' hashes were enriched
        already: that exclusion is the ledger memory (looked up before, found or not).
        Without the ledger file the hashes inside the window are looked up again — quota
        only, since the writer does not duplicate attributes MISP already holds. Raises on
        MISP transport or HTTP errors that survive the retries — the caller turns that
        into a skipped run.

        TLP: a hash is a candidate only when at least one attribute read holds it at an open
        level (``_attribute_open_level``, the sync's rule, with the event's tags through
        ``includeEventTags``) and every OTX pulse that attribute cites is open in MISP now
        (``_level_with_pulses``: a pulse can turn amber after its hashes were collected). A hash
        only restricted or untagged attributes hold is never sent to VirusTotal and is counted
        in ``_skipped_restricted``. ``_candidate_levels`` keeps each candidate's level: the most
        restrictive of its open attributes read. Once *wanted* candidates are chosen, the rest
        of the page is still read for their levels (a green row later on the page makes the
        result green), without adding candidates; it costs a request only for a pulse such a
        row cites that this run has not read yet.

        The query also excludes the restricted ``tlp:`` tags server-side: restricted hashes
        are never written to the ledger, so without it they would be listed again every run
        and could fill the candidate window (``MISP_CANDIDATE_MAX_PAGES`` pages). The
        client-side level check stays the authority (event tags, ``tlp:`` tags of no known
        level, the OTX pulse level).
        """
        days = candidate_days()
        url = f"{self.misp_writer.url}/attributes/restSearch"
        out: List[str] = []
        levels: Dict[str, str] = {}
        restricted: set = set()
        pulses: Dict[str, Optional[str]] = {}  # the pulses read in this run
        event_tags: Dict[str, Optional[List[str]]] = {}  # and their events
        excluded_tags = [f"!{self.misp_tag}"] + [
            f"!tlp:{level}" for level in sorted(report_records.RESTRICTED_TLP, key=report_records.TLP_RANK.__getitem__)
        ]
        page = 1
        while len(out) < wanted and page <= MISP_CANDIDATE_MAX_PAGES:
            payload = {
                "returnFormat": "json",
                "type": "sha256",
                "tags": excluded_tags,
                "timestamp": f"{days}d",
                # The event's tags come with each attribute, so an event-level tlp: tag is seen.
                "includeEventTags": True,
                "page": page,
                "limit": MISP_CANDIDATE_PAGE_SIZE,
            }
            data = self._fetch_candidate_page(url, payload)
            resp = data.get("response", data) if isinstance(data, dict) else data
            rows: List[Any] = []
            if isinstance(resp, list):
                rows = resp
            elif isinstance(resp, dict):
                raw = resp.get("Attribute")
                if isinstance(raw, list):
                    rows = raw
                elif isinstance(raw, dict):
                    rows = [raw]
            for row in rows:
                if not isinstance(row, dict):
                    continue
                value = str(row.get("value", "")).strip().lower()
                if not _is_sha256(value) or budget.already_looked_up(value):
                    continue
                level = _attribute_open_level(row)
                full = len(out) >= wanted
                if level is not None and (value in levels or not full):
                    level = self._level_with_pulses(row, level, pulses, event_tags)
                if level is None:
                    if value not in levels and not full:
                        restricted.add(value)
                    continue
                if value in levels:
                    levels[value] = _stricter_level(levels[value], level)
                    continue
                # An open row: the hash is not restricted, even when the list is full and it is not chosen.
                restricted.discard(value)
                if full:
                    continue
                levels[value] = level
                out.append(value)
            if len(rows) < MISP_CANDIDATE_PAGE_SIZE:
                break
            page += 1
        self._candidate_levels = levels
        self._skipped_restricted = len(restricted)
        logger.info(
            "VirusTotal: %d candidate sha256 hashes awaiting enrichment, %d skipped as restricted or of unknown TLP "
            "(MISP window %d days, %d page(s) read)",
            len(out),
            len(restricted),
            days,
            page,
        )
        return out

    def _lookup_hashes(self, candidates: List[str], budget: VirusTotalBudget) -> Tuple[List[Dict], Dict[str, Any]]:
        """Look up *candidates* one by one within the budget; returns (items, run summary).

        HTTP 200 with a usable object → enriched item (remembered in the ledger only after
        the MISP push succeeded, see :meth:`_remember_delivered`); 200 without one →
        counted as an error, hash stays eligible; 404 → remembered as unknown to
        VirusTotal (never retried); 429 → the day is marked exhausted and the run stops; 401/403 →
        ``requests.HTTPError`` (the caller skips the source as auth-denied); other
        errors (5xx, transport errors of any kind) are counted and the run stops after
        :data:`MAX_CONSECUTIVE_LOOKUP_ERRORS` consecutive ones. Every request goes through
        the rate limiter exactly once: the HTTP helper is called without retries. The ledger
        is written every :data:`LEDGER_SAVE_EVERY` lookups.

        TLP: only a hash with an open level in ``_candidate_levels`` is sent to VirusTotal; any
        other is dropped before the first request and counted in ``summary["skipped_restricted"]``.
        Each enriched item carries that level as its ``tlp``, so the writer never stamps the
        deployment default on a hash an open record at a stricter open level named.
        """
        items: List[Dict] = []
        summary: Dict[str, Any] = {
            "lookups": 0,
            "found": 0,
            "not_found": 0,
            "errors": 0,
            "stopped": None,
            "skipped_restricted": 0,
        }
        open_candidates = [h for h in candidates if self._candidate_levels.get(h) in report_records.PUBLIC_TLP]
        summary["skipped_restricted"] = len(candidates) - len(open_candidates)
        candidates = open_candidates
        consecutive_errors = 0
        saved_at = 0
        if candidates:
            # A key check (source_key_check.py) spends one lookup outside this process's rate
            # limiter. Keep its minute and this run's first lookups apart, then write the ledger
            # before the first lookup: the key check reads it to see that a run is in progress.
            budget.sync_from_disk()  # a check may have run while MISP was listing the candidates
            wait = budget.seconds_until_key_check_clear()
            if wait > 0:
                logger.info(
                    "%s a key check spent one lookup less than a minute ago — waiting %.0f s before the first lookup",
                    QUOTA_LOG_PREFIX,
                    wait,
                )
                time.sleep(wait)
            budget.save()
        for sha256 in candidates:
            # Periodic save at the top of the loop, so the outcome of the previous lookup
            # (counter and "unknown to VirusTotal" memory) is part of what is written.
            if summary["lookups"] - saved_at >= LEDGER_SAVE_EVERY:
                budget.save()
                saved_at = summary["lookups"]
            if budget.is_exhausted():
                summary["stopped"] = "daily_budget"
                logger.warning(
                    "%s daily budget reached during the run (%s) — stopping lookups; the workflow continues",
                    QUOTA_LOG_PREFIX,
                    budget.summary(),
                )
                break
            self.rate_limiter.wait_if_needed()
            try:
                response = request_with_rate_limit_retries(
                    "GET",
                    f"{self.base_url}/files/{sha256}",
                    session=self.session,
                    timeout=(VT_CONNECT_TIMEOUT, VT_REQUEST_TIMEOUT),
                    verify=SSL_VERIFY,
                    # No retry inside the helper: a retried request would bypass the
                    # 4-per-minute limiter and would not be counted against the budget.
                    max_rate_limit_retries=0,
                    fallback_delay_sec=60.0,
                    retry_on_403=False,
                    context="VT",
                )
            except requests.exceptions.RequestException as exc:
                # Timeouts, connection errors, truncated transfers: counted, never fatal for the run.
                summary["errors"] += 1
                consecutive_errors += 1
                logger.warning("VirusTotal lookup %s… failed: %s", sha256[:16], exc)
                if consecutive_errors >= MAX_CONSECUTIVE_LOOKUP_ERRORS:
                    summary["stopped"] = "transport_errors"
                    break
                continue
            code = response.status_code
            if code == 429:
                # VirusTotal answers 429 for the per-minute limit as well as for the daily quota, and
                # a key check in another process shares the minute. Read the ledger again: this soon
                # after a check the answer says nothing about the day. The run stops either way.
                budget.sync_from_disk()
                check_age = budget.key_check_age()
                if check_age is not None and check_age < KEY_CHECK_OVERLAP_SEC:
                    budget.consume(1)
                    logger.warning(
                        "%s HTTP 429 %.0f s after a key check spent a lookup — the per-minute limit is shared "
                        "with the check; this run stops, the day is not marked exhausted and the next run continues",
                        QUOTA_LOG_PREFIX,
                        check_age,
                    )
                else:
                    budget.mark_exhausted(f"HTTP 429 after {summary['lookups']} lookups this run")
                budget.save()
                summary["stopped"] = "rate_limited"
                break
            if code in (401, 403):
                raise requests.exceptions.HTTPError(
                    f"VirusTotal HTTP {code}: API key rejected or access denied", response=response
                )
            budget.consume(1)
            summary["lookups"] += 1
            if code == 200:
                try:
                    body = response.json()
                except ValueError:
                    body = None
                file_data = body.get("data") if isinstance(body, dict) else None
                item = self._process_file(file_data) if isinstance(file_data, dict) and file_data else None
                if item:
                    consecutive_errors = 0
                    item["_vt_lookup_sha256"] = sha256  # remembered only once the item reached MISP
                    # The level of the open record that named the hash (never the writer's default).
                    item["tlp"] = self._candidate_levels[sha256]
                    items.append(item)
                    summary["found"] += 1
                    continue
                # The lookup counted against the quota but produced nothing usable (truncated body,
                # unexpected shape): leave the hash eligible for a later run instead of excluding it.
                summary["errors"] += 1
                consecutive_errors += 1
                logger.warning("VirusTotal lookup %s… answered HTTP 200 without a usable object", sha256[:16])
                if consecutive_errors >= MAX_CONSECUTIVE_LOOKUP_ERRORS:
                    summary["stopped"] = "http_errors"
                    break
                continue
            if code == 404:
                consecutive_errors = 0
                budget.remember(sha256, "not_found")
                summary["not_found"] += 1
                continue
            summary["errors"] += 1
            consecutive_errors += 1
            logger.warning("VirusTotal lookup %s… answered HTTP %s", sha256[:16], code)
            if consecutive_errors >= MAX_CONSECUTIVE_LOOKUP_ERRORS:
                summary["stopped"] = "http_errors"
                break
        return items, summary

    @staticmethod
    def _remember_delivered(items: List[Dict], budget: VirusTotalBudget) -> None:
        """Record the looked-up hashes of *items* as ``ok`` once their enrichment has been delivered."""
        for item in items:
            sha256 = item.pop("_vt_lookup_sha256", None)
            if sha256:
                budget.remember(sha256, "ok")

    def collect(
        self,
        limit: int = None,
        push_to_misp: bool = True,
        baseline: bool = False,
        baseline_days: int = 365,
    ) -> Any:
        """
        Enrich MISP hashes with VirusTotal lookups and optionally push the results to MISP.

        Args:
            limit: Maximum number of lookups for this run (further bounded by
                ``EDGEGUARD_VIRUSTOTAL_MAX_LOOKUPS_PER_RUN`` and the daily budget)
            push_to_misp: Whether to push collected data to MISP
            baseline: Baseline runs pass ``limit=None``; the per-run cap still applies
                (the daily quota does not care which DAG spends it)
            baseline_days: Reserved for parity with other collectors

        Returns:
            List of processed items or status dict
        """
        limit = resolve_collection_limit(limit, "virustotal", baseline=baseline)

        if not optional_api_key_effective(self.api_key, VIRUSTOTAL_API_KEY_PLACEHOLDERS):
            logger.warning(
                "VirusTotal: No API key — skipping collection (optional source). "
                "Set VIRUSTOTAL_API_KEY when ready; https://www.virustotal.com/gui/join-us"
            )
            if push_to_misp:
                return make_status(
                    "virustotal",
                    True,
                    count=0,
                    failed=0,
                    skipped=True,
                    skip_reason=("VIRUSTOTAL_API_KEY not set (optional — https://www.virustotal.com/gui/join-us)"),
                    skip_reason_class="missing_virustotal_key",
                )
            return []

        budget = VirusTotalBudget()
        per_run = max_lookups_per_run()
        allowed = per_run if limit is None else min(limit, per_run)
        allowed = min(allowed, budget.remaining)
        if budget.is_exhausted() or allowed <= 0:
            logger.warning(
                "%s skipping this run — %s; lookups resume after 00:00 UTC (task success; downstream continues)",
                QUOTA_LOG_PREFIX,
                budget.summary(),
            )
            if push_to_misp:
                return make_skipped_optional_source(
                    "virustotal",
                    skip_reason=f"VirusTotal daily lookup budget exhausted ({budget.summary()})",
                    skip_reason_class="virustotal_daily_budget",
                )
            return []
        logger.info(
            "%s %s — this run performs at most %d lookups (per-run cap %d%s)",
            QUOTA_LOG_PREFIX,
            budget.summary(),
            allowed,
            per_run,
            "" if limit is None else f", task limit {limit}",
        )

        try:
            candidates = self._candidate_hashes(allowed, budget)
        except Exception as exc:
            logger.warning("VirusTotal: listing candidate hashes in MISP failed — skipping this run: %s", exc)
            if push_to_misp:
                return make_skipped_optional_source(
                    "virustotal",
                    skip_reason=f"could not list candidate hashes in MISP: {type(exc).__name__}: {exc}",
                    skip_reason_class="virustotal_candidates_unavailable",
                )
            raise
        if not candidates:
            logger.info(
                "VirusTotal: no open sha256 indicators awaiting enrichment in MISP (window %d days, %d skipped as "
                "restricted or of unknown TLP) — nothing to look up",
                candidate_days(),
                self._skipped_restricted,
            )
            if not push_to_misp:
                return []
            status = self._return_status(True, 0)
            status["vt_skipped_restricted"] = self._skipped_restricted
            return status

        try:
            items, summary = self._lookup_hashes(candidates, budget)
            budget.save()
            skipped_restricted = self._skipped_restricted + summary["skipped_restricted"]
            logger.info(
                "%s run finished: %d lookups (%d enriched, %d unknown to VirusTotal, %d errors; %d hash(es) skipped "
                "as restricted or of unknown TLP)%s — %s",
                QUOTA_LOG_PREFIX,
                summary["lookups"],
                summary["found"],
                summary["not_found"],
                summary["errors"],
                skipped_restricted,
                f", stopped early: {summary['stopped']}" if summary["stopped"] else "",
                budget.summary(),
            )

            seen: set = set()
            unique: List[Dict] = []
            for item in items:
                value = item.get("value", "")
                if value and value not in seen:
                    seen.add(value)
                    unique.append(item)
            logger.info(f"[OK] VirusTotal: Processed {len(unique)} unique indicators")

            if not push_to_misp:
                # The caller receives the items: the lookups are delivered.
                self._remember_delivered(unique, budget)
                budget.save()
                return unique
            if not unique and summary["stopped"] == "rate_limited":
                return make_skipped_optional_source(
                    "virustotal",
                    skip_reason=f"VirusTotal answered HTTP 429 before any lookup succeeded ({budget.summary()})",
                    skip_reason_class="virustotal_rate_limited",
                )
            if not unique and summary["errors"] and not summary["not_found"]:
                # 2026-12-25: no lookup was answered (every one timed out, failed or came back unusable).
                # That was a run without items, so an outage moved the source's last success. Skipped, not
                # failed: a retry would spend the same lookups again, and the hashes stay eligible.
                status = make_skipped_optional_source(
                    "virustotal",
                    skip_reason=f"VirusTotal answered none of the lookups ({summary['errors']} error(s); {budget.summary()})",
                    skip_reason_class="virustotal_unavailable",
                )
            elif not unique:
                status = self._return_status(True, 0, failed=0)
            else:
                try:
                    success, failed = self.misp_writer.push_items(unique)
                except Exception as exc:
                    if not is_transient_external_error(exc):
                        raise
                    # MISP became unreachable after the lookups. A failed task would be retried by
                    # Airflow and every retry would spend the same lookups again; skip instead, keep
                    # the hashes eligible and let the next scheduled run deliver them.
                    for item in unique:
                        item.pop("_vt_lookup_sha256", None)
                    budget.save()
                    logger.error(
                        "%s MISP push failed after %d lookups (%s: %s) — nothing was delivered; the hashes "
                        "stay eligible for the next run",
                        QUOTA_LOG_PREFIX,
                        summary["lookups"],
                        type(exc).__name__,
                        exc,
                    )
                    return make_skipped_optional_source(
                        "virustotal",
                        skip_reason=f"MISP unavailable while pushing {len(unique)} enrichment(s): {type(exc).__name__}: {exc}",
                        skip_reason_class="virustotal_misp_unavailable",
                    )
                if success > 0:
                    logger.info(f"[OK] VirusTotal: Successfully pushed {success} items to MISP")
                if failed > 0:
                    logger.warning(f"[WARN] VirusTotal: Failed to push {failed} items to MISP")
                if failed == 0:
                    self._remember_delivered(unique, budget)
                else:
                    # The writer reports counts, not which attributes failed: none of the
                    # enriched hashes is remembered, so the next run looks them up again
                    # (the writer skips attributes MISP already holds).
                    logger.warning(
                        "%s %d enrichment(s) not confirmed in MISP (%d pushed, %d failed) — the hashes stay "
                        "eligible and will be looked up again on a later run",
                        QUOTA_LOG_PREFIX,
                        len(unique),
                        success,
                        failed,
                    )
                    for item in unique:
                        item.pop("_vt_lookup_sha256", None)
                budget.save()
                status = status_after_misp_push("virustotal", len(unique), success, failed)
            status.update(
                {
                    "vt_lookups": summary["lookups"],
                    "vt_enriched": summary["found"],
                    "vt_unknown": summary["not_found"],
                    "vt_lookup_errors": summary["errors"],
                    "vt_stopped": summary["stopped"],
                    "vt_skipped_restricted": skipped_restricted,
                    "vt_budget_used": budget.used,
                    "vt_budget_remaining": budget.remaining,
                }
            )
            return status

        except requests.exceptions.Timeout as e:
            budget.save()
            error_msg = f"Timeout: {e}"
            logger.error(f"VirusTotal timeout: {e}")
            if push_to_misp:
                return self._return_status(False, 0, error_msg)
            raise
        except requests.exceptions.ConnectionError as e:
            budget.save()
            error_msg = f"Connection error: {e}"
            logger.error(f"VirusTotal connection error: {e}")
            if push_to_misp:
                return self._return_status(False, 0, error_msg)
            raise
        except requests.exceptions.HTTPError as e:
            budget.save()
            if push_to_misp and is_auth_or_access_denied(e):
                logger.warning(f"VirusTotal: auth/access denied — skipping (optional): {e}")
                return make_skipped_optional_source(
                    "virustotal",
                    skip_reason=str(e),
                    skip_reason_class="virustotal_auth_denied",
                )
            error_msg = f"HTTP error: {e}"
            logger.error(f"VirusTotal HTTP error: {e}")
            if push_to_misp:
                return self._return_status(False, 0, error_msg)
            raise
        except Exception as e:
            budget.save()
            if push_to_misp and is_auth_or_access_denied(e):
                logger.warning(f"VirusTotal: auth/access denied — skipping (optional): {e}")
                return make_skipped_optional_source(
                    "virustotal",
                    skip_reason=str(e),
                    skip_reason_class="virustotal_auth_denied",
                )
            error_msg = f"{type(e).__name__}: {e}"
            logger.error(f"VirusTotal collection error: {type(e).__name__}: {e}")
            if push_to_misp:
                return self._return_status(False, 0, error_msg)
            raise

    def _return_status(self, success: bool, count: int, error: str = None, failed: int = 0) -> Dict[str, Any]:
        """Return standardized status dict."""
        return make_status("virustotal", success, count=count, failed=failed, error=error)


def test_vt_collector() -> Dict[str, Any]:
    """Manual check: VirusTotal health, then one bounded enrichment run."""
    collector = VTCollector()

    # First check health
    health = collector.health_check()
    print("\n🏥 VirusTotal Health Check:")
    print(json.dumps(health, indent=2))

    if not health.get("healthy"):
        print("⚠️ VirusTotal API is not healthy - skipping collection test")
        return {"health": health, "collection": None}

    # Bounded run (free tier: 4 lookups/min; the daily budget ledger is honoured)
    result = collector.collect(limit=10)
    print("\n📥 VirusTotal Test Result:")
    if isinstance(result, list):
        print(f"Collected {len(result)} indicators")
        for r in result[:3]:
            print(f"  - {r.get('indicator_type')}: {r.get('value', '')[:60]}...")
    else:
        print(json.dumps(result, indent=2))

    return {"health": health, "collection": result}


if __name__ == "__main__":
    test_vt_collector()
