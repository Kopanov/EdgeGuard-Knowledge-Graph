#!/usr/bin/env python3
"""
EdgeGuard - AbuseIPDB Collector
Collects IP reputation data from AbuseIPDB API

API Documentation: https://docs.abuseipdb.com/
Free tier: 1,000 requests/day
Rate limit: 1 request per second recommended
"""

import os
import sys

# Add src to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import json
import logging
import tempfile
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Union

import requests

from collectors.collector_utils import (
    ABUSEIPDB_API_KEY_PLACEHOLDERS,
    UnexpectedFeedAnswer,
    feed_time,
    lower_limit,
    make_skipped_optional_source,
    make_status,
    newest_first,
    optional_api_key_effective,
    request_with_rate_limit_retries,
    retry_with_backoff,
    source_run_cap,
    state_dir,
    status_after_misp_push,
)
from collectors.misp_writer import MISPWriter
from config import SSL_VERIFY, detect_zones_from_text, resolve_collection_limit

logger = logging.getLogger(__name__)

_CACHE_HOURS_ENV = "EDGEGUARD_ABUSEIPDB_BLACKLIST_CACHE_HOURS"
_CACHE_HOURS_DEFAULT = 20.0
_CACHE_FILENAME = "abuseipdb_blacklist_cache.json"


def abuse_int(value: Any, maximum: Optional[int] = None) -> Optional[int]:
    """A count or score of an AbuseIPDB answer as an int (2026-11-07); ``None`` when absent or not a
    non-negative whole number (at most *maximum*). Never 0 for a field the answer does not carry."""
    if isinstance(value, bool):
        return None
    if isinstance(value, str) and value.strip().isdigit():
        value = int(value.strip())
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    if not isinstance(value, int) or value < 0 or (maximum is not None and value > maximum):
        return None
    return value


def country_code(value: Any) -> str:
    """An ISO 3166-1 alpha-2 code as AbuseIPDB gives it (``countryCode``), upper-cased; ``""`` otherwise."""
    text = str(value or "").strip().upper()
    return text if len(text) == 2 and text.isalpha() and text.isascii() else ""


def _blacklist_cache_hours() -> float:
    """Max age (hours) of a reusable blacklist response; 0 disables the cache."""
    raw = os.getenv(_CACHE_HOURS_ENV)
    if raw is None or not raw.strip():
        return _CACHE_HOURS_DEFAULT
    try:
        return max(0.0, float(raw))
    except ValueError:
        logger.warning("AbuseIPDB: invalid %s=%r — using %sh", _CACHE_HOURS_ENV, raw, _CACHE_HOURS_DEFAULT)
        return _CACHE_HOURS_DEFAULT


def _blacklist_cache_path() -> str:
    """``<EDGEGUARD_STATE_DIR or <repo>/state>/abuseipdb_blacklist_cache.json`` (the ./state bind mount)."""
    return os.path.join(state_dir(), _CACHE_FILENAME)


def _cache_clock() -> datetime:
    """The current UTC time as the blacklist cache reads it: the fetch time it stores and the time (UTC day
    and age) it compares a stored answer with. 2026-11-28: the single place the cache reads the clock, so that
    a test pins it once and a run that crosses midnight UTC compares the same day."""
    return datetime.now(timezone.utc)


class AbuseIPDBCollector:
    """
    Collects IP reputation and threat intelligence from AbuseIPDB.

    AbuseIPDB is a project dedicated to helping combat the spread of
    hackers, spammers, and abusive activity on the internet.

    Features:
    - Check IP reputation scores
    - Bulk CIDR block checks
    - Rate limiting compliance (1000/day free tier)
    - Automatic MISP integration

    API Key: Get free key at https://www.abuseipdb.com/register
    """

    # API endpoints
    BASE_URL = "https://api.abuseipdb.com/api/v2"
    CHECK_ENDPOINT = f"{BASE_URL}/check"
    CHECK_BLOCK_ENDPOINT = f"{BASE_URL}/check-block"
    BLACKLIST_ENDPOINT = f"{BASE_URL}/blacklist"

    # Rate limiting (free tier)
    REQUESTS_PER_DAY = 1000
    MIN_INTERVAL_SECONDS = 1.0  # 1 request per second to stay safe
    # The most addresses one blacklist request returns on the free plan (the ceiling the collector
    # applied before 2026-10 as the "API max"; the 730-day baseline of 2026-10-13 received 10,000).
    # ``EDGEGUARD_ABUSEIPDB_MAX_PER_RUN`` sets the request's ``limit`` up to it; a plan that returns
    # more needs this raised, never the number of requests (at most one per run).
    BLACKLIST_MAX_PER_REQUEST = 10000

    def __init__(self, api_key: Optional[str] = None, misp_writer: Optional[MISPWriter] = None):
        """
        Initialize AbuseIPDB collector.

        Args:
            api_key: AbuseIPDB API key (from https://www.abuseipdb.com/register)
                    Will try ABUSEIPDB_API_KEY environment variable if not provided
            misp_writer: MISPWriter instance for pushing to MISP
        """
        self.api_key = optional_api_key_effective(
            api_key or os.getenv("ABUSEIPDB_API_KEY"),
            ABUSEIPDB_API_KEY_PLACEHOLDERS,
        )
        self.source_name = "abuseipdb"
        self.misp_writer = misp_writer or MISPWriter()
        self._last_http_status: Optional[int] = None

        # Rate limiting state
        self.requests_today = 0
        self.last_request_time = 0.0
        self.daily_reset_time = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)

        # Session for connection pooling
        self.session = requests.Session()
        self.session.headers.update({"Key": self.api_key or "", "Accept": "application/json"})

    def _check_rate_limit(self) -> bool:
        """
        Check if we can make another request within rate limits.

        Returns:
            True if request is allowed, False if rate limited
        """
        if not self.api_key:
            # Without API key, we can't make any requests
            return False

        now = datetime.now(timezone.utc)

        # Reset daily counter if it's a new day
        if now.date() > self.daily_reset_time.date():
            self.requests_today = 0
            self.daily_reset_time = now.replace(hour=0, minute=0, second=0, microsecond=0)
            logger.info("AbuseIPDB: Daily request counter reset")

        # Check daily limit
        if self.requests_today >= self.REQUESTS_PER_DAY:
            logger.warning(f"AbuseIPDB: Daily limit ({self.REQUESTS_PER_DAY}) reached")
            return False

        # Enforce minimum interval between requests
        elapsed = time.time() - self.last_request_time
        if elapsed < self.MIN_INTERVAL_SECONDS:
            sleep_time = self.MIN_INTERVAL_SECONDS - elapsed
            logger.debug(f"AbuseIPDB: Rate limiting - sleeping {sleep_time:.2f}s")
            time.sleep(sleep_time)

        return True

    @retry_with_backoff(max_retries=3, base_delay=5.0)
    def _make_request(self, endpoint: str, params: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """
        Make a rate-limited request to AbuseIPDB API.

        Transient network errors (ConnectionError/Timeout/ReadTimeout/
        ChunkedEncodingError) are retried with exponential backoff via the
        decorator — up to 4 total attempts (first + 3 retries) with 5s / 10s /
        20s delays. Before this fix a single connection hiccup (e.g. DNS
        glitch or 60s ISP outage) caused ``collect()`` to return
        ``status=True count=0`` and the day's blacklist was silently lost.

        After all retries are exhausted, the underlying exception propagates
        to ``collect()`` which catches it and returns ``success=False``, so
        Airflow retries the task and Prometheus records the failure.

        Returns:
            Response JSON dict on success, or None for auth/rate-limit
            failures (401/403/429) where retrying won't help.
        """
        if not self._check_rate_limit():
            return None

        # 2026-10: a 429 from the blacklist endpoint means its daily quota is spent (5 requests per
        # UTC day on the free plan); waiting up to 3 x 10 minutes for it cannot succeed and only
        # delays the failure (and, through the ALL_DONE gates, the baseline's full sync). The
        # blacklist request therefore returns a 429 at once; 502/503/504 are still retried.
        retry_on_429 = endpoint != self.BLACKLIST_ENDPOINT

        # Do NOT wrap in a broad try/except — transient exceptions must
        # propagate to @retry_with_backoff. Only the shape-of-response
        # error branches return None (permanent failures: auth, parse).
        response = request_with_rate_limit_retries(
            "GET",
            endpoint,
            session=self.session,
            params=params,
            timeout=(15, 30),  # tuple: connect=15s, read=30s; prevents hangs on DNS/connect glitches
            verify=SSL_VERIFY,
            max_rate_limit_retries=3,
            fallback_delay_sec=60.0,
            retry_on_403=False,
            retry_on_429=retry_on_429,
            context="AbuseIPDB",
        )

        self.last_request_time = time.time()
        self.requests_today += 1
        self._last_http_status = response.status_code

        if response.status_code == 200:
            try:
                return response.json()
            except (ValueError, TypeError):
                logger.error("AbuseIPDB: Malformed JSON in 200 response")
                return None
        elif response.status_code == 429:
            logger.warning(
                "AbuseIPDB: rate limit exceeded (429)%s", " after retries" if retry_on_429 else " (daily quota)"
            )
            return None
        elif response.status_code == 401:
            logger.error("AbuseIPDB: Authentication failed - check API key")
            return None
        elif response.status_code >= 500:
            # A 5xx that survives the inner ``request_with_rate_limit_retries``
            # budget (4 attempts with exponential backoff) is a real outage —
            # not "no data today". Raise so ``collect()`` reports the task as
            # failed and Airflow retries it, rather than silently returning
            # ``count=0 success=True``. Matches the surface-failure contract
            # of virustotal_collector.py and global_feed_collector.py, which
            # both call ``response.raise_for_status()`` in the equivalent
            # code path.
            logger.warning(f"AbuseIPDB API error: {response.status_code} - {response.text[:200]}")
            raise requests.exceptions.HTTPError(
                f"AbuseIPDB {response.status_code} after inner retries",
                response=response,
            )
        else:
            logger.warning(f"AbuseIPDB API error: {response.status_code} - {response.text[:200]}")
            return None

    def check_ip(self, ip_address: str, max_age_days: int = 90) -> Optional[Dict[str, Any]]:
        """
        Check reputation of a single IP address.

        Args:
            ip_address: IP address to check (IPv4 or IPv6)
            max_age_days: Maximum age of reports to include (default 90)

        Returns:
            IP reputation data dict or None on error / network failure.

        ``_make_request`` is now decorated with ``@retry_with_backoff`` and
        propagates ``RequestException`` after retries are exhausted.
        Per-IP enrichment callers still expect ``None`` on error, so we
        catch here and keep the interface backward-compatible. The
        collect() → get_blacklist() path does NOT catch — it wants
        the real failure status so the DAG task fails loudly.
        """
        if not self.api_key:
            logger.warning("AbuseIPDB: No API key configured")
            return None

        params = {
            "ipAddress": ip_address,
            "maxAgeInDays": max_age_days,
            "verbose": "true",  # Must be lowercase string; Python True → "True" which the API ignores
        }

        try:
            data = self._make_request(self.CHECK_ENDPOINT, params)
        except requests.exceptions.RequestException as exc:
            logger.warning("AbuseIPDB check_ip(%s) network failure after retries: %s", ip_address, exc)
            return None

        if data and "data" in data:
            return self._format_ip_result(data["data"])
        return None

    def check_cidr_block(self, cidr: str, max_age_days: int = 90) -> List[Dict[str, Any]]:
        """
        Check all IPs in a CIDR block (up to /24 for IPv4, /64 for IPv6).

        This uses the check-block endpoint which is more efficient than
        checking IPs individually.

        Args:
            cidr: CIDR notation (e.g., "192.168.1.0/24")
            max_age_days: Maximum age of reports to include

        Returns:
            List of IP reputation data dicts. Returns ``[]`` on network
            failure after retries are exhausted (same backward-compat
            reason as ``check_ip`` above).
        """
        if not self.api_key:
            logger.warning("AbuseIPDB: No API key configured")
            return []

        params = {"network": cidr, "maxAgeInDays": max_age_days}

        try:
            data = self._make_request(self.CHECK_BLOCK_ENDPOINT, params)
        except requests.exceptions.RequestException as exc:
            logger.warning("AbuseIPDB check_cidr_block(%s) network failure after retries: %s", cidr, exc)
            return []

        results = []
        if data and "data" in data:
            for ip_data in data["data"].get("reportedAddress", []):
                formatted = self._format_ip_result(ip_data)
                if formatted:
                    results.append(formatted)

        return results

    @staticmethod
    def max_per_run() -> int:
        """``config.ABUSEIPDB_MAX_PER_RUN`` (default 10,000 addresses; ``0`` = the most one request
        returns, ``BLACKLIST_MAX_PER_REQUEST``)."""
        return source_run_cap("ABUSEIPDB_MAX_PER_RUN", 10000)

    def get_blacklist(
        self,
        confidence_minimum: int = 90,
        limit: Optional[int] = None,
        *,
        baseline: bool = False,
    ) -> List[Dict[str, Any]]:
        """
        Get AbuseIPDB blacklist (high-confidence abusive IPs).

        This is the primary feed collection method - gets the most
        actionable malicious IP addresses.

        Args:
            confidence_minimum: Minimum confidence score (25-100)
            limit: Maximum number of IPs to return (uses config if not set)
            baseline: Must match the parent collect() run so unlimited baseline
                does not get replaced by the incremental default here.

        Returns:
            List of indicator dicts ready for MISP
        """
        limit = resolve_collection_limit(limit, "abuseipdb", baseline=baseline)

        if not self.api_key:
            logger.warning("AbuseIPDB: No API key configured - cannot fetch blacklist")
            return []

        # 2026-10: the source's own cap (``EDGEGUARD_ABUSEIPDB_MAX_PER_RUN``, default 10,000) replaces
        # the generic incremental default, which asked for 200 addresses, so the stored copies of the
        # others were never reported again and aged while the blacklist still listed them. Still at
        # most one request per run (none when the answer fetched earlier on the same UTC day is
        # reused): the cap sets its ``limit``, at most BLACKLIST_MAX_PER_REQUEST. The daily and the
        # baseline runs therefore ask for the same parameters by default and share the cached answer.
        cap = lower_limit(limit, self.max_per_run())
        if cap is not None and cap > self.BLACKLIST_MAX_PER_REQUEST:
            logger.warning(
                "AbuseIPDB: the per-run cap of %d is above the %d addresses one blacklist request returns "
                "(BLACKLIST_MAX_PER_REQUEST); the request asks for %d",
                cap,
                self.BLACKLIST_MAX_PER_REQUEST,
                self.BLACKLIST_MAX_PER_REQUEST,
            )
        request_limit = self.BLACKLIST_MAX_PER_REQUEST if cap is None else min(cap, self.BLACKLIST_MAX_PER_REQUEST)
        params = {
            "confidenceMinimum": confidence_minimum,
            "limit": request_limit,
        }

        self._last_http_status = None
        data = self._load_blacklist_cache(params)
        if data is None:
            data = self._make_request(self.BLACKLIST_ENDPOINT, params)
            if data is None and self._last_http_status == 429:
                # The free tier allows only a few blacklist calls per day; a 429 means
                # today's quota is spent. Fail the task rather than report "no data".
                logger.error(
                    "AbuseIPDB: daily blacklist quota exhausted (429) — no cached blacklist available; "
                    "reporting as collector failure"
                )
                raise requests.exceptions.HTTPError("AbuseIPDB daily blacklist quota exhausted (429)")
            # 2026-10: only a non-empty answer is kept. An empty list reused for the rest of the
            # day would stop a manual rerun from fetching a fresh one.
            if isinstance(data, dict) and isinstance(data.get("data"), list) and data["data"]:
                self._save_blacklist_cache(params, data)

        listed = data.get("data") if isinstance(data, dict) else None
        if not isinstance(listed, list) and self._last_http_status not in (401, 403):
            # 2026-12-25: no address list is not an empty address list. A redirect, another 4xx, a page
            # that is not JSON or a body without ``data`` used to end as a run that found 0 addresses.
            # (401 / 403 stay the named skip in ``collect``.)
            raise UnexpectedFeedAnswer(
                "AbuseIPDB: no blacklist in the answer (HTTP %s)"
                % (self._last_http_status if self._last_http_status is not None else "none: no request was sent")
            )
        entries: List[Dict[str, Any]] = [e for e in listed if isinstance(e, dict)] if isinstance(listed, list) else []
        if len(entries) > request_limit:
            # An answer longer than the request keeps the addresses reported most recently, as the
            # other per-run caps keep the newest entries.
            logger.warning(
                "AbuseIPDB: the blacklist answer holds %d addresses, more than the %d requested; the %d "
                "reported most recently (lastReportedAt) are kept",
                len(entries),
                request_limit,
                request_limit,
            )
            entries = newest_first(entries, lambda entry: feed_time(entry.get("lastReportedAt")))[:request_limit]
        elif entries and len(entries) == request_limit:
            logger.info(
                "AbuseIPDB: the blacklist answer fills the request (%d addresses, EDGEGUARD_ABUSEIPDB_MAX_PER_RUN "
                "or the %d one request returns): the blacklist may list more, and AbuseIPDB chose which "
                "addresses fill it",
                request_limit,
                self.BLACKLIST_MAX_PER_REQUEST,
            )

        results = []
        for ip_data in entries:
            indicator = self._format_blacklist_result(ip_data)
            if indicator:
                results.append(indicator)

        logger.info(f"[FETCH] AbuseIPDB: Fetched {len(results)} IPs from blacklist (confidence ≥{confidence_minimum})")
        return results

    def _load_blacklist_cache(self, params: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Return the cached blacklist response for ``params`` if still reusable, else None.

        Reusable (2026-10): the same request parameters, a non-empty address list, fetched on the
        current UTC date and at most ``EDGEGUARD_ABUSEIPDB_BLACKLIST_CACHE_HOURS`` ago. AbuseIPDB
        counts its daily quota per UTC day, so an answer from an earlier day is never reused: the
        new day's quota allows a fresh request (a run at an unusual hour would otherwise make the
        next day's scheduled run skip its refresh).
        """
        max_hours = _blacklist_cache_hours()
        if max_hours <= 0:
            return None
        try:
            with open(_blacklist_cache_path(), encoding="utf-8") as fh:
                cached = json.load(fh)
            response = cached["response"]
            if cached["params"] != params or not isinstance(response.get("data"), list) or not response["data"]:
                return None
            fetched = datetime.fromtimestamp(float(cached["fetched_at"]), timezone.utc)
        except (OSError, OverflowError, ValueError, KeyError, TypeError, AttributeError):
            return None
        now = _cache_clock()
        age_hours = (now - fetched).total_seconds() / 3600.0
        if fetched.date() != now.date() or not 0 <= age_hours <= max_hours:
            logger.info(
                "AbuseIPDB: the cached blacklist was fetched %s (%.1fh ago), not on the current UTC quota day "
                "within %.1fh — requesting a fresh one",
                fetched.isoformat(timespec="seconds"),
                age_hours,
                max_hours,
            )
            return None
        logger.info(
            "AbuseIPDB: reusing the blacklist fetched %s (%.1fh old, same UTC quota day, max %.1fh) — "
            "no request sent, the daily blacklist quota is preserved",
            fetched.isoformat(timespec="seconds"),
            age_hours,
            max_hours,
        )
        return response

    def _save_blacklist_cache(self, params: Dict[str, Any], response: Dict[str, Any]) -> None:
        """Atomically persist a successful blacklist response; never fails collection."""
        if _blacklist_cache_hours() <= 0:
            return
        path = _blacklist_cache_path()
        tmp_path = None
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            fd, tmp_path = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".abuseipdb_blacklist_", suffix=".tmp")
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump({"fetched_at": _cache_clock().timestamp(), "params": params, "response": response}, fh)
            os.replace(tmp_path, path)
        except OSError as exc:
            logger.warning("AbuseIPDB: could not write blacklist cache %s: %s", path, exc)
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass

    def _format_ip_result(self, data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """
        Format single IP check result to EdgeGuard indicator format.

        Args:
            data: Raw AbuseIPDB data dict

        Returns:
            Formatted indicator dict or None
        """
        ip = data.get("ipAddress")
        if not ip:
            return None

        abuse_score = abuse_int(data.get("abuseConfidenceScore"), maximum=100)

        # Build metadata text for zone detection
        zone_parts = [
            data.get("isp", ""),
            data.get("countryCode", ""),
            data.get("usageType", ""),
            data.get("domain", ""),
        ]
        zone_text = " ".join(p for p in zone_parts if p)
        zones = detect_zones_from_text(zone_text) if zone_text else ["global"]

        # Aggregate unique abuse category IDs across all reports
        # AbuseIPDB category IDs: 3=Fraud, 4=DDoS, 5=FTP Brute-Force,
        # 11=Email Spam, 14=Port Scan, 15=Hacking, 18=Brute-Force,
        # 19=Bad Web Bot, 20=Exploited Host, 21=Web Spam, 22=SSH, 23=IoT
        all_categories: set[int] = set()
        for report in data.get("reports", [])[:5]:
            for cat_id in report.get("categories", []):
                all_categories.add(cat_id)

        result: Dict[str, Any] = {
            "indicator_type": "ipv4" if "." in ip else "ipv6",
            "value": ip,
            "zone": zones,
            "tag": "abuseipdb",
            "source": ["abuseipdb"],
            "first_seen": data.get("firstSeen", ""),
            "last_updated": datetime.now(timezone.utc).isoformat(),
            # 2026-11-07: a field the answer lacks stays None (it was 0, a score or count never reported);
            # without a score the item has no ``confidence_score`` and the writer's default applies.
            "abuse_confidence_score": abuse_score,
            "total_reports": abuse_int(data.get("totalReports")),
            "num_distinct_users": abuse_int(data.get("numDistinctUsers")),
            "last_reported": data.get("lastReportedAt", ""),
            "ip_country_code": country_code(data.get("countryCode")),
            "isp": data.get("isp", ""),
            "domain": data.get("domain", ""),
            "hostnames": data.get("hostnames", []),
            "usage_type": data.get("usageType", ""),
            "is_tor": data.get("isTor", False),
            "is_whitelisted": data.get("isWhitelisted", False),
            "reports": data.get("reports", [])[:5],  # Keep top 5 reports
            "abuse_categories": sorted(all_categories),
        }
        if abuse_score is not None:
            result["confidence_score"] = abuse_score / 100.0
        return result

    def _format_blacklist_result(self, data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """
        Format blacklist result to EdgeGuard indicator format.

        Args:
            data: Raw AbuseIPDB blacklist data dict

        Returns:
            Formatted indicator dict or None
        """
        ip = data.get("ipAddress")
        if not ip:
            return None

        # 2026-11-07: the score and the country as the answer gives them, or nothing. A missing score was
        # read as 0 (confidence 0.0, ``confidence:low``, "AbuseIPDB confidence: 0%"); the blacklist answer
        # carries no ``totalReports`` / ``numDistinctUsers``, so the zeros the item held for them are gone.
        abuse_score = abuse_int(data.get("abuseConfidenceScore"), maximum=100)
        country = country_code(data.get("countryCode"))

        # Readable summary; the MISP attribute carries the two facts as TF_META keys.
        description = "AbuseIPDB blacklist"
        if abuse_score is not None:
            description += f", confidence: {abuse_score}%"
        if country:
            description += f", Country: {country}"

        # Build metadata text for zone detection
        zone_parts = [
            data.get("isp", ""),
            country,
            data.get("usageType", ""),
            data.get("domain", ""),
        ]
        zone_text = " ".join(p for p in zone_parts if p)
        zones = detect_zones_from_text(zone_text) if zone_text else ["global"]

        # PR (S5) — Source-Truth Investigator audit: this branch
        # (blacklist endpoint) used to set ``first_seen = lastReportedAt``,
        # which is SEMANTICALLY WRONG — ``lastReportedAt`` is the date of
        # the MOST RECENT report (= last_seen), not the FIRST report.
        # The check endpoint (``_format_check_data`` above) correctly
        # uses ``firstSeen``; the blacklist endpoint doesn't expose that
        # field, so we leave ``first_seen`` UNSET entirely. parse_attribute's
        # source-truthful extractor will then see ``attr.first_seen=None``
        # and skip ``first_seen_at_source`` (NULL = "we don't know when
        # AbuseIPDB first saw this IP via blacklist endpoint" — honest
        # signal).
        #
        # PR (S5) (bugbot HIGH) follow-up: the previous attempt
        # set ``first_seen`` to wall-clock NOW "for back-compat". That was
        # wrong — it leaks through MISPWriter:664 → MISP attribute → the
        # extractor reads it back → AbuseIPDB IS on the reliable allowlist
        # → wall-clock NOW gets stored as first_seen_at_source. Today's
        # date masquerading as world-truth on every blacklist IP.
        # Fix: omit first_seen entirely. Honest NULL > misleading wall-clock.
        last_reported = data.get("lastReportedAt", "")
        item: Dict[str, Any] = {
            "indicator_type": "ipv4" if "." in ip else "ipv6",
            "value": ip,
            "zone": zones,
            "tag": "abuseipdb",
            "source": ["abuseipdb"],
            # first_seen INTENTIONALLY OMITTED — see comment above.
            "last_seen": last_reported,
            "last_updated": datetime.now(timezone.utc).isoformat(),
            "last_reported": data.get("lastReportedAt", ""),
            "description": description,
        }
        if abuse_score is not None:
            # Without a score the writer's default confidence applies (``confidence:medium``).
            item["confidence_score"] = abuse_score / 100.0
            # TF_META ``abuse_confidence_score``: AbuseIPDB's own 0-100 score, an int.
            item["abuse_confidence_score"] = abuse_score
        if country:
            # TF_META ``ip_country_code``: the country AbuseIPDB gives for the address. It is where the
            # address is, never a country the activity targets (never ``targeted_countries``).
            item["ip_country_code"] = country
        return item

    def collect(
        self,
        limit: Optional[int] = None,
        push_to_misp: bool = True,
        confidence_minimum: int = 90,
        baseline: bool = False,
        baseline_days: int = 365,
    ) -> Union[Dict[str, Any], List[Dict[str, Any]]]:
        """
        Main collection method - fetches AbuseIPDB blacklist.

        This is the primary entry point for feed collection.

        Args:
            limit: Maximum indicators to collect (uses config if not set)
            push_to_misp: Whether to push to MISP
            confidence_minimum: Minimum confidence score for blacklist (25-100)
            baseline: If True, do not substitute incremental default when limit is None
            baseline_days: Reserved for API consistency with other collectors

        Returns:
            Status dict if ``push_to_misp=True`` (Airflow), else list of indicators.
        """
        limit = resolve_collection_limit(limit, "abuseipdb", baseline=baseline)

        logger.info(f"[NET] AbuseIPDB: Starting collection (limit={limit}, min_confidence={confidence_minimum})")

        if not optional_api_key_effective(self.api_key, ABUSEIPDB_API_KEY_PLACEHOLDERS):
            logger.warning(
                "AbuseIPDB: No API key — skipping collection (optional source). "
                "Set ABUSEIPDB_API_KEY for blacklist feed; https://www.abuseipdb.com/api"
            )
            if push_to_misp:
                return make_status(
                    "abuseipdb",
                    True,
                    count=0,
                    failed=0,
                    skipped=True,
                    skip_reason="ABUSEIPDB_API_KEY not set (optional — https://www.abuseipdb.com/api)",
                    skip_reason_class="missing_abuseipdb_key",
                )
            return []

        # Fetch blacklist. Network exceptions (after @retry_with_backoff in
        # _make_request has exhausted its retries) propagate here — catch
        # them so the collector returns a PROPER failure status instead of
        # silent success. Before this fix, a connection error returned
        # success=True count=0 and Airflow never retried the task.
        try:
            results = self.get_blacklist(confidence_minimum=confidence_minimum, limit=limit, baseline=baseline)
        except requests.exceptions.RequestException as exc:
            logger.error(
                "AbuseIPDB: blacklist request failed (%s: %s) — reporting as collector failure",
                type(exc).__name__,
                exc,
            )
            if push_to_misp:
                return self._return_status(False, 0, error=f"{type(exc).__name__}: {exc}", failed=0)
            # Non-MISP caller expects a list; returning an empty list would
            # be indistinguishable from "no data today" so raise instead.
            raise

        if baseline and not results:
            logger.warning("AbuseIPDB baseline returned 0 items — verify API key")

        logger.info(f"[OK] AbuseIPDB: Collection complete - {len(results)} indicators")

        if push_to_misp:
            if not results and self._last_http_status in (401, 403):
                logger.warning("AbuseIPDB: API returned 401/403 — skipping as optional (check ABUSEIPDB_API_KEY)")
                return make_skipped_optional_source(
                    "abuseipdb",
                    skip_reason="AbuseIPDB rejected credentials (401/403)",
                    skip_reason_class="abuseipdb_auth_denied",
                )
            if not results:
                return self._return_status(True, 0, failed=0)
            success, failed = self.misp_writer.push_indicators(results, self.source_name)
            logger.info(f"[PUSH] AbuseIPDB: Pushed {success} to MISP ({failed} failed)")
            return status_after_misp_push("abuseipdb", len(results), success, failed)

        return results

    def _return_status(self, success: bool, count: int, error: str = None, failed: int = 0) -> Dict[str, Any]:
        return make_status("abuseipdb", success, count=count, failed=failed, error=error)

    def enrich_ip(self, ip_address: str) -> Optional[Dict[str, Any]]:
        """
        Enrich a single IP with AbuseIPDB data (for enrichment use).

        Args:
            ip_address: IP to enrich

        Returns:
            Enriched indicator dict or None
        """
        return self.check_ip(ip_address)

    def get_rate_limit_status(self) -> Dict[str, Any]:
        """
        Get current rate limit status.

        Returns:
            Dict with rate limit information
        """
        return {
            "requests_today": self.requests_today,
            "requests_per_day": self.REQUESTS_PER_DAY,
            "remaining_today": max(0, self.REQUESTS_PER_DAY - self.requests_today),
            "min_interval_seconds": self.MIN_INTERVAL_SECONDS,
            "has_api_key": bool(self.api_key),
        }


def collect_abuseipdb(
    push_to_misp: bool = True, limit: Optional[int] = None, confidence_minimum: int = 90
) -> Union[Dict[str, Any], List[Dict[str, Any]]]:
    """
    Convenience function to collect from AbuseIPDB.

    Args:
        push_to_misp: Whether to push to MISP
        limit: Maximum indicators to collect
        confidence_minimum: Minimum confidence score (25-100)

    Returns:
        Status dict if ``push_to_misp=True``, else list of indicators.
    """
    collector = AbuseIPDBCollector()
    return collector.collect(limit=limit, push_to_misp=push_to_misp, confidence_minimum=confidence_minimum)


def test():
    """Test AbuseIPDB collector"""
    print("=== Testing AbuseIPDB Collector ===")

    collector = AbuseIPDBCollector()

    # Check rate limit status
    status = collector.get_rate_limit_status()
    print(f"Rate limit status: {json.dumps(status, indent=2)}")

    if not collector.api_key:
        print("\n⚠️  No API key configured!")
        print("Set ABUSEIPDB_API_KEY environment variable")
        print("Get free API key at: https://www.abuseipdb.com/register")
        return

    # Test collection
    print("\n=== Testing Blacklist Collection ===")
    data = collector.collect(limit=10, push_to_misp=False, confidence_minimum=90)
    print(f"Collected: {len(data)} indicators")

    if data:
        print("\nSample indicator:")
        print(json.dumps(data[0], indent=2))

    # Test single IP check
    print("\n=== Testing Single IP Check ===")
    test_ip = "8.8.8.8"  # Google's DNS - likely not abusive
    result = collector.check_ip(test_ip)
    if result:
        print(f"IP {test_ip}:")
        print(json.dumps(result, indent=2))
    else:
        print(f"No data for {test_ip} (or rate limited)")


if __name__ == "__main__":
    test()
