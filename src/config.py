# EdgeGuard Prototype Configuration
import logging
import math
import os
import re
from datetime import datetime, timedelta, timezone
from typing import Dict, List, MutableMapping, Optional, Protocol

# Module-level logger for config-time diagnostics (env parsing warnings,
# bad-credentials path, etc.). Previously this module only used ad-hoc
# ``logging.getLogger(__name__)`` inline calls; PR-N6 R1 Bugbot added
# the proper WARNING output path for ``_bounded_env_float`` rejections,
# which needed a module-scope handle.
logger = logging.getLogger(__name__)

# Deployment environment
# ----------------------
# EdgeGuard can run in different environments (dev, stage, prod, edge, etc.).
# Use EDGEGUARD_ENV to signal the current environment in logs and any
# environment-specific configuration you layer on top.
#
# Examples:
#   export EDGEGUARD_ENV="dev"
#   export EDGEGUARD_ENV="prod"
#   export EDGEGUARD_ENV="edge"   # for edge devices / gateways
EDGEGUARD_ENV = os.getenv("EDGEGUARD_ENV", "dev")


def _require_env(name: str) -> str:
    """Fetch a required environment variable or raise a clear error.

    This is used for secrets that must never have in-code defaults
    (e.g. database passwords, API keys).
    """
    value = os.getenv(name)
    if not value:
        raise RuntimeError(f"Required environment variable {name} is not set.")
    return value


def _env_int(name: str, default: int) -> int:
    """Read an env var as int, falling back to *default* on missing or bad value."""
    raw = os.getenv(name)
    if not raw:
        return default
    try:
        return int(raw.strip())
    except (ValueError, TypeError):
        return default


def _env_float(name: str, default: float) -> float:
    """Read an env var as float, falling back to *default* on missing or bad value."""
    raw = os.getenv(name)
    if not raw:
        return default
    try:
        return float(raw.strip())
    except (ValueError, TypeError):
        return default


def _bounded_env_float(name: str, default: float, *, lo: float, hi: float) -> float:
    """PR-N6 hotfix #2 (audit 09, Bug Hunter H1): bounded + finite env
    float. The previous idiom ``max(0.1, _env_float(name, default))``
    had a latent bug: ``max(0.1, float('inf'))`` returns ``inf``,
    and NaN propagates silently through subsequent comparisons because
    ``nan < anything`` is always False. Downstream a zone-detection
    threshold of ``inf`` causes every weighted-score comparison to
    fail → every item routes to ``["global"]``, silently disabling
    the entire classification layer.

    This helper rejects NaN and ±inf explicitly via ``math.isfinite``
    (same approach as ``_bounded_float_env`` in PR-N4 round 5 for
    MISP backoff settings — see commit d9be313), and also clamps
    out-of-range values to the default with a WARN. ``lo``/``hi``
    form a hard safety envelope around the expected useful range.

    PR-N6 R1 Bugbot MED (2026-04-21): all three rejection paths now
    emit a ``logger.warning`` — matching the behaviour of the twin
    ``_bounded_float_env`` helper in ``misp_writer.py``. Pre-fix the
    docstring CLAIMED WARN-on-rejection but the implementation was
    silent, so an operator setting ``EDGEGUARD_ZONE_DETECT_THRESHOLD=inf``
    would silently fall back to the default with no log signal. For a
    security-critical classification threshold, silent config
    rejection is the worst outcome — the operator thinks their
    override is in effect while the code uses the default.
    """
    raw = os.getenv(name)
    if not raw:
        return default
    try:
        val = float(raw.strip())
    except (ValueError, TypeError):
        logger.warning("%s=%r is not a valid float; using default %.3f", name, raw, default)
        return default
    # NaN and ±inf must be rejected BEFORE the bounds check — NaN
    # compares False against everything, so a naive ``val < lo or val > hi``
    # guard passes NaN through. isfinite() rejects all three in one call.
    if not math.isfinite(val):
        logger.warning(
            "%s=%r resolved to non-finite value (NaN/±inf); using default %.3f",
            name,
            raw,
            default,
        )
        return default
    if val < lo or val > hi:
        logger.warning(
            "%s=%.3f is out of valid range [%.3f, %.3f]; using default %.3f",
            name,
            val,
            lo,
            hi,
            default,
        )
        return default
    return val


# Neo4j Connection
# --------------------
# Connection Types:
#   Local: bolt://localhost:7687 (default)
#   Remote: bolt://your-neo4j-server.com:7687
#
# For remote Neo4j, you can use:
#   - bolt://hostname:port (encrypted)
#   - bolt+routing://hostname:7687 (for clusters)
#
# Authentication:
#   - Username/Password (no in-code default password)
#   - Or use kerberos/tokens for enterprise
#
# Environment variables:
#   export NEO4J_URI="bolt://your-server.com:7687"
#   export NEO4J_USER="neo4j"
#   export NEO4J_PASSWORD="your-secure-password"  # REQUIRED
#   export NEO4J_DATABASE="neo4j"  # For Neo4j 5.x multi-database

NEO4J_URI = os.getenv("NEO4J_URI", "bolt://localhost:7687")
NEO4J_USER = os.getenv("NEO4J_USER", "neo4j")
# Password is required – fail fast if missing to avoid weak defaults
NEO4J_PASSWORD = _require_env("NEO4J_PASSWORD")
NEO4J_DATABASE = os.getenv("NEO4J_DATABASE", "neo4j")

# Connection Pool Settings
NEO4J_MAX_CONNECTION_LIFETIME = 3600  # seconds
NEO4J_MAX_CONNECTION_POOL_SIZE = 50

# API Keys (loaded from EdgeGuard keys)


def get_sector_cutoff_date(sector: str = "global") -> str:
    """Get cutoff date for a sector (ISO format).

    PR-M2 §4-F6: previously used ``months * 30`` days which is short by
    ~0.437 days per month — for the 24-month maximum this dropped CVEs
    in the oldest 10-day shoulder. Now uses the average-Gregorian-month
    factor so a 24-month window covers ~731 days (within 1 day of true
    2 calendar years; matches the audit's recommendation).
    """
    months = SECTOR_TIME_RANGES.get(sector, SECTOR_TIME_RANGES["global"])
    cutoff = datetime.now(timezone.utc) - timedelta(days=int(months * 30.437))
    return cutoff.strftime("%Y-%m-%d")


# PR #34 round 28 (cross-checker audit): deleted ``detect_zone_from_text``
# (singular). It returned the FIRST matching sector or the default — but every
# call site in production uses the PLURAL ``detect_zones_from_text`` (returns
# a list, supports multi-zone). The singular version had ZERO importers across
# src/, scripts/, dags/, tests/ — pure dead public API. A future contributor
# unaware of the deprecation could have grabbed it for "simple single-zone
# detection" and silently lost multi-zone semantics. Deleted to remove the
# trap.

# Minimum weighted score for a sector to count in ``detect_zones_from_text`` (per field).
# At default ``body`` weight 1.5, a single keyword match scores 1.5 — so 2.0 wrongly required
# two matches for typical CVE/feed sentences.
#
# PR-N6 hotfix #2 (audit 09, Bug Hunter H1): use ``_bounded_env_float``
# to reject NaN, ±inf, and out-of-range values with a fallback to the
# default. Pre-fix ``max(0.1, _env_float(..., 1.5))`` let ``inf`` slip
# through (max(0.1, inf) == inf) → every weighted score fell below
# threshold → every item routed to ``["global"]``, silently disabling
# the entire zone-classification layer. Bounds: [0.1, 100.0] covers
# "effectively disabled at 100" down to "everything matches at 0.1".
ZONE_DETECT_THRESHOLD = _bounded_env_float("EDGEGUARD_ZONE_DETECT_THRESHOLD", 1.5, lo=0.1, hi=100.0)

# Minimum combined score in ``detect_zones_from_item`` after multi-field accumulation.
# Same PR-N6 bounds rationale as ``ZONE_DETECT_THRESHOLD``.
ZONE_ITEM_COMBINED_THRESHOLD = _bounded_env_float("EDGEGUARD_ZONE_ITEM_THRESHOLD", 1.5, lo=0.1, hi=100.0)


# NEGATIVE KEYWORDS — explicit exclusions, stronger than positive matches. Applied per field by
# ``detect_zones_from_text`` and once more by ``detect_zones_from_item`` over the concatenated
# text of every scanned field (Bugbot on PR #137: a per-field exclusion cannot cancel a vendor
# hit that sits in another field, e.g. CPE vendor ``siemens`` in ``comment`` with
# "Healthineers" only in the description).
SECTOR_NEGATIVE_KEYWORDS: dict = {
    "healthcare": [
        "not healthcare",
        "no healthcare",
        "except hospital",
        "excluding medical",
        "non-medical",
        "non-hospital",
        "unrelated to healthcare",
    ],
    "energy": [
        "not energy",
        "no energy",
        "except power",
        "excluding grid",
        "non-energy",
        "non-grid",
        "unrelated to energy",
        # 2026-10 sector-focus build: the energy vocabulary now carries ICS vendor names, and
        # a vendor can have non-OT product lines — "Siemens Healthineers" is a healthcare
        # vendor whose prose (and CPE vendor token) contains "siemens".
        "healthineers",
        "siemens healthineers",
    ],
    "finance": [
        "not finance",
        "no finance",
        "except bank",
        "excluding payment",
        "non-financial",
        "non-banking",
        "unrelated to finance",
    ],
}
_SECTOR_NEGATIVE_PATTERNS: dict = {
    zone: [re.compile(r"\b" + re.escape(kw) + r"\b") for kw in kws] for zone, kws in SECTOR_NEGATIVE_KEYWORDS.items()
}


def _excluded_sectors(text_lower: str) -> set:
    """Sectors explicitly excluded by a negative keyword anywhere in ``text_lower``."""
    return {zone for zone, pats in _SECTOR_NEGATIVE_PATTERNS.items() if any(p.search(text_lower) for p in pats)}


def detect_zones_from_text(text: str, default_zone: str = "global", context: str = "body") -> list:
    """Detect sectors from text using CONSERVATIVE weighted scoring.

    Args:
        text: Text to analyze (malware name, description, etc.)
        default_zone: Default zone if no match (default: "global")
        context: Where this text comes from - "title", "alias", "description", "tag", "body"
                 Title/aliases get higher weight, tags get lower weight

    Returns:
        List of zone names (e.g., ['finance', 'healthcare'] or ['global'] if no match)
    """
    if not text:
        return [default_zone]

    # Context weight: title/alias = 3x, description = 2x, tags/body = 1x
    context_weights = {
        "title": 3.0,
        "alias": 3.0,
        "name": 3.0,
        "description": 2.0,
        "body": 1.5,
        "tag": 1.0,
        "default": 1.0,
    }
    weight = context_weights.get(context, context_weights["default"])

    score_threshold = ZONE_DETECT_THRESHOLD

    text_lower = text.lower()
    sector_scores = {zone: 0.0 for zone in SECTOR_KEYWORDS}

    excluded_sectors = _excluded_sectors(text_lower)

    # Positive keyword matching with weights (pre-compiled patterns)
    for zone, patterns in _SECTOR_PATTERNS.items():
        if zone in excluded_sectors:
            continue

        for pattern in patterns:
            matches = len(pattern.findall(text_lower))
            if matches > 0:
                sector_scores[zone] += matches * weight

    # Filter sectors by score threshold
    matched_sectors = [zone for zone, score in sector_scores.items() if score >= score_threshold]

    # Filter against the canonical zone whitelist before returning.
    valid = [z for z in matched_sectors if z in VALID_ZONES]
    return valid if valid else [default_zone]


def detect_zones_from_item(item: dict) -> list:
    """Detect zones from a full item with multiple text fields.

    This function analyzes multiple fields with different weights:
    - name/aliases: highest weight (primary identity)
    - title: high weight
    - description: medium weight
    - tags: lower weight (often noisy)

    Args:
        item: Dict with keys like 'name', 'description', 'tags', 'alias', etc.

    Returns:
        List of zone names
    """
    if not item:
        return ["global"]

    combined_scores = {zone: 0.0 for zone in SECTOR_KEYWORDS}

    # Priority 1: name/alias (highest weight - primary identity)
    for field in ["name", "alias", "aliases", "family"]:
        if field in item and item[field]:
            zones = detect_zones_from_text(str(item[field]), context="name")
            if zones != ["global"]:
                for z in zones:
                    combined_scores[z] += 3.0

    # Priority 2: title/info
    for field in ["title", "info", "event_name"]:
        if field in item and item[field]:
            zones = detect_zones_from_text(str(item[field]), context="title")
            if zones != ["global"]:
                for z in zones:
                    combined_scores[z] += 2.5

    # Priority 3: description
    for field in ["description", "comment", "detail"]:
        if field in item and item[field]:
            zones = detect_zones_from_text(str(item[field]), context="description")
            if zones != ["global"]:
                for z in zones:
                    combined_scores[z] += 1.5

    # Priority 4: tags (lowest weight - often noisy)
    if "tags" in item and item["tags"]:
        tags_text = " ".join(str(t) for t in item["tags"])
        zones = detect_zones_from_text(tags_text, context="tag")
        if zones != ["global"]:
            for z in zones:
                combined_scores[z] += 0.5

    # Item-level exclusion: a negative keyword found in ANY scanned field cancels that sector,
    # even when the positive hit sits in another field (CPE vendor token vs. description).
    all_text = " ".join(
        str(item[f])
        for f in (
            "name",
            "alias",
            "aliases",
            "family",
            "title",
            "info",
            "event_name",
            "description",
            "comment",
            "detail",
        )
        if item.get(f)
    )
    if item.get("tags"):
        all_text += " " + " ".join(str(t) for t in item["tags"])
    for zone in _excluded_sectors(all_text.lower()):
        combined_scores[zone] = 0.0

    threshold = ZONE_ITEM_COMBINED_THRESHOLD
    max_score = max(combined_scores.values()) if combined_scores else 0

    if max_score < threshold:
        return ["global"]

    # Only return sectors within 50% of max score (prevents weak matches)
    matched = [s for s, score in combined_scores.items() if score >= max_score * 0.5 and score >= threshold]

    # PR-N6 hotfix #1 (audit 09, Bug Hunter H3 / Cross-Checker F1):
    # filter through VALID_ZONES before returning. ``detect_zones_from_text``
    # already does this at line 208, but this function historically
    # did NOT — relying on the implicit invariant
    # ``set(SECTOR_KEYWORDS.keys()) <= VALID_ZONES``. Two unrelated
    # constants maintained separately is a latent drift risk: the
    # moment someone adds a key to ``SECTOR_KEYWORDS`` without
    # updating ``VALID_ZONES``, this function would emit a zone string
    # that breaks every downstream consumer (Neo4j ``n.zone`` queries,
    # STIX label matching, GraphQL enum validation). Explicit filter
    # makes the invariant load-bearing.
    matched = [z for z in matched if z in VALID_ZONES]

    return matched if matched else ["global"]


# MISP Configuration
# ------------------
# MISP API Key
# ------------
# To get your API key:
#   1. Log in to MISP at https://your-misp-server
#   2. Go to: Administration > Users > Your Profile
#   3. Click "Authentication Keys"
#   4. Add new key
#   5. Copy the key (shown once)
#
# The key is used for:
#   - Reading events
#   - Writing events
#   - Searching attributes
#
MISP_URL = os.getenv("MISP_URL", "https://localhost:8443")
# MISP API key is required for any real deployment; no in-code default.
MISP_API_KEY = _require_env("MISP_API_KEY")
_MISP_KEY_PLACEHOLDERS = {"your-misp-api-key-here", "changeme", "YOUR_API_KEY_HERE"}
if MISP_API_KEY in _MISP_KEY_PLACEHOLDERS:
    raise RuntimeError(
        f"MISP_API_KEY is still a placeholder ('{MISP_API_KEY[:12]}…'). Set a real key in .env — see .env.example."
    )

# When MISP is reached via Docker DNS / IP (e.g. http://misp_misp_1) but Apache's
# ServerName is different (e.g. misp-edgeguard), set this to the vhost name so the
# HTTP Host header matches what the web server expects. Read at call time (not only
# at import) so tests and late env updates work.
#   export EDGEGUARD_MISP_HTTP_HOST=misp-edgeguard


class _SessionLike(Protocol):
    # Read-only property → the attribute is COVARIANT. requests 2.34.2 ships
    # py.typed and types ``Session.headers`` as ``CaseInsensitiveDict[str]`` (a
    # ``MutableMapping[str, str]`` *subtype*); an invariant *mutable attribute*
    # would reject it (the type-check drift that broke CI's mypy job).
    # ``apply_misp_http_host_header`` only mutates the mapping
    # (``session.headers["Host"] = ...``) and never reassigns it, so a read-only
    # property is sufficient and keeps ``requests.Session`` structurally matching.
    @property
    def headers(self) -> MutableMapping[str, str]: ...


def get_edgeguard_misp_http_host() -> str:
    """Return MISP HTTP Host override from EDGEGUARD_MISP_HTTP_HOST, or empty string."""
    return os.getenv("EDGEGUARD_MISP_HTTP_HOST", "").strip()


def apply_misp_http_host_header(session: _SessionLike) -> None:
    """Set ``Host`` on a ``requests.Session`` (or similar) used for MISP REST calls."""
    host = get_edgeguard_misp_http_host()
    if host:
        session.headers["Host"] = host


def misp_http_headers_for_pymisp() -> Optional[Dict[str, str]]:
    """Return ``http_headers`` for :class:`pymisp.PyMISP` when Host must differ from URL."""
    host = get_edgeguard_misp_http_host()
    if not host:
        return None
    return {"Host": host}


# SSL/TLS Verification
# -------------------
# When SSL_VERIFY = True (the default):
#   - Validates the server certificates of MISP and the HTTPS feeds
#   - Prevents man-in-the-middle attacks
#   - Requires a certificate the trust bundle accepts (not self-signed)
#
# When SSL_VERIFY = False:
#   - Accepts self-signed certificates
#   - For a development MISP only; INSECURE for production
#
# Set via environment: EDGEGUARD_SSL_VERIFY (alias SSL_VERIFY, read only when
# EDGEGUARD_SSL_VERIFY is unset or blank). Surrounding ASCII whitespace ignored,
# case-insensitive: true/1/yes/on verify, false/0/no/off do not, unset or blank
# verifies, and any other value verifies with one WARNING (fail-closed). The rule lives in
# ``tls_verify``, which the scripts that do not load this module use as well.
# ``SSL_CERT_VERIFY`` is not read by EdgeGuard.
from tls_verify import edgeguard_ssl_verify_from_env  # noqa: E402

SSL_VERIFY = edgeguard_ssl_verify_from_env()


# PR-N24 audit HIGH (proactive 2026-04-22): single source of truth for
# "is this a production env?". Originally added in PR-N23 BLOCKER #5
# inside ``src/graphql_api.py`` (as ``_is_prod_env``), but ``src/query_api.py``
# was NOT updated and still used the pre-N23 fails-open ``_ENV == "prod"``
# pattern — splitting prod/dev security state across the two API surfaces
# (Maintainer Dev + Integration agents both flagged this; Devil's Advocate
# called it out as a scope-gap of the N23 "single source of truth" claim).
#
# Lifting the canonical check here so BOTH ``graphql_api.py`` and
# ``query_api.py`` import the SAME function and can never disagree on
# the prod/non-prod classification. Any future API surface that needs
# the same gate must import from here.
#
# Contract (matches ``src/graphql_api.py:_is_prod_env`` exactly):
#   - Both env vars unset / empty → True (secure default)
#   - EDGEGUARD_ENV in {dev, development, local, staging, test} → False
#   - Anything else (prod, production, prd, typos, unrecognized) → True
def is_production_env() -> bool:
    """Canonical project-wide "is this a production env?" check.

    Fail-closed default: unset / empty / typo → prod.

    The non-prod allowlist is explicit and exhaustive. Anything not in
    the allowlist is treated as prod. This means an operator typo like
    ``EDGEGUARD_ENV=production`` or ``EDGEGUARD_ENV=Dev`` correctly
    treats the deployment as prod (introspection blocked, API key
    required, etc.) instead of silently falling open.
    """
    raw = (os.getenv("EDGEGUARD_ENV") or "").strip().lower()
    _NON_PROD_ENVS = frozenset({"dev", "development", "local", "staging", "test"})
    return raw not in _NON_PROD_ENVS


# Module-level convenience constant — read once at import time.
# Callers that need to re-evaluate after env mutation (e.g. tests
# using monkeypatch.setenv) should call ``is_production_env()`` directly.
IS_PROD = is_production_env()


def _env_bool(name: str, default: str = "true") -> bool:
    raw = os.getenv(name, default)
    return str(raw).strip().lower() in ("1", "true", "yes", "on")


# ---------------------------------------------------------------------------
# Known-exploited CVEs outside the baseline window (2026-10)
# ---------------------------------------------------------------------------
# A CISA KEV entry is a CVE known to be exploited, so its age is no reason to leave it out.
# Windowing KEV by ``dateAdded`` and NVD by publication date dropped CVEs such as Log4Shell
# (published and added 2021-12) from a 730-day baseline, and with them the CVE nodes that
# exploitation claims attach to: on the 730-day graph of 2026-10-14, 90 of the 162 CVEs named
# in curated or observed exploitation claims had a node, 144 of the 162 are on KEV. Read per
# call so Airflow tasks and tests pick up the environment at run time.
_CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
NVD_EXTRA_CVE_IDS_MAX = 2000


def kev_baseline_whole_catalogue() -> bool:
    """``EDGEGUARD_KEV_BASELINE_WHOLE_CATALOGUE`` (default true): a KEV run takes every entry.

    Since 2026-10 every KEV run, not only a baseline, compares the whole catalogue with the stored MISP
    copies. ``false`` restores the ``dateAdded`` window of the baseline length (a baseline's
    ``baseline_days``, ``EDGEGUARD_BASELINE_DAYS`` for the other runs).
    """
    return _env_bool("EDGEGUARD_KEV_BASELINE_WHOLE_CATALOGUE", "true")


# ---------------------------------------------------------------------------
# CISA KEV revisions (2026-10)
# ---------------------------------------------------------------------------
# CISA revises catalogue entries in place (ransomware use Unknown → Known, a moved due date, a
# rewritten description) and gives no per-entry modification date. Every KEV run therefore
# compares the whole catalogue with EdgeGuard's stored MISP copies: a CVE MISP lacks is added, a
# stored copy that differs is edited in place (``collectors.vulnerability_update``). Before, an
# incremental run took only the entries added within the last 30 days and MISPWriter dropped every
# entry MISP already held as a duplicate, so no revision reached MISP or the graph; every revision
# measured between 2026-05-22 and 2026-10-16 hit an entry older than 30 days.


def kev_update_existing() -> bool:
    """``EDGEGUARD_KEV_UPDATE_EXISTING`` (default true): a KEV run edits the stored MISP copy of a
    catalogue entry when CISA's entry changed. ``false`` leaves stored copies as they are; entries
    MISP lacks are still added."""
    return _env_bool("EDGEGUARD_KEV_UPDATE_EXISTING", "true")


def kev_max_edits_per_run() -> int:
    """``EDGEGUARD_KEV_MAX_EDITS_PER_RUN`` (default 500, at least 1): stored KEV copies one run edits
    at most. The rest are deferred, not failed: the comparison is stateless, so the next run plans
    them again. Additions are not capped (the catalogue holds about 1,800 entries); a run's explicit
    limit lowers this cap and cuts the additions."""
    return max(1, _env_int("EDGEGUARD_KEV_MAX_EDITS_PER_RUN", 500))


def nvd_baseline_kev_sweep() -> bool:
    """``EDGEGUARD_NVD_BASELINE_KEV_SWEEP`` (default true): a baseline also fetches the NVD record
    of every KEV CVE (NVD ``hasKev``), whatever its publication date — CVSS, CWE and references
    for the KEV CVE nodes."""
    return _env_bool("EDGEGUARD_NVD_BASELINE_KEV_SWEEP", "true")


def nvd_extra_cve_ids() -> List[str]:
    """``EDGEGUARD_NVD_EXTRA_CVE_IDS``: CVE ids a baseline fetches from NVD by id, whatever their
    publication date (separated by commas, semicolons or whitespace).

    For CVEs a curated package or an analyst question names that are neither on KEV nor inside
    the baseline window. Invalid tokens are reported and skipped; duplicates are dropped; at most
    ``NVD_EXTRA_CVE_IDS_MAX`` ids are taken (one NVD request each).
    """
    raw = (os.getenv("EDGEGUARD_NVD_EXTRA_CVE_IDS") or "").strip()
    ids: List[str] = []
    rejected: List[str] = []
    for token in re.split(r"[\s,;]+", raw):
        if not token:
            continue
        cve_id = token.strip().upper()
        if _CVE_ID_RE.match(cve_id):
            if cve_id not in ids:
                ids.append(cve_id)
        else:
            rejected.append(token)
    if rejected:
        logger.warning(
            "EDGEGUARD_NVD_EXTRA_CVE_IDS: %d token(s) are not CVE ids and were skipped: %s",
            len(rejected),
            ", ".join(rejected[:10]),
        )
    if len(ids) > NVD_EXTRA_CVE_IDS_MAX:
        logger.warning("EDGEGUARD_NVD_EXTRA_CVE_IDS: %d ids, taking the first %d", len(ids), NVD_EXTRA_CVE_IDS_MAX)
        ids = ids[:NVD_EXTRA_CVE_IDS_MAX]
    return ids


# ---------------------------------------------------------------------------
# NVD incremental runs (2026-10)
# ---------------------------------------------------------------------------
# An incremental NVD run reads every CVE NVD modified since a stored cursor (``lastModified``),
# adds the CVEs MISP does not hold yet and edits the MISP attribute of a CVE it holds when NVD's
# data for it changed. Before, a run took the newest N records by publication date (N =
# EDGEGUARD_INCREMENTAL_LIMIT, 200): over the 30 days to 2026-10-14 that missed 37% of new CVEs,
# and no NVD update to a CVE already in MISP reached MISP. Read per call so Airflow tasks and tests
# pick up the environment at run time.


def nvd_incremental_days() -> int:
    """``EDGEGUARD_NVD_INCREMENTAL_DAYS`` (default 14): how far back an incremental run reads when
    no cursor is stored (after a wipe, or on a deployment that never stored one). 1 to 3,650; a
    reach beyond 120 days is read in spans of at most 120 days."""
    return max(1, min(3650, _env_int("EDGEGUARD_NVD_INCREMENTAL_DAYS", 14)))


def nvd_cursor_overlap_seconds() -> int:
    """``EDGEGUARD_NVD_CURSOR_OVERLAP_SEC`` (default 3600, at least 60): how much earlier than the
    stored cursor a run starts reading, so a record NVD lists late, or stamps with a clock behind the
    worker's, is still read. Records read twice compare as unchanged and cost no MISP write."""
    return max(60, _env_int("EDGEGUARD_NVD_CURSOR_OVERLAP_SEC", 3600))


def nvd_max_per_run() -> int:
    """``EDGEGUARD_NVD_MAX_PER_RUN`` (default 5000): MISP writes (new CVEs added plus stored CVEs
    edited) one incremental run makes at most. A run that reaches it stops at that record and moves
    the cursor only that far; the next run continues there."""
    return max(1, _env_int("EDGEGUARD_NVD_MAX_PER_RUN", 5000))


def nvd_update_existing() -> bool:
    """``EDGEGUARD_NVD_UPDATE_EXISTING`` (default true): an incremental run edits the MISP attribute
    of a CVE MISP already holds when NVD's data for it changed. ``false`` leaves stored CVEs as they
    are; new CVEs are still added."""
    return _env_bool("EDGEGUARD_NVD_UPDATE_EXISTING", "true")


# MISP push: prefetch existing (type, value) per target event to skip duplicates (reruns + overlap).
MISP_PREFETCH_EXISTING_ATTRS = _env_bool("EDGEGUARD_MISP_PREFETCH_EXISTING_ATTRS", "true")

# PR-F7 (Issue #61 quick-fix): also prefetch existing (type, value) ACROSS all
# EdgeGuard MISP events for the same source — catches duplicates that the
# per-event prefetch misses when a source's data lands in multiple events
# (different push-day → different ``EdgeGuard-{source}-{date}`` event ID).
# Bravo's 2026-04-19 incident: 72,479 CVEs duplicated between event 19 + 20
# because both runs pushed on different UTC days. With this enabled, the
# second run sees the first run's CVEs already exist (under any source-tagged
# event) and skips them — saves MISP storage AND avoids the per-event size
# cost that triggers HTTP 500s on big events.
#
# Event size is bounded by MISPWriter's event split (EDGEGUARD_MISP_EVENT_SPLIT_ABOVE,
# -part<N>; not OTX); with the split, this listing also dedups across the parts of
# a day (without it the writer lists the other parts). Default ON — operators on small
# MISP installs (where the cross-event prefetch query is cheap) get
# protection out-of-the-box; operators on huge installs can disable if
# the prefetch query becomes the slow part of a baseline.
MISP_CROSS_EVENT_DEDUP = _env_bool("EDGEGUARD_MISP_CROSS_EVENT_DEDUP", "true")


# Re-reported indicators (2026-10). The cross-event prefetch above drops every indicator a source
# already holds in MISP, so an IOC a feed keeps listing was never written again: the incremental
# sync reads only attributes whose MISP timestamp moved, ``Indicator.last_updated`` stayed at the
# first import, and ``decay_ioc_confidence`` lowered the node at 90 / 180 days and retired it at
# 365 while the feed still listed it. ``MISPWriter.push_items`` now edits the stored attribute when
# the source reports the indicator again and MISP last wrote it longer ago than the interval
# below; the edit moves MISP's timestamp and keeps the source's dates (see
# ``MISPWriter._refresh_stored_copies``). Read per call so Airflow tasks and tests pick up the
# environment at run time. Since 2026-10-16 an indicator ages from its source's own last-report date
# capped at MISP's timestamp (``indicator_aging``; the timestamp when the source gives no date), so
# the edit moves the indicator's age only when the source's date moved, or, without one, to the
# time of the edit; an indicator re-reported within the interval keeps its older date until the
# interval has passed.


def misp_refresh_last_seen_days() -> int:
    """``EDGEGUARD_MISP_REFRESH_LAST_SEEN_DAYS`` (default 30; ``0`` = no refresh): a re-reported
    indicator whose stored copy MISP last wrote (attribute ``timestamp``) more than this many days
    ago is edited once: its ``last_seen`` becomes the source's claim when that is later than the
    stored one and otherwise stays as it is, and MISP stamps the attribute anew. The edit resets
    the timestamp the decision reads, so a copy is edited at most once per interval; 30 days stays
    well inside the first aging tier (90 days, ``EDGEGUARD_AGING_TIER_DAYS``)."""
    return max(0, _env_int("EDGEGUARD_MISP_REFRESH_LAST_SEEN_DAYS", 30))


def misp_refresh_max_per_run() -> int:
    """``EDGEGUARD_MISP_REFRESH_MAX_PER_RUN`` (default 2000; ``0`` = no cap): attribute edits one
    ``push_items`` call makes at most for re-reported indicators, the longest unwritten first. Each
    is one MISP request; the rest wait for a later run that reports them again."""
    return max(0, _env_int("EDGEGUARD_MISP_REFRESH_MAX_PER_RUN", 2000))


def misp_refresh_max_seconds() -> int:
    """``EDGEGUARD_MISP_REFRESH_MAX_SECONDS`` (default 600; ``0`` = no limit): wall-clock time one
    ``push_items`` call spends on refresh edits at most. No edit starts after it is spent; the rest
    wait for a later run. 10 minutes is a sixth of the shortest collector task limit (1 hour:
    ``collect_otx``, ``collect_cisa``, ``collect_virustotal``). An edit in flight is not
    interrupted, so a run can exceed it by one edit's attempts (``MISPWriter._post_with_retries``:
    three, with a 600 s read timeout each)."""
    return max(0, _env_int("EDGEGUARD_MISP_REFRESH_MAX_SECONDS", 600))


# 2026-11-03: the bounds of the two caps on the time a MISP push spends on a failing MISP (below).
MISP_PUSH_MAX_FAILING_SEC_HI = 86400.0


def misp_push_max_failing_seconds(baseline: bool = False) -> float:
    """``EDGEGUARD_MISP_PUSH_MAX_FAILING_SEC`` (default 900; ``0`` = no cap), or for the baseline's writer
    ``EDGEGUARD_MISP_PUSH_MAX_FAILING_SEC_BASELINE`` (default 3600; ``0`` = no cap): the longest one
    ``MISPWriter.push_items`` call (2026-11-03) or ``push_reports`` call (2026-11-07, checked before each record)
    goes on while MISP keeps failing; it never cuts a request short, and
    slow event and part lookups, a new part's creation, the listings and the refresh are not cut at it
    (docs/MISP_TUNING.md). The time is the wall time from the start of the first request that fails
    (a batch answered HTTP 429 or 5xx, a timeout or a connection error, a failed event lookup) and includes the
    back-off, ``Retry-After``, throttle and cooldown waits that follow; a batch MISP answers ends it, and so does
    the day's event lookup when it returns; the next failure starts it again. When it is spent the push stops: the
    items not sent count as failed, and the run goes on (``[MISP-PUSH-STOPPED]``). 15 minutes is a quarter of
    ``collect_otx``'s limit (1 hour); the baseline's writer takes 60 minutes, less when its task ends sooner.
    An empty value is unset; a value that is not a number, not finite or outside [0, 86400] uses the default
    with a WARNING."""
    if baseline:
        return _bounded_env_float(
            "EDGEGUARD_MISP_PUSH_MAX_FAILING_SEC_BASELINE", 3600.0, lo=0.0, hi=MISP_PUSH_MAX_FAILING_SEC_HI
        )
    return _bounded_env_float("EDGEGUARD_MISP_PUSH_MAX_FAILING_SEC", 900.0, lo=0.0, hi=MISP_PUSH_MAX_FAILING_SEC_HI)


# OTX incremental: first-run / no-checkpoint lookback; overlap subtracted from stored cursor to avoid gaps.
OTX_INCREMENTAL_LOOKBACK_DAYS = _env_int("EDGEGUARD_OTX_INCREMENTAL_LOOKBACK_DAYS", 3)
OTX_INCREMENTAL_OVERLAP_SEC = _env_int("EDGEGUARD_OTX_INCREMENTAL_OVERLAP_SEC", 300)
OTX_INCREMENTAL_MAX_PAGES = _env_int("EDGEGUARD_OTX_INCREMENTAL_MAX_PAGES", 25)
# Baseline page ceiling (2026-10): each page is ``limit`` pulses; the loop also stops after three
# consecutive empty pages, so this only caps a very large modified-since window.
OTX_BASELINE_MAX_PAGES = _env_int("EDGEGUARD_OTX_BASELINE_MAX_PAGES", 200)


def otx_retry_per_run() -> int:
    """``EDGEGUARD_OTX_RETRY_PER_RUN`` (default 50; ``0`` = no fetches by id): the pulses of the OTX retry list a
    scheduled run fetches by id (``/api/v1/pulses/{id}``) and pushes again, those tried longest ago first. A
    pulse goes on the list when the writer lists one of its items as unstored and the cursor moves on
    (``otx_collector``, 2026-11-02). Counted apart, the same number bounds the pulses whose report record waits
    on ``report_pending`` (2026-11-07): every OTX run that pushes, a baseline included, fetches those by id for
    their records only (their items are not pushed again), and none once the retry list's fetches stopped.
    Each fetch is one OTX request with a 2 s pause after it, as between page requests (OTX allows about 30 a
    minute): at the default a scheduled run adds at least 100 s of pauses for the retry list and up to another
    100 s for ``report_pending``, a baseline only the latter; ``collect_otx`` has a limit of 1 hour. With ``0``
    a pending record is pushed again only when a run's window reads its pulse, and it is not given up by age
    before a push tries it. The pulses of the retry list are pushed after the window's push, each in batches of
    its own, within ``EDGEGUARD_OTX_RETRY_MAX_SECONDS``."""
    return max(0, _env_int("EDGEGUARD_OTX_RETRY_PER_RUN", 50))


def otx_retry_max_seconds() -> int:
    """``EDGEGUARD_OTX_RETRY_MAX_SECONDS`` (default 600, at least 1): wall-clock time a scheduled OTX run spends
    at most on pushing the pulses of its retry list (2026-11-02), counted from the start of that push, which
    follows the window's push: its event lookup and listings, its batches with their throttle pauses, back-off
    cooldowns and HTTP 5xx retries, and its refresh edits. No batch starts once a throttle pause or cooldown
    due before it would end at or after the limit, and no refresh edit starts after it; the pulses whose items
    were not sent keep their entries unchanged and are pushed first by the next run. A batch already sent is
    not interrupted, so the push can exceed the limit by one batch's attempts (``MISPWriter._push_batch``:
    four, with 70 s of pauses between them after HTTP 5xx). 10 minutes is a sixth of the task's limit (1
    hour), as for ``EDGEGUARD_MISP_REFRESH_MAX_SECONDS``."""
    return max(1, _env_int("EDGEGUARD_OTX_RETRY_MAX_SECONDS", 600))


def otx_retry_max_days() -> int:
    """``EDGEGUARD_OTX_RETRY_MAX_DAYS`` (default 7, at least 1): a pulse still on the OTX retry list this many
    days after its first failure is given up once a run has tried it past that deadline: it leaves the list
    with an ERROR (``[OTX-RETRY-GAVE-UP]``) and counts in ``edgeguard_otx_retry_given_up_total``. A baseline whose
    window reaches its ``modified`` collects it again."""
    return max(1, _env_int("EDGEGUARD_OTX_RETRY_MAX_DAYS", 7))


def otx_retry_max_pulses() -> int:
    """``EDGEGUARD_OTX_RETRY_MAX_PULSES`` (default 1000, at least 1): the most pulses the OTX retry list holds;
    beyond it the pulses that first failed longest ago are given up as after ``EDGEGUARD_OTX_RETRY_MAX_DAYS``,
    when the run writes the pulses its window's push added, before the pulses of the list are pushed, so a run
    that raises or is killed during that push leaves no longer list. The list lives in the incremental state
    file (``checkpoints/baseline_checkpoint.json``, written with ``json.dump(..., indent=2)``): an entry takes
    about 490 bytes of it and at most 2,000 (``otx_collector._RETRY_ENTRY_MAX_BYTES``), so the list at most 2 MB
    at the default."""
    return max(1, _env_int("EDGEGUARD_OTX_RETRY_MAX_PULSES", 1000))


# Report records (2026-11-07, ``src/report_records.py``): one MISP Event Report per OTX pulse and per CISA ICS
# advisory, written by ``MISPWriter.push_reports``. Read per call so Airflow tasks and tests pick up the
# environment at run time.
REPORT_MAX_INDICATORS_HI = 20000


def report_max_indicators() -> int:
    """``EDGEGUARD_REPORT_MAX_INDICATORS`` (default 2000, 0 to 20,000): the indicators an OTX report record lists,
    the first in (MISP type, value) order; ``indicator_count`` keeps the pulse's exact total. A record lists at most
    this many (7 pulses of the 730-day test graph list more, the largest 29,932), so a report stays small in every
    answer that carries its event's reports. A value outside the range is clamped to it; a value that is not a
    whole number uses the default."""
    return max(0, min(REPORT_MAX_INDICATORS_HI, _env_int("EDGEGUARD_REPORT_MAX_INDICATORS", 2000)))


def misp_report_throttle_seconds() -> float:
    """``EDGEGUARD_MISP_REPORT_THROTTLE_SEC`` (default 0.1, 0 to 60): the pause between two records of one
    ``MISPWriter.push_reports`` call. Each record costs one request (the add), and more when MISP holds the report
    already (a view, an edit, tag changes); on MISP 2.5.50 an add took 0.23 to 0.54 s. A value that is not a
    number, not finite or outside [0, 60] uses the default with a WARNING."""
    return _bounded_env_float("EDGEGUARD_MISP_REPORT_THROTTLE_SEC", 0.1, lo=0.0, hi=60.0)


def report_pending_max_days() -> int:
    """``EDGEGUARD_REPORT_PENDING_MAX_DAYS`` (default 7, at least 1): a record still on a source's
    ``report_pending`` list this many days after its first failed push is given up once a push has tried it past
    that deadline: it leaves the list with an ERROR (``[REPORT-GAVE-UP]``) and counts in
    ``edgeguard_report_pending_given_up_total``. A run that collects the record again pushes it again."""
    return max(1, _env_int("EDGEGUARD_REPORT_PENDING_MAX_DAYS", 7))


REPORT_SYNC_MAX_DELETIONS_DEFAULT = 100


def report_sync_max_deletions() -> int:
    """``EDGEGUARD_REPORT_SYNC_MAX_DELETIONS`` (default 100; 0 disables deletion, 2026-11-28): the most report nodes
    (``ThreatReport``, ``VulnerabilityAdvisory``) one MISP -> Neo4j sync may delete for records deleted in MISP or
    gone from their event. A run that would delete more deletes none, logs ``[REPORT-SYNC-RECONCILE-REFUSED]`` and
    fails. A value that is not a whole number, or is negative, uses the default."""
    value = _env_int("EDGEGUARD_REPORT_SYNC_MAX_DELETIONS", REPORT_SYNC_MAX_DELETIONS_DEFAULT)
    return value if value >= 0 else REPORT_SYNC_MAX_DELETIONS_DEFAULT


OTX_TECHNIQUE_REMOVAL_MAX_SHARE_DEFAULT = 0.05


def otx_technique_removal_max_share() -> float:
    """``EDGEGUARD_OTX_TECHNIQUE_REMOVAL_MAX_SHARE`` (default 0.05, from 0 to 1; 2026-11-30): the largest share of a
    technique link type's links with an OTX part that one ``build_relationships`` run may delete or strip because no
    OTX report states them any more (steps 5b and 6b). A run that would remove more removes none of that type, logs
    ``[OTX-TECHNIQUE-LINKS] ... removal skipped`` at ERROR and fails the step. 0 turns the removal off (no failure); 1
    sets no cap. A value that is not a number, or is outside 0 to 1, uses the default."""
    return _bounded_env_float(
        "EDGEGUARD_OTX_TECHNIQUE_REMOVAL_MAX_SHARE", OTX_TECHNIQUE_REMOVAL_MAX_SHARE_DEFAULT, lo=0.0, hi=1.0
    )


# The link compiler's removal guard (2026-12-19, S2a, build spec 0.6.1, S2-12, O-C14): a compile pass of one kind
# deletes the own links no generator states any more ("lost") only while they are at most
# max(share x the kind's own links, min links); above that it closes them and fails the step. Links that yield to a
# partner link are not counted and are always deleted.
LINK_REMOVAL_MAX_SHARE_DEFAULT = 0.05
LINK_REMOVAL_MIN_LINKS_DEFAULT = 50
LINK_REMOVAL_MAX_SHARE_ENV = "EDGEGUARD_LINK_REMOVAL_MAX_SHARE"
# The name the share had before the compiler (steps 5b and 6b); read when the new name is unset, for one release.
LINK_REMOVAL_MAX_SHARE_ALIAS_ENV = "EDGEGUARD_OTX_TECHNIQUE_REMOVAL_MAX_SHARE"
LINK_REMOVAL_MIN_LINKS_ENV = "EDGEGUARD_LINK_REMOVAL_MIN_LINKS"


def link_removal_max_share() -> float:
    """``EDGEGUARD_LINK_REMOVAL_MAX_SHARE`` (default 0.05, from 0 to 1; 2026-12-19, S2a): the share of a kind's own
    links one compile pass may delete because no generator states them any more. ``1`` sets no cap; ``0`` closes every
    stale link and never deletes one (a hold mode: a WARNING, no failure). When the new name is unset or empty,
    ``EDGEGUARD_OTX_TECHNIQUE_REMOVAL_MAX_SHARE`` is read in its place (its name before the compiler, for one
    release). A value that is not a number, or is outside 0 to 1, uses the default with a WARNING."""
    name = LINK_REMOVAL_MAX_SHARE_ENV
    if not (os.getenv(name) or "").strip() and (os.getenv(LINK_REMOVAL_MAX_SHARE_ALIAS_ENV) or "").strip():
        name = LINK_REMOVAL_MAX_SHARE_ALIAS_ENV
    return _bounded_env_float(name, LINK_REMOVAL_MAX_SHARE_DEFAULT, lo=0.0, hi=1.0)


def link_removal_min_links() -> int:
    """``EDGEGUARD_LINK_REMOVAL_MIN_LINKS`` (default 50, at least 0; 2026-12-19, S2a, O-C14): the floor of the removal
    guard: a compile pass refuses to delete only when its lost links are more than
    ``max(EDGEGUARD_LINK_REMOVAL_MAX_SHARE x own links, this)``, so a small kind does not refuse a normal edit. A value
    that is not a whole number, or is negative, uses the default with a WARNING (the value cut to 20 characters), as
    the share does."""
    raw = (os.getenv(LINK_REMOVAL_MIN_LINKS_ENV) or "").strip()
    if not raw:
        return LINK_REMOVAL_MIN_LINKS_DEFAULT
    try:
        value = int(raw)
    except ValueError:
        value = -1
    if value < 0:
        logger.warning(
            "%s=%r is not a whole number of at least 0; using default %d",
            LINK_REMOVAL_MIN_LINKS_ENV,
            raw[:20],
            LINK_REMOVAL_MIN_LINKS_DEFAULT,
        )
        return LINK_REMOVAL_MIN_LINKS_DEFAULT
    return value


# Report links (2026-11-28): the MISP -> Neo4j sync links each report node to the graph's nodes of the members its
# record states (``Neo4jClient.write_report_links``).
REPORT_LINK_BATCH_ROWS_DEFAULT = 20000
REPORT_RELINK_MAX_DEFAULT = 500
REPORT_RELINK_VIEW_MAX_DEFAULT = 200
_REPORT_LINK_SETTINGS_WARNED: set = set()


def _report_link_setting(name: str, default: int, minimum: int) -> int:
    """A report link setting: a whole number of at least *minimum*; anything else uses *default* with one WARNING
    per value (the value cut to 20 characters)."""
    raw = (os.getenv(name) or "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        value = minimum - 1
    if value < minimum:
        if (name, raw) not in _REPORT_LINK_SETTINGS_WARNED:
            _REPORT_LINK_SETTINGS_WARNED.add((name, raw))
            logger.warning("%s=%r is not a whole number of at least %d; using %d", name, raw[:20], minimum, default)
        return default
    return value


def report_link_batch_rows() -> int:
    """``EDGEGUARD_REPORT_LINK_BATCH_ROWS`` (default 20,000, at least 1): the link rows one transaction of the report
    link writer holds at most; a record is never split, so one with more rows has a transaction of its own."""
    return _report_link_setting("EDGEGUARD_REPORT_LINK_BATCH_ROWS", REPORT_LINK_BATCH_ROWS_DEFAULT, 1)


def report_relink_max() -> int:
    """``EDGEGUARD_REPORT_RELINK_MAX`` (default 500, at least 0): the most report records one MISP -> Neo4j sync reads
    again from MISP to link them although no event the run listed holds them (links pending, link rules changed, or
    unresolved members past their retry time); the others wait for the next run (``report_relink_deferred``). 0 reads
    none."""
    return _report_link_setting("EDGEGUARD_REPORT_RELINK_MAX", REPORT_RELINK_MAX_DEFAULT, 0)


def report_relink_view_max() -> int:
    """``EDGEGUARD_REPORT_RELINK_VIEW_MAX`` (default 200, at least 0): up to this many records due for re-linking are
    read one by one (``/eventReports/view/<uuid>``); more are read per event, through the event's reports index
    (``/eventReports/index/event_id:<id>/context:all``, one request for every record of the event)."""
    return _report_link_setting("EDGEGUARD_REPORT_RELINK_VIEW_MAX", REPORT_RELINK_VIEW_MAX_DEFAULT, 0)


# The values of EDGEGUARD_MISP_PUBLIC_URL already reported as unusable (by hash: the value itself is never logged), so
# a value read on every report view warns once per process.
_MISP_PUBLIC_URL_WARNED: set = set()


def _usable_public_base(value: str) -> bool:
    """Whether *value* (stripped, no trailing slash) is a base a link may start with: ``http`` or ``https``, a host,
    no user name or password, no query string or fragment, and a port (if any) that is a number."""
    from urllib.parse import urlsplit

    try:
        parts = urlsplit(value)
        _ = parts.port  # raises ValueError for a port that is no number
    except ValueError:
        return False
    return (
        parts.scheme.lower() in ("http", "https")
        and bool(parts.hostname)
        and parts.username is None
        and parts.password is None
        and not parts.query
        and not parts.fragment
        and "?" not in value
        and "#" not in value
    )


def misp_public_url() -> Optional[str]:
    """``EDGEGUARD_MISP_PUBLIC_URL`` (optional, 2026-11-28): the address MISP's users open it at, without a trailing
    slash. When set, the API gives each report node its MISP page (``misp_report_url``,
    ``<url>/eventReports/view/<uuid>``); unset, it gives none. ``MISP_URL`` is not used for it: it is often an
    address only the pipeline reaches.

    A value that is no ``http(s)://host[:port][/path]`` base (no scheme, another scheme such as ``javascript:``, a
    user name or password, a query string or fragment) would be copied into every report's link, so it counts as
    unset: one WARNING per process names the variable, never the value."""
    value = (os.getenv("EDGEGUARD_MISP_PUBLIC_URL") or "").strip().rstrip("/")
    if not value:
        return None
    if not _usable_public_base(value):
        digest = hash(value)
        if digest not in _MISP_PUBLIC_URL_WARNED:
            _MISP_PUBLIC_URL_WARNED.add(digest)
            logger.warning(
                "EDGEGUARD_MISP_PUBLIC_URL is not an http(s) address with a host and no credentials, query string "
                "or fragment; no MISP report links are given (length=%d)",
                len(value),
            )
        return None
    return value


# MITRE: use If-None-Match on the STIX bundle URL when not in baseline mode (304 → skip re-push).
MITRE_USE_CONDITIONAL_GET = _env_bool("EDGEGUARD_MITRE_CONDITIONAL_GET", "true")

OTX_API_KEY = os.getenv("OTX_API_KEY")

# NVD - Load from environment variables (secure)
NVD_API_KEY = os.getenv("NVD_API_KEY")

# VirusTotal — environment variable takes priority; credentials file is a fallback.
# Use split('=', 1) so base64-encoded keys containing '=' are not truncated.
credentials_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), "credentials", "api_keys.yaml")
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")
VIRUSTOTAL_RATE_LIMIT = 4
if not VIRUSTOTAL_API_KEY:
    try:
        with open(credentials_path, "r") as f:
            for line in f:
                line = line.rstrip("\n")
                if line.startswith("VIRUSTOTAL_API_KEY="):
                    VIRUSTOTAL_API_KEY = line.split("=", 1)[1].strip()
                elif line.startswith("VIRUSTOTAL_RATE_LIMIT="):
                    try:
                        VIRUSTOTAL_RATE_LIMIT = int(line.split("=", 1)[1].strip())
                    except ValueError:
                        pass
    except (FileNotFoundError, PermissionError, IOError) as e:
        import logging

        logging.getLogger(__name__).debug(f"Credentials file not found at {credentials_path}: {e}")

# Collection Limits (see get_effective_limit() below)

# Sector time ranges in months, 24 for every sector. Used only by ``run_misp_to_neo4j --sector``
# (its choices, and ``get_sector_cutoff_date`` for the sync's start date: now − 24 months; events
# are not filtered by sector). No collector reads it (2026-10): how far back a collector reaches
# is ``baseline_days`` for a baseline (default 730 days = 24 months) and the source's incremental
# window otherwise.
SECTOR_TIME_RANGES = {"healthcare": 24, "energy": 24, "finance": 24, "global": 24}

# Max entries per source per sync run.
# Use get_effective_limit(source) to retrieve the effective value.
#
# Single-variable control:
#   MAX_ENTRIES_PER_SOURCE = 0   → no limit (fetch all, rate-limiting still applies)
#   MAX_ENTRIES_PER_SOURCE = 500 → cap every source at 500 items
#
# Per-source exceptions: add a source key to NO_LIMIT_SOURCES to bypass
# the global cap for that source only.
#
# The former ENABLE_MAX_ENTRIES_LIMIT boolean has been removed — it created
# a dual-bool situation where two independent variables controlled the same
# thing (0 already means "off").  Migrate: replace ENABLE_MAX_ENTRIES_LIMIT=False
# with MAX_ENTRIES_PER_SOURCE=0.
MAX_ENTRIES_PER_SOURCE = _env_int("EDGEGUARD_MAX_ENTRIES", 0)

# Incremental (regular cron) collection limit, set by the environment variable
# EDGEGUARD_INCREMENTAL_LIMIT only (no Airflow Variable overrides it).
#
# Applied on every scheduled run of the sources without their own per-run rule
# (OWN_RUN_CAP_SOURCES below); EDGEGUARD_MAX_ENTRIES, when set, takes its place
# (get_effective_limit). Baseline runs use a separate limit
# (BASELINE_COLLECTION_LIMIT Airflow Variable, or EDGEGUARD_BASELINE_COLLECTION_LIMIT)
# and ignore this setting.
#
#   0 → no item cap (only the source's own time window applies)
#   N → at most N items per source per run (e.g. 200, 500); for OTX, the N
#       pulses modified after the cursor, oldest first, the rest left to the
#       next run (docs/COLLECTORS.md § Scheduled runs: limit and cursor)
INCREMENTAL_COLLECTION_LIMIT = _env_int("EDGEGUARD_INCREMENTAL_LIMIT", 200)

# Sources that bypass the count limit (get all data)
# These sources still keep their own time window (baseline days / incremental window)
# Add sources here when needed (e.g., {'cisa', 'mitre'})
NO_LIMIT_SOURCES = set()  # Empty for now - feature available but not active

# Sources whose collector enforces its own per-run cap. The generic incremental default
# (EDGEGUARD_INCREMENTAL_LIMIT) does not apply to them; the global hard override
# (EDGEGUARD_MAX_ENTRIES) still does.
#   malwarebazaar (2026-10): one 48-hour export holds about 1,000 samples. A daily run cut at
#   the incremental default (200) would let most of them age out of the export window for good;
#   EDGEGUARD_MALWAREBAZAAR_MAX_PER_RUN (default 500) is the per-run limit for this source.
#   nvd (2026-10): a run reads every CVE modified since its cursor and caps its MISP writes with
#   EDGEGUARD_NVD_MAX_PER_RUN (default 5000); a cut at 200 lost 37% of new CVEs (30-day replay).
#   threatfox, urlhaus (2026-10): the daily run reads the 7-day ThreatFox API window (about 1,100
#   new IOCs a day) and the URLhaus recent.csv export, the URLs added in the past 30 days (about
#   63,000 on 2026-10-24, about 2,100 a day on average); cut at 200, about 80% of ThreatFox's and
#   about 90% of URLhaus's daily entries would never be collected (neither feed has a cursor).
#   EDGEGUARD_THREATFOX_MAX_PER_RUN and EDGEGUARD_URLHAUS_MAX_PER_RUN size the cap above the whole
#   window (see their definitions).
#   feodo, sslbl (2026-10): each run reads the whole list the source publishes; abuseipdb: at most
#   one blacklist request of at most 10,000 addresses, which AbuseIPDB chooses. Cut at 200, the other
#   entries were never reported again and aged while still listed. EDGEGUARD_FEODO_MAX_PER_RUN and
#   EDGEGUARD_SSLBL_MAX_PER_RUN size the cap to the list, EDGEGUARD_ABUSEIPDB_MAX_PER_RUN is the
#   request's limit (see their definitions).
#   cisa, cisa_kev (2026-10): every run compares the whole KEV catalogue (about 1,800 entries) with
#   the stored MISP copies; a cut at 200 left revisions of older entries unseen.
#   EDGEGUARD_KEV_MAX_EDITS_PER_RUN caps the edits; additions are not capped.
#   cisa_ics (2026-10): a run reads the advisories changed since its cursor (minus 24 h), oldest
#   first. The 200 limit counts (advisory, CVE) items, and one advisory can name hundreds of CVEs
#   (352 to 493 on five of the 1,030 advisories of the 2026-11-27 collection), so a run cut at 200
#   leaves the advisories changed after a large one to later runs. Until 2026-11-28 an item limit
#   also cut that advisory's CVEs and held the cursor at it for good while every run succeeded.
#   EDGEGUARD_CISA_ICS_MAX_ADVISORIES_PER_RUN (default 1200 advisory files; at most 46 changed on
#   one day in two years) is the per-run limit here.
#   mitre (2026-10): a run downloads the ATT&CK bundle only when it changed (ETag) and pushes every
#   technique, group, software and tactic in it. Cut at 200, a run kept about 140 of them and stored
#   the new ETag, so every later run was answered "not modified" and the rest never arrived. The
#   bundle is the run's limit.
OWN_RUN_CAP_SOURCES = frozenset(
    {
        "malwarebazaar",
        "nvd",
        "threatfox",
        "urlhaus",
        "feodo",
        "sslbl",
        "abuseipdb",
        "cisa",
        "cisa_kev",
        "cisa_ics",
        "mitre",
    }
)


def get_effective_limit(source: str = None, default_limit: int = None) -> Optional[int]:
    """
    Get the effective per-run item limit for a source.

    Priority (highest to lowest):
      1. NO_LIMIT_SOURCES — per-source bypass, always returns None
      2. EDGEGUARD_MAX_ENTRIES — global hard override (0 = use incremental default)
      3. OWN_RUN_CAP_SOURCES — the collector applies its own per-run cap, so the
         incremental default below is not used (returns None)
      4. EDGEGUARD_INCREMENTAL_LIMIT — default cap for regular cron runs
         (0 = unlimited; baseline runs have their own separate limit)

    Args:
        source: Source name (e.g., 'cisa', 'mitre', 'otx') — checked against
                NO_LIMIT_SOURCES for a per-source bypass.
        default_limit: Ignored; kept for call-site compatibility.

    Returns:
        int : cap to apply
        None: no cap (fetch all; time-range limits still apply)
    """
    if source and source.lower() in NO_LIMIT_SOURCES:
        return None
    # Explicit global override takes precedence (0 or a negative value = no override)
    if MAX_ENTRIES_PER_SOURCE > 0:
        return MAX_ENTRIES_PER_SOURCE
    # The collector enforces its own per-run cap: no generic incremental cut
    if source and source.lower() in OWN_RUN_CAP_SOURCES:
        return None
    # Default: apply incremental cap (0 means unlimited)
    return INCREMENTAL_COLLECTION_LIMIT if INCREMENTAL_COLLECTION_LIMIT > 0 else None


def resolve_collection_limit(
    limit: Optional[int],
    source: Optional[str] = None,
    *,
    baseline: bool = False,
) -> Optional[int]:
    """
    Resolve per-run item cap for collector ``collect()`` methods.

    Scheduled **baseline** runs pass ``limit=None`` when the baseline cap is
    unlimited (Airflow Variable ``BASELINE_COLLECTION_LIMIT`` ≤ 0). That must
    **not** be replaced with the incremental default (e.g. 200).

    Regular (cron) runs pass an explicit limit from the DAG, or rely on the
    incremental default when ``limit`` is omitted.

    Returns:
        int: explicit cap
        None: no per-item cap (process everything fetched, subject to API/time filters)
    """
    if limit is not None:
        return limit
    if baseline:
        return None
    return get_effective_limit(source)


# Sector Mapping - CONSERVATIVE keywords (no malware families!)
# Malware families will be linked via relationships, not keywords
SECTOR_KEYWORDS = {
    "healthcare": [
        # Sector-specific terms with word-boundary matching
        "hospital",
        "hospitals",
        "healthcare",
        "healthcare sector",
        "medical device",
        "medical devices",
        "medical imaging",
        "mri scan",
        "ct-scan",
        "xray",
        "x-ray",
        "ultrasound",
        "diagnostic imaging",
        "pacemaker",
        "insulin pump",
        "defibrillator",
        "dialysis",
        "pacs server",
        "ehr system",
        "medical",
        "electronic health record",
        "electronic medical records",
        "patient data",
        "medical records",
        "hipaa",
        "pharma",
        "pharmaceutical",
        "pharma company",
        "pharmacy",
        "drug manufacturer",
        "biomedical",
        "biotechnology",
        "clinical trial",
        "medical laboratory",
        "lab corporation",
        "diagnostic lab",
        "health clinic",
        "clinic",
        "medical center",
        "patient monitoring",
        "patient record",
        "patient portal",
        "dicom",
        "hl7",
        "fhir",
        "health it",
        "healthcare software",
        "clinical software",
        "telehealth",
    ],
    "energy": [
        # Sector-specific terms with word-boundary matching
        "scada",
        "scada system",
        "industrial control",
        "industrial control system",
        "distributed control system",
        "plc controller",
        "programmable logic controller",
        "scada hmi",
        "electric grid",
        "power grid",
        "electrical grid",
        "substation",
        "power transformer",
        "electrical transformer",
        "power transmission",
        "distribution grid",
        "smart grid",
        "grid infrastructure",
        "power utility",
        "nuclear plant",
        "nuclear facility",
        "power plant",
        "oil pipeline",
        "gas pipeline",
        "pipeline scada",
        "refinery",
        "petrochemical",
        "oil refinery",
        "renewable energy",
        "solar farm",
        "wind farm",
        "hydro plant",
        "critical infrastructure",
        "energy sector",
        "ot security",
        "ot network",
        "operational technology",
        "industrial network",
        "modbus",
        "opc ua",
        "ethernet ip",
        "profinet",
        "substation automation",
        "grid load management",
        "grid operations",
        "energy management system",
        # 2026-10 sector-focus build: ICS / energy vendors and product families as they appear
        # in NVD CPE strings (``configurations_to_zone_text`` feeds vendor and product tokens,
        # underscores → spaces). Measured on the hosted graph (25k-CVE sample): Siemens 238 CVEs
        # (4 tagged energy), Rockwell 49, Fuji Electric 29, Growatt 30, ABB 28, Advantech 26,
        # Delta 25, Phoenix Contact 14, Schneider 10, Hitachi Energy 7 — all otherwise untagged.
        # Short or shared names (ge, sel, huawei, cisco, honeywell consumer lines) are left out.
        "siemens",
        "schneider electric",
        "schneider-electric",
        "rockwell automation",
        "rockwellautomation",
        "abb",
        "emerson",
        "omron",
        "mitsubishi electric",
        "mitsubishielectric",
        "phoenix contact",
        "phoenixcontact",
        "moxa",
        "hitachi energy",
        "hitachienergy",
        "yokogawa",
        "delta electronics",
        "deltaww",
        "advantech",
        "johnson controls",
        "johnsoncontrols",
        "beckhoff",
        "wago",
        "red lion",
        "redlion",
        "aveva",
        "inductive automation",
        "inductiveautomation",
        "codesys",
        "festo",
        "pilz",
        "endress hauser",
        "endress",
        "schweitzer engineering",
        "selinc",
        "hirschmann",
        "westermo",
        "fuji electric",
        "fujielectric",
        "iconics",
        "br automation",
        "br-automation",
        "hms networks",
        "hms-networks",
        "ewon",
        "prosoft",
        "opto 22",
        "opto22",
        "kepware",
        "ge vernova",
        "gevernova",
        # product families / protocols
        "simatic",
        "wincc",
        "tia portal",
        "sinec",
        "ruggedcom",
        "scalance",
        "modicon",
        "ecostruxure",
        "factorytalk",
        "controllogix",
        "compactlogix",
        "micrologix",
        "experion",
        "deltav",
        "ovation",
        "sysmac",
        "melsec",
        "pcs 7",
        "twincat",
        "ignition scada",
        "citect",
        "intouch",
        "wonderware",
        "zenon",
        "iec 61850",
        "iec 60870",
        "iec 62443",
        "dnp3",
        "s7comm",
        "profibus",
        "ethercat",
        "remote terminal unit",
        "intelligent electronic device",
        # renewables / grid edge
        "solar inverter",
        "pv inverter",
        "photovoltaic",
        "enphase",
        "growatt",
        "solaredge",
        "sma solar",
        "fronius",
        "sungrow",
        "goodwe",
        "battery management system",
        "ev charger",
        "ev charging",
        "ocpp",
        "smart meter",
    ],
    "finance": [
        # Sector-specific terms with word-boundary matching
        "banking trojan",
        "financial trojan",
        "payment card",
        "credit card",
        "debit card",
        "card data",
        "card fraud",
        "atm malware",
        "pos malware",
        "point of sale",
        "banking",
        "banking sector",
        "financial sector",
        "investment firm",
        "investment bank",
        "trading platform",
        "stock exchange",
        "brokerage",
        "stock broker",
        "cryptocurrency exchange",
        "crypto exchange",
        "bitcoin exchange",
        "swift payment",
        "swift network",
        "swift transfer",
        "ach payment",
        "ach transfer",
        "wire transfer fraud",
        "fintech",
        "digital banking",
        "online banking",
        "insurance company",
        "insurance sector",
        "underwriting",
        "erp system",
        "sap erp",
        "sap system",
        "oracle financial",
        "accounting software",
        "know your customer",
        "anti money laundering",
        "fraud detection",
        "anti-fraud",
        "fraud prevention",
        "payment gateway",
        "payment processor",
        "merchant services",
        "financial services",
        "payment processing",
        "core banking",
        "core banking system",
        "trading system",
        "crypto wallet",
        # 2026-10 sector-focus build: payment / ATM / banking-software vendors and standards as
        # they appear in CPE strings and advisories (Diebold Nixdorf 6 CVEs in the 25k sample,
        # none tagged). Generic ERP/database vendors (oracle, sap) stay out — they are not finance.
        "diebold nixdorf",
        "dieboldnixdorf",
        "vynamic",
        "wincor nixdorf",
        "ncr atm",
        "atm software",
        "pos terminal",
        "payment terminal",
        "pin pad",
        "ingenico",
        "verifone",
        "pax technology",
        "temenos",
        "finastra",
        "fiserv",
        "jack henry",
        "flexcube",
        "sopra banking",
        "mambu",
        "iso 8583",
        "iso 20022",
        "open banking",
        "psd2",
        "swift alliance",
        "card issuing",
        "acquiring bank",
        "metatrader",
        "cryptocurrency wallet",
        "hardware wallet",
        "bitcoin core",
        "ethereum client",
        "smart contract",
        "defi protocol",
    ],
}

# Default sector for generic threats
DEFAULT_SECTOR = "global"

# Valid zone values — used to filter out unexpected strings before they reach Neo4j.
VALID_ZONES: frozenset = frozenset({"global", "healthcare", "energy", "finance"})

# PR-N6 hotfix #4 (audit 09, Maintainer #1): canonical map from
# OTX's ``pulse.industries`` raw labels to EdgeGuard zones.
# Previously this dict lived inline inside ``otx_collector.py`` as a
# local ``_industry_map`` variable, which made it invisible to
# ``SECTOR_KEYWORDS`` maintainers — the OTX path contained
# "pharmaceutical", "utilities", "oil", "gas", "insurance" that
# were NOT in ``SECTOR_KEYWORDS``, so vocabulary refinements to
# the latter silently diverged from OTX's mapping. Centralizing
# here means (a) the two lists are visible side-by-side for
# maintainers, and (b) the OTX mapping is assert-testable against
# ``VALID_ZONES`` at module load (below).
#
# 2026-10-18: the industry names OTX pulses use for these sectors, measured on the OTX attributes MISP
# held (106 distinct names): "Financial Services" (the name the CISA ICS table maps to finance),
# "Investment(s)", "Pharmaceuticals", "Pharmacy" and "Petroleum" were missing, so their pulses' statements
# stayed inferences or gave no sector at all. An industry name outside this table states no sector.
OTX_INDUSTRY_ZONE_ALIASES: Dict[str, str] = {
    # Healthcare aliases
    "healthcare": "healthcare",
    "health": "healthcare",
    "medical": "healthcare",
    "pharmaceutical": "healthcare",
    "pharmaceuticals": "healthcare",
    "pharmacy": "healthcare",
    # Energy aliases
    "energy": "energy",
    "utilities": "energy",
    "oil": "energy",
    "gas": "energy",
    "petroleum": "energy",
    # Finance aliases
    "finance": "finance",
    "banking": "finance",
    "financial": "finance",
    "financial services": "finance",
    "insurance": "finance",
    "investment": "finance",
    "investments": "finance",
}

# Module-load invariant: every OTX mapping target must be a canonical
# EdgeGuard zone. Adding a new target like "transport" without first
# adding it to VALID_ZONES would silently produce out-of-whitelist
# zones on OTX-sourced items.
assert set(OTX_INDUSTRY_ZONE_ALIASES.values()) <= VALID_ZONES, (
    "OTX_INDUSTRY_ZONE_ALIASES targets must be subset of VALID_ZONES; "
    f"invalid targets: {set(OTX_INDUSTRY_ZONE_ALIASES.values()) - VALID_ZONES}"
)


def otx_industry_zones(industries: object) -> List[str]:
    """The zones an OTX pulse's ``industries`` map to through ``OTX_INDUSTRY_ZONE_ALIASES``, each once, in the
    order the pulse lists them (2026-10-18). An industry the table does not map gives none, and so does a value
    that is not a list (the sync reads ``OTX_META`` lists only). The one reading of the table: the OTX collector
    adds these zones to the pulse's zones, and ``sector_evidence.stated_zones`` takes them as the pulse's own
    statement of the sectors its campaign targets."""
    if not isinstance(industries, (list, tuple)):
        return []
    zones: List[str] = []
    for industry in industries:
        zone = OTX_INDUSTRY_ZONE_ALIASES.get(str(industry).lower().strip())
        if zone and zone not in zones:
            zones.append(zone)
    return zones


# PR-N6 hotfix #1 (audit 09 / Maintainer #1): module-load assertion
# making the previously-implicit invariant ``SECTOR_KEYWORDS.keys()
# ⊆ VALID_ZONES`` load-bearing. Pre-fix the two constants were
# maintained as separate sources of truth — adding a new key to
# ``SECTOR_KEYWORDS`` without updating ``VALID_ZONES`` would make
# ``detect_zones_from_text`` emit zone strings that silently get
# filtered out by the VALID_ZONES gate at line 208, producing items
# that ``["global"]`` when they should have been classified. The
# assertion fires at import time so the error is impossible to miss
# during development or CI startup.
assert set(SECTOR_KEYWORDS.keys()) <= VALID_ZONES, (
    f"SECTOR_KEYWORDS zones {set(SECTOR_KEYWORDS.keys())} must be a "
    f"subset of VALID_ZONES {set(VALID_ZONES)}. Add the missing key(s) "
    f"to VALID_ZONES or remove them from SECTOR_KEYWORDS."
)

# Pre-compiled word-boundary patterns for SECTOR_KEYWORDS.
# Built once at module load time to avoid re-compiling on every call.
_SECTOR_PATTERNS: dict = {
    zone: [re.compile(r"\b" + re.escape(kw) + r"\b", re.IGNORECASE) for kw in kws]
    for zone, kws in SECTOR_KEYWORDS.items()
}

# Tags for sources — maps CLI shortname → canonical collector-emitted tag.
# Single-source-of-truth derivation from src/source_registry.py (chip 5a).
# Restricted to the legacy 7-key shape so existing callers that do
# ``SOURCE_TAGS["X"]`` and rely on KeyError-on-typo for missing keys
# don't suddenly start resolving keys that previously failed. The full
# registry-derived map (~12 keys) is available via
# ``source_registry.cli_to_canonical_tag_map()`` for new callers.
import source_registry as _source_registry  # noqa: E402

SOURCE_TAGS = _source_registry.cli_to_canonical_tag_map_legacy_subset()

# Pipeline Intervals (hours)
# Phase 1: Source → MISP refresh interval
MISP_REFRESH_INTERVAL = 8  # Default: 8 hours (best practice for slower sources)
MISP_ACTIVE_FEED_INTERVAL = 0.5  # 30 minutes for OTX (high-frequency live feed)

# Phase 2: MISP → Neo4j sync interval, informational: the edgeguard_neo4j_sync DAG runs daily at 03:00 UTC, one hour
# after the daily collectors (``NEO4J_SYNC_SCHEDULE`` in dags/edgeguard_pipeline.py, 2026-11-28; no setting changes it).
NEO4J_SYNC_INTERVAL = 24

# Source-specific collection intervals (must match the DAG schedule_interval values)
# OTX:         every 30 min  (edgeguard_pipeline DAG — */30 * * * *)
# CISA/VT:     every 4 hours (edgeguard_medium_freq DAG — 0 */4 * * *)
# NVD:         every 8 hours (edgeguard_low_freq DAG — 0 */8 * * *)
# MITRE+daily: every 24 h    (edgeguard_daily DAG — 0 2 * * *)
SOURCE_INTERVALS = {
    "otx": 0.5,  # 30 min
    "cisa": 4,  # 4 hours — matches edgeguard_medium_freq schedule
    "nvd": 8,  # 8 hours — matches edgeguard_low_freq schedule
    "mitre": 24,  # 24 hours — matches edgeguard_daily schedule
    "virustotal": 4,  # 4 hours — matches edgeguard_medium_freq schedule
}

# ---------------------------------------------------------------------------
# MITRE ATT&CK for ICS (2026-10)
# ---------------------------------------------------------------------------
# Opt-in ingestion of the ATT&CK for ICS STIX bundle (mitre/cti ``ics-attack``)
# alongside Enterprise in ``collectors/mitre_collector.py``. Default OFF: the
# ICS bundle adds ~97 T08xx techniques, 12 TA01xx tactics and OT-focused
# actors/malware whose tactic short names overlap Enterprise ones, so every
# emitted item carries ``attack_domain`` ("enterprise" | "ics") for the
# downstream writer/parser/Neo4j wiring. An ICS fetch failure never fails
# the Enterprise ingest (isolated in the collector).
ENABLE_MITRE_ICS = _env_bool("EDGEGUARD_ENABLE_MITRE_ICS", "false")

# Override the ICS bundle URL (mirror / pinned release). Set-but-empty means
# "use the default" (compose-style), matching the MITRE_MAX_RELATIONSHIPS
# ``or`` chain in the collector.
MITRE_ICS_ATTACK_URL = (os.getenv("MITRE_ICS_ATTACK_URL") or "").strip() or (
    "https://raw.githubusercontent.com/mitre/cti/master/ics-attack/ics-attack.json"
)

# ---------------------------------------------------------------------------
# TLP (2026-10, fresh-baseline PR)
# ---------------------------------------------------------------------------
# Default Traffic Light Protocol level stamped as a ``tlp:<level>`` tag on every
# MISP attribute EdgeGuard writes and rehydrated as ``n.tlp`` in Neo4j. All
# current sources are open feeds, so ``white`` is the honest default; a source
# that states its own level (e.g. OTX ``pulse_tlp``) overrides it per item.
EDGEGUARD_DEFAULT_TLP = os.getenv("EDGEGUARD_DEFAULT_TLP", "white").strip().lower() or "white"

# ---------------------------------------------------------------------------
# CISA ICS advisories collector (2026-10)
# ---------------------------------------------------------------------------
# ``src/collectors/cisa_ics_collector.py`` — CSAF 2.0 advisories from the
# public ``cisagov/CSAF`` GitHub repo, carrying CISA's own
# "Critical infrastructure sectors" assertion per advisory. On by default;
# off only when an operator sets ``EDGEGUARD_ENABLE_CISA_ICS=false``: then the
# daily and baseline DAG tasks return a skipped status (success, 0 items)
# without a request to CISA.
ENABLE_CISA_ICS = _env_bool("EDGEGUARD_ENABLE_CISA_ICS", "true")

# FIRST EPSS: a post-sync enrichment job in ``src/cve_feed_enrichment.py`` (the one source written
# straight to Neo4j; see that module). Default on; a feed outage is logged and skipped. CISA's SSVC
# decision points come with the NVD records (``nvd_collector``), not from a feed of their own.
ENABLE_EPSS = _env_bool("EDGEGUARD_ENABLE_EPSS", "true")
# FIRST EPSS daily gzip CSV, at the address FIRST documents (it redirects to the day's file).
EPSS_URL = os.getenv("EPSS_URL") or "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
# Abort the EPSS download beyond this many compressed bytes, or after this many seconds.
EPSS_MAX_BYTES = _env_int("EPSS_MAX_BYTES", 64 * 1024 * 1024)
EPSS_DOWNLOAD_DEADLINE_SEC = _env_int("EPSS_DOWNLOAD_DEADLINE_SEC", 300)
# Raw base URL of the ``csaf_files/OT/white/`` folder (must end with "/";
# ``index.txt`` and ``changes.csv`` live directly under it).
CISA_ICS_BASE_URL = os.getenv(
    "EDGEGUARD_CISA_ICS_BASE_URL",
    "https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/OT/white/",
)
# Hard cap on advisory files fetched per run (politeness toward GitHub raw;
# a 24-month baseline is ~900 files).
CISA_ICS_MAX_ADVISORIES_PER_RUN = _env_int("EDGEGUARD_CISA_ICS_MAX_ADVISORIES_PER_RUN", 1200)
# Baseline-only sanity floor: when at least this many advisories were
# attempted but fewer parsed successfully, the collector raises a transient
# error (task skipped + alert) instead of pushing a thin dataset.
CISA_ICS_MIN_EXPECTED_ADVISORIES = _env_int("EDGEGUARD_CISA_ICS_MIN_EXPECTED_ADVISORIES", 50)

# ---------------------------------------------------------------------------
# MalwareBazaar (abuse.ch) collector (2026-10)
# ---------------------------------------------------------------------------
# ``MalwareBazaarCollector`` in ``src/collectors/global_feed_collector.py`` —
# one ``sha256`` indicator per sample from the "recent" CSV export (the last
# 48 hours, about 830-1,000 samples). The export URL carries the abuse.ch
# Auth-Key (``THREATFOX_API_KEY``) in its path; without a key the source is
# skipped (``missing_abusech_key``). The
# ``signature`` column is the malware family and links the hash to ``Malware``
# nodes through the same TF_META path as ThreatFox. Flag-guarded and OFF by
# default: the daily and baseline DAG tasks return a skipped status (success,
# 0 items) until an operator sets ``EDGEGUARD_ENABLE_MALWAREBAZAAR=true``.
ENABLE_MALWAREBAZAAR = _env_bool("EDGEGUARD_ENABLE_MALWAREBAZAAR", "false")
# Per-run cap on samples pushed to MISP. Labelled samples (``signature`` other
# than "n/a") are kept before unlabelled ones, then the list is cut at the cap.
# ``0`` disables the cap (only the regular collection limit applies).
MALWAREBAZAAR_MAX_PER_RUN = _env_int("EDGEGUARD_MALWAREBAZAAR_MAX_PER_RUN", 500)

# ---------------------------------------------------------------------------
# ThreatFox / URLhaus per-run caps (2026-10)
# ---------------------------------------------------------------------------
# Both feeds are read as a window without a cursor: ThreatFox ``get_iocs`` serves the IOCs of
# the last 7 days (7,398 on the 730-day baseline of 2026-10-13; about 1,050-1,140 new per day),
# URLhaus its ``recent.csv`` export, the URLs added in the past 30 days (about 63,000 on 2026-10-24,
# about 2,100 a day on average). The generic incremental default (200) let about 80% of each day's
# entries age out of the window uncollected (at the current URLhaus export it would be about 90%). Each cap covers the whole window with headroom, so a daily run
# keeps everything the feed still lists and a run that misses days catches up; a run that
# reaches the cap keeps the newest entries (by ``first_seen`` / ``dateadded``) and logs a
# warning. Entries MISP already holds are not pushed again (cross-event duplicate prefetch).
# ``EDGEGUARD_MAX_ENTRIES`` and an explicit baseline limit still apply when lower; ``0``
# removes the cap.
THREATFOX_MAX_PER_RUN = _env_int("EDGEGUARD_THREATFOX_MAX_PER_RUN", 10000)
URLHAUS_MAX_PER_RUN = _env_int("EDGEGUARD_URLHAUS_MAX_PER_RUN", 100000)

# ---------------------------------------------------------------------------
# Feodo Tracker / SSL Blacklist / AbuseIPDB per-run caps (2026-10)
# ---------------------------------------------------------------------------
# The three are lists, not windows: an entry stays on a list as long as the source lists it. A Feodo
# Tracker or SSL Blacklist run reads the whole list the source publishes; an AbuseIPDB run reads one
# blacklist answer of at most 10,000 addresses, which AbuseIPDB chooses (below). Cut at the generic
# incremental default (200), a daily run reported the first 200 entries only, so the stored copies of
# the others were never reported again, never refreshed (``EDGEGUARD_MISP_REFRESH_LAST_SEEN_DAYS``)
# and aged while the source still listed them. The Feodo Tracker and SSL Blacklist caps cover the
# whole list; a run whose list is longer keeps the newest entries and logs a warning.
# ``EDGEGUARD_MAX_ENTRIES`` and an explicit baseline limit still apply when lower; ``0`` removes the
# cap.
#   Feodo Tracker: servers, after the rows are merged per address. A baseline reads the complete C2
#   history (7,980 rows, 7,607 servers on 2026-10-12), a daily run the servers active in the last
#   30 days (5 rows on that day; the feed has not been updated since 2026-03-04). 15,000 is about
#   twice the history, which grows when the feed moves again. Newest = latest ``last_online``.
#   SSL Blacklist: certificate fingerprints; both modes read the whole blacklist (10,964 rows on
#   2026-10-12). 20,000 is about twice that. Newest = latest ``Listingdate``.
#   AbuseIPDB: addresses of the blacklist, at most one ``GET /blacklist`` request per run as before
#   (the daily run and a baseline), and none when the run reuses the answer fetched earlier on the
#   same UTC day (``EDGEGUARD_ABUSEIPDB_BLACKLIST_CACHE_HOURS``): with the defaults the two runs ask
#   for the same parameters, so on a day with both the run that collects second, within that age of
#   the first, sends no request. The cap sets the request's ``limit``, not the number of requests.
#   10,000 is the most one request returns on the free plan, the ceiling the collector already
#   applied (``AbuseIPDBCollector.BLACKLIST_MAX_PER_REQUEST``; the 730-day baseline of 2026-10-13
#   received 10,000), so a larger value has no effect until that ceiling is raised for a plan that
#   returns more. AbuseIPDB chooses which addresses fill the request.
FEODO_MAX_PER_RUN = _env_int("EDGEGUARD_FEODO_MAX_PER_RUN", 15000)
SSLBL_MAX_PER_RUN = _env_int("EDGEGUARD_SSLBL_MAX_PER_RUN", 20000)
ABUSEIPDB_MAX_PER_RUN = _env_int("EDGEGUARD_ABUSEIPDB_MAX_PER_RUN", 10000)

# ---------------------------------------------------------------------------
# ThreatActor alias-duplicate merge (2026-10, fresh-baseline PR)
# ---------------------------------------------------------------------------
# Post-sync enrichment job ``enrichment_jobs.merge_alias_duplicate_actors``
# folds NON-MITRE ThreatActor nodes whose name is an alias of exactly one
# MITRE-sourced actor into that canonical node (``apoc.refactor.mergeNodes``,
# runs before ``build_campaign_nodes``). Default ON. ``false`` = dry run: the
# job logs the candidate count and merges nothing. There is deliberately NO
# import-time constant for it: ``enrichment_jobs._actor_alias_merge_enabled``
# reads ``EDGEGUARD_ENABLE_ACTOR_ALIAS_MERGE`` at CALL time so an operator can
# flip it between DAG runs without a restart (a constant here would be read by
# nothing and would silently disagree with the job). String-level name hygiene
# for the same problem at ingest lives in ``src/actor_name_hygiene.py`` (no
# flag — pure helpers).
#
# 2026-10: the Malware ATT&CK-id twin merge (``enrichment_jobs.merge_malware_attack_twins``,
# folds "cobalt strike - s0154" into the ATT&CK node "cobalt strike") follows the same rule:
# ``EDGEGUARD_ENABLE_MALWARE_TWIN_MERGE`` (default ON, ``false`` = dry run) is read at call time,
# with no constant here. The ingest-side fix is ``src/attack_software_names.py``.

# ---------------------------------------------------------------------------
# Campaign builder: shared malware (2026-11-06)
# ---------------------------------------------------------------------------
# ``enrichment_jobs.build_campaign_nodes`` reads it at call time. The setting is parsed in
# ``campaign_evidence``, which the acceptance script, which does not load this module, uses as well.
import campaign_evidence as _campaign_evidence  # noqa: E402


def campaign_shared_malware_actors() -> int:
    """``EDGEGUARD_CAMPAIGN_SHARED_MALWARE_ACTORS`` (default 7; 0 = off, 1 counts as 2): the number of
    distinct actors with an ``ATTRIBUTED_TO`` or ``USES_MALWARE`` link to a malware (spellings of one name
    together) from which the malware is shared (2026-11-06, ``campaign_evidence``; 2026-11-28: open links
    only, with no ``tlp`` or white, clear or green, or asserted by ATT&CK or a feed beside a curated claim,
    ``campaign_evidence.open_link``). An indicator of a
    shared malware is campaign evidence only through a link that a record reporting it cites; 0 makes
    every linked malware count for all its indicators. 7 is a trade-off, not a boundary between lineages and shared families
    (``campaign_evidence``, at ``SHARED_MALWARE_ACTORS_DEFAULT``). Blank or not an integer gives 7; the
    baseline postcheck reads the variable through the same function, the acceptance script through
    ``campaign_evidence.shared_malware_actors``."""
    return _campaign_evidence.shared_malware_actors(os.getenv(_campaign_evidence.SHARED_MALWARE_ACTORS_SETTING))
