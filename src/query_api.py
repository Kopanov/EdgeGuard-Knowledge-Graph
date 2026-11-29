"""
FastAPI Query Engine for GraphRAG
REST endpoints for threat intelligence queries
"""

import asyncio
import hmac
import logging
import os
import re
import sys
import threading
from contextlib import asynccontextmanager
from typing import TYPE_CHECKING, Any, Dict, FrozenSet, List, Mapping, NoReturn, Optional, Tuple

from fastapi import Depends, FastAPI, Header, HTTPException, Path, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse
from neo4j import exceptions as _neo4j_exceptions
from neo4j import time as _neo4j_time

# OpenTelemetry imports
from opentelemetry import trace
from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
from opentelemetry.sdk.trace import TracerProvider
from pydantic import BaseModel, Field, create_model
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address

# Add src to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import access_log
import report_links
import report_queries
import text_search
from campaign_evidence import open_tlp
from description_ranking import CVE_DESCRIPTIONS
from ioc_normalize import (
    canonicalize_lookup,
    indicator_type_filter,
    normalize_cve_id,
    normalize_mitre_technique_id,
)
from neo4j_client import Neo4jClient
from package_meta import deployed_git_sha, package_version
from report_nodes import API_FIELDS, API_ONLY_KEYS, api_projection, is_report_node
from report_records import tlp_level
from source_registry import canonical_source_id

# 2026-11-28: uvicorn's access line keeps the path, never the query string (a search text, a filter value).
access_log.install()

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Neo4j query timeout (seconds) — prevents hung queries from blocking API workers
_NEO4J_QUERY_TIMEOUT = 300

# Initialize OpenTelemetry
trace.set_tracer_provider(TracerProvider())
tracer = trace.get_tracer(__name__)

# Global Neo4j client
neo4j_client: Optional[Neo4jClient] = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Manage application lifespan - connect/disconnect Neo4j."""
    global neo4j_client

    # Startup
    logger.info("🔌 Connecting to Neo4j...")
    neo4j_client = Neo4jClient()
    reconnect_task = None
    if not neo4j_client.connect():
        # Keep trying in the background (off the event loop, every _RECONNECT_INTERVAL_SEC): the
        # data routes answer 503 at once while disconnected and recover without a restart.
        logger.error("[ERR] Failed to connect to Neo4j on startup — retrying in the background")
        reconnect_task = asyncio.create_task(_reconnect_until_connected(neo4j_client))
    else:
        logger.info("[OK] Connected to Neo4j")

    yield

    if reconnect_task is not None:
        # Cancel and wait for the task to acknowledge; the awaited future resolves at once, the
        # daemon worker thread (if a connect attempt is in flight) ends with the process.
        reconnect_task.cancel()
        await asyncio.gather(reconnect_task, return_exceptions=True)

    # Shutdown. While a connect attempt is still in flight the driver may be assigned or closed
    # by the worker thread; nothing is closed here in that case (the process is exiting).
    if neo4j_client and not _reconnect_in_progress:
        logger.info("🔌 Closing Neo4j connection...")
        neo4j_client.close()


ADMIN_QUERY_ENABLED = os.getenv("EDGEGUARD_ENABLE_ADMIN_QUERY", "false").lower() == "true"
ADMIN_QUERY_TOKEN = os.getenv("EDGEGUARD_ADMIN_TOKEN")

# ── Rate limiting ─────────────────────────────────────────────────────────────
# Default: 60 read requests / minute per IP.  Admin endpoint is more restricted.


def _env_rate_limit(name: str, default: str) -> str:
    """slowapi limit string from the environment; unset, empty or blank falls back to *default*
    (2026-10: an empty forwarded variable used to reach ``Limiter.limit("")`` and break every request)."""
    raw = (os.getenv(name) or "").strip()
    return raw or default


_RATE_LIMIT_READ = _env_rate_limit("EDGEGUARD_RATE_LIMIT_READ", "60/minute")
_RATE_LIMIT_ADMIN = _env_rate_limit("EDGEGUARD_RATE_LIMIT_ADMIN", "10/minute")
limiter = Limiter(key_func=get_remote_address)

# API key for the public read endpoints.  Set EDGEGUARD_API_KEY to a non-empty
# value to require authentication.  Leave unset only in local dev.
_API_KEY = os.getenv("EDGEGUARD_API_KEY")

# PR-N24 audit HIGH (proactive 2026-04-22): pre-N24 this module used
# ``_ENV = os.getenv("EDGEGUARD_ENV", "dev").lower()`` then ``if _ENV
# == "prod"`` — the fails-open pattern PR-N23 BLOCKER #5 fixed for
# graphql_api but missed for query_api. Asymmetry: typo
# ``EDGEGUARD_ENV=production`` would treat graphql_api as prod
# (introspection blocked) but query_api as non-prod (API-key
# enforcement skipped at startup). Maintainer Dev + Integration audit
# agents both flagged this; lifting the canonical check to
# ``src/config.py:is_production_env`` so both APIs share the same
# fail-closed allowlist semantics.
from config import is_production_env  # noqa: E402

_IS_PROD = is_production_env()

if _IS_PROD and not _API_KEY:
    raise RuntimeError(
        "EDGEGUARD_API_KEY must be set when EDGEGUARD_ENV is prod (or unset/typo'd "
        "since PR-N24 secure defaults treat unrecognized values as prod). "
        "Set a strong random value before starting the API in production."
    )

# PR (security A6) — Red Team Tier A: in non-prod environments, refuse
# to start an unauthenticated API endpoint that's reachable from the
# network. Operator must EITHER set EDGEGUARD_API_KEY (auth enforced)
# OR bind to loopback only (127.0.0.1). Genuine "public unauth dev"
# is opt-in via EDGEGUARD_ALLOW_UNAUTH=1.
_BIND_HOST = os.getenv("EDGEGUARD_API_HOST", "127.0.0.1").strip()
_ALLOW_UNAUTH = os.getenv("EDGEGUARD_ALLOW_UNAUTH", "").strip().lower() in ("1", "true", "yes", "on")

if not _API_KEY and _BIND_HOST not in ("127.0.0.1", "localhost", "::1") and not _ALLOW_UNAUTH:
    raise RuntimeError(
        f"EDGEGUARD_API_KEY is unset AND the bind host ({_BIND_HOST!r}) is not loopback. "
        "Refusing to start an unauthenticated REST API reachable from the network. "
        "Either set EDGEGUARD_API_KEY (recommended), bind to 127.0.0.1, "
        "or opt in explicitly with EDGEGUARD_ALLOW_UNAUTH=1 (not recommended)."
    )

if not _API_KEY:
    logger.warning(
        "EDGEGUARD_API_KEY is not configured — all API endpoints are UNAUTHENTICATED. "
        "Set EDGEGUARD_API_KEY to enable authentication."
    )


def _verify_api_key(x_api_key: Optional[str] = Header(None, alias="X-API-Key")) -> None:
    """Dependency: require a valid API key when EDGEGUARD_API_KEY is configured.

    PR-N3 §9-B7 (Red Team): replaced naive ``!=`` string comparison
    with ``hmac.compare_digest`` to defeat timing side-channels. The
    naive ``!=`` short-circuits at the first byte mismatch, so an
    attacker on a low-latency network can recover the API key one byte
    at a time by measuring response-time differences. ``compare_digest``
    runs in time independent of where (or whether) the inputs differ.

    Edge cases:
      * ``x_api_key is None`` — header missing; reject without invoking
        compare_digest (which would crash on None).
      * ``x_api_key`` is a string but type-mismatched in an exotic way
        (e.g. bytes from a misbehaving client) — wrapped in str() to
        keep ``compare_digest`` happy; still constant-time vs the
        reference value.
    """
    if not _API_KEY:
        return
    if x_api_key is None or not hmac.compare_digest(str(_API_KEY), str(x_api_key)):
        raise HTTPException(status_code=401, detail="Invalid or missing API key")


_PKG_VERSION = package_version()

# Initialize FastAPI app
app = FastAPI(
    title="EdgeGuard Query API",
    description="REST API for querying threat intelligence data from Neo4j GraphRAG",
    version=_PKG_VERSION,
    lifespan=lifespan,
    # 2026-10 readiness check: Swagger / ReDoc / the OpenAPI document were served without the
    # API key. In prod they are disabled; the OpenAPI document stays available to key holders
    # on /openapi.json (route below) for partner discovery.
    docs_url=None if _IS_PROD else "/docs",
    redoc_url=None if _IS_PROD else "/redoc",
    openapi_url=None if _IS_PROD else "/openapi.json",
)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

if _IS_PROD:

    @app.get("/openapi.json", include_in_schema=False, dependencies=[Depends(_verify_api_key)])
    @limiter.limit(_RATE_LIMIT_READ)
    async def openapi_document(request: Request) -> Dict[str, Any]:
        """OpenAPI document for key holders (prod): discovery without exposing it anonymously; rate-limited."""
        return app.openapi()


_NEO4J_TEMPORAL_TYPES = (_neo4j_time.DateTime, _neo4j_time.Date, _neo4j_time.Time, _neo4j_time.Duration)


def _jsonable(value: Any) -> Any:
    """Make one Neo4j property value JSON-friendly: temporal types become ISO-8601 strings."""
    if isinstance(value, _NEO4J_TEMPORAL_TYPES):
        return value.iso_format()
    if isinstance(value, list):
        return [_jsonable(v) for v in value]
    return value


_NEO4J_UNAVAILABLE = (_neo4j_exceptions.ServiceUnavailable, _neo4j_exceptions.SessionExpired)


def _raise_api_error(exc: BaseException, what: str) -> NoReturn:
    """Turn a handler exception into the right HTTP status: 503 while the graph database is
    unavailable (2026-10 readiness check: an outage used to surface as 500), 500 otherwise.
    Details stay in the server log; HTTPExceptions raised inside the handler pass through."""
    if isinstance(exc, HTTPException):
        raise exc
    if isinstance(exc, _NEO4J_UNAVAILABLE):
        logger.error("%s: graph database unavailable", what, exc_info=True)
        raise HTTPException(status_code=503, detail="Graph database unavailable — retry later") from exc
    logger.error("%s", what, exc_info=True)
    raise HTTPException(status_code=500, detail="Internal error — see server logs") from exc


def _node_props(node: Any, labels: Any = None) -> Dict[str, Any]:
    """Properties of a Neo4j node (or ``None``) as a plain dict with ISO-8601 timestamps.

    2026-10: FastAPI's encoder falls back to ``vars()`` for ``neo4j.time`` objects, so every
    ``last_updated`` / ``first_imported_at`` left the REST API as a ``{"_DateTime__date": …}``
    object. Every endpoint that returns raw node properties goes through this helper.

    2026-10-16 (indicator aging): an Indicator written before its writes kept
    ``source_confidence`` shows ``coalesce(source_confidence, confidence_score)`` as
    ``source_confidence``, like the GraphQL and STIX readers.

    2026-11-28 (report nodes): a ``ThreatReport`` or ``VulnerabilityAdvisory`` (by its *labels*, which default to
    the node's own, or by a ``record_ref`` property) leaves only through ``report_nodes.api_projection``: an
    allowlist that withholds the text of a node that is not white, clear or green and every internal property
    (record digest, rule versions, link state). Being the one helper of every route, it covers each caller.
    """
    if labels is None:
        labels = getattr(node, "labels", None) or ()
    props = {k: _jsonable(v) for k, v in dict(node or {}).items()}
    if is_report_node(props, labels):
        return api_projection(props, labels)
    if "Indicator" in labels and props.get("source_confidence") is None:
        if props.get("confidence_score") is not None:
            props["source_confidence"] = props["confidence_score"]
    return props


# 2026-10-16: how recent an indicator is — the latest report of any source, or, without one, when
# EdgeGuard created the node (``indicator_aging``). ``last_updated`` (the last database write) moved
# with every full sync, so it no longer orders indicators.
_INDICATOR_RECENCY = "coalesce(n.last_reported_at, n.first_imported_at)"

# 2026-10-16: the recency key of ``/zone/{zone}``, which lists several labels, one clock for all of
# them: an Indicator's latest report, otherwise when the node entered the graph (``first_imported_at``;
# ``created_at`` for a Campaign, which the campaign builder creates without ``first_imported_at``).
# None of these times moves when a sync or the campaign builder rewrites a node. Ordering the other
# labels by ``last_updated`` (the last database write) put every node a sync or the builder had just
# rewritten above an indicator reported in the latest run: the two clocks cannot be compared.
_ZONE_RECENCY = "coalesce(n.last_reported_at, n.first_imported_at, n.created_at)"

# 2026-11-29: the node lists that read ``Campaign`` nodes (``/zone/{zone}`` and the default branch of the
# natural-language ``/query``) read a campaign only when its own ``tlp`` is open (``campaign_evidence.open_tlp``: no
# ``tlp``, or white, clear or green). A campaign takes the most restrictive level of the links it rests on, and its
# counts per actor (``malware_count``, ``indicator_count``) and dates would tell what a restricted claim says; so a
# restricted campaign is neither listed nor counted in a total. Nodes of the other labels keep their own ``tlp``.
_OPEN_CAMPAIGN_NODE = "(NOT n:Campaign OR " + open_tlp("n") + ")"

# 2026-10-16: of a CVE's nodes (``:CVE`` from ``merge_cve``; a ``:Vulnerability`` that EdgeGuard created
# before 2026-04 or enriched, ResilMesh's finding otherwise, which the readers' filter leaves out), the description the source ranking keeps
# (``description_ranking.CVE_DESCRIPTIONS``), as ``[rank, description_source, description]``: the
# highest stored rank; at an equal rank the twin that names a source (a text written before the
# ranking counts as the top source's, and the write rule lets that source's record replace it), then
# the source id that sorts first, then the text; null when no twin has a text. The twins are written
# by different paths and their texts can differ; ``head(collect(...))`` showed the twin the rows
# returned first, which could be a lower-ranked text and change between calls.
_TWIN_DESCRIPTION = (
    "reduce(_best = null, _d IN collect(["
    + CVE_DESCRIPTIONS.stored_rank_cypher("n")
    + ", n.description_source, n.description]) | CASE WHEN _d[0] < 0 THEN _best "
    "WHEN _best IS NULL OR _d[0] > _best[0] OR (_d[0] = _best[0] AND ("
    "(_d[1] IS NOT NULL AND _best[1] IS NULL) OR (_d[1] IS NOT NULL AND _d[1] < _best[1]) "
    "OR (coalesce(_d[1] = _best[1], _d[1] IS NULL AND _best[1] IS NULL) AND _d[2] < _best[2]))) "
    "THEN _d ELSE _best END)"
)


try:
    _MAX_BODY_BYTES = int(os.getenv("EDGEGUARD_MAX_BODY_BYTES", str(1 * 1024 * 1024)))
except (ValueError, TypeError):
    _MAX_BODY_BYTES = 1 * 1024 * 1024  # 1 MB default


@app.middleware("http")
async def enforce_body_size(request: Request, call_next):
    """Reject requests whose Content-Length exceeds the configured maximum."""
    content_length = request.headers.get("content-length")
    if content_length and content_length.isdigit() and int(content_length) > _MAX_BODY_BYTES:
        return JSONResponse(
            {"detail": f"Request body too large (max {_MAX_BODY_BYTES} bytes)"},
            status_code=413,
        )
    return await call_next(request)


# Instrument FastAPI with OpenTelemetry
FastAPIInstrumentor.instrument_app(app)


# Add trace ID to responses
@app.middleware("http")
async def add_trace_id(request, call_next):
    span = trace.get_current_span()
    response = await call_next(request)
    response.headers["X-Trace-ID"] = str(span.get_span_context().trace_id)
    return response


# CORS middleware
allowed_origins = os.getenv("EDGEGUARD_CORS_ORIGINS", "http://localhost,http://localhost:3000").split(",")
CORS_EXPOSE_HEADERS: Tuple[str, ...] = ("X-EdgeGuard-Report-Unlinked", "X-EdgeGuard-Git-Sha")

app.add_middleware(
    CORSMiddleware,
    allow_origins=[o.strip() for o in allowed_origins if o.strip()],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["X-API-Key", "X-Admin-Token", "Content-Type"],
    # 2026-11-28: the response headers a browser client on an allowed origin may read (CORS hides every other one):
    # an unlinked report's empty STIX bundle and the build that served a bundle.
    expose_headers=list(CORS_EXPOSE_HEADERS),
)


# ============================================================================
# Enums for validated string parameters
# ============================================================================

from enum import Enum

# PR #34 round 24 (bugbot MED, same-pattern fix): derive the ZoneEnum
# members from ``config.VALID_ZONES`` so the FastAPI query-param validator
# stays in lockstep with the canonical zone set. Previously the 4 members
# were hardcoded — if a 5th zone were added to ``VALID_ZONES`` and someone
# forgot to update this enum, the filter/membership check in the Cypher
# layer would ACCEPT the new zone, but FastAPI would REJECT the inbound
# query string before it ever reached the resolver (asymmetric behavior).
# Now: one change in config.py propagates everywhere.
#
# Python's ``global`` is a reserved keyword, so the historical enum member
# name is ``global_`` (trailing underscore) while its value stays ``"global"``.
# Preserve that contract so consumers referencing ``ZoneEnum.global_`` keep
# working.


def _zone_member_name(zone: str) -> str:
    """Translate a zone string into a valid Python Enum member name.

    Python reserved words can't be used as attribute names; we append a
    trailing underscore by convention. Any other zone name is used as-is.
    """
    return f"{zone}_" if zone in {"global", "class", "import", "return"} else zone


def _build_zone_enum() -> type:
    from config import VALID_ZONES

    members = {_zone_member_name(z): z for z in sorted(VALID_ZONES)}
    return Enum("ZoneEnum", members, type=str)


ZoneEnum = _build_zone_enum()


class SeverityEnum(str, Enum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class IndicatorTypeEnum(str, Enum):
    ipv4 = "ipv4"
    ipv6 = "ipv6"
    domain = "domain"
    url = "url"
    md5 = "md5"
    sha1 = "sha1"
    sha256 = "sha256"
    sha512 = "sha512"
    email = "email"
    hash = "hash"
    # TLS certificate fingerprints (SSL Blacklist, 2026-10)
    x509_fingerprint_sha1 = "x509-fingerprint-sha1"


# ============================================================================
# Pydantic Models
# ============================================================================


class ThreatQuery(BaseModel):
    """Natural language threat query request."""

    query: str = Field(..., min_length=1, max_length=500, description="Natural language query string")
    zone: Optional[ZoneEnum] = Field(None, description="Filter by zone/sector")
    limit: int = Field(10, ge=1, le=100, description="Maximum results to return")
    # return_cypher is restricted to dev mode only (see endpoint guard below)
    return_cypher: bool = Field(False, description="Include generated Cypher in response (dev mode only)")


class IndicatorSearch(BaseModel):
    """Indicator search request."""

    value: str = Field(..., min_length=1, max_length=512, description="Indicator value to search for")
    zone: Optional[ZoneEnum] = Field(None, description="Filter by zone/sector")
    indicator_type: Optional[IndicatorTypeEnum] = Field(None, description="Filter by indicator type")


class ThreatResponse(BaseModel):
    """Threat query response."""

    query: str
    results: List[Dict[str, Any]]
    total: int
    zone: Optional[str] = None
    execution_time_ms: float
    cypher: Optional[str] = Field(
        default=None,
        description="Generated Cypher query (included only when requested).",
    )


class RelatedRelationship(BaseModel):
    """How one related node is connected to the indicator found by ``/search/indicator`` (2026-10)."""

    relationship_type: str = Field(description="Graph relationship type, e.g. INDICATES, EXPLOITS, USES_TECHNIQUE.")
    direction: str = Field(
        description="'outgoing' (indicator → related node) or 'incoming' (related node → indicator)."
    )
    labels: List[str] = Field(default=[], description="The related node's labels, sorted.")


class IndicatorResponse(BaseModel):
    """Indicator search response."""

    value: str
    found: bool
    indicator: Optional[Dict[str, Any]] = None
    related: List[Dict[str, Any]] = Field(
        default=[],
        description=(
            "Properties of the related nodes: Malware, ThreatActor and CVE / Vulnerability first, then the "
            "reports (ThreatReport, VulnerabilityAdvisory; newest first, their API fields only, no text unless "
            "the report's TLP is white, clear or green), then Technique, Campaign, Sector and any other label, "
            "at most 10 per kind, in a stable order."
        ),
    )
    # 2026-10: optional, so a client that reads only ``related`` is unaffected.
    relationships: List[RelatedRelationship] = Field(
        default=[],
        description="Same order and length as `related`: element i states how `related[i]` is connected.",
    )
    zone: Optional[str] = None
    normalized_value: Optional[str] = Field(
        default=None,
        description="Canonical form of `value` bound into the graph MATCH (refanged + NFC + case-folded).",
    )


class ZoneThreatsResponse(BaseModel):
    """Zone threats response."""

    zone: str
    threats: List[Dict[str, Any]]
    total: int
    summary: Dict[str, Any]


class HealthResponse(BaseModel):
    """Health check response."""

    status: str
    neo4j_connected: bool
    version: str = _PKG_VERSION
    # Commit the container was deployed from (``EDGEGUARD_GIT_SHA``); null when unset.
    git_sha: Optional[str] = None


class GraphQueryRequest(BaseModel):
    """Direct Cypher query request (admin use)."""

    cypher: str = Field(..., description="Cypher query to execute")
    parameters: Optional[Dict[str, Any]] = Field(default_factory=dict)


class ActorTechniqueSummary(BaseModel):
    """One employed technique in an actor summary."""

    mitre_id: Optional[str] = None
    name: Optional[str] = None


class ActorReport(BaseModel):
    """One threat report in an actor summary: its reference, title, publication time and source page."""

    record_ref: Optional[str] = None
    title: Optional[str] = None
    published: Optional[str] = None
    url: Optional[str] = None


class ActorSummaryResponse(BaseModel):
    """Threat-actor profile + top-N related entities with total counts."""

    name: str
    aliases: List[str] = []
    description: Optional[str] = None
    description_source: Optional[str] = Field(
        default=None,
        description=(
            "The source whose text `description` is (its canonical id, e.g. 'mitre_attck'; 2026-10-16); "
            "null when the actor has no description or it was written before 2026-10-16."
        ),
    )
    # 2026-11-28 (build spec B58): no source gives an actor's sophistication or motivation, so both are always null
    # for one release and then removed.
    sophistication: Optional[str] = Field(
        default=None,
        deprecated=True,
        description="Deprecated: no source gives it; always null, removed in the next release.",
    )
    motivation: Optional[str] = Field(
        default=None,
        deprecated=True,
        description="Deprecated: no source gives it; always null, removed in the next release.",
    )
    confidence_score: Optional[float] = None
    zone: List[str] = []
    source: List[str] = []
    resolved_by: str = Field(description="How the actor was matched: 'name' (canonical) or 'alias'.")
    # 2026-11-29: the four lists and their totals read open links only (no `tlp`, or white, clear or green) and
    # open campaigns only; a restricted claim or campaign is neither listed nor counted.
    malware: List[str] = Field(
        default=[], description="Attributed malware names (up to 10), through open ATTRIBUTED_TO links only."
    )
    malware_total: int = 0
    malware_used: List[str] = Field(
        default=[],
        description=(
            "Names of the malware the actor uses (USES_MALWARE: MITRE ATT&CK's 'uses', curated claims), "
            "up to 10, sorted (2026-10-16). A campaign rests on either link, so `malware` and "
            "`malware_used` together name the malware the actor's campaigns can rest on. Open links only "
            "(2026-11-29): a restricted curated claim is neither listed nor counted."
        ),
    )
    malware_used_total: int = 0
    techniques: List[ActorTechniqueSummary] = Field(
        default=[],
        description=(
            "Employed techniques (up to 15), through open EMPLOYS_TECHNIQUE links only (2026-11-29: a restricted "
            "curated claim is neither listed nor counted)."
        ),
    )
    technique_total: int = 0
    campaigns: List[str] = Field(
        default=[],
        description=(
            "Campaign names run by the actor (up to 5): open RUNS links to campaigns whose own TLP is open "
            "(2026-11-29: a restricted campaign is neither listed nor counted)."
        ),
    )
    campaign_total: int = 0
    # 2026-11-28 (report nodes): the newest open threat reports that name the actor.
    reports: List[ActorReport] = Field(
        default=[],
        description=(
            "The newest threat reports (ThreatReport, an OTX pulse) that name the actor (REPORTS_ACTOR), up to 5, "
            "newest `published` first; only a report whose TLP is white, clear or green is listed."
        ),
    )
    reports_total: int = Field(
        default=0,
        description=(
            "Threat reports whose TLP is white, clear or green that name the actor (a restricted one is neither "
            "listed nor counted: a count per actor would tell whom it names)."
        ),
    )


# 2026-11-28 (report nodes): the report routes. A report node leaves only through ``report_nodes.api_projection``
# (``_node_props``); the models below are a second allowlist: a key they do not declare never leaves, and a field
# the node does not hold is left out of the answer (the routes set ``response_model_exclude_unset``).
_REPORT_VIEW_FIELDS: Tuple[str, ...] = tuple(
    dict.fromkeys(list(API_FIELDS["ThreatReport"]) + list(API_FIELDS["VulnerabilityAdvisory"]) + sorted(API_ONLY_KEYS))
)
_REPORT_VIEW_DOC = (
    "A report node as an API shows it (``report_nodes.api_projection``): a ThreatReport (OTX pulse) or "
    "VulnerabilityAdvisory (CISA ICS advisory). A white, clear or green report shows its API fields; any other "
    "(amber, red, a missing or unknown TLP) only ids, dates and counts, with `text_withheld` true. `node_label` "
    "names the label; `misp_report_url` is the report's MISP page when EDGEGUARD_MISP_PUBLIC_URL is set. A field "
    "the node does not hold is absent."
)

# The JSON type of each report view field, so the OpenAPI document (and a client generated from it) types them: a
# count is an integer, a ``*_truncated`` flag and ``text_withheld`` a boolean, a stored list a list of strings, the
# rest (ids, text, URLs, ISO 8601 times, the TLP) a string. The GraphQL report types declare the same types
# (tests/test_report_api.py checks it). A stored value of another type is left out of the answer (``_report_view``).
_REPORT_VIEW_INTS: FrozenSet[str] = frozenset(
    {"description_length", "revision", "indicator_count", "indicators_listed", "product_count", "cve_count"}
)
_REPORT_VIEW_LISTS: FrozenSet[str] = frozenset(
    {
        "source",
        "industries",
        "stated_zones",
        "inferred_zones",
        "zone",
        "targeted_countries",
        "targeted_country_codes",
        "report_tags",
        "reference_urls",
        "misp_event_ids",
        "vendors",
        "products",
        "deployment_sectors",
        "deployment_zones",
        "deployment_countries",
        "deployment_country_codes",
        "vendor_headquarters_codes",
    }
)


def _report_view_type(name: str) -> Any:
    """The Python type of the report view field *name* (``_REPORT_VIEW_INTS``, ``_REPORT_VIEW_LISTS``, booleans by
    name, else ``str``)."""
    if name in _REPORT_VIEW_INTS:
        return int
    if name in _REPORT_VIEW_LISTS:
        return List[str]
    if name.endswith("_truncated") or name == "text_withheld":
        return bool
    return str


_REPORT_VIEW_TYPES: Dict[str, Any] = {name: _report_view_type(name) for name in _REPORT_VIEW_FIELDS}
if not (_REPORT_VIEW_INTS | _REPORT_VIEW_LISTS) <= set(_REPORT_VIEW_FIELDS):
    raise RuntimeError("query_api: a typed report view field is no report API field")


def _fits_report_type(value: Any, kind: Any) -> bool:
    """Whether *value* (not None) is a JSON value of the report view type *kind*."""
    if kind is bool:
        return isinstance(value, bool)
    if kind is int:
        return isinstance(value, int) and not isinstance(value, bool)
    if kind is str:
        return isinstance(value, str)
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


if TYPE_CHECKING:

    class ReportView(BaseModel):
        """A report node as an API shows it (the fields of ``_REPORT_VIEW_FIELDS``, each optional)."""

else:
    ReportView = create_model(
        "ReportView",
        __doc__=_REPORT_VIEW_DOC,
        **{name: (Optional[_REPORT_VIEW_TYPES[name]], Field(default=None)) for name in _REPORT_VIEW_FIELDS},
    )


class ReportItem(ReportView):
    """A listed report: its API view plus, per link kind of its label, the number of linked EdgeGuard nodes (each
    counted once) and, for an open report, their first names in natural-key order. A ThreatReport has every list and total below; a
    VulnerabilityAdvisory `cves` (ADVISES_ON_CVE), `cves_total` and `sectors_total` (STATES_DEPLOYMENT_SECTOR). The
    lists of a restricted report are null; its totals stay."""

    malware: Optional[List[str]] = Field(default=None, description="REPORTS_MALWARE: Malware names (up to 10).")
    actors: Optional[List[str]] = Field(default=None, description="REPORTS_ACTOR: ThreatActor names (up to 10).")
    cves: Optional[List[str]] = Field(
        default=None, description="REPORTS_CVE or ADVISES_ON_CVE: CVE ids (up to 10, sorted)."
    )
    techniques: Optional[List[str]] = Field(
        default=None, description="REPORTS_TECHNIQUE: ATT&CK technique ids (up to 10, sorted)."
    )
    sectors: Optional[List[str]] = Field(
        default=None, description="STATES_TARGETED_SECTOR: the Sector names the pulse states (up to 10)."
    )
    indicators_total: Optional[int] = None
    cves_total: Optional[int] = None
    malware_total: Optional[int] = None
    actors_total: Optional[int] = None
    techniques_total: Optional[int] = None
    sectors_total: Optional[int] = None


class ReportListResponse(BaseModel):
    """``GET /reports``: a page of reports, newest `published` first (a report without one last)."""

    reports: List[ReportItem]
    total: int = Field(description="Reports that match the filters (all pages).")
    limit: int
    offset: int


class ReportLinkItem(BaseModel):
    """One linked node of a report: the fields of its link type (see `ReportLinkEntry`)."""

    indicator_type: Optional[str] = None
    value: Optional[str] = None
    active: Optional[bool] = None
    match_type: Optional[str] = Field(
        default=None,
        description="REPORTS_INDICATOR: `source_report` (the record lists it) or `otx_pulse_attribute` (beyond a "
        "capped list, joined through the pulse's MISP attributes).",
    )
    cve_id: Optional[str] = None
    cvss_score: Optional[float] = None
    severity: Optional[str] = None
    name: Optional[str] = None
    mitre_id: Optional[str] = None
    cited_ids: Optional[List[str]] = None
    cited_industries: Optional[List[str]] = None
    cited_sectors: Optional[List[str]] = None
    summary: Optional[str] = None
    summary_truncated: Optional[bool] = None
    remediation_categories: Optional[List[str]] = None
    affected_product_names: Optional[List[str]] = None
    affected_product_count: Optional[int] = None
    affected_products_truncated: Optional[bool] = None


class ReportLinkEntry(BaseModel):
    """The links of one type: how many EdgeGuard nodes it reaches (each counted once) and, for an open report, the
    first items in natural-key order, one per node; an edge fact (``match_type``, ``cited_*``, the pair facts) comes
    from EdgeGuard's own link and is null for a node only another writer's edge joins. Items by type: REPORTS_INDICATOR `indicator_type`, `value`, `active`, `match_type`;
    REPORTS_MALWARE and REPORTS_ACTOR `name`; REPORTS_CVE `cve_id`, `cvss_score`, `severity`; REPORTS_TECHNIQUE
    `mitre_id`, `name`, `cited_ids`; STATES_TARGETED_SECTOR `name`, `cited_industries`; ADVISES_ON_CVE `cve_id`,
    `cvss_score`, `severity` and the advisory's facts of that CVE (`summary`, `summary_truncated`,
    `remediation_categories`, `affected_product_names`, `affected_product_count`, `affected_products_truncated`);
    STATES_DEPLOYMENT_SECTOR `name`, `cited_sectors`."""

    relationship_type: str
    target_label: str
    total: int
    items: Optional[List[ReportLinkItem]] = Field(
        default=None, description="Up to 50, in natural-key order; null for a restricted report."
    )


class ReportDetailResponse(BaseModel):
    """``GET /reports/{identifier}``: one report and one entry per link type of its label."""

    report: ReportView
    links: List[ReportLinkEntry]


class CveAdvisoryItem(BaseModel):
    """An advisory that advises on the CVE, with what it states about that CVE (EdgeGuard's ADVISES_ON_CVE link; the
    facts are null when only another writer's edge joins them)."""

    advisory: ReportView
    summary: Optional[str] = None
    summary_truncated: Optional[bool] = None
    remediation_categories: Optional[List[str]] = None
    affected_product_names: Optional[List[str]] = None
    affected_product_count: Optional[int] = None
    affected_products_truncated: Optional[bool] = None


class CveAdvisoriesResponse(BaseModel):
    """``GET /vulnerabilities/{cve_id}/advisories``."""

    cve_id: str
    advisories: List[CveAdvisoryItem] = Field(description="Open advisories, newest first, up to 50.")
    total: int = Field(
        description=(
            "Open (white, clear, green) advisories on the CVE. A restricted advisory is neither listed nor counted: "
            "a count per CVE would tell what it advises on."
        )
    )


class SearchReportHit(ReportView):
    """A report whose title or summary matches every term (open reports only)."""

    score: float


class SearchEntityHit(BaseModel):
    """A ThreatActor, Malware, Tool, Technique or Tactic whose name or description matches every term."""

    node_label: Optional[str] = None
    name: Optional[str] = None
    mitre_id: Optional[str] = None
    tlp: Optional[str] = None
    score: float


class SearchResponse(BaseModel):
    """``GET /search``. The scores of the two indexes cannot be compared, hence two lists."""

    terms: List[str] = Field(description="The terms searched for (every one must occur).")
    reports: List[SearchReportHit]
    entities: List[SearchEntityHit]
    unavailable: List[str] = Field(
        default=[], description="Indexes that do not exist in the database (their list is empty)."
    )


# ============================================================================
# API Endpoints
# ============================================================================


# Background reconnect (2026-10): when the client failed to connect at startup, every request used
# to fail with 503 until the process was restarted. ``connect()`` retries with backoff and a 60 s
# connection timeout, so it must never run on the event loop; the lifespan runs it in a worker
# thread every ``_RECONNECT_INTERVAL_SEC`` until it succeeds, and the request guard only reads the
# connection state.
_RECONNECT_INTERVAL_SEC = 30.0
# True while a background ``connect()`` attempt is in flight. ``connect()`` assigns the driver
# before its verification query and closes it again on failure, so requests must not use the
# client during that window; the guard and ``/health`` answer 503 instead.
_reconnect_in_progress = False


def _run_in_daemon_thread(fn):
    """Run ``fn`` in a daemon thread and return a future that resolves on the event loop.

    A daemon thread (not the default executor) so that a connect attempt still waiting on the
    driver's connection timeout cannot delay process exit; a cancelled future simply drops the
    result when the thread finishes.
    """
    loop = asyncio.get_running_loop()
    future: asyncio.Future = loop.create_future()

    def _deliver(setter, value) -> None:
        if not future.done():
            setter(value)

    def _target() -> None:
        try:
            result = fn()
        except BaseException as exc:  # delivered to the awaiting task as an exception
            payload, setter = exc, future.set_exception
        else:
            payload, setter = result, future.set_result
        try:
            loop.call_soon_threadsafe(_deliver, setter, payload)
        except RuntimeError:  # event loop already closed (process exiting)
            pass

    threading.Thread(target=_target, name="neo4j-reconnect", daemon=True).start()
    return future


async def _reconnect_until_connected(client, interval: float = _RECONNECT_INTERVAL_SEC) -> None:
    """Retry ``client.connect()`` off the event loop until it succeeds (cancelled on shutdown)."""
    global _reconnect_in_progress
    while True:
        _reconnect_in_progress = True
        try:
            ok = await _run_in_daemon_thread(client.connect)
        except asyncio.CancelledError:
            raise  # the flag stays True: the worker may still touch the driver
        except Exception as exc:  # the driver already logged; keep retrying
            ok = False
            logger.warning("Neo4j reconnect attempt failed: %s", exc)
        _reconnect_in_progress = False
        if ok:
            logger.info("[OK] Connected to Neo4j (startup connection had failed)")
            return
        await asyncio.sleep(interval)


def _require_neo4j() -> None:
    """Raise 503 unless the Neo4j client is connected and no connect attempt is in flight.
    Never blocks: reconnection is the lifespan's background task."""
    client = neo4j_client
    if client is None or _reconnect_in_progress or not client.is_connected():
        raise HTTPException(status_code=503, detail="Neo4j not connected")


@app.get("/health", response_model=HealthResponse)
async def health():
    """
    Health check endpoint.

    Returns API status, Neo4j connectivity, the package version and the deployed commit
    (``git_sha`` from ``EDGEGUARD_GIT_SHA``, null when unset).
    """
    global neo4j_client

    if neo4j_client is None or _reconnect_in_progress:
        # No client, or a background connect attempt is assigning/closing the driver right now.
        neo4j_ok = False
    else:
        # Full ping + APOC check — Neo4jClient.is_connected() is driver-only (fast path for other routes).
        neo4j_ok = bool(neo4j_client.health_check().get("healthy"))

    payload = HealthResponse(
        status="ok" if neo4j_ok else "degraded",
        neo4j_connected=neo4j_ok,
        version=_PKG_VERSION,
        git_sha=deployed_git_sha(),
    )
    if not neo4j_ok:
        # 503 while degraded: the compose healthcheck and partner probes see the outage
        # (a 200 "degraded" could never fail a healthcheck).
        body = payload.model_dump() if hasattr(payload, "model_dump") else payload.dict()
        return JSONResponse(status_code=503, content=body)
    return payload


@app.post("/query", response_model=ThreatResponse, dependencies=[Depends(_verify_api_key)])
@limiter.limit(_RATE_LIMIT_READ)
async def query_threats(request: Request, q: ThreatQuery):
    """
    Natural language query endpoint.

    Translates natural language queries to Cypher and returns enriched results. 2026-11-29: a
    campaign whose own TLP is restricted (amber, amber+strict, red) is never returned
    (``_OPEN_CAMPAIGN_NODE``).

    Examples:
    - "Show me all high severity CVEs"
    - "Find threats related to APT29"
    - "What indicators are in the finance sector?"
    """
    with tracer.start_as_current_span("query_threats") as span:
        span.set_attribute("query.text", q.query)
        span.set_attribute("zone", q.zone or "global")

        import time

        start_time = time.time()

        _require_neo4j()

        # Parse natural language query to Cypher.
        # Sanitize newlines before logging to prevent log injection.
        _safe_q = q.query.replace("\n", "\\n").replace("\r", "\\r")
        cypher_query = _parse_natural_language(q.query, q.zone.value if q.zone else None)
        span.set_attribute("query.length", len(q.query))
        span.set_attribute("zone", q.zone.value if q.zone else "global")
        logger.info("Graph query: length=%d zone=%s", len(q.query), q.zone or "global")
        logger.debug("Graph query text=%r cypher=%s", _safe_q, cypher_query)

        try:
            with tracer.start_as_current_span("neo4j.execute") as neo4j_span:
                params: Dict[str, Any] = {"limit": q.limit}
                if q.zone:
                    params["zone"] = q.zone.value
                with neo4j_client.driver.session() as session:
                    result = session.run(cypher_query, **params, timeout=_NEO4J_QUERY_TIMEOUT)
                    records = [_node_props(record["n"]) for record in result]
                neo4j_span.set_attribute("records.count", len(records))

            execution_time = (time.time() - start_time) * 1000
            span.set_attribute("execution_time_ms", execution_time)

            return ThreatResponse(
                query=q.query,
                results=records,
                total=len(records),
                zone=q.zone.value if q.zone else None,
                execution_time_ms=round(execution_time, 2),
                # Only expose the generated Cypher in non-production builds.
                # PR-N24 H1: use _IS_PROD (fail-closed allowlist from
                # config.is_production_env()) instead of the pre-N24
                # ``_ENV != "prod"`` strict-equality check, which would
                # leak Cypher when EDGEGUARD_ENV='production' (typo) or
                # any other non-allowlisted value.
                cypher=cypher_query if (q.return_cypher and not _IS_PROD) else None,
            )

        except Exception as e:
            span.set_attribute("error", True)
            span.set_attribute("error.message", str(e))
            _raise_api_error(e, "Query failed")


# 2026-10: the related nodes of ``/search/indicator``. The undirected ``LIMIT 10`` without an
# ``ORDER BY`` returned an arbitrary ten neighbours (Technique and Campaign nodes could crowd out the
# malware the indicator ``INDICATES``) and no relationship type. Each (relationship type, direction,
# node) appears once; the nodes are grouped by kind in a fixed priority — what the indicator points
# at (Malware, ThreatActor, CVE / Vulnerability), then the reports that list it (ThreatReport,
# VulnerabilityAdvisory), before its context (Technique, Campaign, Sector) and any other label (the
# alphabetically first label names the kind) — and ordered inside a kind by relationship type,
# direction, then a report's ``published`` (newest first, a report without one last) and natural key,
# at most ``$per_kind`` per kind. 2026-11-28: a report kind has its own branch because a
# ``ThreatReport`` carries sector labels (``ThreatReport:Energy``), so the alphabetically first label
# would name it ``Energy``. The final
# ``ORDER BY`` carries each row's position in its kind, so the order does not depend on how the
# runtime streams the unwound lists. The lookup is bound to the node the route returns
# (``$element_id``): one value may be stored under several types, and matching on the value alone
# mixed in the neighbours of the other types' nodes, with a direction relative to a node the
# response does not contain. 2026-11-29: a link counts only when it is open (``campaign_evidence.open_tlp``:
# no ``tlp``, or white, clear or green) and a campaign only when its own ``tlp`` is open, so a restricted
# curated or campaign link (``PART_OF_CAMPAIGN`` into an amber campaign) is neither listed nor counted. A
# report's own link (``report_links.REPORT_LINK_TYPES``, bound as ``$report_links``) is not gated by its
# ``tlp``: a restricted report stays a neighbour, shown through ``report_nodes.api_projection`` (ids, dates
# and counts only).
_SEARCH_RELATED_PER_KIND = 10
_SEARCH_RELATED_CYPHER = (
    """
    MATCH (n:Indicator)-[r]-(related)
    WHERE elementId(n) = $element_id
      AND (n.edgeguard_managed = true OR n.edgeguard_enriched = true)
      AND ($zone IS NULL OR $zone IN coalesce(n.zone, []))
      AND (related.edgeguard_managed = true OR related.edgeguard_enriched = true)
      AND (type(r) IN $report_links OR """
    + open_tlp("r")
    + """)
      AND (NOT related:Campaign OR """
    + open_tlp("related")
    + """)
    WITH DISTINCT related, type(r) AS relationship_type,
         CASE WHEN startNode(r) = n THEN 'outgoing' ELSE 'incoming' END AS direction
    WITH related, relationship_type, direction,
         CASE
           WHEN related:Malware THEN 'Malware'
           WHEN related:ThreatActor THEN 'ThreatActor'
           WHEN related:CVE OR related:Vulnerability THEN 'CVE'
           WHEN related:ThreatReport THEN 'ThreatReport'
           WHEN related:VulnerabilityAdvisory THEN 'VulnerabilityAdvisory'
           WHEN related:Technique THEN 'Technique'
           WHEN related:Campaign THEN 'Campaign'
           WHEN related:Sector THEN 'Sector'
           ELSE reduce(k = '', l IN labels(related) | CASE WHEN k = '' OR l < k THEN l ELSE k END)
         END AS kind
    WITH related, relationship_type, direction, kind,
         CASE kind
           WHEN 'Malware' THEN 0 WHEN 'ThreatActor' THEN 1 WHEN 'CVE' THEN 2
           WHEN 'ThreatReport' THEN 3 WHEN 'VulnerabilityAdvisory' THEN 3
           WHEN 'Technique' THEN 4 WHEN 'Campaign' THEN 5 WHEN 'Sector' THEN 6 ELSE 7
         END AS priority,
         CASE WHEN related:ThreatReport OR related:VulnerabilityAdvisory THEN related.published END AS published
    ORDER BY priority, kind, relationship_type, direction,
             CASE WHEN published IS NULL THEN 1 ELSE 0 END, published DESC,
             coalesce(related.cve_id,
                      CASE WHEN related:Malware OR related:ThreatActor THEN null ELSE related.mitre_id END,
                      related.name, related.value, related.source_id),
             related.uuid
    WITH priority, kind,
         collect({node: related, relationship_type: relationship_type, direction: direction})[..$per_kind] AS rows
    UNWIND range(0, size(rows) - 1) AS position
    WITH priority, kind, position, rows[position] AS row
    RETURN row.node AS related, row.relationship_type AS relationship_type, row.direction AS direction,
           labels(row.node) AS labels
    ORDER BY priority, kind, position
"""
)


@app.post("/search/indicator", response_model=IndicatorResponse, dependencies=[Depends(_verify_api_key)])
@limiter.limit(_RATE_LIMIT_READ)
async def search_indicator(request: Request, s: IndicatorSearch):
    """
    Search for a specific indicator.

    Returns the indicator and related threats/entities: ``related`` holds the related nodes'
    properties and ``relationships`` (2026-10) the relationship type and direction of each, in
    the same order — Malware, ThreatActor and CVE / Vulnerability, then the reports that list the
    indicator (ThreatReport, VulnerabilityAdvisory; newest ``published`` first), before Technique,
    Campaign, Sector and other labels, at most ``_SEARCH_RELATED_PER_KIND`` per kind. A report
    shows only its API fields, and no text unless its TLP is white, clear or green
    (``report_nodes.api_projection``). 2026-11-29: a neighbour reached only through a restricted
    link (amber, amber+strict, red), or a restricted campaign, is left out; a report's own link is
    not gated by its TLP (the projection shows a restricted report). When the value is
    stored under several types, the indicator of the resolved type answers (``indicator_type``
    mapped to the graph type, or the type inferred from the value), otherwise the lowest type;
    ``related`` and ``relationships`` are that indicator's.
    """
    _require_neo4j()

    try:
        # READ-side canonicalization (src/ioc_normalize.py): infer the type
        # when the caller omits it, then refang + NFC + case-fold so analyst
        # paste variants ("EvIl[.]CoM", "EVIL.COM" with no type) hit the
        # write-side MERGE keys — the SAME shared path the alert enrichment
        # uses, so a value that enriches on ingest also resolves on search.
        # Raw value stays echoed in the response.
        resolved_type, normalized_value = canonicalize_lookup(
            s.indicator_type.value if s.indicator_type else None,
            s.value,
        )
        # An empty/whitespace/zero-width-only input normalizes to "" — there
        # is no graph key to look up, and MATCH {value: ""} could false-match
        # a legacy empty-key node. Treat as not-found without querying.
        if not normalized_value:
            return IndicatorResponse(
                value=s.value,
                found=False,
                zone=s.zone.value if s.zone else None,
                normalized_value=normalized_value,
            )
        with neo4j_client.driver.session() as session:
            # Find the indicator
            # 2026-10 readiness check: ``zone`` was accepted and echoed but never applied.
            # One value may be stored under several types ((indicator_type, value) is the key).
            # 2026-10: the node of the resolved type answers (the type the caller gave, mapped to
            # the graph type — md5 → hash — or the one inferred from the value), otherwise the
            # lowest type, so repeated searches return the same node; the caller's type was
            # ignored before.
            zone_value = s.zone.value if s.zone else None
            query = """
                MATCH (n:Indicator {value: $value})
                WHERE (n.edgeguard_managed = true OR n.edgeguard_enriched = true)
                  AND ($zone IS NULL OR $zone IN coalesce(n.zone, []))
                RETURN n, elementId(n) AS element_id
                ORDER BY CASE WHEN n.indicator_type = $preferred_type THEN 0 ELSE 1 END, n.indicator_type
                LIMIT 1
            """
            result = session.run(
                query,
                value=normalized_value,
                zone=zone_value,
                preferred_type=resolved_type,
                timeout=_NEO4J_QUERY_TIMEOUT,
            )
            record = result.single()

            if not record:
                return IndicatorResponse(
                    value=s.value,
                    found=False,
                    zone=s.zone.value if s.zone else None,
                    normalized_value=normalized_value,
                )

            indicator = _node_props(record["n"])

            # Find related entities (2026-10: of the node found, directed, typed and in a stable
            # order; see ``_SEARCH_RELATED_CYPHER``).
            related_rows = list(
                session.run(
                    _SEARCH_RELATED_CYPHER,
                    element_id=record["element_id"],
                    zone=zone_value,
                    per_kind=_SEARCH_RELATED_PER_KIND,
                    report_links=list(report_links.REPORT_LINK_TYPES),
                    timeout=_NEO4J_QUERY_TIMEOUT,
                )
            )
            # The row's labels name the node's kind, so a report neighbour goes through the report projection
            # also when the driver hands a plain mapping.
            related = [_node_props(r["related"], r["labels"] or ()) for r in related_rows]
            relationships = [
                RelatedRelationship(
                    relationship_type=r["relationship_type"],
                    direction=r["direction"],
                    labels=sorted(str(label) for label in (r["labels"] or [])),
                )
                for r in related_rows
            ]

            return IndicatorResponse(
                value=s.value,
                found=True,
                indicator=indicator,
                related=related,
                relationships=relationships,
                zone=s.zone.value if s.zone else None,
                normalized_value=normalized_value,
            )

    except Exception as exc:
        _raise_api_error(exc, "Indicator search failed")


@app.get("/zone/{zone}", response_model=ZoneThreatsResponse, dependencies=[Depends(_verify_api_key)])
@limiter.limit(_RATE_LIMIT_READ)
async def get_zone_threats(
    request: Request,
    zone: ZoneEnum,
    limit: int = Query(10, ge=1, le=100),
    severity: Optional[SeverityEnum] = Query(None, description="Filter by severity"),
):
    """
    Get threats for a specific zone/sector.

    Returns all threat intelligence relevant to the specified zone. 2026-11-29: a campaign whose own
    TLP is restricted (amber, amber+strict, red) is neither listed nor counted in ``summary``
    (``_OPEN_CAMPAIGN_NODE``).
    """
    _require_neo4j()

    try:
        with neo4j_client.driver.session() as session:
            # Build query with optional severity filter; a restricted campaign is left out (``_OPEN_CAMPAIGN_NODE``).
            where_clause = (
                "$zone IN n.zone AND (n.edgeguard_managed = true OR n.edgeguard_enriched = true) AND "
                + _OPEN_CAMPAIGN_NODE
            )
            if severity:
                where_clause += " AND n.severity = $severity"

            # Newest first by one clock for every label (``_ZONE_RECENCY``); nodes without the time
            # last, ties by uuid.
            query = f"""
                MATCH (n)
                WHERE (n:Indicator OR n:Vulnerability OR n:CVE OR n:Malware OR n:ThreatActor OR n:Technique OR n:Campaign)
                  AND {where_clause}
                WITH n, {_ZONE_RECENCY} AS _recency
                RETURN n
                ORDER BY (_recency IS NULL), _recency DESC, n.uuid
                LIMIT $limit
            """

            params = {"zone": zone.value, "limit": limit}
            if severity:
                params["severity"] = severity.value.upper()

            result = session.run(query, **params, timeout=_NEO4J_QUERY_TIMEOUT)
            threats = [_node_props(r["n"]) for r in result]

            # Get summary stats
            summary_query = f"""
                MATCH (n)
                WHERE (n:Indicator OR n:Vulnerability OR n:CVE OR n:Malware OR n:ThreatActor OR n:Technique OR n:Campaign)
                  AND $zone IN n.zone AND (n.edgeguard_managed = true OR n.edgeguard_enriched = true)
                  AND {_OPEN_CAMPAIGN_NODE}
                RETURN
                    count(n) as total,
                    count(CASE WHEN n.severity = 'CRITICAL' THEN 1 END) as critical,
                    count(CASE WHEN n.severity = 'HIGH' THEN 1 END) as high,
                    count(CASE WHEN n.severity = 'MEDIUM' THEN 1 END) as medium,
                    count(CASE WHEN n.severity = 'LOW' THEN 1 END) as low
            """
            summary_result = session.run(summary_query, zone=zone.value, timeout=_NEO4J_QUERY_TIMEOUT)
            summary_record = summary_result.single()
            summary = {
                "total": summary_record["total"],
                "by_severity": {
                    "critical": summary_record["critical"],
                    "high": summary_record["high"],
                    "medium": summary_record["medium"],
                    "low": summary_record["low"],
                },
            }

            return ZoneThreatsResponse(zone=zone.value, threats=threats, total=len(threats), summary=summary)

    except Exception as exc:
        _raise_api_error(exc, "Zone threats query failed")


def _indicator_filter_conditions(
    indicator_type: Optional[str],
    zone: Optional[str],
    source: Optional[str],
) -> "tuple[list[str], dict[str, Any]]":
    """Shared Indicator WHERE conditions for ``/indicators`` AND the Wazuh
    CDB export — single source so a filter fix in one cannot silently miss
    the other (always includes the ``edgeguard_managed`` scope)."""
    conditions: list[str] = []
    params: Dict[str, Any] = {}
    if indicator_type:
        # 2026-10: the graph stores every file digest as ``hash``; md5 / sha1 / sha256 / sha512
        # select the ``hash`` nodes whose value has that digest's hexadecimal length
        # (``ioc_normalize.indicator_type_filter``). An exact comparison never matched.
        graph_type, value_pattern = indicator_type_filter(indicator_type)
        conditions.append("n.indicator_type = $indicator_type")
        params["indicator_type"] = graph_type
        if value_pattern is not None:
            conditions.append("n.value =~ $indicator_value_pattern")
            params["indicator_value_pattern"] = value_pattern
    if zone:
        conditions.append("$zone IN n.zone")
        params["zone"] = zone
    if source:
        # A source id or one of its variants (``otx``), resolved as the writers resolve the names of a
        # node's ``source`` list (``source_registry.canonical_source_id``), so a variant finds its nodes.
        conditions.append("$source IN n.source")
        params["source"] = canonical_source_id(source) or source
    conditions.append("(n.edgeguard_managed = true OR n.edgeguard_enriched = true)")
    return conditions, params


def _vulnerability_filter_conditions(
    severity: Optional[str],
    zone: Optional[str],
) -> "tuple[list[str], dict[str, Any]]":
    """Shared CVE/Vulnerability WHERE conditions for ``/vulnerabilities``
    AND the Wazuh CDB export (same single-source rationale as above)."""
    conditions = [
        "(n:Vulnerability OR n:CVE OR n.type = 'vulnerability')",
        "(n.edgeguard_managed = true OR n.edgeguard_enriched = true)",
    ]
    params: Dict[str, Any] = {}
    if severity:
        conditions.append("n.severity = $severity")
        params["severity"] = severity.upper()
    if zone:
        conditions.append("$zone IN n.zone")
        params["zone"] = zone
    return conditions, params


@app.get("/indicators", dependencies=[Depends(_verify_api_key)])
@limiter.limit(_RATE_LIMIT_READ)
async def list_indicators(
    request: Request,
    indicator_type: Optional[IndicatorTypeEnum] = Query(None, description="Filter by type"),
    zone: Optional[ZoneEnum] = Query(None, description="Filter by zone"),
    source: Optional[str] = Query(
        None,
        max_length=100,
        description="Filter by source: its canonical id (alienvault_otx) or a variant (otx), any case",
    ),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0, le=100_000),
):
    """
    List all indicators with optional filters.

    Supports pagination with limit/offset.
    """
    _require_neo4j()

    try:
        with neo4j_client.driver.session() as session:
            conditions, filter_params = _indicator_filter_conditions(
                indicator_type.value if indicator_type else None,
                zone.value if zone else None,
                source,
            )
            params = {**filter_params, "limit": limit, "offset": offset}
            where_clause = " AND ".join(conditions) if conditions else "1=1"

            # 2026-10-16: newest first by the latest report (``_INDICATOR_RECENCY``), indicators
            # without a time last, ties by type and value so pages are stable.
            query = f"""
                MATCH (n:Indicator)
                WHERE {where_clause}
                RETURN n
                ORDER BY ({_INDICATOR_RECENCY} IS NULL), {_INDICATOR_RECENCY} DESC, n.indicator_type, n.value
                SKIP $offset
                LIMIT $limit
            """

            result = session.run(query, **params, timeout=_NEO4J_QUERY_TIMEOUT)
            indicators = [_node_props(r["n"]) for r in result]

            # Get total count
            count_query = f"""
                MATCH (n:Indicator)
                WHERE {where_clause}
                RETURN count(n) as total
            """
            count_result = session.run(count_query, **filter_params, timeout=_NEO4J_QUERY_TIMEOUT)
            total = count_result.single()["total"]

            return {"indicators": indicators, "total": total, "limit": limit, "offset": offset}

    except Exception as exc:
        _raise_api_error(exc, "List indicators failed")


@app.get("/vulnerabilities", dependencies=[Depends(_verify_api_key)])
@limiter.limit(_RATE_LIMIT_READ)
async def list_vulnerabilities(
    request: Request,
    severity: Optional[SeverityEnum] = Query(None, description="Filter by severity"),
    zone: Optional[ZoneEnum] = Query(None, description="Filter by zone"),
    limit: int = Query(50, ge=1, le=500),
):
    """
    List CVE vulnerabilities.

    Returns CVEs with optional severity and zone filters.
    """
    _require_neo4j()

    try:
        with neo4j_client.driver.session() as session:
            conditions, filter_params = _vulnerability_filter_conditions(
                severity.value if severity else None,
                zone.value if zone else None,
            )
            params = {**filter_params, "limit": limit}
            where_clause = " AND ".join(conditions)

            query = f"""
                MATCH (n)
                WHERE {where_clause}
                RETURN n
                ORDER BY coalesce(n.cvss_score, -1) DESC
                LIMIT $limit
            """

            result = session.run(query, **params, timeout=_NEO4J_QUERY_TIMEOUT)
            vulnerabilities = [_node_props(r["n"]) for r in result]

            return {"vulnerabilities": vulnerabilities, "total": len(vulnerabilities)}

    except Exception as exc:
        _raise_api_error(exc, "List vulnerabilities failed")


# ============================================================================
# Report routes (2026-11-28)
# ============================================================================
# The report nodes the MISP -> Neo4j sync writes (``report_nodes``: ThreatReport for an OTX pulse,
# VulnerabilityAdvisory for a CISA ICS advisory) and their links (``report_links``). The statements and filters
# are ``report_queries`` (shared with GraphQL) and ``text_search`` (the full-text indexes); every value is bound.
# A report node leaves only through ``_node_props`` (``report_nodes.api_projection``), and the name lists and link
# items of a restricted (amber, red, unknown TLP) report never leave: its metadata and counts do (build spec B61).

_REPORT_NOT_FOUND = "Report not found"


def _whole(value: Any) -> int:
    """A count read from a row: a whole number >= 0, else 0."""
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0


def _names(value: Any) -> List[str]:
    """A name list read from a row: its string items, in order."""
    return [item for item in value if isinstance(item, str)] if isinstance(value, list) else []


def _row_value(row: Any, key: str) -> Any:
    """``row[key]``, None when the row lacks the column."""
    try:
        return row[key]
    except (KeyError, IndexError, TypeError):
        return None


def _report_view(node: Any, labels: Any) -> Dict[str, Any]:
    """The API view of a report node (``_node_props`` applies ``report_nodes.api_projection``; *labels* are the row's
    ``labels(r)``, else the node's own). A node that is no report node (it cannot be, the statements match the report
    labels) fails closed: the restricted keys both labels share, ``text_withheld`` true."""
    view = _node_props(node, labels if labels else None)
    if "text_withheld" not in view:
        # A ``record_ref`` key makes ``api_projection`` treat it as a report of no known label (fail closed).
        view = api_projection({**view, "record_ref": None}, ())
        view.pop("record_ref", None)
    # A stored value of another type than its field's (no writer stores one) is left out, never a failed answer.
    mistyped = sorted(
        k
        for k, v in view.items()
        if v is not None and k in _REPORT_VIEW_TYPES and not _fits_report_type(v, _REPORT_VIEW_TYPES[k])
    )
    if mistyped:
        logger.warning("Report view: %d field(s) of another type left out: %s", len(mistyped), ",".join(mistyped))
        view = {k: v for k, v in view.items() if k not in mistyped}
    return view


def _report_item(row: Any) -> ReportItem:
    """One row of ``report_queries.list_statement`` as a ``ReportItem``: the view, the label's totals and, for an
    open report, its name lists (null for a restricted one, B61)."""
    view = _report_view(_row_value(row, "report"), _row_value(row, "labels"))
    label = view.get("node_label")
    item: Dict[str, Any] = dict(view)
    open_text = view.get("text_withheld") is False
    for column in report_queries.NAME_COLUMNS.get(label, ()):
        names = _row_value(row, column)
        item[column] = _names(names)[: report_queries.LIST_NAMES_MAX] if open_text and names is not None else None
    for column in report_queries.TOTAL_COLUMNS.get(label, ()):
        item[column] = _whole(_row_value(row, column))
    return ReportItem(**item)


@app.get(
    "/reports",
    response_model=ReportListResponse,
    response_model_exclude_unset=True,
    dependencies=[Depends(_verify_api_key)],
)
@limiter.limit(_RATE_LIMIT_READ)
async def list_reports(
    request: Request,
    source: Optional[str] = Query(
        None,
        max_length=100,
        description="alienvault_otx (ThreatReport) or cisa_ics (VulnerabilityAdvisory), or a variant (otx), any case",
    ),
    zone: Optional[ZoneEnum] = Query(None, description="A zone the pulse targets (ThreatReport only)"),
    deployment_zone: Optional[ZoneEnum] = Query(
        None, description="A zone the advised products are deployed in (VulnerabilityAdvisory only)"
    ),
    country: Optional[str] = Query(
        None,
        pattern=r"^[A-Za-z]{2}$",
        description="Two-letter country code: a targeted country (pulse) or a deployment country (advisory)",
    ),
    include_worldwide: bool = Query(
        False, description="With `country`: also advisories whose deployment countries say Worldwide"
    ),
    vendor: Optional[str] = Query(None, max_length=200, description="An advisory vendor, any case"),
    cve: Optional[str] = Query(None, max_length=64, description="A CVE the report links (open reports only)"),
    actor: Optional[str] = Query(
        None, max_length=200, description="A threat actor name or alias the report links (open reports only)"
    ),
    malware: Optional[str] = Query(
        None, max_length=200, description="A malware name the report links (open reports only)"
    ),
    since: Optional[str] = Query(
        None, max_length=64, description="`published` at or after (ISO 8601; without a zone: UTC)"
    ),
    until: Optional[str] = Query(None, max_length=64, description="`published` before (ISO 8601; without a zone: UTC)"),
    linked: Optional[bool] = Query(
        None, description="true: at least one link to an EdgeGuard node; false: none; omitted: either"
    ),
    limit: int = Query(report_queries.DEFAULT_LIMIT, ge=1, le=report_queries.MAX_LIMIT),
    offset: int = Query(0, ge=0, le=report_queries.MAX_OFFSET),
):
    """List report records: ThreatReport (an OTX pulse) and VulnerabilityAdvisory (a CISA ICS advisory) nodes,
    newest ``published`` first (a report without one last, then ``record_ref``).

    Each report shows its API fields (``report_nodes.api_projection``: no title, summary or other stated text unless
    its TLP is white, clear or green) plus, per link kind of its label, the total of linked EdgeGuard nodes and,
    for an open report, their first 10 names in natural-key order (null lists for a restricted report). ``zone``
    implies ThreatReport and ``deployment_zone`` VulnerabilityAdvisory (422 with the other ``source``). ``cve``,
    ``actor`` and ``malware`` match only open reports. A bad ``since`` / ``until``, or ``since`` not before
    ``until``, is a 422.
    """
    try:
        query = report_queries.report_filter(
            source=source,
            zone=zone.value if zone else None,
            deployment_zone=deployment_zone.value if deployment_zone else None,
            country=country,
            include_worldwide=include_worldwide,
            vendor=vendor,
            cve=cve,
            actor=actor,
            malware=malware,
            since=since,
            until=until,
            linked=linked,
        )
    except report_queries.ReportQueryError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    _require_neo4j()

    try:
        params = {**query.params, **report_queries.page_params(limit, offset)}
        with neo4j_client.driver.session(default_access_mode="READ") as session:
            rows = list(session.run(report_queries.list_statement(query.where), **params, timeout=_NEO4J_QUERY_TIMEOUT))
            count = session.run(
                report_queries.count_statement(query.where), **query.params, timeout=_NEO4J_QUERY_TIMEOUT
            ).single()
        reports = [_report_item(row) for row in rows]
        total = _whole(_row_value(count, "total")) if count is not None else 0
        logger.info(
            "Report listing: %d of %d (label=%s filters=%s limit=%d offset=%d)",
            len(reports),
            total,
            query.label or "both",
            ",".join(sorted(k for k in query.params if k != "open")) or "-",
            limit,
            offset,
        )
        return ReportListResponse(reports=reports, total=total, limit=limit, offset=offset)
    except Exception as exc:
        _raise_api_error(exc, "Report listing failed")


def _link_items(rel_type: str, value: Any) -> Optional[List[ReportLinkItem]]:
    """The items of one link type read from a row (``<TYPE>_items``), at most ``LINK_ITEMS_MAX``; None when the
    statement read none (a restricted report)."""
    if value is None:
        return None
    fields = [prop for _var, prop in report_queries.LINK_ITEM_FIELDS[rel_type]]
    items = [item for item in value if isinstance(item, Mapping)] if isinstance(value, list) else []
    return [ReportLinkItem(**{f: item.get(f) for f in fields}) for item in items[: report_queries.LINK_ITEMS_MAX]]


@app.get(
    "/reports/{identifier}",
    response_model=ReportDetailResponse,
    response_model_exclude_unset=True,
    dependencies=[Depends(_verify_api_key)],
)
@limiter.limit(_RATE_LIMIT_READ)
async def get_report(
    request: Request,
    # No ``max_length`` here: ``report_queries.report_identifier`` bounds it (``IDENTIFIER_MAX_CHARS``, 300) before any
    # statement, so a longer one is the fixed 404 of an unknown report, not a 422 that echoes the input.
    identifier: str = Path(
        ...,
        description=(
            "record_ref, exact and case-sensitive (alienvault_otx:<pulse id>, cisa_ics:<advisory id>), a uuid or "
            "report--<uuid> (any case); at most 300 characters"
        ),
    ),
):
    """One report record and its links: one entry per link type of its label, each with the number of linked
    EdgeGuard nodes (each counted once) and, for an open (white, clear, green) report, the first 50 in natural-key
    order (``items``; null for a restricted report, whose metadata and totals still show). ADVISES_ON_CVE items carry
    what the advisory states about each CVE (from EdgeGuard's own link). 404 with a fixed text when no report has the
    identifier (an empty one, or one over 300 characters, included)."""
    try:
        record_ref, uuid = report_queries.report_identifier(identifier)
    except report_queries.ReportQueryError:
        raise HTTPException(status_code=404, detail=_REPORT_NOT_FOUND) from None
    _require_neo4j()

    try:
        with neo4j_client.driver.session(default_access_mode="READ") as session:
            row = session.run(
                report_queries.detail_statement(),
                record_ref=record_ref,
                uuid=uuid,
                open=list(report_queries.OPEN_TLP_LEVELS),
                items_max=report_queries.LINK_ITEMS_MAX,
                timeout=_NEO4J_QUERY_TIMEOUT,
            ).single()
        if row is None:
            raise HTTPException(status_code=404, detail=_REPORT_NOT_FOUND)
        view = _report_view(_row_value(row, "report"), _row_value(row, "labels"))
        open_text = view.get("text_withheld") is False
        links = []
        for rel_type in report_links.LINK_TYPES.get(view.get("node_label") or "", ()):
            total = _whole(_row_value(row, f"{rel_type}_total"))
            items = _link_items(rel_type, _row_value(row, f"{rel_type}_items")) if open_text else None
            if items is not None and total > len(items):
                logger.debug("Report links: %s %d of %d items listed", rel_type, len(items), total)
            links.append(
                ReportLinkEntry(
                    relationship_type=rel_type,
                    target_label=report_links.LINK_TARGETS[rel_type].label,
                    total=total,
                    items=items,
                )
            )
        return ReportDetailResponse(report=ReportView(**view), links=links)
    except Exception as exc:
        _raise_api_error(exc, "Report lookup failed")


@app.get(
    "/vulnerabilities/{cve_id}/advisories",
    response_model=CveAdvisoriesResponse,
    response_model_exclude_unset=True,
    dependencies=[Depends(_verify_api_key)],
)
@limiter.limit(_RATE_LIMIT_READ)
async def cve_advisories(
    request: Request,
    cve_id: str = Path(..., max_length=64, description="CVE identifier (any form the CVE normaliser reads)"),
):
    """The CISA ICS advisories (VulnerabilityAdvisory) that advise on a CVE (ADVISES_ON_CVE), newest ``published``
    first, at most 50, each once with what it states about the CVE (summary, remediation categories, affected
    products). Only a white, clear or green advisory is listed or counted (B61)."""
    cve = normalize_cve_id(cve_id)
    if not cve:
        raise HTTPException(status_code=422, detail="cve_id must be a CVE id (CVE-YYYY-NNNN)")
    _require_neo4j()

    try:
        with neo4j_client.driver.session(default_access_mode="READ") as session:
            row = session.run(
                report_queries.cve_advisories_statement(),
                cve=cve,
                open=list(report_queries.OPEN_TLP_LEVELS),
                limit=report_queries.CVE_ADVISORIES_MAX,
                timeout=_NEO4J_QUERY_TIMEOUT,
            ).single()
        total = _whole(_row_value(row, "total"))
        entries = _row_value(row, "advisories")
        advisories: List[CveAdvisoryItem] = []
        withheld = 0
        for entry in entries if isinstance(entries, list) else []:
            if not isinstance(entry, Mapping):
                continue
            view = _report_view(entry.get("report"), entry.get("labels"))
            if view.get("text_withheld") is not False:
                # The statement reads open advisories only; one the projection withholds is neither listed nor counted.
                withheld += 1
                total = max(total - 1, 0)
                continue
            pair = entry.get("pair") if isinstance(entry.get("pair"), Mapping) else {}
            advisories.append(
                CveAdvisoryItem(
                    advisory=ReportView(**view),
                    **{prop: pair.get(prop) for prop in report_queries.ADVISORY_PAIR_FIELDS},
                )
            )
        if withheld:
            logger.warning("CVE advisories: %d listed advisory(ies) withheld by the projection, left out", withheld)
        advisories = advisories[: report_queries.CVE_ADVISORIES_MAX]
        if total > len(advisories):
            logger.info("CVE advisories: %d of %d open advisories listed", len(advisories), total)
        return CveAdvisoriesResponse(cve_id=cve, advisories=advisories, total=total)
    except Exception as exc:
        _raise_api_error(exc, "CVE advisories lookup failed")


class SearchKind(str, Enum):
    reports = "reports"
    entities = "entities"
    all = "all"


_SEARCH_INDEXES = {
    SearchKind.reports: (text_search.REPORT_TEXT_INDEX,),
    SearchKind.entities: (text_search.ENTITY_TEXT_INDEX,),
    SearchKind.all: (text_search.REPORT_TEXT_INDEX, text_search.ENTITY_TEXT_INDEX),
}
_MISSING_INDEX_CODE = "Neo.ClientError.Procedure.ProcedureCallFailed"


def _missing_fulltext_index(exc: BaseException, index: str) -> bool:
    """Whether *exc* is the procedure failure Neo4j answers for a full-text index that does not exist: the code of a
    failed procedure call and the index's name in the message. Any other error is not."""
    return (
        isinstance(exc, _neo4j_exceptions.ClientError)
        and getattr(exc, "code", None) == _MISSING_INDEX_CODE
        and index in str(getattr(exc, "message", None) or "")
    )


def _default_tlp() -> str:
    """The level an entity without one counts at: ``EDGEGUARD_DEFAULT_TLP`` (the writer stamps it on an item that
    arrives without a level); a value that is no TLP level is passed as given and matches no open level."""
    import config

    raw = str(getattr(config, "EDGEGUARD_DEFAULT_TLP", "white") or "white")
    return tlp_level(raw) or raw.strip().lower()


def _score(value: Any) -> float:
    return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else 0.0


def _entity_hit(row: Any) -> SearchEntityHit:
    labels = _row_value(row, "labels")
    present = set(labels) if isinstance(labels, (list, tuple, set, frozenset)) else set()
    node_label = next((label for label in text_search.ENTITY_LABELS if label in present), None)

    def _str(column: str) -> Optional[str]:
        value = _row_value(row, column)
        return value if isinstance(value, str) else None

    return SearchEntityHit(
        node_label=node_label,
        name=_str("name"),
        mitre_id=_str("mitre_id"),
        tlp=_str("tlp"),
        score=_score(_row_value(row, "score")),
    )


@app.get(
    "/search",
    response_model=SearchResponse,
    response_model_exclude_unset=True,
    dependencies=[Depends(_verify_api_key)],
)
@limiter.limit(_RATE_LIMIT_READ)
async def search_text(
    request: Request,
    q: str = Query(..., min_length=1, max_length=200, description="Words to find; every one must occur as a whole"),
    kind: SearchKind = Query(SearchKind.all, description="reports, entities or all"),
    limit: int = Query(20, ge=1, le=50, description="Hits per list"),
):
    """Full-text search over the report records' title and summary (``report_text``) and the name and description of
    threat actors, malware, tools, techniques and tactics (``entity_text``).

    The text is taken as plain words, all required, each matched as a whole: every word is a quoted phrase, so an id
    such as CVE-2021-41617 finds the records that hold the id, Lucene operator characters are text and the words AND,
    OR, NOT and TO are searched as words (``text_search.lucene_query``; at most 200 characters and 16 words, 422
    otherwise). Report hits are white, clear or green reports only, through the API projection, with their score;
    entity hits name their label, name, ATT&CK id, TLP and score (an entity without a TLP counts at the deployment
    default). The two lists' scores cannot be compared. An index that does not exist leaves its list empty and is
    named in ``unavailable``; 503 when every index searched is missing.
    """
    try:
        terms = text_search.search_terms(q)
        lucene = text_search.lucene_query(q)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    _require_neo4j()

    indexes = _SEARCH_INDEXES[kind]
    logger.info("Full-text search: length=%d terms=%d kind=%s limit=%d", len(q), len(terms), kind.value, limit)
    reports: List[SearchReportHit] = []
    entities: List[SearchEntityHit] = []
    unavailable: List[str] = []
    withheld = 0
    try:
        for index in indexes:
            try:
                with neo4j_client.driver.session(default_access_mode="READ") as session:
                    rows = list(
                        session.run(
                            text_search.SEARCH_STATEMENTS[index],
                            index=index,
                            lucene=lucene,
                            open=list(report_queries.OPEN_TLP_LEVELS),
                            default_tlp=_default_tlp(),
                            limit=limit,
                            timeout=_NEO4J_QUERY_TIMEOUT,
                        )
                    )
            except Exception as exc:
                if not _missing_fulltext_index(exc, index):
                    raise
                logger.warning("Full-text search: index %s does not exist; its list is empty", index)
                unavailable.append(index)
                continue
            if index == text_search.REPORT_TEXT_INDEX:
                for row in rows:
                    view = _report_view(_row_value(row, "node"), _row_value(row, "labels"))
                    if view.get("text_withheld") is not False:
                        withheld += 1  # the statement reads open reports only; never list a restricted hit
                        continue
                    reports.append(SearchReportHit(**view, score=_score(_row_value(row, "score"))))
            else:
                entities.extend(_entity_hit(row) for row in rows)
        if withheld:
            logger.warning("Full-text search: %d report hits not open, left out", withheld)
        if len(unavailable) == len(indexes):
            raise HTTPException(status_code=503, detail="Full-text search unavailable — retry later")
        return SearchResponse(terms=terms, reports=reports, entities=entities, unavailable=unavailable)
    except Exception as exc:
        _raise_api_error(exc, "Full-text search failed")


class CdbListEnum(str, Enum):
    indicators = "indicators"
    cves = "cves"


# Wazuh CDB export: hard cap on exported entries. One bounded query — CDB
# lists of this size load fine in wazuh-analysisd; raise deliberately (with
# a Wazuh-side memory check) if a deployment ever needs more.
# 2026-10: the cap keeps the most recently updated entries (it kept the
# alphabetically first ones), and a cut list is reported in the
# ``X-EdgeGuard-Truncated`` response header and the log.
_CDB_EXPORT_MAX_ENTRIES = 50_000

# CDB keys: the file format splits each line on the FIRST ':' — a key
# containing ':' silently truncates, so such values are SKIPPED (count
# surfaced in the X-EdgeGuard-Skipped response header). In practice this
# excludes ``url`` (scheme colon) and ``ipv6`` (address colons) indicator
# types — match those in Wazuh via rules on the enriched alert path
# instead of CDB lookups. Embedded newlines would likewise corrupt the
# line-oriented format.
_CDB_KEY_FORBIDDEN_CHARS = (":", "\n", "\r")

# 2026-10: newest first (Cypher sorts null first in a descending order, hence the explicit null
# rank), ties by key; one row beyond the cap so the route can tell a cut list from a complete one.
# 2026-10-16: an indicator by its latest report, or when EdgeGuard created it (``_INDICATOR_RECENCY``),
# so the entries the cap keeps no longer depend on when a sync last wrote them; a CVE (which does
# not age) by the last sync that wrote it (``n.last_updated``), as before.
_CDB_INDICATOR_ORDER_AND_LIMIT = (
    f"ORDER BY ({_INDICATOR_RECENCY} IS NULL), {_INDICATOR_RECENCY} DESC, key LIMIT $cap + 1"
)
_CDB_ORDER_AND_LIMIT = "ORDER BY (n.last_updated IS NULL), n.last_updated DESC, key LIMIT $cap + 1"


def _cdb_value_sanitize(text: str) -> str:
    """Sanitize a CDB VALUE fragment: the value side may not contain line
    breaks (line-oriented format); ':' is technically legal after the first
    separator but trips naive parsers — normalize both to '_'."""
    out = str(text)
    for ch in (":", "\n", "\r"):
        out = out.replace(ch, "_")
    return out


@app.get("/export/wazuh/cdb", dependencies=[Depends(_verify_api_key)])
@limiter.limit(_RATE_LIMIT_READ)
async def export_wazuh_cdb(
    request: Request,
    list_name: CdbListEnum = Query(
        CdbListEnum.indicators, alias="list", description="Which intelligence list to export"
    ),
    zone: Optional[ZoneEnum] = Query(None, description="Sector/zone filter (omit for all zones)"),
    indicator_type: Optional[IndicatorTypeEnum] = Query(
        None, description="Indicator-type filter (indicators list only)"
    ),
    min_confidence: Optional[float] = Query(None, ge=0.0, le=1.0, description="Minimum confidence_score"),
):
    """Export sector-specific IOC/CVE intelligence as a Wazuh CDB list.

    The agreed first Wazuh integration (2026-06, Stage-2): EdgeGuard exports
    CTI that Wazuh rules consume via ``<list lookup="match_key">`` CDB
    lookups. Format: one ``key:value`` entry per line — the IOC (or CVE id)
    is the key; the value carries human-readable context (type, confidence,
    severity, KEV date).

    Semantics (documented deviations from the JSON listing endpoints):
      * Only ACTIVE entries are exported (``coalesce(n.active, true)``) —
        this is an operational blocklist feed; indicators retired by the
        confidence-decay job must drop out of Wazuh on the next pull.
      * Keys containing ':' / line breaks are skipped (see
        ``_CDB_KEY_FORBIDDEN_CHARS`` — excludes url/ipv6 types), count in
        the ``X-EdgeGuard-Skipped`` header.
      * At most ``_CDB_EXPORT_MAX_ENTRIES`` entries. Since 2026-10 the
        entries are ordered newest first, ties by key, so the cap keeps the
        most recent entries and the order is deterministic; before, the cap
        kept the alphabetically first keys. Indicators are ordered by their
        latest report, or when EdgeGuard created them
        (``coalesce(n.last_reported_at, n.first_imported_at)``, 2026-10-16:
        a full sync no longer reorders them); CVEs by ``n.last_updated`` (the
        last sync that wrote them). Entries without the time come last.
        ``X-EdgeGuard-Truncated: true`` (and a log warning) says the list
        was cut; ``false`` that it is complete.

    Filter logic is shared with ``/indicators`` and ``/vulnerabilities``
    via ``_indicator_filter_conditions`` / ``_vulnerability_filter_conditions``
    — not forked.
    """
    _require_neo4j()

    try:
        zone_value = zone.value if zone else None
        if list_name is CdbListEnum.indicators:
            conditions, params = _indicator_filter_conditions(
                indicator_type.value if indicator_type else None, zone_value, None
            )
            match_clause = "MATCH (n:Indicator)"
            return_clause = (
                "RETURN n.value AS key, n.indicator_type AS type, "
                f"n.confidence_score AS confidence {_CDB_INDICATOR_ORDER_AND_LIMIT}"
            )
        else:
            conditions, params = _vulnerability_filter_conditions(None, zone_value)
            match_clause = "MATCH (n)"
            return_clause = (
                "RETURN n.cve_id AS key, n.severity AS severity, n.cvss_score AS cvss, "
                f"n.cisa_exploit_add AS kev {_CDB_ORDER_AND_LIMIT}"
            )

        # Operational blocklist: decay-retired entries must drop out.
        conditions.append("coalesce(n.active, true) = true")
        if min_confidence is not None:
            conditions.append("n.confidence_score >= $min_confidence")
            params["min_confidence"] = min_confidence
        params["cap"] = _CDB_EXPORT_MAX_ENTRIES

        query = f"{match_clause} WHERE {' AND '.join(conditions)} {return_clause}"

        lines: list[str] = []
        skipped = 0
        with neo4j_client.driver.session() as session:
            # One row more than the cap: its presence is what tells a cut list from a complete one.
            rows = list(session.run(query, **params, timeout=_NEO4J_QUERY_TIMEOUT))
        truncated = len(rows) > _CDB_EXPORT_MAX_ENTRIES
        if truncated:
            logger.warning(
                "Wazuh CDB export truncated: list=%s zone=%s kept the %d most recently updated entries",
                list_name.value,
                zone_value or "all",
                _CDB_EXPORT_MAX_ENTRIES,
            )
        for r in rows[:_CDB_EXPORT_MAX_ENTRIES]:
            key = r["key"]
            if not isinstance(key, str) or not key.strip():
                skipped += 1
                continue
            key = key.strip()
            if any(ch in key for ch in _CDB_KEY_FORBIDDEN_CHARS):
                skipped += 1
                continue
            if list_name is CdbListEnum.indicators:
                itype = _cdb_value_sanitize(r["type"] or "unknown")
                conf = r["confidence"]
                value = f"type={itype} confidence={conf:.2f}" if isinstance(conf, (int, float)) else f"type={itype}"
            else:
                sev = _cdb_value_sanitize(r["severity"] or "unknown")
                cvss = r["cvss"]
                value = f"severity={sev} cvss={cvss}" if isinstance(cvss, (int, float)) else f"severity={sev}"
                if r["kev"]:
                    value += f" kev={_cdb_value_sanitize(r['kev'])}"
            lines.append(f"{key}:{value}")

        body = "\n".join(lines) + ("\n" if lines else "")
        filename = f"edgeguard_{zone_value or 'all'}_{list_name.value}.cdb"
        return PlainTextResponse(
            body,
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                "X-EdgeGuard-Entries": str(len(lines)),
                "X-EdgeGuard-Skipped": str(skipped),
                "X-EdgeGuard-Truncated": "true" if truncated else "false",
            },
        )

    except Exception as exc:
        _raise_api_error(exc, "Wazuh CDB export failed")


class GraphView(str, Enum):
    attacks = "attacks"
    actors = "actors"
    indicators = "indicators"
    vulnerabilities = "vulnerabilities"


@app.get("/graph/explore", dependencies=[Depends(_verify_api_key)])
@limiter.limit(_RATE_LIMIT_READ)
async def graph_explore(
    request: Request,
    view: GraphView = Query(GraphView.attacks, description="Graph view to render"),
    zone: Optional[ZoneEnum] = Query(default=None, description="Filter by zone"),
    # 2026-10: the description said "Max nodes"; LIMIT applies to the rows each view reads.
    limit: int = Query(
        default=100,
        ge=10,
        le=500,
        description=(
            "Max rows the view reads ((indicator, malware) or (actor, technique) pairs, indicators, CVEs); "
            "sector and tactic nodes come on top, so the node count can exceed it"
        ),
    ),
):
    """
    Return Cytoscape.js-formatted graph data for the interactive visualization.

    Views:
    - **attacks**: Indicators → the Malware they indicate (``INDICATES``), and the Indicators' sectors
    - **actors**: ThreatActors → Techniques (→ Tactics)
    - **indicators**: IOCs grouped by zone
    - **vulnerabilities**: CVEs sized by CVSS, CISA KEV highlighted

    Edges named after a graph relationship (``INDICATES``, ``EMPLOYS_TECHNIQUE``, ``IN_TACTIC``) point
    the way the relationship does; ``BELONGS_TO`` / ``IN_ZONE`` link a node to a sector node built
    from its ``zone`` property and are not graph relationships. 2026-11-29: only open links
    (``campaign_evidence.open_tlp``: no ``tlp``, or white, clear or green) are read; a restricted one
    is neither drawn nor counted in ``stats``.
    """
    _require_neo4j()

    zone_param: dict = {}
    if zone:
        zone_param = {"zone": zone.value}

    nodes: list = []
    edges: list = []
    seen_ids: set = set()
    # 2026-10: one edge per (source, target, type); a node reached on several rows (an indicator
    # of two malware, a technique of two actors) added its sector / tactic edge once per row.
    seen_edges: set = set()

    def _add_node(nid: str, label: str, ntype: str, extra: dict | None = None):
        if nid not in seen_ids:
            seen_ids.add(nid)
            data = {"id": nid, "label": label, "type": ntype}
            if extra:
                data.update(extra)
            nodes.append({"data": data})

    def _add_edge(src: str, tgt: str, etype: str, extra: dict | None = None):
        if (src, tgt, etype) in seen_edges:
            return
        seen_edges.add((src, tgt, etype))
        data = {"source": src, "target": tgt, "type": etype}
        if extra:
            data.update(extra)
        edges.append({"data": data})

    try:
        with neo4j_client.driver.session(default_access_mode="READ") as session:
            if view == GraphView.attacks:
                # Indicators → the Malware they indicate, and the Indicators' sectors
                zone_ind = ""
                if zone:
                    zone_ind = "AND $zone IN coalesce(i.zone, [])"

                # 2026-10: every writer creates (Indicator)-[:INDICATES]->(Malware)
                # (build_relationships, the sync's relationship batches, neo4j_client); the view
                # matched (Malware)-[INDICATES|DROPS]->(Indicator), a direction and a DROPS type
                # nothing writes, so the default view was always empty. The edge is drawn in
                # graph direction, indicator → malware. 2026-11-29: open links only (``open_tlp``).
                cypher = f"""
                    MATCH (i:Indicator)-[_l:INDICATES]->(m:Malware)
                    WHERE (m.edgeguard_managed = true OR m.edgeguard_enriched = true)
                      AND (i.edgeguard_managed = true OR i.edgeguard_enriched = true)
                      AND {open_tlp("_l")}
                    {zone_ind}
                    WITH m, i
                    LIMIT $limit
                    RETURN m.name AS malware_name, m.family AS malware_family,
                           i.value AS ind_value, i.indicator_type AS ind_type,
                           coalesce(i.zone, ['global']) AS ind_zones,
                           i.confidence_score AS ind_confidence,
                           i.indicator_role AS ind_role,
                           i.threat_label AS ind_threat_label
                """
                result = session.run(cypher, limit=limit, **zone_param, timeout=_NEO4J_QUERY_TIMEOUT)
                for r in result:
                    mid = f"malware:{r['malware_name']}"
                    iid = f"indicator:{r['ind_value']}"
                    _add_node(mid, r["malware_name"], "malware", {"family": r.get("malware_family", "")})
                    _add_node(
                        iid,
                        r["ind_value"],
                        "indicator",
                        {
                            "indicator_type": r.get("ind_type", ""),
                            "confidence": r.get("ind_confidence", 0),
                            "sector": r.get("ind_zones", ["global"])[0] if r.get("ind_zones") else "global",
                            "indicator_role": r.get("ind_role", ""),
                            "threat_label": r.get("ind_threat_label", ""),
                        },
                    )
                    _add_edge(iid, mid, "INDICATES")
                    for z in r.get("ind_zones", []):
                        sid = f"sector:{z}"
                        _add_node(sid, z.title(), "sector", {"sector": z})
                        _add_edge(iid, sid, "BELONGS_TO")

            elif view == GraphView.actors:
                # ThreatActors → Techniques (→ Tactics)
                zone_act = ""
                if zone:
                    zone_act = "AND $zone IN coalesce(a.zone, [])"

                # PR #33 round 12: dropped the `|USES` rollout-window
                # fallback. Pre-release fresh start has no legacy USES edges;
                # write path emits EMPLOYS_TECHNIQUE for ThreatActor →
                # Technique exclusively (see build_relationships.py 5/11).
                # 2026-11-29: open links only (``open_tlp``): a restricted curated EMPLOYS_TECHNIQUE
                # is not drawn, and a pair only such a link joins is not read.
                cypher = f"""
                    MATCH (a:ThreatActor)-[_l:EMPLOYS_TECHNIQUE]->(t:Technique)
                    WHERE t.mitre_id IS NOT NULL AND (a.edgeguard_managed = true OR a.edgeguard_enriched = true)
                      AND {open_tlp("_l")}
                    {zone_act}
                    WITH a, t
                    LIMIT $limit
                    OPTIONAL MATCH (t)-[_tl:IN_TACTIC]->(tac:Tactic) WHERE {open_tlp("_tl")}
                    RETURN a.name AS actor_name,
                           coalesce(a.zone, ['global']) AS actor_zones,
                           t.mitre_id AS technique_id, t.name AS technique_name,
                           collect(DISTINCT tac.name) AS tactics
                """
                result = session.run(cypher, limit=limit, **zone_param, timeout=_NEO4J_QUERY_TIMEOUT)
                for r in result:
                    aid = f"actor:{r['actor_name']}"
                    tid = f"technique:{r['technique_id']}"
                    _add_node(
                        aid,
                        r["actor_name"],
                        "actor",
                        {"sector": r.get("actor_zones", ["global"])[0] if r.get("actor_zones") else "global"},
                    )
                    _add_node(
                        tid,
                        r["technique_id"],
                        "technique",
                        {"name": r.get("technique_name", ""), "tactics": r.get("tactics", [])},
                    )
                    _add_edge(aid, tid, "EMPLOYS_TECHNIQUE")
                    for tac in r.get("tactics") or []:
                        tacid = f"tactic:{tac}"
                        _add_node(tacid, tac, "tactic")
                        _add_edge(tid, tacid, "IN_TACTIC")

            elif view == GraphView.indicators:
                # Indicators grouped by zone
                zone_ind = ""
                if zone:
                    zone_ind = "AND $zone IN coalesce(n.zone, [])"

                cypher = f"""
                    MATCH (n:Indicator)
                    WHERE n.value IS NOT NULL AND (n.edgeguard_managed = true OR n.edgeguard_enriched = true)
                    {zone_ind}
                    RETURN n.value AS value, n.indicator_type AS ind_type,
                           coalesce(n.zone, ['global']) AS zones,
                           n.confidence_score AS confidence,
                           n.malware_family AS malware_family,
                           n.domain AS domain,
                           n.source AS sources,
                           n.indicator_role AS indicator_role,
                           n.url_status AS url_status,
                           n.threat_label AS threat_label
                    ORDER BY coalesce(n.confidence_score, -1) DESC
                    LIMIT $limit
                """
                result = session.run(cypher, limit=limit, **zone_param, timeout=_NEO4J_QUERY_TIMEOUT)
                for r in result:
                    iid = f"indicator:{r['value']}"
                    _add_node(
                        iid,
                        r["value"],
                        "indicator",
                        {
                            "indicator_type": r.get("ind_type", ""),
                            "confidence": r.get("confidence", 0),
                            "malware_family": r.get("malware_family", ""),
                            "sector": r.get("zones", ["global"])[0] if r.get("zones") else "global",
                            "sources": r.get("sources", []),
                            "indicator_role": r.get("indicator_role", ""),
                            "url_status": r.get("url_status", ""),
                            "threat_label": r.get("threat_label", ""),
                        },
                    )
                    for z in r.get("zones", []):
                        sid = f"sector:{z}"
                        _add_node(sid, z.title(), "sector", {"sector": z})
                        _add_edge(iid, sid, "BELONGS_TO")

            elif view == GraphView.vulnerabilities:
                # CVEs sized by CVSS, CISA KEV highlighted.
                # The sync writes CVE nodes (score, severity and KEV fields, ``merge_cve``);
                # 2026-11-28: EdgeGuard writes no Vulnerability (ResilMesh's finding); only one EdgeGuard
                # created or enriched passes the filter. Both labels are read and grouped by cve_id.
                zone_vuln = ""
                if zone:
                    zone_vuln = "AND $zone IN coalesce(n.zone, [])"

                cypher = f"""
                    MATCH (n)
                    WHERE (n:Vulnerability OR n:CVE) AND n.cve_id IS NOT NULL AND (n.edgeguard_managed = true OR n.edgeguard_enriched = true)
                    {zone_vuln}
                    WITH n.cve_id AS cve_id,
                         max(n.cvss_score) AS cvss_score,
                         head(collect(n.severity)) AS severity,
                         head(collect(n.attack_vector)) AS attack_vector,
                         reduce(z = [], x IN collect(coalesce(n.zone, ['global'])) | z + x) AS zones_raw,
                         head(collect(n.cisa_exploit_add)) AS cisa_exploit_add,
                         head(collect(n.cisa_action_due)) AS cisa_action_due,
                         head(collect(n.cisa_notes)) AS cisa_notes,
                         head(collect(n.cisa_cwes)) AS cisa_cwes,
                         // 2026-10-16: the description with the source it came from, both of one node:
                         // of the twins, the one the source ranking keeps (``_TWIN_DESCRIPTION``).
                         {_TWIN_DESCRIPTION} AS described
                    WITH cve_id, cvss_score, severity, attack_vector,
                         apoc.coll.toSet(zones_raw) AS zones,
                         cisa_exploit_add, cisa_action_due, cisa_notes,
                         cisa_cwes, described[2] AS description,
                         described[1] AS description_source
                    ORDER BY coalesce(cvss_score, 0) DESC
                    LIMIT $limit
                    RETURN cve_id, cvss_score, severity, attack_vector, zones,
                           cisa_exploit_add, cisa_action_due, cisa_notes,
                           cisa_cwes, description, description_source
                """
                result = session.run(cypher, limit=limit, **zone_param, timeout=_NEO4J_QUERY_TIMEOUT)
                vuln_ids = []
                for r in result:
                    vid = f"vuln:{r['cve_id']}"
                    is_kev = bool(r.get("cisa_exploit_add"))
                    _add_node(
                        vid,
                        r["cve_id"],
                        "vulnerability",
                        {
                            "cvss_score": r.get("cvss_score", 0),
                            "severity": r.get("severity", "UNKNOWN"),
                            "attack_vector": r.get("attack_vector", ""),
                            "is_kev": is_kev,
                            "cisa_action_due": r.get("cisa_action_due", ""),
                            "cisa_notes": r.get("cisa_notes", ""),
                            "cisa_cwes": r.get("cisa_cwes", []),
                            "description": (r.get("description") or "")[:200],
                            "description_source": r.get("description_source"),
                            "sector": r.get("zones", ["global"])[0] if r.get("zones") else "global",
                        },
                    )
                    vuln_ids.append(r["cve_id"])
                    for z in r.get("zones", []):
                        sid = f"sector:{z}"
                        _add_node(sid, z.title(), "sector", {"sector": z})
                        _add_edge(vid, sid, "IN_ZONE")

        return {
            "nodes": nodes,
            "edges": edges,
            "stats": {"nodes": len(nodes), "edges": len(edges)},
        }

    except Exception as exc:
        _raise_api_error(exc, "Graph explore failed")


# Per-collection bound on related nodes in a STIX export. Declared here
# (rather than imported) because ``stix_exporter`` is imported lazily inside
# the route; the values MUST equal ``stix_exporter._DEFAULT_LIMIT`` and
# ``stix_exporter._MAX_LIMIT`` (pinned by tests/test_stix_exporter.py) and
# follow the ``Query(..., ge=1, le=500)`` read clamps used above.
_STIX_DEFAULT_LIMIT = 100
_STIX_MAX_LIMIT = 500


@app.get("/stix/types", dependencies=[Depends(_verify_api_key)])
@limiter.limit(_RATE_LIMIT_READ)
async def stix_types(request: Request):
    """Discovery endpoint — list supported STIX export object types.

    ResilMesh integrators hit this first to learn which
    ``/stix/export/{object_type}/{identifier}`` values are valid
    without having to read the docstring on the export endpoint. Each
    entry includes a working example identifier so a smoke test can
    curl straight from the response.

    2026-10: each ``returns`` names every graph relationship the export
    walks at ``depth=2`` (the 2026-10 additions included), and
    ``relationship_mappings`` lists the STIX relationship each graph
    relationship becomes — derived from the exporter's own table
    (``stix_exporter.stix_relationship_mappings``).

    2026-11-28: the ``report`` type (an OTX pulse, a CISA ICS advisory) and
    ``report_object_refs``, the report links a report SDO's ``object_refs``
    name (``stix_exporter.report_object_ref_mappings``): references, never
    relationship objects.
    """
    from stix_exporter import report_object_ref_mappings, stix_relationship_mappings

    return {
        "media_type": "application/stix+json;version=2.1",
        "default_depth": 2,
        "supported_depths": [1, 2],
        # Per-collection bound on related nodes (``?limit=``); mirrors
        # ``stix_exporter._DEFAULT_LIMIT`` / ``_MAX_LIMIT``.
        "default_limit": _STIX_DEFAULT_LIMIT,
        "max_limit": _STIX_MAX_LIMIT,
        "object_types": [
            {
                "name": "indicator",
                "identifier": "indicator value (IP, domain, hash, URL)",
                "example": "1.2.3.4",
                "returns": (
                    "indicator + 1 hop: INDICATES malware, EXPLOITS CVEs (only a CVE the indicator's own "
                    "MISP record tags; EdgeGuard's collectors write no such tag), INDICATES CVEs (named in the "
                    "same OTX report), USES_TECHNIQUE techniques, TARGETS sectors, PART_OF_CAMPAIGN campaigns"
                ),
                "primary_relation": "indicates→malware",
            },
            {
                "name": "actor",
                "identifier": "ThreatActor name or alias (case-insensitive)",
                "example": "APT28",
                "returns": (
                    "actor + attributed malware (ATTRIBUTED_TO), EMPLOYS_TECHNIQUE techniques, the "
                    "IMPLEMENTS_TECHNIQUE techniques of the attributed malware, RUNS campaigns, "
                    "USES_MALWARE malware, USES_TOOL tools, EXPLOITS CVEs, TARGETS sectors"
                ),
                "primary_relation": "intrusion-set uses malware",
            },
            {
                "name": "technique",
                "identifier": "MITRE ATT&CK technique ID (a revoked ID exports its successor)",
                "example": "T1059",
                "returns": (
                    "technique + actors (EMPLOYS_TECHNIQUE), malware and tools (IMPLEMENTS_TECHNIQUE), "
                    "indicators (USES_TECHNIQUE), parent technique and sub-techniques (SUBTECHNIQUE_OF)"
                ),
                "primary_relation": "actors uses technique",
            },
            {
                "name": "cve",
                "identifier": "CVE identifier",
                "example": "CVE-2021-44228",
                "returns": (
                    "CVE + its indicators (EXPLOITS, only an indicator whose own MISP record tags the CVE, "
                    "which EdgeGuard's collectors do not write; INDICATES, an indicator named in the same OTX "
                    "report), threat actors and malware (EXPLOITS) + affected sectors (AFFECTS) + the CISA ICS "
                    "advisories on it (ADVISES_ON_CVE, report SDOs, depth 2)"
                ),
                "primary_relation": "indicators related-to CVE",
            },
            {
                "name": "report",
                "identifier": (
                    "report record reference, exact and case-sensitive (alienvault_otx:<pulse id>, "
                    "cisa_ics:<advisory id>), report uuid or report--<uuid>"
                ),
                "example": "cisa_ics:ICSA-26-281-02",
                "returns": (
                    "report SDO whose object_refs name, for an OTX pulse (ThreatReport), REPORTS_MALWARE malware, "
                    "REPORTS_ACTOR intrusion-sets, REPORTS_INDICATOR indicators, REPORTS_CVE vulnerabilities, "
                    "REPORTS_TECHNIQUE attack-patterns and STATES_TARGETED_SECTOR identities, and for a CISA ICS "
                    "advisory (VulnerabilityAdvisory) ADVISES_ON_CVE vulnerabilities and STATES_DEPLOYMENT_SECTOR "
                    "identities; the referenced objects up to limit per type (malware, intrusion-sets and an "
                    "advisory's vulnerabilities at depth 1), no relationship objects"
                ),
                "primary_relation": "report refers to malware and intrusion-sets (pulse) / vulnerabilities (advisory)",
            },
        ],
        # Graph relationship → STIX relationship, in graph direction; pairs not listed are
        # exported as ``related-to``.
        "relationship_mappings": stix_relationship_mappings(),
        # Report link → the STIX type a report's ``object_refs`` name (2026-11-28); never an SRO.
        "report_object_refs": report_object_ref_mappings(),
    }


@app.get("/stix/export/{object_type}/{identifier:path}", dependencies=[Depends(_verify_api_key)])
@limiter.limit(_RATE_LIMIT_READ)
async def stix_export(
    request: Request,
    object_type: str,
    identifier: str,
    depth: int = Query(
        2,
        ge=1,
        le=2,
        description="1 = primary relation only (smaller bundle); 2 = full 1-hop neighborhood (default)",
    ),
    limit: int = Query(
        _STIX_DEFAULT_LIMIT,
        ge=1,
        le=_STIX_MAX_LIMIT,
        description=(
            "Maximum related nodes per collection (malware, techniques, indicators, ...); "
            "each collection is ordered by its natural key before truncation"
        ),
    ),
):
    """Export a STIX 2.1 bundle centred on a threat-intel object.

    Supported ``object_type`` values:

    - ``indicator`` — ``identifier`` is the indicator value (IP, domain,
      hash, URL, …). Returns the indicator + 1 hop: INDICATES malware,
      EXPLOITS CVEs (only a CVE the indicator's own MISP record tags;
      EdgeGuard's collectors write no such tag), INDICATES CVEs (named in
      the same OTX report, 2026-10-18), USES_TECHNIQUE techniques,
      TARGETS sectors, PART_OF_CAMPAIGN campaigns.
    - ``actor`` — ``identifier`` is a ThreatActor name or alias. Returns
      the actor + attributed malware (ATTRIBUTED_TO), EMPLOYS_TECHNIQUE
      techniques, the IMPLEMENTS_TECHNIQUE techniques of the attributed
      malware, RUNS campaigns, USES_MALWARE malware, USES_TOOL tools,
      EXPLOITS CVEs, TARGETS sectors.
    - ``technique`` — ``identifier`` is a MITRE ATT&CK ID (e.g. ``T1055``).
      Returns the technique + actors (EMPLOYS_TECHNIQUE), malware and tools
      (IMPLEMENTS_TECHNIQUE), indicators (USES_TECHNIQUE), parent technique
      and sub-techniques (SUBTECHNIQUE_OF).
    - ``cve`` — ``identifier`` is a CVE ID (e.g. ``CVE-2021-44228``).
      Returns the CVE + its indicators (EXPLOITS, only an indicator whose
      own MISP record tags the CVE, which EdgeGuard's collectors do not
      write; INDICATES, an indicator named in the same OTX report,
      2026-10-18), threat actors and malware (EXPLOITS) + affected sectors
      (AFFECTS) + at ``depth=2`` the CISA ICS advisories on it
      (ADVISES_ON_CVE, report SDOs, the first ``limit`` by record reference).
    - ``report`` — ``identifier`` is a report record reference
      (``alienvault_otx:<pulse id>``, ``cisa_ics:<advisory id>``), a report
      uuid or ``report--<uuid>`` (2026-11-28). Returns the ``report`` SDO,
      whose ``object_refs`` name what the record links to (from the graph
      only, with fixed caps; they may name objects outside the bundle):
      for an OTX pulse REPORTS_MALWARE malware, REPORTS_ACTOR
      intrusion-sets, REPORTS_INDICATOR indicators (the record's own list
      first), REPORTS_CVE vulnerabilities, REPORTS_TECHNIQUE
      attack-patterns, STATES_TARGETED_SECTOR identities; for a CISA ICS
      advisory ADVISES_ON_CVE vulnerabilities and STATES_DEPLOYMENT_SECTOR
      identities. The referenced objects are included up to ``limit`` per
      type (``depth=1``: malware, intrusion-sets and an advisory's
      vulnerabilities only); no relationship object is emitted. A report
      that refers to no exported object answers the empty bundle with the
      header ``X-EdgeGuard-Report-Unlinked: true``. A restricted report
      (amber, red or no TLP) carries no title, summary or tags and is
      marked TLP:AMBER (TLP:RED for amber+strict and red).

    The same neighbourhoods are listed by ``GET /stix/types`` (``returns``),
    with the STIX relationship each graph relationship becomes
    (``relationship_mappings``; 2026-10, the bullets above described the
    neighbourhoods before the 2026-10 relationships).

    The ``identifier`` segment uses the FastAPI ``:path`` converter so it
    can capture values containing slashes (e.g. URL indicators like
    ``http://evil.com/malware``). The default converter only matches a
    single path segment and would 404 on any URL with a slash after the
    host — not viable for the documented indicator types.

    ``depth=1`` returns a minimal bundle (seed + primary relation only);
    ``depth=2`` (default) returns the full 1-hop neighborhood. Useful
    for ResilMesh smoke tests that want a smaller response.

    ``limit`` (default 100, maximum 500; values outside ``[1, 500]`` are
    rejected with 422) bounds every related-node collection in the
    bundle. Collections are ordered by their natural key before the
    bound is applied, so truncation is deterministic.

    Every bundle carries the EdgeGuard producer ``identity`` (referenced
    by ``created_by_ref``), the ``extension-definition`` that declares
    the ``x_edgeguard_*`` properties, and the TLP ``marking-definition``
    objects referenced by ``object_marking_refs``.

    Re-exporting the same graph gives a byte-identical bundle: every
    ``created`` / ``modified`` comes from the graph, never from the clock.

    Response Content-Type: ``application/stix+json;version=2.1``. The
    response names the EdgeGuard build in ``X-EdgeGuard-Git-Sha`` when
    ``EDGEGUARD_GIT_SHA`` is set. The endpoint is subject to the default
    read rate limit. Consumer guide: ``docs/RESILMESH_QUICKSTART_STIX.md``.
    """
    from fastapi.responses import JSONResponse as _JSON

    from stix_exporter import StixExporter

    _require_neo4j()

    exporter = StixExporter(neo4j_client)
    report_unlinked = False
    try:
        ot = object_type.lower()
        if ot == "indicator":
            # READ-side canonicalization: infer type from the value shape and
            # refang + NFC + case-fold so a defanged / mixed-case IOC path
            # ("EvIl[.]CoM", "EVIL.COM") resolves to the stored node — same
            # shared path as /search/indicator and alert enrichment.
            # canonicalize_lookup yields "" only for empty / whitespace /
            # zero-width-only input — there is no graph key to export, so
            # reject (same empty-key guard as /search/indicator) instead of
            # running a MATCH on a meaningless value.
            _t, _norm = canonicalize_lookup(None, identifier)
            if not _norm:
                raise HTTPException(
                    status_code=400,
                    detail="Indicator identifier is empty after normalization.",
                )
            bundle = exporter.export_indicator(_norm, depth=depth, limit=limit)
        elif ot == "actor":
            bundle = exporter.export_threat_actor(identifier, depth=depth, limit=limit)
        elif ot == "technique":
            # READ-side canonicalization (parity with the cve/indicator
            # branches): 't1059' / 'T 1059' → 'T1059' (the graph stores the
            # canonical uppercase Tnnnn(.nnn) form). Raw fallback when the
            # paste isn't a recognizable technique id.
            bundle = exporter.export_technique(
                normalize_mitre_technique_id(identifier) or identifier, depth=depth, limit=limit
            )
        elif ot == "cve":
            # READ-side canonicalization: 'cve 2021 44228' / en-dash paste
            # variants → 'CVE-2021-44228' (graph stores uppercase CVE ids).
            bundle = exporter.export_cve(normalize_cve_id(identifier) or identifier, depth=depth, limit=limit)
        elif ot == "report":
            # 2026-11-28: a record_ref (exact), a uuid or report--<uuid> (report_queries.report_identifier).
            report = exporter.report_export(identifier, depth=depth, limit=limit)
            bundle, report_unlinked = report.bundle, report.unlinked
        else:
            # Static error string (no f-string interpolation of the URL
            # path parameter). Every other HTTPException in this file uses
            # a fixed generic message; bugbot caught this as the only
            # f-string `detail` and flagged it for consistency with the
            # project convention.
            raise HTTPException(
                status_code=400,
                detail="Unsupported object_type. Use one of: indicator, actor, technique, cve, report.",
            )
    except HTTPException:
        raise
    except Exception as exc:
        _raise_api_error(exc, "STIX export failed")

    # The build that served the bundle travels as a header, not in the bundle: an object in it
    # changes only when the graph changes. A report that refers to no exported object answers the
    # empty bundle with ``X-EdgeGuard-Report-Unlinked: true`` (2026-11-28); an unknown one without it.
    headers: Dict[str, str] = {}
    git_sha = deployed_git_sha()
    if git_sha:
        headers["X-EdgeGuard-Git-Sha"] = git_sha
    if report_unlinked:
        headers["X-EdgeGuard-Report-Unlinked"] = "true"
    return _JSON(
        content=bundle,
        media_type=StixExporter.MEDIA_TYPE,
        headers=headers or None,
    )


# Alias-aware actor resolution + fenced aggregation, modeled on
# stix_exporter.export_threat_actor: a ``WITH … collect(DISTINCT …)`` step
# between every OPTIONAL MATCH keeps the row count bounded by one
# collection at a time instead of the Cartesian product of all four.
# Actor names are stored LOWERCASE at write time
# (node_identity.canonicalize_merge_key); aliases keep display case — hence
# toLower(trim(…)) on both the input and each alias. $name is ALWAYS a
# bound parameter (Cypher-injection rule), never interpolated.
# 2026-11-29: a link counts only when it is open (``campaign_evidence.open_tlp``: no ``tlp``, or white,
# clear or green) and a campaign only when its own ``tlp`` is open. A restricted curated claim (amber,
# amber+strict, red) or a restricted campaign is neither listed nor counted in a total: a total per actor
# would tell what the restricted claim says. A target an open link also joins is listed.
_ACTOR_SUMMARY_CYPHER = (
    """
    MATCH (a:ThreatActor)
    WHERE (a.edgeguard_managed = true OR a.edgeguard_enriched = true)
      AND (a.name = toLower(trim($name))
           OR any(x IN coalesce(a.aliases, []) WHERE toLower(trim(x)) = toLower(trim($name))))
    // Deterministic tiebreak: a canonical-NAME hit always wins over an
    // alias-only hit, then by name for stability — so when two managed
    // actors share the same alias string, we never return the wrong
    // profile nondeterministically (Bugbot 2026-06).
    WITH a, (CASE WHEN a.name = toLower(trim($name)) THEN 0 ELSE 1 END) AS _match_rank
    ORDER BY _match_rank, a.name
    LIMIT 1
    OPTIONAL MATCH (m:Malware)-[_ma:ATTRIBUTED_TO]->(a)
      WHERE (m.edgeguard_managed = true OR m.edgeguard_enriched = true) AND """
    + open_tlp("_ma")
    + """
    WITH a, collect(DISTINCT m.name) AS malware_names
    // 2026-10-16: the malware the actor uses (USES_MALWARE: MITRE's "uses", curated claims). A
    // campaign rests on either link (``campaign_evidence``), so a campaign of an actor with only
    // USES_MALWARE links lists its malware here; ``malware`` keeps its meaning (attributed).
    // Sorted by name, so the first ten do not depend on the order the links were created.
    OPTIONAL MATCH (a)-[_mu:USES_MALWARE]->(u:Malware)
      WHERE (u.edgeguard_managed = true OR u.edgeguard_enriched = true) AND """
    + open_tlp("_mu")
    + """
    WITH a, malware_names, u ORDER BY u.name
    WITH a, malware_names, collect(DISTINCT u.name) AS used_names
    OPTIONAL MATCH (a)-[_mt:EMPLOYS_TECHNIQUE]->(t:Technique)
      WHERE (t.edgeguard_managed = true OR t.edgeguard_enriched = true) AND """
    + open_tlp("_mt")
    + """
    WITH a, malware_names, used_names, collect(DISTINCT t {.mitre_id, .name}) AS technique_rows
    OPTIONAL MATCH (a)-[_mr:RUNS]->(c:Campaign)
      WHERE (c.edgeguard_managed = true OR c.edgeguard_enriched = true) AND """
    + open_tlp("_mr")
    + " AND "
    + open_tlp("c")
    + """
    WITH a, malware_names, used_names, technique_rows, collect(DISTINCT c.name) AS campaign_names
    RETURN a {.name, .aliases, .description, .description_source, .confidence_score, .zone, .source} AS actor,
           a.name = toLower(trim($name)) AS resolved_by_name,
           malware_names[0..10] AS malware,
           size(malware_names) AS malware_total,
           used_names[0..10] AS malware_used,
           size(used_names) AS malware_used_total,
           technique_rows[0..15] AS techniques,
           size(technique_rows) AS technique_total,
           campaign_names[0..5] AS campaigns,
           size(campaign_names) AS campaign_total,
           // 2026-11-28: the newest open threat reports that name the actor, and every one that does.
           """
    + report_queries.ACTOR_REPORTS_RETURN
    + """
"""
)


def _as_str_list(val: Any) -> List[str]:
    """Coerce a Neo4j property (scalar, list, or None) to a list of strings."""
    if val is None:
        return []
    if isinstance(val, (list, tuple)):
        return [str(v) for v in val]
    return [str(val)]


@app.get(
    "/actors/{name}/summary",
    response_model=ActorSummaryResponse,
    dependencies=[Depends(_verify_api_key)],
)
@limiter.limit(_RATE_LIMIT_READ)
async def actor_summary(request: Request, name: str):
    """Summarize a threat actor: profile + attributed malware, the malware it
    uses (2026-10-16), employed techniques, campaigns and (2026-11-28) the
    newest open threat reports that name it (top-N lists with total counts;
    a restricted report is neither listed nor counted in ``reports_total``).
    2026-11-29: the malware, techniques and campaigns come through open links
    only, and a campaign only when its own TLP is open; a restricted claim or
    campaign is neither listed nor counted (``_ACTOR_SUMMARY_CYPHER``).

    Resolution is alias-aware and case-insensitive — ``name`` may be the
    canonical (lowercase-stored) actor name or any alias in its observed
    display case. Returns 404 when no actor matches.
    """
    _require_neo4j()

    try:
        with neo4j_client.driver.session(default_access_mode="READ") as session:
            record = session.run(
                _ACTOR_SUMMARY_CYPHER,
                name=name,
                open=list(report_queries.OPEN_TLP_LEVELS),
                reports_max=report_queries.ACTOR_REPORTS_MAX,
                timeout=_NEO4J_QUERY_TIMEOUT,
            ).single()

        if not record:
            raise HTTPException(status_code=404, detail="Threat actor not found")

        actor = _node_props(record["actor"])
        techniques = [
            ActorTechniqueSummary(mitre_id=t.get("mitre_id"), name=t.get("name"))
            for t in (record["techniques"] or [])
            if t
        ]
        # 2026-11-28: the statement reads and counts open reports only; one the projection withholds is neither
        # listed nor counted (a WARNING with the count).
        reports: List[ActorReport] = []
        reports_total = _whole(record.get("reports_total"))
        withheld = 0
        for node in record.get("reports") or []:
            view = _report_view(node, None)
            if view.get("text_withheld") is not False:
                withheld += 1
                continue
            if len(reports) >= report_queries.ACTOR_REPORTS_MAX:
                continue
            reports.append(
                ActorReport(**{k: view[k] if isinstance(view.get(k), str) else None for k in ActorReport.model_fields})
            )
        if withheld:
            logger.warning("Actor summary: %d listed report(s) withheld by the projection, left out", withheld)
            reports_total = max(reports_total - withheld, 0)
        return ActorSummaryResponse(
            name=actor.get("name", ""),
            aliases=_as_str_list(actor.get("aliases")),
            description=actor.get("description"),
            description_source=actor.get("description_source"),
            # 2026-11-28 (B58): sophistication and motivation are deprecated and always null.
            sophistication=None,
            motivation=None,
            confidence_score=actor.get("confidence_score"),
            zone=_as_str_list(actor.get("zone")),
            source=_as_str_list(actor.get("source")),
            resolved_by="name" if record["resolved_by_name"] else "alias",
            malware=[m for m in (record["malware"] or []) if m],
            malware_total=record["malware_total"] or 0,
            malware_used=[m for m in (record["malware_used"] or []) if m],
            malware_used_total=record["malware_used_total"] or 0,
            techniques=techniques,
            technique_total=record["technique_total"] or 0,
            campaigns=[c for c in (record["campaigns"] or []) if c],
            campaign_total=record["campaign_total"] or 0,
            reports=reports,
            reports_total=reports_total,
        )

    except HTTPException:
        raise
    except Exception as exc:
        _raise_api_error(exc, "Actor summary failed")


@app.post("/admin/query", dependencies=[Depends(_verify_api_key)])
@limiter.limit(_RATE_LIMIT_ADMIN)
async def admin_query(
    request: Request,
    query: GraphQueryRequest,
    x_admin_token: Optional[str] = Header(default=None, alias="X-Admin-Token"),
):
    """
    Execute a raw Cypher query (admin use only).

    WARNING: This endpoint allows arbitrary Cypher execution.
    Use with caution and proper authentication.
    """
    if not ADMIN_QUERY_ENABLED:
        raise HTTPException(status_code=403, detail="Admin query endpoint is disabled")

    # Require a non-empty token when the endpoint is enabled.
    # Refusing to serve if no token is configured prevents open access caused
    # by a missing env var from being silently mistaken for a secure state.
    if not ADMIN_QUERY_TOKEN:
        raise HTTPException(
            status_code=503,
            detail="Admin query endpoint is enabled but EDGEGUARD_ADMIN_TOKEN is not set. "
            "Configure the token before using this endpoint.",
        )
    if not x_admin_token or x_admin_token != ADMIN_QUERY_TOKEN:
        raise HTTPException(status_code=401, detail="Invalid or missing admin token")

    _require_neo4j()

    # Block any write/destructive Cypher operations — this endpoint is read-only.
    _WRITE_PATTERN = re.compile(
        r"\b(CREATE|MERGE|DELETE|DETACH\s+DELETE|SET|REMOVE|DROP|CALL\s+apoc\.)\b",
        re.IGNORECASE,
    )
    if _WRITE_PATTERN.search(query.cypher):
        raise HTTPException(
            status_code=400,
            detail="Write operations (CREATE/MERGE/DELETE/SET/REMOVE/DROP/CALL apoc.*) are not permitted.",
        )

    # Validate parameter values — prevent deeply nested dicts that exhaust the parser.
    if len(query.parameters) > 20:
        raise HTTPException(status_code=400, detail="Too many query parameters (max 20)")

    try:
        # Use a read-only session so Neo4j itself rejects any write attempt that
        # slips through the keyword check.
        with neo4j_client.driver.session(default_access_mode="READ") as session:
            result = session.run(query.cypher, **query.parameters, timeout=_NEO4J_QUERY_TIMEOUT)
            records = [dict(r) for r in result]
            return {"results": records, "count": len(records)}

    except Exception as e:
        _raise_api_error(e, "Admin query failed")


# ============================================================================
# Helper Functions
# ============================================================================


def _parse_natural_language(query: str, zone: Optional[str] = None) -> str:
    """
    Parse natural language query to Cypher.

    This is a simple keyword-based parser. In production, this would use
    an LLM or more sophisticated NLP to generate Cypher queries.
    """
    query_lower = query.lower()

    # CVE/Vulnerability queries
    if any(kw in query_lower for kw in ["cve", "vulnerability", "cvss"]):
        base_query = (
            "MATCH (n) WHERE (n:Vulnerability OR n:CVE) AND (n.edgeguard_managed = true OR n.edgeguard_enriched = true)"
        )

        if "high" in query_lower or "critical" in query_lower:
            base_query += " AND (n.severity IN ['HIGH', 'CRITICAL'] OR n.cvss_score >= 7.0)"
        elif "medium" in query_lower:
            base_query += " AND n.severity = 'MEDIUM'"
        elif "low" in query_lower:
            base_query += " AND n.severity = 'LOW'"

        if zone:
            base_query += " AND $zone IN n.zone"

        return base_query + " RETURN n LIMIT $limit"

    # Actor queries
    if any(kw in query_lower for kw in ["actor", "apt", "threat group", "actor"]):
        base_query = "MATCH (n:ThreatActor) WHERE (n.edgeguard_managed = true OR n.edgeguard_enriched = true)"
        if zone:
            base_query += " AND $zone IN n.zone"
        return base_query + " RETURN n LIMIT $limit"

    # Indicator queries
    if any(kw in query_lower for kw in ["indicator", "ip", "domain", "hash", "malicious"]):
        base_query = "MATCH (n:Indicator)"

        if "ip" in query_lower:
            # Both address families: the sync types IPv6 addresses ``ipv6`` (2026-10).
            base_query += (
                " WHERE n.indicator_type IN ['ipv4', 'ipv6']"
                " AND (n.edgeguard_managed = true OR n.edgeguard_enriched = true)"
            )
        elif "domain" in query_lower:
            base_query += (
                " WHERE n.indicator_type = 'domain' AND (n.edgeguard_managed = true OR n.edgeguard_enriched = true)"
            )
        elif "hash" in query_lower:
            base_query += (
                " WHERE n.indicator_type = 'hash' AND (n.edgeguard_managed = true OR n.edgeguard_enriched = true)"
            )
        else:
            base_query += " WHERE (n.edgeguard_managed = true OR n.edgeguard_enriched = true)"

        if zone:
            base_query += " AND $zone IN n.zone"

        return base_query + " RETURN n LIMIT $limit"

    # Default: search across labeled threat-intel nodes (avoid full-graph scan); a campaign only when its own TLP
    # is open (``_OPEN_CAMPAIGN_NODE``, 2026-11-29).
    base_query = (
        "MATCH (n) WHERE (n:Indicator OR n:Vulnerability OR n:CVE OR n:Malware OR "
        "n:ThreatActor OR n:Technique OR n:Campaign) AND (n.edgeguard_managed = true OR n.edgeguard_enriched = true)"
        " AND " + _OPEN_CAMPAIGN_NODE
    )
    if zone:
        base_query += " AND $zone IN n.zone"
    return base_query + " RETURN n LIMIT $limit"


# ============================================================================
# Entry Point
# ============================================================================

if __name__ == "__main__":
    import uvicorn

    # Get configuration from environment
    host = os.getenv("EDGEGUARD_API_HOST", "127.0.0.1")
    try:
        port = int(os.getenv("EDGEGUARD_API_PORT", "8000"))
    except (ValueError, TypeError):
        port = 8000
    reload = os.getenv("EDGEGUARD_API_RELOAD", "false").lower() == "true"
    # PR-A audit fix (Red Team HIGH): the docker-compose ``api`` service now
    # invokes ``python -m src.query_api`` (instead of ``python -m uvicorn ...
    # --host 0.0.0.0 --workers 2``) so the EDGEGUARD_API_HOST env-var safety
    # check at lines 88-102 actually gates the bind. ``EDGEGUARD_API_WORKERS``
    # restores the multi-worker config (default 1 to match the prior reload-safe
    # default; compose sets =2 for production posture). Reload mode forces 1
    # worker because uvicorn's reload + workers are mutually exclusive.
    try:
        workers = int(os.getenv("EDGEGUARD_API_WORKERS", "1"))
    except (ValueError, TypeError):
        workers = 1
    if reload and workers > 1:
        logger.warning("EDGEGUARD_API_RELOAD=true forces EDGEGUARD_API_WORKERS=1 (uvicorn limitation)")
        workers = 1

    logger.info(f"[START] Starting EdgeGuard Query API on {host}:{port} (workers={workers})")

    # PR-A audit fix (Bugbot MED on commit ce37238): the previous
    # ``uvicorn.run("query_api:app", ...)`` import string relied on
    # ``PYTHONPATH=/app/src`` being set so uvicorn's worker reimport could
    # resolve the bare module name. Compose + the Docker image both set
    # PYTHONPATH, but if this module is invoked via ``python -m
    # src.query_api`` from a context without that PYTHONPATH (local dev
    # without venv activate, ad-hoc test harness), uvicorn's worker
    # reimport raises ``ModuleNotFoundError: query_api``. ``"src.query_api:app"``
    # works regardless of PYTHONPATH because it matches the actual module
    # path under the project root.
    uvicorn.run("src.query_api:app", host=host, port=port, reload=reload, workers=workers, log_level="info")
