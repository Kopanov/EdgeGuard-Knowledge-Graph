"""
EdgeGuard GraphQL API
=====================
Strawberry + FastAPI GraphQL endpoint, mirroring the ISIM GraphQL convention
(port 4001 by default) so ResilMesh can query EdgeGuard data the same way it
queries ISIM.

Run standalone:
    uvicorn src.graphql_api:app --host 127.0.0.1 --port 4001

Or import `app` into a combined runner alongside the REST API.

GraphQL endpoint:  POST /graphql
GraphQL Playground: GET  /graphql  (disabled in production via EDGEGUARD_GRAPHQL_PLAYGROUND=false)
"""

from __future__ import annotations

import dataclasses
import hmac
import logging
import os
import re
import sys
import typing
from contextlib import asynccontextmanager
from datetime import date, datetime
from typing import Any, Callable, Dict, List, Optional, Union

import strawberry
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware
from slowapi.util import get_remote_address
from strawberry.fastapi import GraphQLRouter

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import access_log
import link_tlp
import report_nodes
import report_queries
from api_guard import BodySizeLimit, max_body_bytes
from campaign_evidence import open_tlp
from graphql_schema import (
    CVE,
    AdvisoryCveLink,
    Campaign,
    CVSSv2,
    CVSSv30,
    CVSSv31,
    CVSSv40,
    Indicator,
    IndicatorFilter,
    Malware,
    NodeFilter,
    Tactic,
    Technique,
    ThreatActor,
    ThreatReport,
    ThreatReportFilter,
    Tool,
    ToolFilter,
    Vulnerability,
    VulnerabilityAdvisory,
    VulnerabilityAdvisoryFilter,
    VulnerabilityFilter,
)
from ioc_normalize import indicator_type_filter, normalize_cve_id
from neo4j_client import NEO4J_READ_TIMEOUT, Neo4jClient
from neo4j_connection import ApiNeo4jConnection
from neo4j_error_text import error_for_log
from package_meta import deployed_git_sha, package_version

logger = logging.getLogger(__name__)

# 2026-11-28: uvicorn's access line keeps the path, never the query string (a GET query's text).
access_log.install()

# Used to construct back-links to the originating MISP event (e.g. misp_event_url field) when
# EDGEGUARD_MISP_PUBLIC_URL is unset (``MISP_PUBLIC_URL`` below; ``_misp_link_base``).
MISP_URL = os.getenv("MISP_URL", "").rstrip("/")

# A MISP attribute reference as the graph stores it: the attribute UUID (``attr.uuid``, stable across
# MISP instances), or a numeric attribute id from an older sync. Anything else is not turned into a link.
_MISP_ATTRIBUTE_REF = re.compile(
    r"^(?:[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[0-9]+)$"
)

# ---------------------------------------------------------------------------
# Auth helper
# ---------------------------------------------------------------------------
EDGEGUARD_API_KEY = os.getenv("EDGEGUARD_API_KEY", "")

# PR-N24 audit HIGH: import the canonical "is production env?" check
# from src/config.py so graphql_api and query_api can never disagree on
# the prod/non-prod classification. Pre-N24 each module defined its own
# check (graphql_api.py had _is_prod_env, query_api.py had _ENV ==
# "prod") — split state. See ``config.is_production_env`` for full
# rationale + allowlist.
from config import is_production_env, misp_public_url  # noqa: E402

# 2026-11-28: the address MISP's users open it at (``EDGEGUARD_MISP_PUBLIC_URL``). ``MISP_URL`` is the address the
# containers reach MISP at, often one a browser cannot open, so the MISP links take this base when it is set.
MISP_PUBLIC_URL = misp_public_url() or ""

# Module-level prod flag — used by both the API-key enforcement gate
# (below) AND the GraphQL introspection extension (further down).
# Always agrees with src/query_api.py via the shared helper.
_IS_PROD = is_production_env()
# Backwards-compat: the legacy ``_ENV`` literal is still used by some
# downstream readers / tests. Keep it for surface compatibility but
# DON'T use it for security-relevant gating — is_production_env() is
# the canonical check.
_ENV = os.getenv("EDGEGUARD_ENV", "dev").lower()

# PR (security A6) — Red Team Tier A: previously the API-key requirement
# only fired when ``EDGEGUARD_ENV=prod``. A staging deployment with the
# default ``EDGEGUARD_ENV=dev`` (or no env var at all) silently ran with
# NO authentication — and ``_verify_api_key`` short-circuited the check
# whenever ``EDGEGUARD_API_KEY`` was empty, making every endpoint
# anonymously accessible. An internet-exposed staging instance would
# leak the entire graph via ``/graph/explore?limit=500``.
#
# New rule: in non-prod environments, EITHER set ``EDGEGUARD_API_KEY``
# (auth enforced for everyone) OR bind to loopback only (``127.0.0.1``)
# so the unauthenticated endpoint isn't reachable from the network.
# Operators who genuinely want public unauth dev access can opt in
# via the explicit escape hatch ``EDGEGUARD_ALLOW_UNAUTH=1``.
# PR #40 commit X (bugbot HIGH): the security check MUST read the same
# env var the server actually binds to. The server at line 725 reads
# ``EDGEGUARD_GRAPHQL_HOST`` (with "127.0.0.1" default). The previous
# code here read ``EDGEGUARD_API_HOST`` first (a REST-API var that the
# GraphQL server never honors) — an operator setting
# ``EDGEGUARD_API_HOST=127.0.0.1`` (loopback for REST) +
# ``EDGEGUARD_GRAPHQL_HOST=0.0.0.0`` (all-interfaces for GraphQL)
# would pass this safety check but the server would actually bind to
# 0.0.0.0 unauthenticated.
_BIND_HOST = os.getenv("EDGEGUARD_GRAPHQL_HOST", "127.0.0.1").strip()
_ALLOW_UNAUTH = os.getenv("EDGEGUARD_ALLOW_UNAUTH", "").strip().lower() in ("1", "true", "yes", "on")

if _IS_PROD and not EDGEGUARD_API_KEY:
    raise RuntimeError(
        "EDGEGUARD_API_KEY must be set when EDGEGUARD_ENV is prod (or unset/typo'd "
        "since PR-N23 secure defaults treat unrecognized values as prod). "
        "Set a strong random value before starting the GraphQL API in production."
    )

if not EDGEGUARD_API_KEY and _BIND_HOST not in ("127.0.0.1", "localhost", "::1") and not _ALLOW_UNAUTH:
    raise RuntimeError(
        f"EDGEGUARD_API_KEY is unset AND the bind host ({_BIND_HOST!r}) is not loopback. "
        "Refusing to start an unauthenticated GraphQL endpoint reachable from the network. "
        "Either set EDGEGUARD_API_KEY (recommended), bind to 127.0.0.1, "
        "or opt in explicitly with EDGEGUARD_ALLOW_UNAUTH=1 (not recommended)."
    )


def _verify_api_key(x_api_key: Optional[str] = Header(None, alias="X-API-Key")) -> None:
    """Dependency: require valid API key when EDGEGUARD_API_KEY is configured.

    PR-N3 §9-B7 (Red Team): replaced naive ``!=`` string comparison
    with ``hmac.compare_digest`` to defeat timing side-channels. The
    naive ``!=`` short-circuits at the first byte mismatch, so an
    attacker on a low-latency network can recover the API key one byte
    at a time by measuring response-time differences. ``compare_digest``
    runs in time independent of where (or whether) the inputs differ.

    Edge cases:
      * ``x_api_key is None`` — header missing; reject without invoking
        compare_digest (which would crash on None).
      * both sides are compared as bytes: ``compare_digest`` raises on a
        string with a character outside ASCII, which a header may hold.
    """
    if not EDGEGUARD_API_KEY:
        return
    if x_api_key is None or not hmac.compare_digest(str(EDGEGUARD_API_KEY).encode(), str(x_api_key).encode()):
        raise HTTPException(status_code=401, detail="Invalid or missing X-Api-Key header")


_GRAPHQL_RATE_LIMIT_DEFAULT = "120/minute"


def _graphql_rate_limit() -> str:
    """Per-client-address limit of every GraphQL route (``EDGEGUARD_RATE_LIMIT_GRAPHQL``, slowapi
    syntax such as ``600/minute``); unset, blank or not a valid limit string gives the default, so a
    typo cannot stop the service from starting. Behind a reverse proxy every client shares the
    proxy's address and so one limit."""
    raw = (os.getenv("EDGEGUARD_RATE_LIMIT_GRAPHQL") or "").strip()
    if not raw:
        return _GRAPHQL_RATE_LIMIT_DEFAULT
    try:
        from limits import parse_many

        parse_many(raw)
    except ValueError:
        logger.warning(
            "EDGEGUARD_RATE_LIMIT_GRAPHQL=%r is not a valid rate limit; using %s", raw, _GRAPHQL_RATE_LIMIT_DEFAULT
        )
        return _GRAPHQL_RATE_LIMIT_DEFAULT
    return raw


_GRAPHQL_RATE_LIMIT = _graphql_rate_limit()
limiter = Limiter(key_func=get_remote_address, default_limits=[_GRAPHQL_RATE_LIMIT])


# ---------------------------------------------------------------------------
# Neo4j helpers
# ---------------------------------------------------------------------------


def _row_to_dict(record) -> dict:
    return dict(record)


def _neo4j_list(val) -> Optional[List[str]]:
    if val is None:
        return None
    if isinstance(val, (list, tuple)):
        return [str(v) for v in val]
    return [str(val)]


# 2026-11-28: scalars of the properties added since (the report fields, the CVE and ATT&CK facts), read so a stored
# value of another type gives null rather than a failed answer.
def _opt_text(value: Any) -> Optional[str]:
    """A stored scalar as a string (a driver or Python date-time in ISO 8601); None for None, a boolean or a
    collection."""
    if value is None or isinstance(value, (bool, list, tuple, dict)):
        return None
    if isinstance(value, str):
        return value
    iso_format = getattr(value, "iso_format", None)
    if callable(iso_format):
        return str(iso_format())
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    return str(value)


def _opt_bool(value: Any) -> Optional[bool]:
    return value if isinstance(value, bool) else None


def _opt_int(value: Any) -> Optional[int]:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _opt_float(value: Any) -> Optional[float]:
    return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def _misp_link_base() -> str:
    """The base of every MISP link: ``EDGEGUARD_MISP_PUBLIC_URL`` when set, else ``MISP_URL``, else ``""`` (no link).

    Resolved at call time from the two module attributes, so an unset public address changes nothing."""
    return (MISP_PUBLIC_URL or MISP_URL or "").rstrip("/")


def _misp_event_urls(event_ids: List[str]) -> Optional[List[str]]:
    """``<base>/events/view/<id>`` for each stored MISP event id, in stored order; None without a base or an id."""
    base = _misp_link_base()
    if not base or not event_ids:
        return None
    return [f"{base}/events/view/{eid}" for eid in event_ids if eid] or None


def _misp_attribute_urls(attribute_ids: List[str]) -> Optional[List[str]]:
    """``<base>/attributes/view/<uuid>`` for each stored MISP attribute reference, in stored order.

    The event-level links (``misp_event_urls``) open a whole source event, which for OTX holds
    100,000+ attributes; this link names the one attribute. None without a base (``_misp_link_base``) or when
    nothing usable is stored; a value that is neither a UUID nor a numeric id is skipped.
    """
    base = _misp_link_base()
    if not base or not attribute_ids:
        return None
    refs = (str(ref).strip() for ref in attribute_ids)
    urls = [f"{base}/attributes/view/{ref}" for ref in refs if _MISP_ATTRIBUTE_REF.fullmatch(ref)]
    return urls or None


# ---------------------------------------------------------------------------
# Resolvers — each returns plain Strawberry dataclass instances
# ---------------------------------------------------------------------------


def _cve_effective_score_severity(c, cv40_node, cv31_node, cv30_node, cv2_node):
    """
    Use CVE node properties when set; otherwise derive from linked CVSS sub-nodes
    (same order as ``cvss_selection.CVSS_VERSIONS``: v3.1 → v3.0 → v2 → v4.0).
    Uses ``is not None`` so a score of 0.0 is preserved. Returns (score, severity, version);
    since 2026-10 ``merge_cve`` sets the node values from the sub-nodes, so the fallback only
    serves nodes written before.
    """
    score = c.get("cvss_score")
    if score is None:
        score = c.get("base_score")
    severity = c.get("severity") or c.get("base_severity")
    if score is not None:
        return score, severity, c.get("cvss_version")
    for node, version in ((cv31_node, "3.1"), (cv30_node, "3.0"), (cv2_node, "2.0"), (cv40_node, "4.0")):
        if node is not None:
            bs = node.get("base_score")
            if bs is not None:
                return bs, node.get("base_severity") or severity, version
    return None, severity, None


# 2026-11-28: the CVE facts the GraphQL CVE type serves beside the ones mapped one by one (build spec PR9-9, B67): the
# NVD and KEV source facts, ``cwe_names``, the scorer of ``cvss_score``, CISA KEV, FIRST EPSS and SSVC.
_CVE_LIST_FACTS = (
    "reference_urls",
    "exploit_urls",
    "patch_urls",
    "advisory_urls",
    "cna_vendors",
    "cna_products",
    "cwe_names",
)
_CVE_FLAG_FACTS = (
    "reference_urls_truncated",
    "exploit_urls_truncated",
    "patch_urls_truncated",
    "advisory_urls_truncated",
    "cisa_short_description_truncated",
    "cisa_notes_truncated",
)
_CVE_TEXT_FACTS = (
    "nvd_vuln_status",
    "cisa_exploit_add",
    "cisa_action_due",
    "cisa_required_action",
    "cisa_vulnerability_name",
    "known_ransomware_use",
    "cisa_short_description",
    "cisa_forensic_triage",
    "cisa_vendor_project",
    "cisa_product",
    "cvss_scored_by",
    "epss_score_date",
    "epss_model_version",
    "ssvc_exploitation",
    "ssvc_automatable",
    "ssvc_technical_impact",
    "ssvc_version",
    "ssvc_timestamp",
)
_CVE_NUMBER_FACTS = ("epss_score", "epss_percentile")


def _cvss_scorer(node: Any) -> Dict[str, Optional[str]]:
    """``scored_by`` and ``score_type`` of a CVSS sub-node (2026-11-28)."""
    return {"scored_by": _opt_text(node.get("scored_by")), "score_type": _opt_text(node.get("score_type"))}


def _description_flags(n: Any) -> Dict[str, Any]:
    """``description_truncated`` and ``description_length`` of a node with a ranked description (2026-11-28)."""
    return {
        "description_truncated": _opt_bool(n.get("description_truncated")),
        "description_length": _opt_int(n.get("description_length")),
    }


def _attack_facts(n: Any, *, platforms: bool, domains: bool, revoked: bool = True) -> Dict[str, Any]:
    """ATT&CK's facts of a MITRE node (2026-11-28): ``platforms``, ``attack_domains``, ``url`` (the node's
    ``attack_url``) and ``revoked_ids``, as far as the label has them."""
    out: Dict[str, Any] = {"url": _opt_text(n.get("attack_url"))}
    if platforms:
        out["platforms"] = _neo4j_list(n.get("platforms"))
    if domains:
        out["attack_domains"] = _neo4j_list(n.get("attack_domains"))
    if revoked:
        out["revoked_ids"] = _neo4j_list(n.get("revoked_ids"))
    return out


def _resolve_cve(client: Neo4jClient, cve_id: str) -> Optional[CVE]:
    """The CVE *cve_id*, or null when EdgeGuard holds none it serves (``link_tlp.node_served``: a partner's own CVE and
    one only restricted records report answer as an unknown id; 2026-12-24)."""
    query = f"""
    MATCH (c:CVE {{cve_id: $cve_id}}) WHERE {link_tlp.node_served("c")}
    OPTIONAL MATCH (c)-[:HAS_CVSS_v40]->(cv40:CVSSv40)
    OPTIONAL MATCH (c)-[:HAS_CVSS_v31]->(cv31:CVSSv31)
    OPTIONAL MATCH (c)-[:HAS_CVSS_v30]->(cv30:CVSSv30)
    OPTIONAL MATCH (c)-[:HAS_CVSS_v2]->(cv2:CVSSv2)
    RETURN c, cv40, cv31, cv30, cv2
    LIMIT 1
    """
    with client.driver.session() as session:
        record = session.run(query, cve_id=cve_id, timeout=NEO4J_READ_TIMEOUT).single()
    if not record:
        return None

    c = record["c"]
    cv40_node = record["cv40"] if record["cv40"] else None
    cv31_node = record["cv31"] if record["cv31"] else None
    cv30_node = record["cv30"] if record["cv30"] else None
    cv2_node = record["cv2"] if record["cv2"] else None

    eff_score, eff_severity, eff_version = _cve_effective_score_severity(c, cv40_node, cv31_node, cv30_node, cv2_node)

    return CVE(
        cve_id=c.get("cve_id", ""),
        description=c.get("description"),
        description_source=c.get("description_source"),
        published=c.get("published"),
        last_modified=c.get("last_modified"),
        cpe_type=_neo4j_list(c.get("cpe_type")),
        result_impacts=_neo4j_list(c.get("result_impacts")),
        ref_tags=_neo4j_list(c.get("ref_tags")),
        cwe=_neo4j_list(c.get("cwe")),
        base_score=eff_score,
        base_severity=eff_severity,
        cvss_version=eff_version,
        edgeguard_managed=c.get("edgeguard_managed"),
        uuid=c.get("uuid"),
        source=_neo4j_list(c.get("source")),
        zone=_neo4j_list(c.get("zone")),
        tlp=c.get("tlp"),
        first_imported_at=str(c["first_imported_at"]) if c.get("first_imported_at") else None,
        last_updated=str(c["last_updated"]) if c.get("last_updated") else None,
        last_imported_from=c.get("last_imported_from"),
        cisa_cwes=c.get("cisa_cwes"),
        cisa_notes=c.get("cisa_notes"),
        # 2026-11-28: the description flags, the NVD and KEV facts, the scorer, EPSS and SSVC.
        description_truncated=_opt_bool(c.get("description_truncated")),
        description_length=_opt_int(c.get("description_length")),
        **{prop: _neo4j_list(c.get(prop)) for prop in _CVE_LIST_FACTS},
        **{prop: _opt_bool(c.get(prop)) for prop in _CVE_FLAG_FACTS},
        **{prop: _opt_text(c.get(prop)) for prop in _CVE_TEXT_FACTS},
        **{prop: _opt_float(c.get(prop)) for prop in _CVE_NUMBER_FACTS},
        cvss_v40=CVSSv40(
            vector_string=cv40_node.get("vector_string", ""),
            base_score=cv40_node.get("base_score"),
            base_severity=cv40_node.get("base_severity"),
            **_cvss_scorer(cv40_node),
        )
        if cv40_node
        else None,
        cvss_v31=CVSSv31(
            vector_string=cv31_node.get("vector_string", ""),
            attack_vector=cv31_node.get("attack_vector"),
            attack_complexity=cv31_node.get("attack_complexity"),
            privileges_required=cv31_node.get("privileges_required"),
            user_interaction=cv31_node.get("user_interaction"),
            scope=cv31_node.get("scope"),
            confidentiality_impact=cv31_node.get("confidentiality_impact"),
            integrity_impact=cv31_node.get("integrity_impact"),
            availability_impact=cv31_node.get("availability_impact"),
            base_score=cv31_node.get("base_score"),
            base_severity=cv31_node.get("base_severity"),
            impact_score=cv31_node.get("impact_score"),
            exploitability_score=cv31_node.get("exploitability_score"),
            **_cvss_scorer(cv31_node),
        )
        if cv31_node
        else None,
        cvss_v30=CVSSv30(
            vector_string=cv30_node.get("vector_string", ""),
            attack_vector=cv30_node.get("attack_vector"),
            attack_complexity=cv30_node.get("attack_complexity"),
            privileges_required=cv30_node.get("privileges_required"),
            user_interaction=cv30_node.get("user_interaction"),
            scope=cv30_node.get("scope"),
            confidentiality_impact=cv30_node.get("confidentiality_impact"),
            integrity_impact=cv30_node.get("integrity_impact"),
            availability_impact=cv30_node.get("availability_impact"),
            base_score=cv30_node.get("base_score"),
            base_severity=cv30_node.get("base_severity"),
            impact_score=cv30_node.get("impact_score"),
            exploitability_score=cv30_node.get("exploitability_score"),
            **_cvss_scorer(cv30_node),
        )
        if cv30_node
        else None,
        cvss_v2=CVSSv2(
            vector_string=cv2_node.get("vector_string", ""),
            access_vector=cv2_node.get("access_vector"),
            access_complexity=cv2_node.get("access_complexity"),
            authentication=cv2_node.get("authentication"),
            confidentiality_impact=cv2_node.get("confidentiality_impact"),
            integrity_impact=cv2_node.get("integrity_impact"),
            availability_impact=cv2_node.get("availability_impact"),
            base_score=cv2_node.get("base_score"),
            base_severity=cv2_node.get("base_severity"),
            impact_score=cv2_node.get("impact_score"),
            exploitability_score=cv2_node.get("exploitability_score"),
            obtain_all_privilege=cv2_node.get("obtain_all_privilege"),
            obtain_user_privilege=cv2_node.get("obtain_user_privilege"),
            obtain_other_privilege=cv2_node.get("obtain_other_privilege"),
            user_interaction_required=cv2_node.get("user_interaction_required"),
            ac_insuf_info=cv2_node.get("ac_insuf_info"),
            **_cvss_scorer(cv2_node),
        )
        if cv2_node
        else None,
    )


def _clamp_limit(limit: int) -> int:
    """1 ≤ limit ≤ _MAX_GRAPHQL_LIMIT (negative or zero values reached Cypher before 2026-10)."""
    return min(max(int(limit), 1), _MAX_GRAPHQL_LIMIT)


def _clamp_offset(offset: int) -> int:
    """0 ≤ offset ≤ _MAX_GRAPHQL_OFFSET."""
    return min(max(int(offset), 0), _MAX_GRAPHQL_OFFSET)


def _resolve_vulnerabilities(client: Neo4jClient, f: VulnerabilityFilter) -> List[Vulnerability]:
    conditions = [link_tlp.node_served("n")]
    params: dict = {"limit": _clamp_limit(f.limit), "offset": _clamp_offset(f.offset), "min_cvss": f.min_cvss}

    if f.zone is not strawberry.UNSET and f.zone:
        conditions.append("$zone IN n.zone")
        params["zone"] = f.zone
    if f.status is not strawberry.UNSET and f.status:
        conditions.append("$status IN n.status")
        params["status"] = f.status
    if f.min_cvss > 0:
        conditions.append("n.cvss_score >= $min_cvss")

    where = "WHERE " + " AND ".join(conditions) if conditions else ""
    # 2026-10: the MISP → Neo4j sync writes every vulnerability as ``:CVE`` (``merge_cve``); no
    # scheduled writer reaches ``:Vulnerability`` (the alert path writes none), so this list read a
    # label the sync does not write and answered []. Ties on the score go by cve_id so pages are
    # stable.
    query = f"""
    MATCH (n:CVE)
    {where}
    RETURN n
    ORDER BY coalesce(n.cvss_score, -1) DESC, n.cve_id
    SKIP $offset LIMIT $limit
    """
    results = []
    with client.driver.session() as session:
        for record in session.run(query, **params, timeout=NEO4J_READ_TIMEOUT):
            n = record["n"]
            # PR #34 round 21 (bugbot LOW): normalize empty misp_event_ids
            # to None for cross-resolver consistency. The Indicator resolver
            # uses ``event_ids or None`` (line ~327) so empty lists collapse
            # to None — Vulnerability used to return ``[]`` for the same empty
            # state. The schema declares ``Optional[List[str]]`` so both shapes
            # are valid GraphQL, but consumers (RAG / xAI) treating "absent"
            # and "empty" differently would see the same logical state two
            # different ways. Normalize at the resolver to converge.
            vuln_event_ids = _neo4j_list(n.get("misp_event_ids")) or None
            results.append(
                Vulnerability(
                    cve_id=n.get("cve_id", ""),
                    description=n.get("description"),
                    description_source=n.get("description_source"),
                    **_description_flags(n),
                    status=_neo4j_list(n.get("status")),
                    severity=n.get("severity"),
                    # Null for a CVE without CVSS (2026-10): never a placeholder score.
                    cvss_score=n.get("cvss_score"),
                    cvss_version=n.get("cvss_version"),
                    published=str(n["published"]) if n.get("published") else None,
                    zone=_neo4j_list(n.get("zone")),
                    tlp=n.get("tlp"),
                    edgeguard_managed=n.get("edgeguard_managed"),
                    uuid=n.get("uuid"),
                    source=_neo4j_list(n.get("source")),
                    last_updated=str(n["last_updated"]) if n.get("last_updated") else None,
                    misp_event_ids=vuln_event_ids,
                    first_imported_at=str(n["first_imported_at"]) if n.get("first_imported_at") else None,
                    last_imported_from=n.get("last_imported_from"),
                    cisa_cwes=n.get("cisa_cwes"),
                    cisa_notes=n.get("cisa_notes"),
                )
            )
    return results


def _resolve_indicators(client: Neo4jClient, f: IndicatorFilter) -> List[Indicator]:
    conditions = [link_tlp.node_served("n")]
    params: dict = {"limit": _clamp_limit(f.limit), "offset": _clamp_offset(f.offset)}

    if f.zone is not strawberry.UNSET and f.zone:
        conditions.append("$zone IN n.zone")
        params["zone"] = f.zone
    if f.indicator_type is not strawberry.UNSET and f.indicator_type:
        # 2026-10: md5 / sha1 / sha256 / sha512 select the ``hash`` nodes of that digest length
        # (the graph stores every file digest as ``hash``); same rule as the REST filters.
        graph_type, value_pattern = indicator_type_filter(f.indicator_type)
        conditions.append("n.indicator_type = $indicator_type")
        params["indicator_type"] = graph_type
        if value_pattern is not None:
            conditions.append("n.value =~ $indicator_value_pattern")
            params["indicator_value_pattern"] = value_pattern
    if f.active_only:
        conditions.append("n.active = true")
    if f.min_confidence > 0:
        conditions.append("n.confidence_score >= $min_confidence")
        params["min_confidence"] = f.min_confidence

    where = "WHERE " + " AND ".join(conditions) if conditions else ""
    query = f"""
    MATCH (n:Indicator)
    {where}
    RETURN n
    ORDER BY coalesce(n.confidence_score, -1) DESC
    SKIP $offset LIMIT $limit
    """
    results = []
    with client.driver.session() as session:
        for record in session.run(query, **params, timeout=NEO4J_READ_TIMEOUT):
            n = record["n"]
            event_ids = _neo4j_list(n.get("misp_event_ids")) or []
            event_urls = _misp_event_urls(event_ids)
            attribute_ids = _neo4j_list(n.get("misp_attribute_ids")) or []
            results.append(
                Indicator(
                    value=n.get("value", ""),
                    indicator_type=n.get("indicator_type", ""),
                    confidence_score=n.get("confidence_score"),
                    zone=_neo4j_list(n.get("zone")),
                    tlp=n.get("tlp"),
                    active=n.get("active"),
                    source=_neo4j_list(n.get("source")),
                    last_updated=str(n["last_updated"]) if n.get("last_updated") else None,
                    edgeguard_managed=n.get("edgeguard_managed"),
                    uuid=n.get("uuid"),
                    misp_event_ids=event_ids or None,
                    # PR #34 round 22 (bugbot LOW): normalize empty list to None
                    # for cross-resolver / cross-field consistency. Round 21
                    # fixed the same shape on misp_event_ids and on the
                    # Vulnerability resolver — bugbot caught the missed mirror
                    # site here. Without this collapse, an Indicator with no
                    # MISP attribute IDs surfaced ``misp_event_ids: null`` and
                    # ``misp_attribute_ids: []`` in the same response.
                    misp_attribute_ids=_neo4j_list(n.get("misp_attribute_ids")) or None,
                    misp_event_urls=event_urls,
                    misp_attribute_urls=_misp_attribute_urls(attribute_ids),
                    first_imported_at=str(n["first_imported_at"]) if n.get("first_imported_at") else None,
                    last_imported_from=n.get("last_imported_from"),
                    yara_rules=n.get("yara_rules"),
                    sigma_rules=n.get("sigma_rules"),
                    indicator_role=n.get("indicator_role"),
                    url_status=n.get("url_status"),
                    last_online=n.get("last_online"),
                    threat_label=n.get("threat_label"),
                    threat_category=n.get("threat_category"),
                    # 2026-11-28: the file facts of a hash indicator.
                    file_md5=_opt_text(n.get("file_md5")),
                    file_sha1=_opt_text(n.get("file_sha1")),
                    file_size=_opt_int(n.get("file_size")),
                    # 2026-10-16: the aging properties (``indicator_aging``).
                    last_reported_at=_str_or_none(n.get("last_reported_at")),
                    last_reported_source=n.get("last_reported_source"),
                    last_reported_ref=n.get("last_reported_ref"),
                    last_recorded_at=_str_or_none(n.get("last_recorded_at")),
                    source_confidence=(
                        n.get("source_confidence")
                        if n.get("source_confidence") is not None
                        else n.get("confidence_score")
                    ),
                    aging_basis=n.get("aging_basis"),
                    aging_tier=n.get("aging_tier"),
                    aging_factor=n.get("aging_factor"),
                    aging_since=_str_or_none(n.get("aging_since")),
                    aging_evaluated_at=_str_or_none(n.get("aging_evaluated_at")),
                    retired_by=n.get("retired_by"),
                    retired_at=_str_or_none(n.get("retired_at")),
                )
            )
    return results


def _str_or_none(value) -> Optional[str]:
    """A stored time as a string (the same form as ``first_imported_at``), or None."""
    return str(value) if value is not None else None


_MAX_GRAPHQL_LIMIT = 500


def _resolve_list(client: Neo4jClient, label: str, f: NodeFilter, cls, mapper, gate: Optional[str] = None):
    """The nodes of *label* that pass *f*, and *gate* (a Cypher predicate on ``n``) when one is given. A restricted node
    is never listed (``link_tlp.node_open_to_all``): ``edgeguardManagedOnly: false`` drops only the ownership half of
    ``link_tlp.node_served`` (2026-12-24)."""
    conditions = [gate] if gate else []
    params: dict = {"limit": _clamp_limit(f.limit), "offset": _clamp_offset(f.offset)}

    if f.edgeguard_managed_only:
        conditions.append(link_tlp.node_served("n"))
    else:
        conditions.append(link_tlp.node_open_to_all("n"))
    if f.zone is not strawberry.UNSET and f.zone:
        conditions.append("$zone IN n.zone")
        params["zone"] = f.zone

    where = "WHERE " + " AND ".join(conditions) if conditions else ""
    query = f"""
    MATCH (n:{label})
    {where}
    RETURN n
    ORDER BY coalesce(n.confidence_score, -1) DESC
    SKIP $offset LIMIT $limit
    """
    results = []
    with client.driver.session() as session:
        for record in session.run(query, **params, timeout=NEO4J_READ_TIMEOUT):
            results.append(mapper(record["n"]))
    return results


# ---------------------------------------------------------------------------
# Report records (2026-11-28; build spec PR9-3, B61)
# ---------------------------------------------------------------------------
# The report nodes (``ThreatReport``: an OTX pulse; ``VulnerabilityAdvisory``: a CISA ICS advisory) are read with the
# statements REST uses (``report_queries``), newest ``published`` first with an undated report last. A report node
# leaves only through ``report_nodes.api_projection``: an open (white, clear, green) report shows its ``API_FIELDS``,
# any other only ids, dates and counts, so its text fields are null and ``text_withheld`` true; its link lists are
# null too (read neither in Cypher nor here), its totals stay. Every value a caller gives is bound as a parameter.

THREAT_REPORT = report_nodes.THREAT_REPORT
VULNERABILITY_ADVISORY = report_nodes.VULNERABILITY_ADVISORY
_REPORT_TYPES: Dict[str, Any] = {THREAT_REPORT: ThreatReport, VULNERABILITY_ADVISORY: VulnerabilityAdvisory}
# The projected fields each type shows: the label's ``API_FIELDS`` and the two API-only keys a type declares.
_REPORT_VIEW_FIELDS: Dict[str, tuple] = {
    label: report_nodes.API_FIELDS[label] + ("text_withheld", "misp_report_url") for label in _REPORT_TYPES
}
# The link lists of a ThreatReport, by field (a ``report_queries.NAME_COLUMNS`` column): names sorted, at most
# ``GRAPHQL_NAMES_MAX`` (CVE ids ``GRAPHQL_CVES_MAX``). An advisory lists its CVE links (``AdvisoryCveLink``).
_REPORT_NAME_LISTS: Dict[str, tuple] = {
    THREAT_REPORT: ("malware", "actors", "cves", "techniques"),
    VULNERABILITY_ADVISORY: (),
}
_REPORT_TOTALS: Dict[str, tuple] = {
    THREAT_REPORT: ("malware_total", "actors_total", "cves_total", "techniques_total"),
    VULNERABILITY_ADVISORY: ("cves_total",),
}
_REPORT_QUERY_FAILED = "Report query failed"


class ClientError(RuntimeError):
    """An error whose text is written for the client, as is that of a refused filter value
    (``report_queries.ReportQueryError``). Every other error of a field answers ``FIELD_FAILED``."""


class ReportQueryFailed(ClientError):
    """A report read that failed in the database; the message is fixed text (the error itself is never shown)."""


def _coercer(hint: Any) -> Callable[[Any], Any]:
    """The reader of a stored value for a field of type *hint*."""
    args = [arg for arg in typing.get_args(hint) if arg is not type(None)]
    inner = args[0] if typing.get_origin(hint) is Union and len(args) == 1 else hint
    if typing.get_origin(inner) is list:
        return _neo4j_list
    if inner is bool:
        return _opt_bool
    if inner is int:
        return _opt_int
    if inner is float:
        return _opt_float
    return _opt_text


_REPORT_COERCERS: Dict[str, Dict[str, Callable[[Any], Any]]] = {
    label: {f.name: _coercer(typing.get_type_hints(cls)[f.name]) for f in dataclasses.fields(cls)}
    for label, cls in _REPORT_TYPES.items()
}
for _label, _cls in _REPORT_TYPES.items():
    # Every projected field is a field of the type, and the type declares nothing else but its link lists and totals.
    _declared = set(_REPORT_COERCERS[_label])
    _links = (
        set(_REPORT_NAME_LISTS[_label])
        | set(_REPORT_TOTALS[_label])
        | ({"cves"} if _label == VULNERABILITY_ADVISORY else set())
    )
    assert _declared == set(_REPORT_VIEW_FIELDS[_label]) | _links, f"{_label}: GraphQL fields and API fields differ"


def _row_value(row: Any, key: str) -> Any:
    """``row[key]``, None when the row lacks the column."""
    try:
        return row[key]
    except (KeyError, IndexError, TypeError):
        return None


def _whole(value: Any) -> int:
    """A count read from a row: a whole number >= 0, else 0."""
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0


def _report_view(node: Any, labels: Any) -> Dict[str, Any]:
    """The projected view of a report node (``report_nodes.api_projection``; *labels* are the row's ``labels(r)``,
    else the node's own). ``misp_report_url`` takes ``EDGEGUARD_MISP_PUBLIC_URL`` only (``MISP_PUBLIC_URL``), never
    ``MISP_URL``. A node that is no report node fails closed (the restricted keys both labels share, no label)."""
    try:
        props = dict(node) if node is not None else {}
    except (TypeError, ValueError):
        props = {}
    labels = (
        list(labels) if isinstance(labels, (list, tuple, set, frozenset)) else list(getattr(node, "labels", ()) or ())
    )
    if not report_nodes.is_report_node(props, labels):
        props, labels = {**props, "record_ref": None}, []
    return report_nodes.api_projection(props, labels, misp_public_url=MISP_PUBLIC_URL)


def _advisory_cve_links(value: Any) -> tuple:
    """The ``AdvisoryCveLink`` items of a row's ``cve_links`` column (at most ``GRAPHQL_CVES_MAX``) and the number of
    items left out because they name no CVE id."""
    items = value if isinstance(value, list) else []
    links: List[AdvisoryCveLink] = []
    dropped = 0
    for item in items:
        cve_id = item.get("cve_id") if isinstance(item, dict) else None
        if not isinstance(cve_id, str) or not cve_id:
            dropped += 1
            continue
        links.append(
            AdvisoryCveLink(
                cve_id=cve_id,
                summary=_opt_text(item.get("summary")),
                summary_truncated=_opt_bool(item.get("summary_truncated")),
                remediation_categories=_neo4j_list(item.get("remediation_categories")),
                affected_product_names=_neo4j_list(item.get("affected_product_names")),
                affected_product_count=_opt_int(item.get("affected_product_count")),
                affected_products_truncated=_opt_bool(item.get("affected_products_truncated")),
            )
        )
    return links[: report_queries.GRAPHQL_CVES_MAX], dropped


def _report_object(label: str, row: Any, counts: Dict[str, int]) -> Optional[Any]:
    """A row of ``report_queries.list_statement`` as the GraphQL type of *label*: the projected fields, the totals
    and, for an open report, the link lists; None for a row of another label (counted in *counts*)."""
    view = _report_view(_row_value(row, "report"), _row_value(row, "labels"))
    if view.get("node_label") != label:
        counts["other_label"] += 1
        return None
    coercers = _REPORT_COERCERS[label]
    fields: Dict[str, Any] = {name: coercers[name](view.get(name)) for name in _REPORT_VIEW_FIELDS[label]}
    fields["record_ref"] = fields.get("record_ref") or ""
    fields["text_withheld"] = view.get("text_withheld") is not False
    open_text = not fields["text_withheld"]
    for column in _REPORT_TOTALS[label]:
        fields[column] = _whole(_row_value(row, column))
    for column in _REPORT_NAME_LISTS[label]:
        names = _row_value(row, column)
        cap = report_queries.GRAPHQL_CVES_MAX if column == "cves" else report_queries.GRAPHQL_NAMES_MAX
        if open_text and isinstance(names, list):
            fields[column] = [name for name in names if isinstance(name, str)][:cap]
            if fields.get(f"{column}_total", 0) > len(fields[column]):
                counts["capped"] += 1
        else:
            fields[column] = None
    if label == VULNERABILITY_ADVISORY:
        if open_text and isinstance(_row_value(row, report_queries.CVE_LINKS_COLUMN), list):
            fields["cves"], dropped = _advisory_cve_links(_row_value(row, report_queries.CVE_LINKS_COLUMN))
            counts["dropped_links"] += dropped
            if fields["cves_total"] > len(fields["cves"]):
                counts["capped"] += 1
        else:
            fields["cves"] = None
    return _REPORT_TYPES[label](**fields)


def _resolve_reports(client: Neo4jClient, label: str, query: Any, limit: int, offset: int, what: str) -> List[Any]:
    """The reports of the listing *query* (``report_queries.ReportQuery``), newest ``published`` first (an undated one
    last, then ``record_ref``): *limit* clamped to 1..100 (``report_queries.MAX_LIMIT``, not the 500 of the other
    lists: an advisory can carry 100 CVE links), *offset* to 0..``_MAX_GRAPHQL_OFFSET``. Logs counts and filter
    names, never a value; a database error becomes ``ReportQueryFailed`` (fixed text)."""
    params = {
        **query.params,
        **report_queries.page_params(
            limit,
            _clamp_offset(offset),
            names_max=report_queries.GRAPHQL_NAMES_MAX,
            cves_max=report_queries.GRAPHQL_CVES_MAX,
        ),
    }
    statement = report_queries.list_statement(
        query.where, names=_REPORT_NAME_LISTS[label], cve_links=label == VULNERABILITY_ADVISORY
    )
    try:
        with client.driver.session(default_access_mode="READ") as session:
            rows = list(session.run(statement, **params, timeout=NEO4J_READ_TIMEOUT))
    except Exception as exc:
        logger.error("GraphQL %s failed (%s)", what, error_for_log(exc))
        raise ReportQueryFailed(_REPORT_QUERY_FAILED) from None
    counts = {"other_label": 0, "capped": 0, "dropped_links": 0}
    results = [obj for obj in (_report_object(label, row, counts) for row in rows) if obj is not None]
    if counts["other_label"]:
        logger.warning("GraphQL %s: %d row(s) not of label %s left out", what, counts["other_label"], label)
    if counts["dropped_links"]:
        logger.warning("GraphQL %s: %d CVE link(s) without a CVE id left out", what, counts["dropped_links"])
    if counts["capped"]:
        logger.debug("GraphQL %s: %d report(s) list more links than their cap", what, counts["capped"])
    logger.info(
        "GraphQL %s: %d %s (filters=%s limit=%d offset=%d)",
        what,
        len(results),
        label,
        ",".join(sorted(k for k in query.params if k != "open")) or "-",
        params["limit"],
        params["offset"],
    )
    return results


def _given(value: Any) -> Any:
    """A filter field's value, None when the caller left it out."""
    return None if value is strawberry.UNSET else value


# ---------------------------------------------------------------------------
# Strawberry Query root
# ---------------------------------------------------------------------------

# Neo4j client singleton — initialised in FastAPI lifespan
_client: Optional[Neo4jClient] = None


# The background task's view of the connection (2026-12-25: the server starts without Neo4j and reconnects).
_neo4j = ApiNeo4jConnection(logger)


def _get_client() -> Neo4jClient:
    client = _client
    if client is None or _neo4j.attempt_in_flight or getattr(client, "driver", None) is None:
        raise ClientError("Neo4j not connected")
    return client


@strawberry.type
class Query:
    @strawberry.field(description="Fetch a single CVE by ID, including nested CVSS scores.")
    def cve(self, cve_id: str) -> Optional[CVE]:
        # READ-side canonicalization (src/ioc_normalize.py): analyst paste
        # variants ('cve 2021 44228', en-dash) → 'CVE-2021-44228'; fall back
        # to the raw input when no CVE id is recognized.
        return _resolve_cve(_get_client(), normalize_cve_id(cve_id) or cve_id)

    @strawberry.field(
        description=(
            "List vulnerabilities (the CVE nodes EdgeGuard created or enriched) with optional zone / status / "
            "CVSS filters, highest score first."
        )
    )
    def vulnerabilities(
        self,
        filter: Optional[VulnerabilityFilter] = strawberry.UNSET,
    ) -> List[Vulnerability]:
        f = filter if (filter is not strawberry.UNSET and filter is not None) else VulnerabilityFilter()
        return _resolve_vulnerabilities(_get_client(), f)

    @strawberry.field(description="List threat indicators (IPs, domains, hashes, URLs). Active-only by default.")
    def indicators(
        self,
        filter: Optional[IndicatorFilter] = strawberry.UNSET,
    ) -> List[Indicator]:
        f = filter if (filter is not strawberry.UNSET and filter is not None) else IndicatorFilter()
        return _resolve_indicators(_get_client(), f)

    @strawberry.field(description="List threat actors. Part of planned ISIM schema extension.")
    def threat_actors(
        self,
        filter: Optional[NodeFilter] = strawberry.UNSET,
    ) -> List[ThreatActor]:
        f = filter if (filter is not strawberry.UNSET and filter is not None) else NodeFilter()
        return _resolve_list(
            _get_client(),
            "ThreatActor",
            f,
            ThreatActor,
            lambda n: ThreatActor(
                name=n.get("name", ""),
                description=n.get("description"),
                description_source=n.get("description_source"),
                # 2026-11-28: sophistication, primary_motivation and resource_level are deprecated and always null.
                **_description_flags(n),
                **_attack_facts(n, platforms=False, domains=True),
                zone=_neo4j_list(n.get("zone")),
                tlp=n.get("tlp"),
                confidence_score=n.get("confidence_score"),
                source=_neo4j_list(n.get("source")),
                edgeguard_managed=n.get("edgeguard_managed"),
                # PR (S5) (bugbot MED): source-truthful + import
                # wall-clock timestamps, matching Indicator / Vulnerability /
                # Malware resolvers.
                first_imported_at=str(n["first_imported_at"]) if n.get("first_imported_at") else None,
                last_updated=str(n["last_updated"]) if n.get("last_updated") else None,
                uuid=n.get("uuid"),
            ),
        )

    @strawberry.field(description="List malware families. Part of planned ISIM schema extension.")
    def malware(
        self,
        filter: Optional[NodeFilter] = strawberry.UNSET,
    ) -> List[Malware]:
        f = filter if (filter is not strawberry.UNSET and filter is not None) else NodeFilter()
        return _resolve_list(
            _get_client(),
            "Malware",
            f,
            Malware,
            lambda n: Malware(
                name=n.get("name", ""),
                malware_types=_neo4j_list(n.get("malware_types")),
                description=n.get("description"),
                description_source=n.get("description_source"),
                **_description_flags(n),
                **_attack_facts(n, platforms=True, domains=True),
                zone=_neo4j_list(n.get("zone")),
                tlp=n.get("tlp"),
                confidence_score=n.get("confidence_score"),
                source=_neo4j_list(n.get("source")),
                edgeguard_managed=n.get("edgeguard_managed"),
                first_imported_at=str(n["first_imported_at"]) if n.get("first_imported_at") else None,
                last_updated=str(n["last_updated"]) if n.get("last_updated") else None,
                uuid=n.get("uuid"),
            ),
        )

    @strawberry.field(description="List MITRE ATT&CK techniques. Part of planned ISIM schema extension.")
    def techniques(
        self,
        filter: Optional[NodeFilter] = strawberry.UNSET,
    ) -> List[Technique]:
        f = filter if (filter is not strawberry.UNSET and filter is not None) else NodeFilter()
        return _resolve_list(
            _get_client(),
            "Technique",
            f,
            Technique,
            lambda n: Technique(
                technique_id=n.get("mitre_id", ""),
                name=n.get("name", ""),
                description=n.get("description"),
                description_source=n.get("description_source"),
                # 2026-11-28: detection is deprecated and always null.
                **_description_flags(n),
                **_attack_facts(n, platforms=True, domains=False),
                is_subtechnique=n.get("is_subtechnique"),
                tactic_refs=_neo4j_list(n.get("tactic_phases")),
                zone=_neo4j_list(n.get("zone")),
                tlp=n.get("tlp"),
                confidence_score=n.get("confidence_score"),
                edgeguard_managed=n.get("edgeguard_managed"),
                first_imported_at=str(n["first_imported_at"]) if n.get("first_imported_at") else None,
                last_updated=str(n["last_updated"]) if n.get("last_updated") else None,
                uuid=n.get("uuid"),
            ),
        )

    @strawberry.field(description="List MITRE ATT&CK tactics (kill-chain phases).")
    def tactics(
        self,
        filter: Optional[NodeFilter] = strawberry.UNSET,
    ) -> List[Tactic]:
        f = filter if (filter is not strawberry.UNSET and filter is not None) else NodeFilter()
        return _resolve_list(
            _get_client(),
            "Tactic",
            f,
            Tactic,
            lambda n: Tactic(
                tactic_id=n.get("mitre_id", ""),
                name=n.get("name", ""),
                description=n.get("description"),
                description_source=n.get("description_source"),
                **_description_flags(n),
                **_attack_facts(n, platforms=False, domains=False, revoked=False),
                tlp=n.get("tlp"),
                edgeguard_managed=n.get("edgeguard_managed"),
                first_imported_at=str(n["first_imported_at"]) if n.get("first_imported_at") else None,
                last_updated=str(n["last_updated"]) if n.get("last_updated") else None,
                uuid=n.get("uuid"),
            ),
        )

    @strawberry.field(
        description=(
            "List inferred campaign nodes built by the campaign enrichment job. Only a campaign whose own TLP is open "
            "(none, white, clear or green) is listed."
        )
    )
    def campaigns(
        self,
        filter: Optional[NodeFilter] = strawberry.UNSET,
    ) -> List[Campaign]:
        f = filter if (filter is not strawberry.UNSET and filter is not None) else NodeFilter()
        # 2026-11-29: a campaign takes the most restrictive level of the links it rests on, so one whose own TLP is
        # restricted (amber, amber+strict, red) would tell what a restricted claim says: it is not listed, as on the
        # REST routes (``campaign_evidence.open_tlp``).
        return _resolve_list(
            _get_client(),
            "Campaign",
            f,
            Campaign,
            lambda n: Campaign(
                name=n.get("name", ""),
                # 2026-11-28: description is deprecated and always null.
                zone=_neo4j_list(n.get("zone")),
                tlp=n.get("tlp"),
                confidence_score=n.get("confidence_score"),
                first_seen=str(n.get("first_seen")) if n.get("first_seen") else None,
                last_seen=str(n.get("last_seen")) if n.get("last_seen") else None,
                edgeguard_managed=n.get("edgeguard_managed"),
                uuid=n.get("uuid"),
            ),
            gate=open_tlp("n"),
        )

    @strawberry.field(
        description=(
            "List threat reports (ThreatReport: AlienVault OTX pulses EdgeGuard holds), newest published first (an "
            "undated one last). A report below green shows ids, dates and counts only (textWithheld true; text fields "
            "and link lists null). The limit runs at most 100."
        )
    )
    def threat_reports(self, filter: Optional[ThreatReportFilter] = strawberry.UNSET) -> List[ThreatReport]:
        f = filter if (filter is not strawberry.UNSET and filter is not None) else ThreatReportFilter()
        query = report_queries.report_filter(
            label=THREAT_REPORT,
            zone=_given(f.zone),
            country=_given(f.country_code),
            since=_given(f.published_since),
            until=_given(f.published_until),
            malware=_given(f.malware),
            actor=_given(f.actor),
            cve=_given(f.cve_id),
            linked=_given(f.linked),
        )
        return _resolve_reports(_get_client(), THREAT_REPORT, query, f.limit, f.offset, "threat report listing")

    @strawberry.field(
        description=(
            "List vulnerability advisories (VulnerabilityAdvisory: CISA ICS advisories EdgeGuard holds), newest "
            "published first (an undated one last), each with the CVEs it advises on. An advisory below green shows "
            "ids, dates and counts only (textWithheld true; text fields and cves null). The limit runs at most 100."
        )
    )
    def vulnerability_advisories(
        self, filter: Optional[VulnerabilityAdvisoryFilter] = strawberry.UNSET
    ) -> List[VulnerabilityAdvisory]:
        f = filter if (filter is not strawberry.UNSET and filter is not None) else VulnerabilityAdvisoryFilter()
        query = report_queries.report_filter(
            label=VULNERABILITY_ADVISORY,
            deployment_zone=_given(f.deployment_zone),
            country=_given(f.country_code),
            include_worldwide=bool(f.include_worldwide),
            vendor=_given(f.vendor),
            cve=_given(f.cve_id),
            since=_given(f.published_since),
            until=_given(f.published_until),
            linked=_given(f.linked),
        )
        return _resolve_reports(
            _get_client(), VULNERABILITY_ADVISORY, query, f.limit, f.offset, "vulnerability advisory listing"
        )

    @strawberry.field(
        description=(
            "One threat report by its record reference (alienvault_otx:<pulse id>), its uuid or report--<uuid>; "
            "null when EdgeGuard holds none."
        )
    )
    def threat_report(self, record_ref: str) -> Optional[ThreatReport]:
        query = report_queries.report_lookup(record_ref, label=THREAT_REPORT)
        found = _resolve_reports(_get_client(), THREAT_REPORT, query, 1, 0, "threat report lookup")
        return found[0] if found else None

    @strawberry.field(
        description=(
            "One vulnerability advisory by its record reference (cisa_ics:<advisory id>), its uuid or "
            "report--<uuid>; null when EdgeGuard holds none."
        )
    )
    def vulnerability_advisory(self, record_ref: str) -> Optional[VulnerabilityAdvisory]:
        query = report_queries.report_lookup(record_ref, label=VULNERABILITY_ADVISORY)
        found = _resolve_reports(_get_client(), VULNERABILITY_ADVISORY, query, 1, 0, "vulnerability advisory lookup")
        return found[0] if found else None

    @strawberry.field(description="List MITRE ATT&CK tools (Cobalt Strike, Mimikatz, etc.).")
    def tools(
        self,
        filter: Optional[ToolFilter] = strawberry.UNSET,
        limit: int = 100,
    ) -> List[Tool]:
        client = _get_client()
        conditions = [link_tlp.node_served("n")]
        # PR-F9 Red Team audit (HIGH): ``limit`` was bound directly into
        # Cypher without the ``_MAX_GRAPHQL_LIMIT=500`` cap that EVERY
        # other resolver applies (vulnerabilities / malwares / actors
        # etc.). A caller requesting ``tools(limit: 100000000)``
        # exhausts the Neo4j heap + Bolt-pool + FastAPI worker before
        # the read timeout fires — trivial DoS on a public-ish surface.
        # Clamp identically to the sibling resolvers.
        params: dict = {"limit": min(max(limit, 1), _MAX_GRAPHQL_LIMIT)}

        f = filter if (filter is not strawberry.UNSET and filter is not None) else ToolFilter()
        if f.name is not strawberry.UNSET and f.name:
            conditions.append("toLower(n.name) CONTAINS toLower($name)")
            params["name"] = f.name
        if f.zone is not strawberry.UNSET and f.zone:
            conditions.append("$zone IN n.zone")
            params["zone"] = f.zone

        where = "WHERE " + " AND ".join(conditions) if conditions else ""
        query = f"""
        MATCH (n:Tool)
        {where}
        RETURN n
        ORDER BY coalesce(n.confidence_score, -1) DESC
        LIMIT $limit
        """
        results = []
        with client.driver.session() as session:
            for record in session.run(query, **params, timeout=NEO4J_READ_TIMEOUT):
                n = record["n"]
                results.append(
                    Tool(
                        mitre_id=n.get("mitre_id", ""),
                        name=n.get("name", ""),
                        description=n.get("description"),
                        description_source=n.get("description_source"),
                        **_description_flags(n),
                        aliases=_neo4j_list(n.get("aliases")),
                        **_attack_facts(n, platforms=True, domains=True),
                        tag=n.get("tag"),
                        tool_types=_neo4j_list(n.get("tool_types")),
                        uses_techniques=_neo4j_list(n.get("uses_techniques")),
                        zone=_neo4j_list(n.get("zone")),
                        tlp=n.get("tlp"),
                        sources=_neo4j_list(n.get("source")),
                        confidence_score=n.get("confidence_score"),
                        edgeguard_managed=n.get("edgeguard_managed"),
                        uuid=n.get("uuid"),
                        first_imported_at=str(n["first_imported_at"]) if n.get("first_imported_at") else None,
                        last_updated=str(n["last_updated"]) if n.get("last_updated") else None,
                    )
                )
        return results


# ---------------------------------------------------------------------------
# FastAPI application
# ---------------------------------------------------------------------------

GRAPHQL_PLAYGROUND = os.getenv("EDGEGUARD_GRAPHQL_PLAYGROUND", "false").lower() == "true"

# PR (security S8 + A7) — Red Team Tier S/A — defense in depth on the
# GraphQL surface:
#
# * ``QueryDepthLimiter(max_depth=8)``: cap nested-field depth so a
#   malicious request can't fan out into hundreds of OPTIONAL MATCH
#   joins per resolver and exhaust the Neo4j bolt pool. 8 is generous —
#   the deepest legitimate query in our schema (CVE → vuln → indicator
#   → malware → technique → tactic) is 6.
#
# * ``DisableIntrospection``: hide the schema in production
#   (``EDGEGUARD_ENV=prod``) so reconnaissance probes can't enumerate
#   every queryable field for follow-up complexity attacks. Stays
#   ON in dev/staging so developers can use GraphiQL/Apollo Studio.
#
# Both are extensions, not middleware — they run inside Strawberry's
# request lifecycle so the limit applies BEFORE the resolver fans out
# (vs. middleware which would run after parse).
from graphql import (  # noqa: E402
    FieldNode,
    FragmentDefinitionNode,
    FragmentSpreadNode,
    GraphQLError,
    InlineFragmentNode,
    OperationDefinitionNode,
    ValidationRule,
)
from graphql.validation import NoSchemaIntrospectionCustomRule  # noqa: E402
from strawberry.extensions import MaskErrors, MaxAliasesLimiter, QueryDepthLimiter, SchemaExtension  # noqa: E402
from strawberry.extensions.add_validation_rules import AddValidationRules  # noqa: E402


def _env_graphql_max_depth(default: int = 8) -> int:
    """Query-depth limit from the environment; unset, empty, non-numeric or non-positive → *default*
    (2026-10: an empty forwarded variable used to raise ValueError at import and stop the API)."""
    raw = (os.getenv("EDGEGUARD_GRAPHQL_MAX_DEPTH") or "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return value if value > 0 else default


_GRAPHQL_MAX_DEPTH = _env_graphql_max_depth()


def _env_positive_int(name: str, default: int) -> int:
    """Positive integer from the environment; unset, empty, non-numeric or non-positive → default."""
    raw = (os.getenv(name) or "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return value if value > 0 else default


# 2026-10 readiness check: 300 aliased root fields ran 300 Cypher statements in one request.
_GRAPHQL_MAX_ALIASES = _env_positive_int("EDGEGUARD_GRAPHQL_MAX_ALIASES", 15)
_MAX_GRAPHQL_OFFSET = 100_000  # same ceiling as the REST API
# Expanded selection budget checked BEFORE validation (Bugbot on #151, round 2): Strawberry's
# QueryDepthLimiter re-walks every fragment spread without memoisation, so a chain of doubling
# fragments costs exponential validation time regardless of the alias / root-field caps.
_GRAPHQL_MAX_SELECTIONS = _env_positive_int("EDGEGUARD_GRAPHQL_MAX_SELECTIONS", 2000)
_GRAPHQL_MAX_FRAGMENT_DEPTH = 16
_GRAPHQL_MAX_FIELD_NESTING = 64  # plain field nesting; the depth limiter (8) still applies after validation
_MAX_BODY_BYTES = max_body_bytes()
# Note: ``_IS_PROD`` is defined at the top of this module (line ~70)
# alongside the API-key auth check. The single source of truth is
# ``_is_prod_env()`` so the introspection-enable check below and the
# auth-gate check above ALWAYS agree. PR-N23 Bugbot round 1 (PR #107
# MEDIUM) — pre-fix had two separate env reads that could disagree.


def _make_root_field_limit_rule(max_fields: int) -> type:  # noqa: C901 — one rule, two small methods
    """graphql-core validation rule capping the root fields one operation executes.

    Counts aliases and expands fragment spreads (every spread occurrence counts), which is the
    fan-out ``MaxAliasesLimiter`` misses: one fragment holding a few aliased root fields, spread
    many times, still executed one Cypher statement per expanded field (Bugbot on #151).
    """

    class MaxRootFieldsRule(ValidationRule):
        # Bugbot on #151: a chain of doubling fragments made the expansion exponential and a long
        # linear chain hit RecursionError before the cap was checked. The walk now stops as soon as
        # the running total exceeds the cap (bounded work: at most max_fields + 1 fields are ever
        # counted) and refuses nesting deeper than _MAX_SPREAD_DEPTH.
        _MAX_SPREAD_DEPTH = 16

        def enter_operation_definition(self, node, *_args):  # noqa: ANN001
            total = self._count(node.selection_set, frozenset(), 0, 0)
            if total > max_fields:
                self.report_error(
                    GraphQLError(
                        f"more than {max_fields} root fields requested (aliases and fragments expanded); "
                        f"allowed: {max_fields}",
                        node,
                    )
                )

        def _count(self, selection_set, seen, total, depth):  # noqa: ANN001
            """Running count of root fields; returns early once ``total`` exceeds the cap."""
            if selection_set is None:
                return total
            if depth > self._MAX_SPREAD_DEPTH:
                return max_fields + 1  # too deeply nested to be legitimate: treat as over the cap
            for sel in selection_set.selections:
                if total > max_fields:
                    return total
                if isinstance(sel, FieldNode):
                    total += 1
                elif isinstance(sel, InlineFragmentNode):
                    total = self._count(sel.selection_set, seen, total, depth + 1)
                elif isinstance(sel, FragmentSpreadNode):
                    name = sel.name.value
                    if name in seen:
                        continue  # cycles are rejected by NoFragmentCyclesRule; never recurse into one
                    fragment = self.context.get_fragment(name)
                    if fragment is not None:
                        total = self._count(fragment.selection_set, seen | {name}, total, depth + 1)
            return total

    return MaxRootFieldsRule


def _expanded_selection_count(document: Any, cap: int, max_depth: int) -> tuple[int, Optional[str]]:
    """Selections an operation would execute after expanding fragments, computed with memoisation
    (linear in document size). Returns ``(count, problem)``; ``problem`` names a fragment cycle or
    nesting deeper than ``max_depth``. Counting stops once ``cap`` is exceeded."""
    fragments = {d.name.value: d for d in document.definitions if isinstance(d, FragmentDefinitionNode)}
    size_memo: Dict[str, int] = {}
    nest_memo: Dict[str, int] = {}
    problem: Optional[str] = None

    def nesting(name: str, stack: frozenset) -> int:
        """Spread levels below fragment ``name`` (memoised by name; independent of where it is used —
        Bugbot on #151: a depth check that only ran on the first visit was bypassed by spreading F0..Fn
        in that order). The walk itself is bounded: once the chain of spreads being followed is longer
        than ``max_depth`` the document is rejected without recursing further, so a long linear chain
        can never exhaust the interpreter stack (Bugbot round 4)."""
        nonlocal problem
        if name in nest_memo:
            return nest_memo[name]
        fragment = fragments.get(name)
        if fragment is None:
            return 0
        if name in stack:
            problem = f"fragment cycle through {name}"
            return max_depth + 1
        if len(stack) > max_depth:
            problem = f"fragment nesting deeper than {max_depth}"
            return max_depth + 1
        below = 0

        def walk(selection_set: Any, field_depth: int) -> None:
            nonlocal below, problem
            if selection_set is None or problem is not None:
                return
            if field_depth > _GRAPHQL_MAX_FIELD_NESTING:
                problem = f"selection nesting deeper than {_GRAPHQL_MAX_FIELD_NESTING}"
                return
            for sel in selection_set.selections:
                if isinstance(sel, (FieldNode, InlineFragmentNode)):
                    walk(sel.selection_set, field_depth + 1)
                elif isinstance(sel, FragmentSpreadNode):
                    below = max(below, 1 + nesting(sel.name.value, stack | {name}))
                if problem is not None:
                    return

        walk(fragment.selection_set, 0)
        if problem is None:
            nest_memo[name] = below
        return below

    def size(selection_set: Any, stack: frozenset, depth: int, field_depth: int = 0) -> int:
        nonlocal problem
        if selection_set is None or problem is not None:
            return 0
        if field_depth > _GRAPHQL_MAX_FIELD_NESTING:
            problem = f"selection nesting deeper than {_GRAPHQL_MAX_FIELD_NESTING}"
            return cap + 1
        total = 0
        for sel in selection_set.selections:
            if isinstance(sel, FieldNode):
                total += 1 + size(sel.selection_set, stack, depth, field_depth + 1)
            elif isinstance(sel, InlineFragmentNode):
                total += size(sel.selection_set, stack, depth + 1)
            elif isinstance(sel, FragmentSpreadNode):
                name = sel.name.value
                if name in stack:
                    problem = f"fragment cycle through {name}"
                    return cap + 1
                if depth + 1 + nesting(name, stack) > max_depth:
                    problem = problem or f"fragment nesting deeper than {max_depth}"
                    return cap + 1
                if name not in size_memo:
                    fragment = fragments.get(name)
                    size_memo[name] = size(fragment.selection_set, stack | {name}, depth + 1) if fragment else 0
                total += size_memo[name]
            if total > cap or problem is not None:
                return total
        return total

    total = 0
    for definition in document.definitions:
        if isinstance(definition, OperationDefinitionNode):
            total += size(definition.selection_set, frozenset(), 0)
            if total > cap or problem:
                break
    return total, problem


class FragmentBudget(SchemaExtension):
    """Rejects a document whose expanded size, fragment nesting or fragment cycles would make
    validation itself expensive — before any validation rule runs. Setting
    ``pre_execution_errors`` makes Strawberry skip ``validate_document`` and answer with the error."""

    def on_validate(self):  # noqa: ANN201 — Strawberry hook (generator)
        ctx = self.execution_context
        document = getattr(ctx, "graphql_document", None)
        if document is not None and ctx.pre_execution_errors is None:
            count, problem = _expanded_selection_count(document, _GRAPHQL_MAX_SELECTIONS, _GRAPHQL_MAX_FRAGMENT_DEPTH)
            if problem is not None:
                ctx.pre_execution_errors = [GraphQLError(f"Query rejected: {problem}")]
            elif count > _GRAPHQL_MAX_SELECTIONS:
                ctx.pre_execution_errors = [
                    GraphQLError(
                        f"Query rejected: more than {_GRAPHQL_MAX_SELECTIONS} selections after fragment expansion"
                    )
                ]
        yield


class MaxRootFieldsLimiter(AddValidationRules):
    """Extension installing the root-field rule (its own class so it is distinguishable from the
    prod-only introspection rule, which is also an AddValidationRules instance)."""

    def __init__(self, max_fields: int) -> None:
        super().__init__([_make_root_field_limit_rule(max_fields)])


FIELD_FAILED = "The query failed on the server"


def _hide_error(error: GraphQLError) -> bool:
    """Whether the client gets ``FIELD_FAILED`` instead of the error's text: for an exception a field raised, whose text
    may be the database's (statement, address). Strawberry logs the error itself first. An error without an exception
    behind it says what is wrong with the request; one about a variable's value is wrapped in another of its kind."""
    cause: Optional[BaseException] = error
    while isinstance(cause, GraphQLError):
        cause = cause.original_error
    return cause is not None and not isinstance(cause, (ClientError, report_queries.ReportQueryError))


_extensions: list = [
    MaskErrors(should_mask_error=_hide_error, error_message=FIELD_FAILED),
    FragmentBudget(),
    QueryDepthLimiter(max_depth=_GRAPHQL_MAX_DEPTH),
    MaxAliasesLimiter(max_alias_count=_GRAPHQL_MAX_ALIASES),
    MaxRootFieldsLimiter(_GRAPHQL_MAX_ALIASES),
]
if _IS_PROD:
    # Block introspection in prod via the canonical graphql-core rule.
    _extensions.append(AddValidationRules([NoSchemaIntrospectionCustomRule]))

schema = strawberry.Schema(query=Query, extensions=_extensions)
graphql_router = GraphQLRouter(schema, graphql_ide="graphiql" if GRAPHQL_PLAYGROUND else None)


@asynccontextmanager
async def lifespan(app: FastAPI):
    global _client
    _client = Neo4jClient()
    async with _neo4j.held(_client):
        yield


app = FastAPI(
    title="EdgeGuard GraphQL API",
    description=(
        "Graph-Augmented Threat Intelligence — GraphQL interface. "
        "Exposes CVE, Vulnerability, Indicator, ThreatActor, Malware, "
        "Technique, Tactic, Tool, Campaign, ThreatReport and VulnerabilityAdvisory node types from the shared Neo4j "
        "graph. "
        "Designed for ISIM-compatible access on port 4001."
    ),
    version=package_version(),
    lifespan=lifespan,
    docs_url=None if _IS_PROD else "/docs",
    redoc_url=None if _IS_PROD else "/redoc",
    openapi_url=None if _IS_PROD else "/openapi.json",
)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

if _IS_PROD:

    @app.get("/openapi.json", include_in_schema=False, dependencies=[Depends(_verify_api_key)])
    @limiter.limit(_GRAPHQL_RATE_LIMIT)
    async def openapi_document(request: Request) -> dict:
        """OpenAPI document for key holders (prod); rate-limited like every other route."""
        return app.openapi()


app.add_middleware(BodySizeLimit, limit=lambda: _MAX_BODY_BYTES)
app.add_middleware(SlowAPIMiddleware)

allowed_origins = os.getenv("EDGEGUARD_CORS_ORIGINS", "http://localhost,http://localhost:3000").split(",")
app.add_middleware(
    CORSMiddleware,
    allow_origins=[o.strip() for o in allowed_origins if o.strip()],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["X-API-Key", "Content-Type"],
)

app.include_router(
    graphql_router,
    prefix="/graphql",
    dependencies=[Depends(_verify_api_key)],
)


@app.get("/health")
async def health():
    """Liveness probe — uses Neo4j ping + APOC check (same semantics as REST ``query_api`` /health).

    ``git_sha`` is the commit the container was deployed from (``EDGEGUARD_GIT_SHA``; null when
    unset), in every state.
    """
    git_sha = deployed_git_sha()
    if _client is None or not _neo4j.usable(_client):
        return JSONResponse(
            status_code=503,
            content={"status": "degraded", "neo4j_connected": False, "git_sha": git_sha},
        )
    neo4j_ok = bool(_client.health_check().get("healthy"))
    if not neo4j_ok:
        return JSONResponse(
            status_code=503,
            content={"status": "degraded", "neo4j_connected": False, "git_sha": git_sha},
        )
    return {"status": "ok", "neo4j_connected": True, "git_sha": git_sha}


if __name__ == "__main__":
    import uvicorn

    try:
        port = int(os.getenv("EDGEGUARD_GRAPHQL_PORT", "4001"))
    except (ValueError, TypeError):
        port = 4001
    host = os.getenv("EDGEGUARD_GRAPHQL_HOST", "127.0.0.1")
    # PR-A audit fix (Red Team HIGH): docker-compose's ``graphql`` service now
    # invokes ``python -m src.graphql_api`` so the EDGEGUARD_GRAPHQL_HOST env-var
    # safety check actually gates the bind (parity with the REST API). Multi-worker
    # config moves to EDGEGUARD_GRAPHQL_WORKERS so production posture matches.
    try:
        workers = int(os.getenv("EDGEGUARD_GRAPHQL_WORKERS", "1"))
    except (ValueError, TypeError):
        workers = 1
    # PR-A audit fix (Bugbot MED on commit ce37238): use ``"src.graphql_api:app"``
    # so uvicorn's worker reimport resolves regardless of PYTHONPATH. Same
    # reasoning as src/query_api.py:1170 — the bare ``"graphql_api:app"``
    # only works when PYTHONPATH includes /app/src.
    uvicorn.run("src.graphql_api:app", host=host, port=port, reload=False, workers=workers, ws="none")
