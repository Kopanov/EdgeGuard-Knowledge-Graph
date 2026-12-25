"""
Tests for the EdgeGuard GraphQL API (src/graphql_api.py).

Strategy: mock the Neo4jClient so no live database is required.
Tests cover:
  - Schema introspection (all expected types present)
  - /health liveness endpoint
  - CVE query — happy path and not-found
  - Vulnerability list — with and without filters
  - Indicator list — active only, unless asked otherwise
  - Threat-actor / malware / technique / campaign list queries
  - the API key: required when EDGEGUARD_API_KEY is set
"""

import os
import sys
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient
from stub_cleanup import sys_modules_restored

# Put src/ on the path before importing the module
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

os.environ.setdefault("NEO4J_URI", "bolt://localhost:7687")
os.environ.setdefault("NEO4J_USER", "neo4j")
os.environ.setdefault("NEO4J_PASSWORD", "test")

# PR-N23 BLOCKER #5: post-N23 _IS_PROD defaults to True when
# EDGEGUARD_ENV is unset (fail-closed / secure). Tests in this module
# exercise schema introspection, which is BLOCKED in prod. Pin
# EDGEGUARD_ENV=dev at module-load time (before graphql_api is
# imported) so introspection stays on for these tests.
os.environ.setdefault("EDGEGUARD_ENV", "dev")

# ── Stub heavy transitive imports so tests run without a live environment ────
# The ``gapi`` fixture imports graphql_api against a stub ``neo4j_client`` (no
# database) and MagicMock stubs for the drivers, Airflow and OpenTelemetry where
# nothing loaded the real module before. It puts sys.modules back after the last
# test of this file, so the other test files import the real modules.
_STUB_MODULES = [
    "neo4j",
    "neo4j.exceptions",
    "neo4j.time",
    "pymisp",
    "pymisp.api",
    "airflow",
    "airflow.models",
    "airflow.operators",
    "airflow.operators.python",
    "airflow.utils",
    "airflow.utils.dates",
    "nats",
    "opentelemetry",
    "opentelemetry.trace",
    "opentelemetry.sdk",
    "opentelemetry.sdk.trace",
    "opentelemetry.instrumentation",
    "opentelemetry.instrumentation.fastapi",
    "opentelemetry.exporter",
    "opentelemetry.exporter.otlp",
    "opentelemetry.exporter.otlp.proto",
    "opentelemetry.exporter.otlp.proto.grpc",
]


@pytest.fixture(scope="module", autouse=True)
def gapi():
    """``graphql_api`` imported anew against the stubs, with a stub ``neo4j_client`` so no real DB is needed;
    without the API key a developer's shell may hold."""
    with sys_modules_restored(), pytest.MonkeyPatch.context() as environment:
        environment.delenv("EDGEGUARD_API_KEY", raising=False)
        for name in _STUB_MODULES:
            if name not in sys.modules:
                sys.modules[name] = MagicMock()  # type: ignore[assignment]
        fake_neo4j_module = MagicMock()
        fake_neo4j_module.Neo4jClient = MagicMock()
        fake_neo4j_module.NEO4J_READ_TIMEOUT = 120
        sys.modules["neo4j_client"] = fake_neo4j_module  # type: ignore[assignment]
        sys.modules.pop("graphql_api", None)
        import graphql_api

        yield graphql_api


# ---------------------------------------------------------------------------
# Helpers — build fake Neo4j records
# ---------------------------------------------------------------------------


def _fake_record(props: dict):
    """Return a MagicMock that behaves like a Neo4j Record with one key 'n'."""
    node = MagicMock()
    node.__iter__ = MagicMock(return_value=iter(props.items()))
    node.items = MagicMock(return_value=props.items())
    node.get = MagicMock(side_effect=props.get)

    record = MagicMock()
    record.__getitem__ = MagicMock(side_effect=lambda k: node if k in ("n", "c") else None)
    record.single = MagicMock(return_value=record)
    return record


def _make_node(props: dict):
    """
    Return a MagicMock that behaves like a Neo4j Node:
    node.get(key, default) returns from props.
    """
    n = MagicMock()
    n.get = MagicMock(side_effect=lambda k, d=None: props.get(k, d))
    n.__getitem__ = MagicMock(side_effect=lambda k: props[k])
    return n


def _fake_cve_record(cve_id="CVE-2024-9999"):
    """Build a compound record as returned by the JOIN query in _resolve_cve."""
    cve_props = {
        "cve_id": cve_id,
        "description": "A critical test vulnerability",
        "published": "2024-01-01",
        "last_modified": "2024-06-01",
        "cpe_type": ["a"],
        "result_impacts": ["HIGH"],
        "ref_tags": ["Patch"],
        "cwe": ["CWE-79"],
        "cvss_score": 9.8,
        "severity": "CRITICAL",
        "edgeguard_managed": True,
        "source": ["nvd"],
        "zone": ["global"],
    }
    cv31_props = {
        "vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "base_score": 9.8,
        "base_severity": "CRITICAL",
        "attack_vector": "NETWORK",
        "attack_complexity": "LOW",
        "privileges_required": "NONE",
        "user_interaction": "NONE",
        "scope": "UNCHANGED",
        "confidentiality_impact": "HIGH",
        "integrity_impact": "HIGH",
        "availability_impact": "HIGH",
        "impact_score": 5.9,
        "exploitability_score": 3.9,
    }

    cve_node = _make_node(cve_props)
    cv31_node = _make_node(cv31_props)

    record = MagicMock()
    record.__getitem__ = MagicMock(
        side_effect=lambda k: {"c": cve_node, "cv40": None, "cv31": cv31_node, "cv30": None, "cv2": None}.get(k)
    )
    return record


def _fake_cve_record_v30_only(cve_id="CVE-2020-1234"):
    """CVE with only CVSS v3.0 linked (no v3.1) — exercises cvssV30 + score fallback."""
    cve_props = {
        "cve_id": cve_id,
        "description": "Legacy CVSS 3.0 only",
        "published": "2020-01-01",
        "last_modified": "2020-06-01",
        "cpe_type": [],
        "result_impacts": [],
        "ref_tags": [],
        "cwe": [],
        "cvss_score": None,
        "base_score": None,
        "severity": None,
        "base_severity": None,
        "edgeguard_managed": True,
        "source": ["nvd"],
        "zone": ["global"],
    }
    cv30_props = {
        "vector_string": "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "base_score": 9.8,
        "base_severity": "HIGH",
        "attack_vector": "NETWORK",
        "attack_complexity": "LOW",
        "privileges_required": "NONE",
        "user_interaction": "NONE",
        "scope": "UNCHANGED",
        "confidentiality_impact": "HIGH",
        "integrity_impact": "HIGH",
        "availability_impact": "HIGH",
        "impact_score": 5.9,
        "exploitability_score": 3.9,
    }
    cve_node = _make_node(cve_props)
    cv30_node = _make_node(cv30_props)
    record = MagicMock()
    record.__getitem__ = MagicMock(
        side_effect=lambda k: {"c": cve_node, "cv40": None, "cv31": None, "cv30": cv30_node, "cv2": None}.get(k)
    )
    return record


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture()
def mock_client():
    """Return a Neo4jClient mock with a usable driver.session()."""
    client = MagicMock()
    client.driver = MagicMock()
    client.connect.return_value = True
    client.is_connected.return_value = True
    client.health_check.return_value = {"healthy": True}

    session_ctx = MagicMock()
    client.driver.session.return_value.__enter__ = MagicMock(return_value=session_ctx)
    client.driver.session.return_value.__exit__ = MagicMock(return_value=False)
    return client, session_ctx


@pytest.fixture()
def graphql_client(gapi, mock_client):
    """TestClient with Neo4jClient patched out."""
    client, session_ctx = mock_client

    with patch.object(gapi, "Neo4jClient", return_value=client):
        gapi._client = client
        test_client = TestClient(gapi.app, raise_server_exceptions=True)
        yield test_client, session_ctx


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


def test_health_endpoint(graphql_client):
    client, _ = graphql_client
    resp = client.get("/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"


@pytest.mark.parametrize(
    "headers, status", [({}, 401), ({"X-API-Key": "wrong"}, 401), ({"X-API-Key": "configured"}, 200)]
)
def test_a_configured_api_key_is_required(gapi, graphql_client, monkeypatch, headers, status):
    monkeypatch.setattr(gapi, "EDGEGUARD_API_KEY", "configured")
    client, session_ctx = graphql_client
    session_ctx.run.return_value.__iter__ = MagicMock(return_value=iter([]))
    response = client.post("/graphql", json={"query": "{ indicators { value } }"}, headers=headers)
    assert response.status_code == status
    assert session_ctx.run.called is (status == 200), "a refused request reads nothing"


def test_schema_introspection_has_expected_types(graphql_client):
    """Introspection must expose all EdgeGuard types."""
    client, _ = graphql_client
    query = """
    { __schema { types { name } } }
    """
    resp = client.post("/graphql", json={"query": query})
    assert resp.status_code == 200
    type_names = {t["name"] for t in resp.json()["data"]["__schema"]["types"]}
    expected = {
        "CVE",
        "Vulnerability",
        "Indicator",
        "ThreatActor",
        "Malware",
        "Technique",
        "Tactic",
        "Campaign",
        "CVSSv2",
        "CVSSv30",
        "CVSSv31",
        "CVSSv40",
        # 2026-11-28: the report records and their filters.
        "ThreatReport",
        "VulnerabilityAdvisory",
        "AdvisoryCveLink",
        "ThreatReportFilter",
        "VulnerabilityAdvisoryFilter",
    }
    assert expected.issubset(type_names), f"Missing types: {expected - type_names}"


def test_cve_query_happy_path(graphql_client):
    client, session_ctx = graphql_client
    cve_record = _fake_cve_record("CVE-2024-9999")
    session_ctx.run.return_value.single.return_value = cve_record

    query = """
    query {
      cve(cveId: "CVE-2024-9999") {
        cveId
        description
        baseScore
        cvssV31 { baseScore baseSeverity attackVector }
      }
    }
    """
    resp = client.post("/graphql", json={"query": query})
    assert resp.status_code == 200
    data = resp.json()
    assert "errors" not in data, data.get("errors")
    cve = data["data"]["cve"]
    assert cve["cveId"] == "CVE-2024-9999"
    assert cve["baseScore"] == 9.8
    assert cve["cvssV31"]["attackVector"] == "NETWORK"


def test_cve_query_cvss_v30_and_score_fallback(graphql_client):
    client, session_ctx = graphql_client
    session_ctx.run.return_value.single.return_value = _fake_cve_record_v30_only()

    query = """
    query {
      cve(cveId: "CVE-2020-1234") {
        cveId
        baseScore
        baseSeverity
        cvssV30 { baseScore baseSeverity attackVector vectorString }
      }
    }
    """
    resp = client.post("/graphql", json={"query": query})
    assert resp.status_code == 200
    data = resp.json()
    assert "errors" not in data, data.get("errors")
    cve = data["data"]["cve"]
    assert cve["cveId"] == "CVE-2020-1234"
    assert cve["baseScore"] == 9.8
    assert cve["baseSeverity"] == "HIGH"
    assert cve["cvssV30"]["attackVector"] == "NETWORK"
    assert "CVSS:3.0/" in cve["cvssV30"]["vectorString"]


def test_cve_query_not_found(graphql_client):
    client, session_ctx = graphql_client
    session_ctx.run.return_value.single.return_value = None

    query = '{ cve(cveId: "CVE-9999-0000") { cveId } }'
    resp = client.post("/graphql", json={"query": query})
    assert resp.status_code == 200
    assert resp.json()["data"]["cve"] is None


def test_vulnerabilities_list(graphql_client):
    client, session_ctx = graphql_client
    vuln_props = {
        "cve_id": "CVE-2024-1111",
        "description": "Test vuln",
        "status": ["active"],
        "severity": "HIGH",
        "cvss_score": 7.5,
        "zone": ["healthcare"],
        "edgeguard_managed": True,
        "source": ["nvd"],
        "last_updated": None,
    }
    node = MagicMock()
    node.get = MagicMock(side_effect=lambda k, d=None: vuln_props.get(k, d))
    record = MagicMock()
    record.__getitem__ = MagicMock(side_effect=lambda k: node)
    session_ctx.run.return_value.__iter__ = MagicMock(return_value=iter([record]))

    query = """
    {
      vulnerabilities(filter: {zone: "healthcare", limit: 10}) {
        cveId status severity cvssScore zone
      }
    }
    """
    resp = client.post("/graphql", json={"query": query})
    assert resp.status_code == 200
    data = resp.json()
    assert "errors" not in data, data.get("errors")
    vulns = data["data"]["vulnerabilities"]
    assert len(vulns) == 1
    assert vulns[0]["cveId"] == "CVE-2024-1111"
    assert vulns[0]["status"] == ["active"]


@pytest.mark.parametrize(
    "filters, active_only",
    [
        ("", True),
        ('(filter: {zone: "energy", limit: 5})', True),
        ("(filter: {activeOnly: true})", True),
        ("(filter: {activeOnly: false})", False),
    ],
)
def test_indicators_active_only_filter(graphql_client, filters, active_only):
    """An indicator that is no longer active must not reach a client as a current one unless the client asks for the
    retired ones too."""
    client, session_ctx = graphql_client
    _one_indicator(session_ctx, value="192.168.1.100", indicator_type="ipv4", confidence_score=0.85, active=True)
    query = f"{{ indicators{filters} {{ value indicatorType confidenceScore active }} }}"
    body = client.post("/graphql", json={"query": query}).json()
    assert body == {
        "data": {
            "indicators": [{"value": "192.168.1.100", "indicatorType": "ipv4", "confidenceScore": 0.85, "active": True}]
        }
    }
    ((statement,), _params) = session_ctx.run.call_args
    where = statement[statement.index("WHERE") : statement.index("RETURN")]
    assert ("n.active = true" in where) is active_only


def test_threat_actors_list(graphql_client):
    client, session_ctx = graphql_client
    actor_props = {
        "name": "APT29",
        "description": "Russian state-sponsored actor",
        "sophistication": "advanced",
        "primary_motivation": "espionage",
        "resource_level": "government",
        "zone": ["global"],
        "confidence_score": 0.9,
        "source": ["mitre"],
        "edgeguard_managed": True,
    }
    node = _make_node(actor_props)
    record = MagicMock()
    record.__getitem__ = MagicMock(side_effect=lambda k: node)
    session_ctx.run.return_value.__iter__ = MagicMock(return_value=iter([record]))

    query = "{ threatActors { name sophistication primaryMotivation resourceLevel } }"
    resp = client.post("/graphql", json={"query": query})
    assert resp.status_code == 200
    data = resp.json()
    assert "errors" not in data, data.get("errors")
    # 2026-11-28 (B58): no source gives these three, so the fields are deprecated and null, whatever a node holds.
    assert data["data"]["threatActors"][0] == {
        "name": "APT29",
        "sophistication": None,
        "primaryMotivation": None,
        "resourceLevel": None,
    }


def test_indicator_provenance_fields(gapi, graphql_client, monkeypatch):
    """Indicator must expose MISP back-references and import audit fields."""
    client, session_ctx = graphql_client

    monkeypatch.setattr(gapi, "MISP_URL", "https://misp.example.com")

    ind_props = {
        "value": "10.0.0.1",
        "indicator_type": "ipv4",
        "confidence_score": 0.9,
        "zone": ["finance"],
        "active": True,
        "source": ["alienvault_otx"],
        "last_updated": None,
        "edgeguard_managed": True,
        # PR #33 round 10: array-only provenance.
        "misp_event_ids": ["42", "43"],
        "misp_attribute_ids": ["1337", "1338"],
        "first_imported_at": "2025-01-15T10:00:00",
        "last_imported_from": "alienvault_otx",
    }
    node = MagicMock()
    node.get = MagicMock(side_effect=lambda k, d=None: ind_props.get(k, d))
    node.__getitem__ = MagicMock(side_effect=lambda k: ind_props[k])
    record = MagicMock()
    record.__getitem__ = MagicMock(side_effect=lambda k: node)
    session_ctx.run.return_value.__iter__ = MagicMock(return_value=iter([record]))

    query = """
    {
      indicators {
        value mispEventIds mispAttributeIds mispEventUrls mispAttributeUrls
        firstImportedAt lastImportedFrom
      }
    }
    """
    resp = client.post("/graphql", json={"query": query})
    assert resp.status_code == 200
    data = resp.json()
    assert "errors" not in data, data.get("errors")
    ind = data["data"]["indicators"][0]
    assert ind["mispEventIds"] == ["42", "43"]
    assert ind["mispAttributeIds"] == ["1337", "1338"]
    assert ind["mispEventUrls"] == [
        "https://misp.example.com/events/view/42",
        "https://misp.example.com/events/view/43",
    ]
    # Numeric attribute ids from an older sync still produce a working link.
    assert ind["mispAttributeUrls"] == [
        "https://misp.example.com/attributes/view/1337",
        "https://misp.example.com/attributes/view/1338",
    ]
    assert ind["firstImportedAt"] == "2025-01-15T10:00:00"
    assert ind["lastImportedFrom"] == "alienvault_otx"


def test_indicator_misp_urls_absent_when_no_misp_url_env(gapi, graphql_client, monkeypatch):
    """misp_event_urls must be None when MISP_URL env var is not set."""
    client, session_ctx = graphql_client

    monkeypatch.setattr(gapi, "MISP_URL", "")  # explicitly unset

    ind_props = {
        "value": "evil.com",
        "indicator_type": "domain",
        "confidence_score": 0.7,
        "zone": ["global"],
        "active": True,
        "source": ["threatfox"],
        "last_updated": None,
        "edgeguard_managed": True,
        "misp_event_ids": ["99"],
        "misp_attribute_ids": None,
        "first_imported_at": None,
        "last_imported_from": None,
    }
    node = MagicMock()
    node.get = MagicMock(side_effect=lambda k, d=None: ind_props.get(k, d))
    node.__getitem__ = MagicMock(side_effect=lambda k: ind_props[k])
    record = MagicMock()
    record.__getitem__ = MagicMock(side_effect=lambda k: node)
    session_ctx.run.return_value.__iter__ = MagicMock(return_value=iter([record]))

    query = "{ indicators { value mispEventIds mispEventUrls mispAttributeUrls } }"
    resp = client.post("/graphql", json={"query": query})
    assert resp.status_code == 200
    data = resp.json()
    assert "errors" not in data, data.get("errors")
    ind = data["data"]["indicators"][0]
    assert ind["mispEventIds"] == ["99"]
    assert ind["mispEventUrls"] is None  # no MISP_URL → no URLs
    assert ind["mispAttributeUrls"] is None


def _one_indicator(session_ctx, **props) -> None:
    base = {"value": "evil.example", "indicator_type": "domain", "zone": ["global"], "source": ["alienvault_otx"]}
    base.update(props)
    node = MagicMock()
    node.get = MagicMock(side_effect=lambda k, d=None: base.get(k, d))
    node.__getitem__ = MagicMock(side_effect=lambda k: base[k])
    record = MagicMock()
    record.__getitem__ = MagicMock(side_effect=lambda k: node)
    session_ctx.run.return_value.__iter__ = MagicMock(return_value=iter([record]))


def test_indicator_attribute_urls_from_stored_uuids(gapi, graphql_client, monkeypatch):
    """One link per stored MISP attribute UUID, in stored order, to /attributes/view/<uuid>."""
    client, session_ctx = graphql_client

    monkeypatch.setattr(gapi, "MISP_URL", "https://misp.example.com")
    uuids = ["8814f87d-508e-4e63-8c56-637bb35f80af", "0B2E4C1A-9F3D-4E5B-8A7C-1D2E3F405162"]
    _one_indicator(session_ctx, misp_event_ids=["137", "141"], misp_attribute_ids=uuids)

    resp = client.post(
        "/graphql", json={"query": "{ indicators { mispAttributeIds mispAttributeUrls mispEventUrls } }"}
    )
    data = resp.json()
    assert "errors" not in data, data.get("errors")
    ind = data["data"]["indicators"][0]
    assert ind["mispAttributeIds"] == uuids
    assert ind["mispAttributeUrls"] == [f"https://misp.example.com/attributes/view/{u}" for u in uuids]
    assert ind["mispEventUrls"] == [
        "https://misp.example.com/events/view/137",
        "https://misp.example.com/events/view/141",
    ]


@pytest.mark.parametrize(
    "stored, expected",
    [
        (None, None),
        ([], None),
        (["", "  "], None),
        (["../../users/admin", "8814f87d-508e-4e63-8c56-637bb35f80af"], ["8814f87d-508e-4e63-8c56-637bb35f80af"]),
        (["8814f87d-508e-4e63-8c56-637bb35f80af?x=1"], None),
        (["not-a-uuid", "42"], ["42"]),
    ],
)
def test_indicator_attribute_urls_skip_values_that_are_not_attribute_references(
    gapi, graphql_client, monkeypatch, stored, expected
):
    """A stored value that is not a UUID or numeric id never becomes a link; nothing usable gives null."""
    client, session_ctx = graphql_client

    monkeypatch.setattr(gapi, "MISP_URL", "https://misp.example.com")
    _one_indicator(session_ctx, misp_attribute_ids=stored)

    resp = client.post("/graphql", json={"query": "{ indicators { mispAttributeUrls } }"})
    data = resp.json()
    assert "errors" not in data, data.get("errors")
    urls = data["data"]["indicators"][0]["mispAttributeUrls"]
    assert urls == (None if expected is None else [f"https://misp.example.com/attributes/view/{v}" for v in expected])


@pytest.mark.parametrize(
    "public, internal, base",
    [
        ("https://misp.example.org/", "http://misp:80", "https://misp.example.org"),  # the public base wins
        ("", "http://misp:80", "http://misp:80"),  # unset: MISP_URL, as before
        ("https://misp.example.org", "", "https://misp.example.org"),
        ("", "", None),  # neither: no link
    ],
)
def test_indicator_misp_links_take_the_public_base_when_set(gapi, graphql_client, monkeypatch, public, internal, base):
    """2026-11-28: the event and attribute links use EDGEGUARD_MISP_PUBLIC_URL (``MISP_PUBLIC_URL``) when it is set
    and MISP_URL otherwise; the base is resolved per request from the two module attributes."""
    client, session_ctx = graphql_client

    monkeypatch.setattr(gapi, "MISP_PUBLIC_URL", public)
    monkeypatch.setattr(gapi, "MISP_URL", internal)
    uuid = "8814f87d-508e-4e63-8c56-637bb35f80af"
    _one_indicator(session_ctx, misp_event_ids=["137"], misp_attribute_ids=[uuid])

    resp = client.post("/graphql", json={"query": "{ indicators { mispEventUrls mispAttributeUrls } }"})
    data = resp.json()
    assert "errors" not in data, data.get("errors")
    ind = data["data"]["indicators"][0]
    if base is None:
        assert ind == {"mispEventUrls": None, "mispAttributeUrls": None}
    else:
        assert ind == {
            "mispEventUrls": [f"{base}/events/view/137"],
            "mispAttributeUrls": [f"{base}/attributes/view/{uuid}"],
        }


@pytest.mark.parametrize(
    "value, expected",
    [(None, None), ("", None), ("   ", None), (" https://misp.example.org/ ", "https://misp.example.org")],
)
def test_the_public_misp_base_comes_from_its_setting(monkeypatch, value, expected):
    import config

    if value is None:
        monkeypatch.delenv("EDGEGUARD_MISP_PUBLIC_URL", raising=False)
    else:
        monkeypatch.setenv("EDGEGUARD_MISP_PUBLIC_URL", value)
    assert config.misp_public_url() == expected


def test_vulnerability_provenance_fields(graphql_client):
    """Vulnerability must expose misp_event_ids and import audit timestamps."""
    client, session_ctx = graphql_client
    vuln_props = {
        "cve_id": "CVE-2025-0001",
        "description": "Provenance test vuln",
        "status": ["active"],
        "severity": "CRITICAL",
        "cvss_score": 9.0,
        "zone": ["energy"],
        "edgeguard_managed": True,
        "source": ["cisa_kev"],
        "last_updated": None,
        "misp_event_ids": ["77", "78"],
        "first_imported_at": "2025-03-01T08:00:00",
        "last_imported_from": "cisa_kev",
    }
    node = MagicMock()
    node.get = MagicMock(side_effect=lambda k, d=None: vuln_props.get(k, d))
    node.__getitem__ = MagicMock(side_effect=lambda k: vuln_props[k])
    record = MagicMock()
    record.__getitem__ = MagicMock(side_effect=lambda k: node)
    session_ctx.run.return_value.__iter__ = MagicMock(return_value=iter([record]))

    query = """
    {
      vulnerabilities {
        cveId mispEventIds firstImportedAt lastImportedFrom
      }
    }
    """
    resp = client.post("/graphql", json={"query": query})
    assert resp.status_code == 200
    data = resp.json()
    assert "errors" not in data, data.get("errors")
    vuln = data["data"]["vulnerabilities"][0]
    assert vuln["cveId"] == "CVE-2025-0001"
    assert vuln["mispEventIds"] == ["77", "78"]
    assert vuln["firstImportedAt"] == "2025-03-01T08:00:00"
    assert vuln["lastImportedFrom"] == "cisa_kev"


def test_cve_provenance_fields(graphql_client):
    """CVE must expose first_imported_at, last_updated, and last_imported_from."""
    client, session_ctx = graphql_client

    # Re-use _fake_cve_record base and inject provenance props
    cve_props = {
        "cve_id": "CVE-2024-5555",
        "description": "CVE provenance test",
        "published": "2024-02-01",
        "last_modified": "2024-07-01",
        "cpe_type": ["a"],
        "result_impacts": ["HIGH"],
        "ref_tags": ["Patch"],
        "cwe": ["CWE-119"],
        "cvss_score": 8.0,
        "severity": "HIGH",
        "edgeguard_managed": True,
        "source": ["nvd"],
        "zone": ["global"],
        "first_imported_at": "2024-02-02T00:00:00",
        "last_updated": "2024-07-02T00:00:00",
        "last_imported_from": "nvd",
    }
    cve_node = _make_node(cve_props)
    record = MagicMock()
    record.__getitem__ = MagicMock(
        side_effect=lambda k: {"c": cve_node, "cv40": None, "cv31": None, "cv2": None}.get(k)
    )
    session_ctx.run.return_value.single.return_value = record

    query = """
    query {
      cve(cveId: "CVE-2024-5555") {
        cveId firstImportedAt lastUpdated lastImportedFrom
      }
    }
    """
    resp = client.post("/graphql", json={"query": query})
    assert resp.status_code == 200
    data = resp.json()
    assert "errors" not in data, data.get("errors")
    cve = data["data"]["cve"]
    assert cve["cveId"] == "CVE-2024-5555"
    assert cve["firstImportedAt"] == "2024-02-02T00:00:00"
    assert cve["lastUpdated"] == "2024-07-02T00:00:00"
    assert cve["lastImportedFrom"] == "nvd"


def test_empty_list_queries_return_arrays(graphql_client):
    """All list queries return [] — not null — when Neo4j returns no rows."""
    client, session_ctx = graphql_client
    session_ctx.run.return_value.__iter__ = MagicMock(return_value=iter([]))

    for field in ("malware", "techniques", "tactics", "campaigns"):
        query = f"{{ {field} {{ name }} }}"
        resp = client.post("/graphql", json={"query": query})
        assert resp.status_code == 200
        data = resp.json()
        assert "errors" not in data, f"{field}: {data.get('errors')}"
        assert data["data"][field] == []
