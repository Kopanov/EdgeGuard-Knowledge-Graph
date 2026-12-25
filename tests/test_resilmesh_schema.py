"""EdgeGuard — ResilMesh schema alignment tests (no live Neo4j required).

2026-10 hygiene: this file sat in ``conftest.collect_ignore`` since March under a stale
"not pytest-compatible" comment and was never collected; its one failing pin named a
method (``ensure_constraints``) that never existed (``create_constraints`` /
``create_indexes`` do). Un-ignored and repaired — the other pins are the ResilMesh
interoperability contract and belong in CI.
"""

import os
import re
import sys
from unittest.mock import MagicMock

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))


def test_neo4j_client_has_resilmesh_node_methods():
    """Neo4jClient must have all ResilMesh network topology merge methods."""
    from neo4j_client import Neo4jClient

    # PR #33 round 12: dropped merge_cvssv2/30/31/40 — vector_string-keyed,
    # uuid-less standalone mergers superseded by the canonical _merge_cvss_node
    # path (called from merge_cve) which keys on cve_id and stamps n.uuid.
    required_methods = [
        "merge_ip",
        "merge_host",
        "merge_device",
        "merge_subnet",
        "merge_node",
        "merge_softwareversion",
        "merge_application",
        "merge_networkservice",
        "merge_resilmesh_cve",
        "merge_resilmesh_user",
        "merge_role",
        "merge_component",
        "merge_mission",
        "merge_organizationunit",
        "merge_missiondependency",
    ]

    client_methods = set(dir(Neo4jClient))
    missing = [m for m in required_methods if m not in client_methods]
    assert not missing, f"Neo4jClient missing ResilMesh methods: {missing}"


def test_neo4j_client_has_resilmesh_relationship_methods():
    """Neo4jClient must have all ResilMesh relationship creation methods."""
    from neo4j_client import Neo4jClient

    # PR #33 round 12: dropped create_cve_has_cvss_v2/30/31/40 — those edges
    # are now created bidirectionally by _merge_cvss_node (canonical path).
    required_methods = [
        "create_softwareversion_on_host",
        "create_role_to_device",
        "create_role_assigned_to_user",
        "create_device_has_identity_host",
        "create_host_is_a_node",
        "create_ip_part_of_subnet",
        "create_subnet_part_of_subnet",
        "create_networkservice_on_host",
    ]

    client_methods = set(dir(Neo4jClient))
    missing = [m for m in required_methods if m not in client_methods]
    assert not missing, f"Neo4jClient missing ResilMesh relationship methods: {missing}"


def test_neo4j_client_has_edgeguard_core_methods():
    """Neo4jClient must have all EdgeGuard core merge methods."""
    from neo4j_client import Neo4jClient

    required_methods = [
        "merge_cve",
        "merge_malware",
        "merge_actor",
        "merge_technique",
        "merge_tactic",
        "merge_tool",
        "merge_node_with_source",
        "merge_indicators_batch",
        "get_stats",
        "health_check",
        "create_constraints",
        "create_indexes",
        "apply_sector_labels",
    ]

    client_methods = set(dir(Neo4jClient))
    missing = [m for m in required_methods if m not in client_methods]
    assert not missing, f"Neo4jClient missing EdgeGuard core methods: {missing}"


def test_allowed_node_labels_include_resilmesh_types():
    """The _ALLOWED_NODE_LABELS set must include all ResilMesh node types."""
    from neo4j_client import _ALLOWED_NODE_LABELS

    resilmesh_labels = {
        "IP",
        "Host",
        "Device",
        "Subnet",
        "Node",
        "SoftwareVersion",
        "Application",
        "NetworkService",
        "User",
        "Role",
        "Component",
        "Mission",
        "OrganizationUnit",
        "MissionDependency",
        # 2026-11-28: the scanner finding; EdgeGuard writes none and links each to its CVE (REFERS_TO)
        "Vulnerability",
    }
    edgeguard_labels = {
        "Indicator",
        "CVE",
        "Malware",
        "ThreatActor",
        "Technique",
        "Tactic",
        "Tool",
        "Campaign",
        "Sector",
        "Source",
        "Alert",
        "CVSSv2",
        "CVSSv30",
        "CVSSv31",
        "CVSSv40",
    }

    missing_resilmesh = resilmesh_labels - _ALLOWED_NODE_LABELS
    missing_edgeguard = edgeguard_labels - _ALLOWED_NODE_LABELS

    assert not missing_resilmesh, f"Missing ResilMesh labels: {missing_resilmesh}"
    assert not missing_edgeguard, f"Missing EdgeGuard labels: {missing_edgeguard}"


# --------------------------------------------------------------------------- the stable id of what the helpers write
NODES = {
    "merge_ip": ("IP", {"address": "192.0.2.1"}),
    "merge_host": ("Host", {"hostname": "edge-01.example.com"}),
    "merge_device": ("Device", {"device_id": "dev-001"}),
    "merge_subnet": ("Subnet", {"range": "192.0.2.0/24"}),
    "merge_networkservice": ("NetworkService", {"port": 443, "protocol": "tcp"}),
    "merge_softwareversion": ("SoftwareVersion", {"version": "OpenSSL 3.0.7"}),
    "merge_application": ("Application", {"name": "nginx"}),
    "merge_role": ("Role", {"permission": "admin"}),
    "merge_resilmesh_cve": ("CVE", {"cve_id": "CVE-2099-0001"}),
}
# helper -> its arguments, the start label and the end label
LINKS = {
    "create_softwareversion_on_host": (("1.0", "edge-01"), "SoftwareVersion", "Host"),
    "create_host_on_softwareversion": (("edge-01", "1.0"), "Host", "SoftwareVersion"),
    "create_role_to_device": (("admin", "dev-001"), "Role", "Device"),
    "create_device_to_role": (("dev-001", "admin"), "Device", "Role"),
    "create_device_has_identity_host": (("dev-001", "edge-01"), "Device", "Host"),
    "create_host_has_identity_device": (("edge-01", "dev-001"), "Host", "Device"),
    "create_ip_part_of_subnet": (("192.0.2.1", "192.0.2.0/24"), "IP", "Subnet"),
    "create_subnet_part_of_ip": (("192.0.2.0/24", "192.0.2.1"), "Subnet", "IP"),
    "create_subnet_part_of_subnet": (("192.0.2.0/25", "192.0.2.0/24"), "Subnet", "Subnet"),
    "create_networkservice_on_host": ((443, "tcp", "edge-01"), "NetworkService", "Host"),
    "create_host_on_networkservice": (("edge-01", 443, "tcp"), "Host", "NetworkService"),
}


@pytest.fixture
def client():
    """A client whose statements are kept in ``client.sent`` instead of reaching Neo4j."""
    from neo4j_client import Neo4jClient

    c = Neo4jClient.__new__(Neo4jClient)
    c.driver, c.sent = MagicMock(), []
    session = c.driver.session.return_value.__enter__.return_value
    session.run.side_effect = lambda query, **params: c.sent.append((query, params)) or MagicMock()
    return c


@pytest.mark.parametrize("helper", sorted(NODES))
def test_a_node_a_helper_writes_has_its_stable_id(client, helper):
    """The id is the same in every installation: a node without it is not found by the sync between two graphs. A node
    another program wrote gets it too."""
    from node_identity import compute_node_uuid

    label, key = NODES[helper]
    assert getattr(client, helper)(dict(key)) is True
    ((query, params),) = client.sent
    (name,) = [k for k, value in params.items() if value == compute_node_uuid(label, key)]
    (node,) = re.findall(rf"MERGE \((\w+):{label} ", query)
    assert re.search(rf"ON CREATE SET {node}\.uuid = \${name}\b", query)
    assert re.search(rf"\b{node}\.uuid = coalesce\({node}\.uuid, \${name}\)", query)


@pytest.mark.parametrize("helper", sorted(LINKS))
def test_a_link_a_helper_writes_names_the_ids_of_its_two_ends(client, helper):
    """In the direction of the link: a consumer finds the two nodes by them."""
    args, start, end = LINKS[helper]
    assert getattr(client, helper)(*args) is True
    ((query, params),) = client.sent
    assert set(args) <= set(params.values()), "each argument reaches the statement"
    labels = dict(re.findall(r"MATCH \((\w+):(\w+)", query))
    ((a, link, b),) = re.findall(r"MERGE \((\w+)\)-\[(\w+):\w+\]->\((\w+)\)", query)
    assert (labels[a], labels[b]) == (start, end)
    for field, node in (("src_uuid", a), ("trg_uuid", b)):
        assert f"{link}.{field} = coalesce({link}.{field}, {node}.uuid)" in query


def test_the_ids_of_the_resilmesh_nodes_have_an_index(client):
    """Without it the sync between two graphs scans the label for every node."""
    client.create_indexes()
    indexed = {
        label
        for query, _params in client.sent
        for node, label, field_of in re.findall(r"FOR \((\w+):(\w+)\) ON \((\w+)\.uuid\)", query)
        if node == field_of
    }
    assert {label for label, _key in NODES.values()} - indexed == set()
