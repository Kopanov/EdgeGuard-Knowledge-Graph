"""One rich record per node label, as its collector gives it to MISP, and a plain one of the same object from an
analyst's MISP event. The names, texts and links are invented. Used by the tests that a restricted record gives no value
to the node it shares with an open one."""

from __future__ import annotations

import uuid
from typing import Any, Dict, NamedTuple, Tuple

from collectors.misp_writer import MISPWriter

_ATTACK = {"tag": "mitre_attck", "zone": ["global"], "description": "Rich text of the record."}
_SOFTWARE = {"uses_techniques": ["T1003"], "platforms": ["Windows"], "attack_domains": ["enterprise"]}
_CVSS_V31 = {
    "vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "attack_vector": "NETWORK",
    "base_score": 9.8,
    "base_severity": "CRITICAL",
}


class Record(NamedTuple):
    """A node *label* with its key, the rich record's collector *item* and MISPWriter method, the MISP type and value of
    the plain record, and the class G properties the rich record gives the node."""

    label: str
    key: Tuple[str, str]
    build: str
    item: Dict[str, Any]
    plain: Tuple[str, str]
    gives: Tuple[str, ...]


RECORDS: Dict[str, Record] = {
    "nvd": Record(
        "CVE",
        ("cve_id", "CVE-2031-10001"),
        "create_vulnerability_attribute",
        {
            "type": "vulnerability",
            "cve_id": "CVE-2031-10001",
            "tag": "nvd",
            "zone": ["global"],
            "description": "Rich text of the record.",
            "status": ["active"],
            "published": "2031-01-02T10:00:00.000000+00:00",
            "last_modified": "2031-01-03T10:00:00.000000+00:00",
            "first_seen": "2031-01-02T10:00:00.000000+00:00",
            "last_seen": "2031-01-03T10:00:00.000000+00:00",
            "cwe": ["CWE-79"],
            "cwe_names": ["CWE-79: Cross-site Scripting"],
            "cwe_names_version": "5.0",
            "ref_tags": ["Exploit"],
            "reference_urls": ["https://example.com/exploit"],
            "references": [{"url": "https://example.com/exploit", "tags": ["Exploit"]}],
            "cpe_type": ["a"],
            "result_impacts": ["HIGH"],
            "affected_products": ["cpe:2.3:a:example:widget:*:*:*:*:*:*:*:*"],
            "cvss_v31_data": _CVSS_V31,
            "cvss_scorers": {"cvss_v31_data": {"scored_by": "nvd@nist.gov", "score_type": "Primary"}},
            "ssvc": {
                "exploitation": "active",
                "automatable": "yes",
                "technical_impact": "total",
                "version": "2.0.3",
                "timestamp": "2031-01-03T10:00:00.000000Z",
            },
            "nvd_vuln_status": "Analyzed",
        },
        ("vulnerability", "CVE-2031-10001"),
        (
            "description",
            "published",
            "last_modified",
            "cwe",
            "cwe_names",
            "ref_tags",
            "reference_urls",
            "affected_products",
            "exploit_urls",
            "nvd_vuln_status",
            "ssvc_exploitation",
            "cvss_score",
            "severity",
            "confidence_score",
        ),
    ),
    "kev": Record(
        "CVE",
        ("cve_id", "CVE-2031-10002"),
        "create_vulnerability_attribute",
        {
            "type": "vulnerability",
            "cve_id": "CVE-2031-10002",
            "tag": "cisa_kev",
            "zone": ["global"],
            "description": "Rich text of the record.",
            "vendor": "Example Vendor",
            "product": "Example Product",
            "known_ransomware_use": "Known",
            "cisa_exploit_add": "2031-02-01",
            "cisa_action_due": "2031-02-22",
            "cisa_required_action": "Apply the update.",
            "cisa_vulnerability_name": "Example Product Vulnerability",
            "cisa_notes": "https://example.com/notes",
            "cisa_cwes": ["CWE-287"],
            "cisa_forensic_triage": "Yes",
        },
        ("vulnerability", "CVE-2031-10002"),
        (
            "description",
            "known_ransomware_use",
            "cisa_exploit_add",
            "cisa_action_due",
            "cisa_required_action",
            "cisa_vulnerability_name",
            "cisa_notes",
            "cisa_cwes",
            "cisa_vendor_project",
            "cisa_product",
            "confidence_score",
        ),
    ),
    "malware": Record(
        "Malware",
        ("name", "inventedfam"),
        "create_malware_attribute",
        {
            **_ATTACK,
            **_SOFTWARE,
            "type": "malware",
            "name": "InventedFam",
            "mitre_id": "S9901",
            "malware_types": ["backdoor"],
            "aliases": ["RichAlias"],
        },
        ("malware-type", "InventedFam"),
        (
            "description",
            "aliases",
            "malware_types",
            "uses_techniques",
            "platforms",
            "attack_domains",
            "attack_url",
            "confidence_score",
        ),
    ),
    "actor": Record(
        "ThreatActor",
        ("name", "invented panther"),
        "create_actor_attribute",
        {
            **_ATTACK,
            "type": "actor",
            "name": "Invented Panther",
            "mitre_id": "G9901",
            "aliases": ["RichAlias"],
            "uses_techniques": ["T1003"],
            "uses_malware": ["inventedfam"],
            "uses_tools": ["S9902"],
            "attack_domains": ["enterprise"],
        },
        ("threat-actor", "Invented Panther"),
        (
            "description",
            "aliases",
            "uses_techniques",
            "uses_malware",
            "uses_tools",
            "attack_domains",
            "attack_url",
            "confidence_score",
        ),
    ),
    "technique": Record(
        "Technique",
        ("mitre_id", "T1001"),
        "create_technique_attribute",
        {
            **_ATTACK,
            "type": "technique",
            "name": "Rich Technique Name",
            "mitre_id": "T1001",
            "tactic_phases": ["command-and-control"],
            "platforms": ["Windows"],
            "attack_domain": "ics",
        },
        ("text", "T1001 - Plain Technique Name"),
        ("description", "tactic_phases", "platforms", "attack_domain", "attack_url"),
    ),
    "tactic": Record(
        "Tactic",
        ("mitre_id", "TA0011"),
        "create_tactic_attribute",
        {
            **_ATTACK,
            "type": "tactic",
            "name": "Rich Tactic Name",
            "mitre_id": "TA0011",
            "shortname": "command-and-control",
            "attack_domain": "ics",
        },
        ("text", "TA0011 - Plain Tactic Name"),
        ("description", "shortname", "attack_domain", "attack_url"),
    ),
    "tool": Record(
        "Tool",
        ("mitre_id", "S9902"),
        "create_tool_attribute",
        {
            **_ATTACK,
            **_SOFTWARE,
            "type": "tool",
            "name": "Rich Tool Name",
            "mitre_id": "S9902",
            "aliases": ["RichAlias"],
        },
        ("text", "S9902 - Plain Tool Name"),
        ("description", "aliases", "uses_techniques", "platforms", "attack_domains", "attack_url"),
    ),
}


def _stored(attribute: Dict[str, Any], key: str) -> Dict[str, Any]:
    """*attribute* as MISP returns it: with a uuid of its own."""
    return dict(attribute, uuid=str(uuid.uuid5(uuid.NAMESPACE_URL, key)), category="Other")


def rich_attribute(name: str, tlp: str) -> Dict[str, Any]:
    """The MISP attribute of the rich record *name*, as MISPWriter writes it, at the level *tlp*, tagged
    ``confidence:high`` in MISP."""
    record = RECORDS[name]
    attribute = getattr(MISPWriter.__new__(MISPWriter), record.build)(dict(record.item, tlp=tlp))
    attribute["Tag"].append({"name": "confidence:high"})
    return _stored(attribute, f"rich:{name}")


def plain_attribute(name: str, tlp: str = "white") -> Dict[str, Any]:
    """The same object as an analyst writes it into a MISP event: its value, a text and the level *tlp*."""
    attr_type, value = RECORDS[name].plain
    tags = [{"name": f"tlp:{tlp}"}]
    return _stored(dict(type=attr_type, value=value, comment="Plain text.", Tag=tags), f"plain:{name}")
