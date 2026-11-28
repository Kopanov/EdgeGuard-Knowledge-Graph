"""ATT&CK page URLs from ATT&CK ids (2026-11-28).

``ATTACK_URL_PATHS`` maps an ATT&CK id prefix to its page path on attack.mitre.org (``TA`` before ``T``, so a
tactic id is not read as a technique's). ``attack_page_url`` gives the page of an id in ATT&CK's own form, the URL
of the ``mitre-attack`` external reference of the object's STIX record: ``https://attack.mitre.org/<path>/<id>``,
a sub-technique's dot replaced by a slash (``T1566.001`` -> ``techniques/T1566/001``), with no trailing slash
(ATT&CK's references carry none; the website answers both forms). The MISP -> Neo4j sync writes it as the
``attack_url`` property of MITRE's Technique, Tactic, ThreatActor, Malware and Tool nodes; the STIX export reads the
same table for its external references (``stix_exporter``).

The deprecated ICS-only software ATT&CK 20.1 still lists (``BlackEnergy 3`` S1002 and six more, whose own STIX
reference points to the retired ATT&CK for ICS wiki under their old id) have pages under their current id: checked
on 2026-11-28, ``/software/S1001`` to ``/software/S1005`` and ``/software/S1008`` each answer with the object's page.
The one exception, the deprecated ICS copy of EKANS whose only id ``S0017`` is the Enterprise BISCUIT's, never
reaches a node: the MITRE collector leaves a deprecated object out when an active one bears its name
(``mitre_collector._one_item_per_node_key``).

Standard library only.
"""

from __future__ import annotations

import re
from typing import Any, Optional, Tuple

ATTACK_SITE = "https://attack.mitre.org"
# ATT&CK id prefix -> page path (``TA`` before ``T``).
ATTACK_URL_PATHS: Tuple[Tuple[str, str], ...] = (
    ("TA", "tactics"),
    ("T", "techniques"),
    ("G", "groups"),
    ("S", "software"),
    ("M", "mitigations"),
    ("C", "campaigns"),
)
# An ATT&CK id: a prefix and four digits; a technique's sub-technique adds a dot and three digits.
_ATTACK_ID_RE = re.compile(r"^(TA|T|G|S|M|C)(\d{4})(?:\.(\d{3}))?$")
# The longest URL ``attack_page_url`` gives is far shorter (a sub-technique: 49 characters).
ATTACK_URL_MAX_CHARS = 120


def attack_page_url(mitre_id: Any) -> Optional[str]:
    """The attack.mitre.org page of the ATT&CK id ``mitre_id`` (case and surrounding space ignored), in ATT&CK's own
    form without a trailing slash; None for a value that is no ATT&CK id (a sub-technique suffix on anything but a
    technique id included)."""
    if not isinstance(mitre_id, str):
        return None
    match = _ATTACK_ID_RE.match(mitre_id.strip().upper())
    if match is None:
        return None
    prefix, number, sub = match.groups()
    if sub is not None and prefix != "T":
        return None
    path = dict(ATTACK_URL_PATHS)[prefix]
    tail = f"{prefix}{number}" + (f"/{sub}" if sub is not None else "")
    return f"{ATTACK_SITE}/{path}/{tail}"


__all__ = ["ATTACK_SITE", "ATTACK_URL_MAX_CHARS", "ATTACK_URL_PATHS", "attack_page_url"]
