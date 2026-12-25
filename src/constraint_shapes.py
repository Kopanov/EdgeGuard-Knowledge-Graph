"""The UNIQUE constraints EdgeGuard declared and no longer declares, and the schema of the ``Vulnerability`` label.

``Neo4jClient.create_constraints`` reads ``OBSOLETE_CONSTRAINTS_QUERY`` once and drops a constraint of
``OBSOLETE_CONSTRAINT_SHAPES`` only when it is a uniqueness constraint whose label and properties are a shape EdgeGuard
declared under that name and no longer declares. A database an older build created converges without manual DDL, and
a constraint another system created under one of these names in another shape stays. A live key is never dropped:
until 2026-11-28 the schema setup dropped the compound keys of v2026.3.28 by name, and so dropped and rebuilt the
single keys declared under the same names at every startup (13 uniqueness indexes, 13 s for ``indicator_key`` on
the test instance), with no uniqueness in between and a failed rebuild unnoticed. The read returns the live key of
such a name too (``LIVE_CONSTRAINT_SHAPES``): it stays and is logged at DEBUG; a constraint of such a name in a shape
EdgeGuard never declared is logged at INFO.

``Vulnerability`` is the ResilMesh scanner finding. A scanner reports the same CVE on several hosts or software
versions, each as a finding of its own, so several findings share one ``cve_id``. EdgeGuard declares no constraint on
the label, writes no node of it and indexes ``cve_id`` (``vulnerability_cve``), which the job that links each finding
to its CVE reads (``link_kinds``, K23 and K24). ResilMesh sets and declares the key of its findings.
EdgeGuard's old key ``vulnerability_key`` (UNIQUE on ``cve_id``; before 2026-03-31 on ``(cve_id, tag)``) allowed one
finding per CVE. The drop has one limit: a constraint ResilMesh might name ``vulnerability_key`` with exactly UNIQUE on
``cve_id`` is dropped too, a shape that allows one finding per CVE.

``vulnerability_schema_verdict`` judges the label from the rows of ``VULNERABILITY_CONSTRAINTS_QUERY``,
``VULNERABILITY_INDEXES_QUERY`` and ``VULNERABILITY_NODES_QUERY`` (the acceptance script's check
``vulnerability_schema``). Standard library only, like the other modules the acceptance script reads.
"""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

# SHOW CONSTRAINTS names the type NODE_PROPERTY_UNIQUENESS in Cypher 25 and UNIQUENESS in Cypher 5 and Neo4j 4.x:
# the spelling follows the database's default Cypher version, not the server version.
UNIQUENESS_TYPES: Tuple[str, ...] = ("NODE_PROPERTY_UNIQUENESS", "UNIQUENESS")

# name -> the (label, properties) shapes EdgeGuard declared under that name and no longer declares. The history of
# ``create_constraints`` holds exactly these shapes under these names.
OBSOLETE_CONSTRAINT_SHAPES: Dict[str, Tuple[Tuple[str, Tuple[str, ...]], ...]] = {
    # from v2026.3.28 on (cve_id, tag), from 2026-03-31 on (cve_id); declared until 2026-11-28
    "vulnerability_key": (("Vulnerability", ("cve_id",)), ("Vulnerability", ("cve_id", "tag"))),
    # the compound keys of v2026.3.28, which ended in ``tag``; since 2026-03-31 these names hold single keys
    "cve_key": (("CVE", ("cve_id", "tag")),),
    "indicator_key": (("Indicator", ("indicator_type", "value", "tag")),),
    "malware_key": (("Malware", ("name", "tag")),),
    "actor_key": (("ThreatActor", ("name", "tag")),),
    "technique_key": (("Technique", ("mitre_id", "tag")),),
    "tactic_key": (("Tactic", ("mitre_id", "tag")),),
    "campaign_key": (("Campaign", ("name", "tag")),),
    "cvssv2_key": (("CVSSv2", ("cve_id", "tag")),),
    "cvssv30_key": (("CVSSv30", ("cve_id", "tag")),),
    "cvssv31_key": (("CVSSv31", ("cve_id", "tag")),),
    "cvssv40_key": (("CVSSv40", ("cve_id", "tag")),),
}

# name -> the (label, properties) shape ``create_constraints`` declares today under a name of
# ``OBSOLETE_CONSTRAINT_SHAPES``: EdgeGuard's live key, which the SHOW read returns with the obsolete shapes and which
# stays (logged at DEBUG). Pinned to the CREATE statements by ``tests/test_constraint_shapes.py``.
LIVE_CONSTRAINT_SHAPES: Dict[str, Tuple[str, Tuple[str, ...]]] = {
    "cve_key": ("CVE", ("cve_id",)),
    "indicator_key": ("Indicator", ("indicator_type", "value")),
    "malware_key": ("Malware", ("name",)),
    "actor_key": ("ThreatActor", ("name",)),
    "technique_key": ("Technique", ("mitre_id",)),
    "tactic_key": ("Tactic", ("mitre_id",)),
    "campaign_key": ("Campaign", ("name",)),
    "cvssv2_key": ("CVSSv2", ("cve_id",)),
    "cvssv30_key": ("CVSSv30", ("cve_id",)),
    "cvssv31_key": ("CVSSv31", ("cve_id",)),
    "cvssv40_key": ("CVSSv40", ("cve_id",)),
}

OBSOLETE_CONSTRAINTS_QUERY = (
    "SHOW CONSTRAINTS YIELD name, type, labelsOrTypes, properties WHERE name IN $names "
    "RETURN name, type, labelsOrTypes AS labels, properties ORDER BY name"
)

VULNERABILITY = "Vulnerability"
# The RANGE index ``Neo4jClient.create_indexes`` creates on ``Vulnerability(cve_id)``. ``CREATE INDEX ... IF NOT EXISTS``
# creates nothing when an index of the same schema exists under another name, so the check accepts any name. Only
# the schema ``(cve_id)`` serves: Neo4j plans a lookup by ``cve_id`` alone on a composite index that starts with
# ``cve_id`` (a partner key on ``(cve_id, host)``) as a label scan, and the schema setup creates
# ``vulnerability_cve`` beside such an index.
VULNERABILITY_INDEX = "vulnerability_cve"

VULNERABILITY_CONSTRAINTS_QUERY = (
    "SHOW CONSTRAINTS YIELD name, type, labelsOrTypes, properties WHERE $label IN labelsOrTypes "
    "RETURN name, type, labelsOrTypes AS labels, properties ORDER BY name"
)
VULNERABILITY_INDEXES_QUERY = (
    "SHOW INDEXES YIELD name, type, state, entityType, labelsOrTypes, properties "
    "WHERE entityType = 'NODE' AND $label IN labelsOrTypes "
    "RETURN name, type, state, labelsOrTypes AS labels, properties ORDER BY name"
)
VULNERABILITY_NODES_QUERY = (
    "MATCH (v:Vulnerability) RETURN count(v) AS nodes, "
    "count(CASE WHEN v.edgeguard_managed = true THEN 1 END) AS edgeguard_created, "
    "count(CASE WHEN v.edgeguard_enriched = true THEN 1 END) AS edgeguard_enriched"
)

_VULNERABILITY_HINT = (
    "the sync's schema setup (Neo4jClient.create_constraints, then create_indexes; also --bootstrap-sources) drops "
    "EdgeGuard's old key and creates the index; Vulnerability nodes EdgeGuard created (CVE copies a build of "
    "2026-03-28 to 2026-04-01 wrote under the label): scripts/clear_neo4j.py --label Vulnerability deletes only those, "
    "or run a fresh baseline"
)


def obsolete_constraints_params() -> Dict[str, Any]:
    """The parameters of ``OBSOLETE_CONSTRAINTS_QUERY``."""
    return {"names": sorted(OBSOLETE_CONSTRAINT_SHAPES)}


def vulnerability_params() -> Dict[str, Any]:
    """The parameters of ``VULNERABILITY_CONSTRAINTS_QUERY`` and ``VULNERABILITY_INDEXES_QUERY``."""
    return {"label": VULNERABILITY}


def _str_list(value: Any) -> Optional[List[str]]:
    if not isinstance(value, (list, tuple)) or not all(isinstance(x, str) for x in value):
        return None
    return list(value)


def is_obsolete_constraint(row: Mapping[str, Any]) -> bool:
    """True when *row* (``name``, ``type``, ``labels``, ``properties`` of ``SHOW CONSTRAINTS``) is a uniqueness
    constraint in a shape ``OBSOLETE_CONSTRAINT_SHAPES`` lists under its name."""
    name = row.get("name")
    shapes = OBSOLETE_CONSTRAINT_SHAPES.get(name) if isinstance(name, str) else None
    if not shapes or str(row.get("type") or "").upper() not in UNIQUENESS_TYPES:
        return False
    labels, props = _str_list(row.get("labels")), _str_list(row.get("properties"))
    return labels is not None and props is not None and any(labels == [lbl] and props == list(p) for lbl, p in shapes)


def is_live_constraint(row: Mapping[str, Any]) -> bool:
    """True when *row* is a uniqueness constraint in the shape ``LIVE_CONSTRAINT_SHAPES`` lists under its name:
    EdgeGuard's live key, not a constraint another system created under that name."""
    name = row.get("name")
    shape = LIVE_CONSTRAINT_SHAPES.get(name) if isinstance(name, str) else None
    if shape is None or str(row.get("type") or "").upper() not in UNIQUENESS_TYPES:
        return False
    labels, props = _str_list(row.get("labels")), _str_list(row.get("properties"))
    return labels == [shape[0]] and props == list(shape[1])


def obsolete_constraints(rows: Sequence[Mapping[str, Any]]) -> Tuple[List[str], List[Dict[str, Any]]]:
    """The names to drop (rows ``is_obsolete_constraint`` accepts) and the other rows of a name of
    ``OBSOLETE_CONSTRAINT_SHAPES``, which stay. A row of another name (a server that ignored the WHERE) is neither."""
    drop: List[str] = []
    kept: List[Dict[str, Any]] = []
    for row in rows:
        name = row.get("name") if isinstance(row, Mapping) else None
        if not isinstance(name, str) or name not in OBSOLETE_CONSTRAINT_SHAPES:
            continue
        if is_obsolete_constraint(row):
            drop.append(str(row["name"]))
        else:
            kept.append(dict(row))
    return sorted(set(drop)), kept


def _shape(row: Mapping[str, Any]) -> str:
    return f"{row.get('name')}: {row.get('type')} on {row.get('labels')} {row.get('properties')}"


def _count(value: Any) -> Optional[int]:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def vulnerability_schema_verdict(
    index_rows: Sequence[Mapping[str, Any]],
    constraint_rows: Sequence[Mapping[str, Any]],
    node_row: Mapping[str, Any],
) -> Tuple[bool, Dict[str, Any]]:
    """Check ``vulnerability_schema``, always judged. Fails when EdgeGuard's old key ``vulnerability_key`` is there
    in a shape EdgeGuard declared, when no ONLINE RANGE index on ``Vulnerability`` has exactly the property
    ``cve_id`` (under any name; a constraint's own index counts; a composite index that starts with ``cve_id`` does
    not, see ``VULNERABILITY_INDEX``), and when a ``Vulnerability`` node carries ``edgeguard_managed = true`` or the
    count is missing. Other constraints on the label (a partner's) are listed."""
    constraints = [r for r in constraint_rows if isinstance(r, Mapping)]
    indexes = [r for r in index_rows if isinstance(r, Mapping)]
    problems: List[str] = []
    for row in constraints:
        if is_obsolete_constraint(row):
            problems.append(f"{_shape(row)}: EdgeGuard's old key, one finding per CVE")
    on_label = [
        r
        for r in indexes
        if str(r.get("type") or "").upper() == "RANGE" and _str_list(r.get("labels")) == [VULNERABILITY]
    ]
    on_cve_id = [r for r in on_label if _str_list(r.get("properties")) == ["cve_id"]]
    serving = sorted(str(r.get("name")) for r in on_cve_id if str(r.get("state") or "").upper() == "ONLINE")
    if not serving:
        states = ", ".join(f"{r.get('name')}: {r.get('state')}" for r in on_cve_id)
        composite = sorted(
            str(r.get("name"))
            for r in on_label
            if (_str_list(r.get("properties")) or [""])[0] == "cve_id" and r not in on_cve_id
        )
        problems.append(
            "no ONLINE RANGE index on Vulnerability(cve_id)"
            + (f" ({states})" if states else "")
            + (f"; a composite index serves no lookup by cve_id alone: {', '.join(composite)}" if composite else "")
        )
    nodes, created = _count(node_row.get("nodes")), _count(node_row.get("edgeguard_created"))
    if nodes is None or created is None:
        problems.append("the Vulnerability node count is missing")
    elif created:
        problems.append(f"{created} Vulnerability node(s) with edgeguard_managed = true; EdgeGuard creates none")
    detail: Dict[str, Any] = {
        "cve_id_indexes": serving,
        "other_constraints": [_shape(r) for r in constraints if not is_obsolete_constraint(r)],
        "judged_nodes": nodes,
        "edgeguard_created": created,
        "edgeguard_enriched": _count(node_row.get("edgeguard_enriched")),
        "problems": problems,
    }
    if problems:
        detail["hint"] = _VULNERABILITY_HINT
    return not problems, detail
