"""The constraints EdgeGuard no longer declares, dropped by shape, and the schema check of the Vulnerability label.

``Vulnerability`` is the ResilMesh scanner finding: a scanner reports one finding per host or software version, so
several findings share one ``cve_id``. EdgeGuard declares no constraint on the label (2026-11-28), drops its old key
``vulnerability_key`` only in a shape it declared under that name, and indexes ``cve_id``. The acceptance check
``vulnerability_schema`` judges the label from the SHOW rows and a node count.
"""

from __future__ import annotations

import inspect
import logging
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

# Another test module installs a MagicMock under sys.modules["neo4j_client"]; this module needs the real one.
if "neo4j_client" in sys.modules and not hasattr(sys.modules["neo4j_client"], "__file__"):
    del sys.modules["neo4j_client"]
import constraint_shapes as cs  # noqa: E402
import neo4j_client as nc  # noqa: E402

UNIQ = "NODE_PROPERTY_UNIQUENESS"


def _constraint(name: str, labels: List[str], props: List[str], kind: str = UNIQ) -> Dict[str, Any]:
    return {"name": name, "type": kind, "labels": labels, "properties": props}


def _index(name: str, props: List[str], state: str = "ONLINE", kind: str = "RANGE", labels=None) -> Dict[str, Any]:
    return {"name": name, "type": kind, "state": state, "labels": labels or ["Vulnerability"], "properties": props}


class _Result:
    def __init__(self, rows: Optional[List[Dict[str, Any]]] = None) -> None:
        self._rows = rows or []

    def __iter__(self):
        return iter(self._rows)

    def consume(self) -> None:
        return None

    def single(self) -> Optional[Dict[str, Any]]:
        return self._rows[0] if self._rows else None


class _Session:
    """Records every statement; answers the SHOW read with *rows*; fails the read or a drop when told to."""

    def __init__(self, rows=None, *, fail_read: bool = False, fail_drop: tuple = ()) -> None:
        self.rows = rows or []
        self.fail_read = fail_read
        self.fail_drop = fail_drop
        self.statements: List[str] = []

    def run(self, query: str, parameters: Optional[Dict[str, Any]] = None, **kwargs: Any) -> _Result:
        assert "timeout" in kwargs, f"every statement carries a timeout: {query[:60]}"
        self.statements.append(query)
        if query == cs.OBSOLETE_CONSTRAINTS_QUERY:
            assert parameters == {"names": sorted(cs.OBSOLETE_CONSTRAINT_SHAPES)}
            if self.fail_read:
                raise RuntimeError("SHOW CONSTRAINTS failed")
            return _Result([dict(r) for r in self.rows])
        if query.startswith("DROP CONSTRAINT") and any(f" {n} " in query for n in self.fail_drop):
            raise RuntimeError("drop failed")
        return _Result()

    def __enter__(self) -> "_Session":
        return self

    def __exit__(self, *exc: Any) -> bool:
        return False


class _Driver:
    def __init__(self, session: _Session) -> None:
        self._session = session

    def session(self, **kwargs: Any) -> _Session:
        return self._session


def _drops(session: _Session) -> List[str]:
    return [s for s in session.statements if s.startswith("DROP CONSTRAINT")]


# --------------------------------------------------------------------------- #
# The table of shapes
# --------------------------------------------------------------------------- #


class TestTable:
    def test_vulnerability_key_has_the_two_shapes_edgeguard_declared(self):
        """``(cve_id, tag)`` from v2026.3.28, ``(cve_id)`` from 2026-03-31 to 2026-11-28 (the file's history)."""
        assert cs.OBSOLETE_CONSTRAINT_SHAPES["vulnerability_key"] == (
            ("Vulnerability", ("cve_id",)),
            ("Vulnerability", ("cve_id", "tag")),
        )

    def test_no_listed_shape_is_one_create_constraints_declares(self):
        """A listed shape that ``create_constraints`` still declares would be dropped and rebuilt at every schema
        setup, with no uniqueness in between."""
        src = inspect.getsource(nc.Neo4jClient.create_constraints)
        declared = {
            name: (label, tuple(p.strip().split(".", 1)[1] for p in props.split(",")))
            for name, label, props in re.findall(
                r"CREATE CONSTRAINT (\w+) IF NOT EXISTS FOR \(\w+:(\w+)\) REQUIRE \(([^)]*)\) IS UNIQUE", src
            )
        }
        assert len(declared) >= 20
        for name, shapes in cs.OBSOLETE_CONSTRAINT_SHAPES.items():
            assert re.fullmatch(r"[a-z0-9_]+", name), name
            if name in declared:
                assert declared[name] not in shapes, (name, declared[name])
            for label, props in shapes:
                assert label and props, name

    def test_no_constraint_on_vulnerability(self):
        src = inspect.getsource(nc.Neo4jClient.create_constraints)
        assert not re.search(r"CREATE CONSTRAINT \w+ IF NOT EXISTS FOR \(\w+:Vulnerability\)", src)
        assert "Vulnerability" in nc.SHARED_LABELS_WITHOUT_UNIQUE_CONSTRAINT


class TestIsObsolete:
    @pytest.mark.parametrize(
        "row",
        [
            _constraint("vulnerability_key", ["Vulnerability"], ["cve_id"]),
            _constraint("vulnerability_key", ["Vulnerability"], ["cve_id", "tag"]),
            _constraint("vulnerability_key", ["Vulnerability"], ["cve_id"], kind="UNIQUENESS"),  # Neo4j 4.x
            _constraint("vulnerability_key", ["Vulnerability"], ["cve_id"], kind="node_property_uniqueness"),
        ],
    )
    def test_edgeguard_shapes(self, row):
        assert cs.is_obsolete_constraint(row) is True

    @pytest.mark.parametrize(
        "row",
        [
            _constraint("vulnerability_key", ["Vulnerability"], ["finding_id"]),  # ResilMesh's own key
            _constraint("vulnerability_key", ["Vulnerability"], ["tag", "cve_id"]),  # order counts
            _constraint("vulnerability_key", ["Vulnerability"], ["cve_id", "host"]),
            _constraint("vulnerability_key", ["Finding"], ["cve_id"]),
            _constraint("vulnerability_key", ["Vulnerability", "Finding"], ["cve_id"]),
            _constraint("vulnerability_key", ["Vulnerability"], ["cve_id"], kind="NODE_KEY"),
            _constraint("vulnerability_key", ["Vulnerability"], ["cve_id"], kind="NODE_PROPERTY_EXISTENCE"),
            _constraint("finding_key", ["Vulnerability"], ["cve_id"]),  # another name
            _constraint("cve_key", ["CVE"], ["cve_id"]),  # a live EdgeGuard key
            {"name": "vulnerability_key", "type": UNIQ, "labels": None, "properties": ["cve_id"]},
            {"name": "vulnerability_key", "type": UNIQ, "labels": "Vulnerability", "properties": "cve_id"},
            {"name": None, "type": UNIQ, "labels": ["Vulnerability"], "properties": ["cve_id"]},
            {},
        ],
    )
    def test_other_rows(self, row):
        assert cs.is_obsolete_constraint(row) is False

    def test_split(self):
        rows = [
            _constraint("vulnerability_key", ["Vulnerability"], ["cve_id"]),
            _constraint("vulnerability_key", ["Vulnerability"], ["finding_id"]),
            "not a row",
        ]
        drop, kept = cs.obsolete_constraints(rows)
        assert drop == ["vulnerability_key"]
        assert kept == [_constraint("vulnerability_key", ["Vulnerability"], ["finding_id"])]


# --------------------------------------------------------------------------- #
# The drop in create_constraints
# --------------------------------------------------------------------------- #


class TestDropByShape:
    @pytest.mark.parametrize("props", [["cve_id"], ["cve_id", "tag"]])
    def test_edgeguard_shape_is_dropped(self, props, caplog):
        session = _Session([_constraint("vulnerability_key", ["Vulnerability"], props)])
        with caplog.at_level(logging.INFO, logger="neo4j_client"):
            assert nc.Neo4jClient._drop_obsolete_constraints(session) == 0
        assert session.statements[0] == cs.OBSOLETE_CONSTRAINTS_QUERY
        assert _drops(session) == ["DROP CONSTRAINT vulnerability_key IF EXISTS"]
        assert "[SCHEMA] dropped constraint vulnerability_key" in caplog.text

    def test_another_shape_is_left_and_logged(self, caplog):
        session = _Session([_constraint("vulnerability_key", ["Vulnerability"], ["finding_id"])])
        with caplog.at_level(logging.INFO, logger="neo4j_client"):
            assert nc.Neo4jClient._drop_obsolete_constraints(session) == 0
        assert _drops(session) == []
        assert "[SCHEMA] constraint vulnerability_key kept" in caplog.text

    def test_no_row_drops_nothing(self):
        session = _Session([])
        assert nc.Neo4jClient._drop_obsolete_constraints(session) == 0
        assert session.statements == [cs.OBSOLETE_CONSTRAINTS_QUERY]

    def test_a_row_outside_the_table_never_reaches_a_drop(self):
        """A server that ignored the WHERE (or a row of another name) drops nothing outside the table."""
        session = _Session([_constraint("cve_key", ["CVE"], ["cve_id"]), _constraint("x; DROP", ["V"], ["cve_id"])])
        assert nc.Neo4jClient._drop_obsolete_constraints(session) == 0
        assert _drops(session) == []

    def test_a_failed_read_drops_nothing_and_counts_one_error(self, caplog):
        session = _Session([_constraint("vulnerability_key", ["Vulnerability"], ["cve_id"])], fail_read=True)
        with caplog.at_level(logging.WARNING, logger="neo4j_client"):
            assert nc.Neo4jClient._drop_obsolete_constraints(session) == 1
        assert _drops(session) == []
        assert "[SCHEMA] could not read the constraints to drop" in caplog.text

    def test_a_failed_drop_counts_one_error(self, caplog):
        session = _Session(
            [_constraint("vulnerability_key", ["Vulnerability"], ["cve_id"])], fail_drop=("vulnerability_key",)
        )
        with caplog.at_level(logging.WARNING, logger="neo4j_client"):
            assert nc.Neo4jClient._drop_obsolete_constraints(session) == 1
        assert "[SCHEMA] could not drop constraint vulnerability_key" in caplog.text

    def test_create_constraints_reads_first_and_counts_a_failed_read(self):
        client = nc.Neo4jClient.__new__(nc.Neo4jClient)
        session = _Session(fail_read=True)
        client.driver = _Driver(session)
        _, errors = client.create_constraints()
        assert errors == 1
        assert session.statements[0] == cs.OBSOLETE_CONSTRAINTS_QUERY
        assert not any(":Vulnerability)" in s for s in session.statements if s.startswith("CREATE CONSTRAINT"))

    def test_create_constraints_drops_the_old_key_before_any_create(self):
        client = nc.Neo4jClient.__new__(nc.Neo4jClient)
        session = _Session([_constraint("vulnerability_key", ["Vulnerability"], ["cve_id"])])
        client.driver = _Driver(session)
        _, errors = client.create_constraints()
        assert errors == 0
        drop = session.statements.index("DROP CONSTRAINT vulnerability_key IF EXISTS")
        first_create = next(i for i, s in enumerate(session.statements) if s.startswith("CREATE CONSTRAINT"))
        assert drop < first_create
        assert session.statements.count("DROP CONSTRAINT vulnerability_key IF EXISTS") == 1


# --------------------------------------------------------------------------- #
# Check vulnerability_schema
# --------------------------------------------------------------------------- #

_OLD_KEY = _constraint("vulnerability_key", ["Vulnerability"], ["cve_id"])
_OLD_KEY_INDEX = _index("vulnerability_key", ["cve_id"])
_NO_NODES = {"nodes": 0, "edgeguard_created": 0, "edgeguard_enriched": 0}


class TestVulnerabilitySchemaVerdict:
    def test_a_graph_an_older_build_set_up_fails_on_the_old_key(self):
        """The test instance of 2026-11-28: the old key with its own index, no ``vulnerability_cve``, no node. The
        constraint's own index is a RANGE index on cve_id, so only the key fails."""
        ok, detail = cs.vulnerability_schema_verdict([_OLD_KEY_INDEX], [_OLD_KEY], _NO_NODES)
        assert ok is False
        assert len(detail["problems"]) == 1 and "EdgeGuard's old key" in detail["problems"][0]
        assert detail["cve_id_indexes"] == ["vulnerability_key"]
        assert "create_constraints" in detail["hint"]

    def test_the_upgraded_schema_passes(self):
        ok, detail = cs.vulnerability_schema_verdict([_index("vulnerability_cve", ["cve_id"])], [], _NO_NODES)
        assert ok is True
        assert detail["problems"] == [] and "hint" not in detail
        assert detail["cve_id_indexes"] == ["vulnerability_cve"] and detail["judged_nodes"] == 0

    def test_a_partner_constraint_under_another_name_serves_and_is_listed(self):
        partner = _constraint("finding_cve", ["Vulnerability"], ["cve_id"])
        ok, detail = cs.vulnerability_schema_verdict([_index("finding_cve", ["cve_id"])], [partner], _NO_NODES)
        assert ok is True
        assert detail["other_constraints"] == [f"finding_cve: {UNIQ} on ['Vulnerability'] ['cve_id']"]

    def test_the_old_name_in_the_partners_shape_passes(self):
        partner = _constraint("vulnerability_key", ["Vulnerability"], ["finding_id"])
        ok, detail = cs.vulnerability_schema_verdict([_index("vulnerability_cve", ["cve_id"])], [partner], _NO_NODES)
        assert ok is True and len(detail["other_constraints"]) == 1

    @pytest.mark.parametrize(
        "index",
        [
            _index("partner_cve", ["cve_id"]),  # a partner's own index
            _index("finding_key", ["cve_id", "host"]),  # cve_id first
            _index("vulnerability_cve", ["cve_id"], kind="range"),
        ],
    )
    def test_any_online_range_index_with_cve_id_first_serves(self, index):
        assert cs.vulnerability_schema_verdict([index], [], _NO_NODES)[0] is True

    @pytest.mark.parametrize(
        "index",
        [
            _index("vulnerability_cve", ["cve_id"], state="POPULATING"),
            _index("vulnerability_cve", ["cve_id"], state="FAILED"),
            _index("vulnerability_cve", ["cve_id"], kind="TEXT"),
            _index("vulnerability_cve", ["host", "cve_id"]),
            _index("vulnerability_cve", ["uuid"]),
            _index("vulnerability_cve", ["cve_id"], labels=["CVE"]),
            _index("vulnerability_cve", []),
        ],
    )
    def test_no_serving_index_fails(self, index):
        ok, detail = cs.vulnerability_schema_verdict([index], [], _NO_NODES)
        assert ok is False
        assert detail["problems"][0].startswith("no ONLINE RANGE index on Vulnerability with cve_id first")

    def test_a_populating_index_is_named(self):
        _, detail = cs.vulnerability_schema_verdict(
            [_index("vulnerability_cve", ["cve_id"], "POPULATING")], [], _NO_NODES
        )
        assert "(vulnerability_cve: POPULATING)" in detail["problems"][0]

    def test_no_index_at_all_fails(self):
        assert cs.vulnerability_schema_verdict([], [], _NO_NODES)[0] is False

    def test_an_edgeguard_node_fails(self):
        ok, detail = cs.vulnerability_schema_verdict(
            [_index("vulnerability_cve", ["cve_id"])], [], {"nodes": 5, "edgeguard_created": 2, "edgeguard_enriched": 0}
        )
        assert ok is False
        assert detail["problems"] == ["2 Vulnerability node(s) with edgeguard_managed = true; EdgeGuard creates none"]
        assert "clear_neo4j.py --label Vulnerability" in detail["hint"]

    def test_partner_findings_pass(self):
        ok, detail = cs.vulnerability_schema_verdict(
            [_index("vulnerability_cve", ["cve_id"])],
            [],
            {"nodes": 40, "edgeguard_created": 0, "edgeguard_enriched": 0},
        )
        assert ok is True and detail["judged_nodes"] == 40

    @pytest.mark.parametrize(
        "row", [{}, {"nodes": 1}, {"nodes": None, "edgeguard_created": 0}, {"nodes": True, "edgeguard_created": 0}]
    )
    def test_a_missing_count_fails(self, row):
        ok, detail = cs.vulnerability_schema_verdict([_index("vulnerability_cve", ["cve_id"])], [], row)
        assert ok is False and detail["problems"] == ["the Vulnerability node count is missing"]

    def test_every_clause_at_once(self):
        ok, detail = cs.vulnerability_schema_verdict([], [_OLD_KEY], {"nodes": 1, "edgeguard_created": 1})
        assert ok is False and len(detail["problems"]) == 3

    def test_the_queries_read_the_label(self):
        assert cs.vulnerability_params() == {"label": "Vulnerability"}
        for query in (cs.VULNERABILITY_CONSTRAINTS_QUERY, cs.VULNERABILITY_INDEXES_QUERY):
            assert "$label IN labelsOrTypes" in query and "labelsOrTypes AS labels" in query
        assert "entityType = 'NODE'" in cs.VULNERABILITY_INDEXES_QUERY
        assert "v.edgeguard_managed = true" in cs.VULNERABILITY_NODES_QUERY


def test_validate_does_not_judge_findings_as_edgeguard_nodes():
    """``edgeguard validate`` neither requires the label (EdgeGuard creates no finding) nor warns about a partner
    finding without the ownership marker."""
    text = (Path(__file__).resolve().parent.parent / "src" / "edgeguard.py").read_text()
    start = text.index("def cmd_validate")
    block = text[start : text.index("\ndef ", start + 1)]
    assert "n:Indicator OR n:CVE OR n:Malware" in block and '"Indicator",' in block
    assert '"Vulnerability"' not in block and "n:Vulnerability" not in block


# --------------------------------------------------------------------------- #
# The compound keys of v2026.3.28 (2026-11-28): dropped by shape, the live keys never
# --------------------------------------------------------------------------- #

_COMPOUND = {
    "cve_key": ("CVE", ("cve_id", "tag")),
    "indicator_key": ("Indicator", ("indicator_type", "value", "tag")),
    "malware_key": ("Malware", ("name", "tag")),
    "actor_key": ("ThreatActor", ("name", "tag")),
    "technique_key": ("Technique", ("mitre_id", "tag")),
    "tactic_key": ("Tactic", ("mitre_id", "tag")),
    "campaign_key": ("Campaign", ("name", "tag")),
    "cvssv2_key": ("CVSSv2", ("cve_id", "tag")),
    "cvssv30_key": ("CVSSv30", ("cve_id", "tag")),
    "cvssv31_key": ("CVSSv31", ("cve_id", "tag")),
    "cvssv40_key": ("CVSSv40", ("cve_id", "tag")),
}


def _declared():
    src = inspect.getsource(nc.Neo4jClient.create_constraints)
    return {
        name: (label, [p.strip().split(".", 1)[1] for p in props.split(",")])
        for name, label, props in re.findall(
            r"CREATE CONSTRAINT (\w+) IF NOT EXISTS FOR \(\w+:(\w+)\) REQUIRE \(([^)]*)\) IS UNIQUE", src
        )
    }


class TestCompoundKeys:
    def test_the_table_holds_exactly_the_old_shapes(self):
        """The shapes of v2026.3.28 (13ce3e45). ``tool_key`` came on 2026-03-31 with its single key and never had
        another, so it has no entry."""
        table = {k: v for k, v in cs.OBSOLETE_CONSTRAINT_SHAPES.items() if k != "vulnerability_key"}
        assert table == {name: (shape,) for name, shape in _COMPOUND.items()}
        assert "tool_key" not in cs.OBSOLETE_CONSTRAINT_SHAPES

    def test_each_name_is_declared_with_its_single_key(self):
        declared = _declared()
        for name, (label, props) in _COMPOUND.items():
            assert declared[name] == (label, [p for p in props if p != "tag"]), name

    def test_no_live_key_is_dropped_by_name(self):
        src = inspect.getsource(nc.Neo4jClient.create_constraints)
        by_name = set(re.findall(r"DROP CONSTRAINT (\w+) IF EXISTS", src))
        assert not by_name & set(_declared()), sorted(by_name & set(_declared()))
        assert by_name == {
            "device_key",
            "networkservice_key",
            "softwareversion_key",
            "application_key",
            "role_key",
            "user_key",
        }

    @pytest.mark.parametrize("name", sorted(_COMPOUND))
    def test_the_old_shape_is_dropped_and_the_live_one_kept(self, name):
        label, props = _COMPOUND[name]
        old = _constraint(name, [label], list(props))
        live = _constraint(name, [label], [p for p in props if p != "tag"])
        session = _Session([old])
        assert nc.Neo4jClient._drop_obsolete_constraints(session) == 0
        assert _drops(session) == [f"DROP CONSTRAINT {name} IF EXISTS"]
        session = _Session([live])
        assert nc.Neo4jClient._drop_obsolete_constraints(session) == 0
        assert _drops(session) == []

    def test_a_setup_on_the_live_schema_drops_nothing_of_it(self):
        client = nc.Neo4jClient.__new__(nc.Neo4jClient)
        rows = [_constraint(n, [lbl], props) for n, (lbl, props) in _declared().items()]
        session = _Session(rows)
        client.driver = _Driver(session)
        assert client.create_constraints()[1] == 0
        dropped = {s.split()[2] for s in _drops(session)}
        assert not dropped & set(_declared()), dropped


class _FailingCreateSession(_Session):
    def run(self, query, parameters=None, **kwargs):
        if query.startswith("CREATE CONSTRAINT cve_key "):
            raise nc.neo4j_exceptions.DatabaseError("Neo.DatabaseError.Schema.ConstraintCreationFailed")
        return super().run(query, parameters, **kwargs)


def test_a_constraint_neo4j_cannot_create_counts_as_an_error(caplog):
    """A DatabaseError on CREATE (``ConstraintCreationFailed``: nodes that break the key) is an error and a WARNING;
    until 2026-11-28 it counted as a success at DEBUG, so a lost key went unnoticed."""
    client = nc.Neo4jClient.__new__(nc.Neo4jClient)
    session = _FailingCreateSession([])
    client.driver = _Driver(session)
    with caplog.at_level(logging.WARNING, logger="neo4j_client"):
        made, errors = client.create_constraints()
    assert errors == 1 and made == len(_declared()) - 1
    assert "[SCHEMA] constraint not created: CREATE CONSTRAINT cve_key" in caplog.text
