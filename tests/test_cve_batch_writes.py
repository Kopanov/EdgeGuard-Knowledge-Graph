"""The batched CVE write (2026-11): ``Neo4jClient.merge_cves_batch`` and the sync's use of it.

Until 2026-11 the sync wrote each CVE with ``merge_cve``: a read and five to nine auto-commit statements per CVE
(about 8 NVD CVEs per second in the 7-day baseline of 2026-11-01 on the test instance, which put the full sync of a
730-day MISP at about 5.7 h, about 5.2 h of it CVEs, against the 6 h limit of ``full_neo4j_sync``).
``merge_cves_batch`` writes up to ``CVE_BATCH_SIZE`` CVEs in one transaction of one UNWIND statement per write, from
rows holding the values ``merge_cve`` gives its statements.

This module checks, without a database, that each row holds exactly those values for every real record of the
fixtures (``TestRowsAreMergeCveParameters``), that the node statement assigns each property in the clause the single
write uses, the statements and the one explicit transaction a batch sends, its retry and its fallback to ``merge_cve``
(``tests/fake_bolt.py``), how a fallback is counted and logged (stats, metric, ``[NEO4J-TIMEOUT]``), and the sync's
accounting and run summary. That the statements leave the graph as ``merge_cve`` leaves it is shown on a real Neo4j
by ``tests/test_cve_batch_sync_neo4j.py``.
"""

from __future__ import annotations

import copy
import inspect
import json
import logging
import re
import sys
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from unittest.mock import MagicMock, patch

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from fake_bolt import FakeBolt, count, fail  # noqa: E402

import link_records  # noqa: E402
import neo4j_client as nc  # noqa: E402
import node_view  # noqa: E402
from collectors.misp_writer import MISPWriter  # noqa: E402
from collectors.nvd_collector import NVDCollector  # noqa: E402
from run_misp_to_neo4j import MISPToNeo4jSync  # noqa: E402

DEADLOCK = "Neo.TransientError.Transaction.DeadlockDetected"  # retryable
TYPE_ERROR = "Neo.ClientError.Statement.TypeError"  # terminal

BATCH_NODE = "MERGE (n:CVE {cve_id: row.cve_id})"
SINGLE_NODE = "MERGE (n:CVE {cve_id: $cve_id})"
BATCH_SCORE = "UNWIND $cve_ids AS cve_id\nMATCH (c:CVE"
BATCH_AUDIT = "MATCH (n:CVE {cve_id: cve_id})\nRETURN"
BATCH_SOURCED_FROM = "MERGE (n)-[r:SOURCED_FROM {edgeguard_managed: true}]->(s)"


# ---------------------------------------------------------------------------------------------- real records
def _nvd_items() -> List[Dict[str, Any]]:
    """The sync's items of the NVD fixture: NVD API records -> NVDCollector -> MISPWriter -> parse_attribute."""
    records = json.loads((TESTS / "fixtures" / "nvd_cve_batch_2026_11_01.json").read_text())["nvd"]
    collector = NVDCollector.__new__(NVDCollector)
    collector.base_url, collector.api_key, collector._api_key_rejected = "http://fake", "k", False
    collector.tag = collector.source_name = "nvd"
    collector.misp_writer, collector.circuit_breaker = MagicMock(), MagicMock()
    with (
        patch.object(NVDCollector, "_fetch_modified_cves", return_value=(list(records.values()), True)),
        patch.object(NVDCollector, "check_service_available", return_value=True),
    ):
        items = collector.collect(limit=None, push_to_misp=False, baseline=False)
    writer, syncer = MISPWriter.__new__(MISPWriter), MISPToNeo4jSync(neo4j_client=MagicMock())
    event = {"id": "501", "info": "EdgeGuard-nvd-2026-11-01", "Tag": []}
    parsed = []
    for item in items:
        attribute = writer.create_vulnerability_attribute(item)
        attribute.update(uuid=str(uuid.uuid5(uuid.NAMESPACE_URL, item["cve_id"])), event_id="501", timestamp="1")
        parsed.append(syncer.parse_attribute(attribute, event))
    return parsed


def _hosted_items() -> List[Dict[str, Any]]:
    """The sync's items of the CVE attributes of the hosted MISP in the fixtures (NVD, KEV, CISA ICS, OTX)."""
    syncer = MISPToNeo4jSync(neo4j_client=MagicMock())
    items = []
    for path in (
        TESTS / "test_cvss_real_payloads.json",
        TESTS / "fixtures" / "nvd_incremental_2026_10_14.json",
        TESTS / "fixtures" / "kev_revisions_2026_10_16.json",
    ):
        for attribute in json.loads(path.read_text())["misp"].values():
            event = attribute.get("_event") or {}
            item = syncer.parse_attribute(
                {k: v for k, v in attribute.items() if k != "_event"},
                {"id": attribute.get("event_id"), "info": event.get("info", ""), "Tag": []},
            )
            if item:
                items.append(item)
    return items


def _source_text_items() -> List[Dict[str, Any]]:
    """2026-11-28: the sync's items of the NVD and KEV records with the source facts of 2026-11-07
    (``cve_source_text_2026_11_07.json``, ``nvd_cve_2023_44487_2026_11_07.json``: NVDCollector or CISACollector ->
    MISPWriter -> parse_attribute) and of the real attributes of the test MISP (NVD, KEV, CISA ICS and OTX, read on
    2026-11-28, ``misp_cve_attack_attributes_2026_11_28.json``)."""
    from collectors.cisa_collector import CISACollector

    fixture = json.loads((TESTS / "fixtures" / "cve_source_text_2026_11_07.json").read_text(encoding="utf-8"))
    largest = json.loads((TESTS / "fixtures" / "nvd_cve_2023_44487_2026_11_07.json").read_text(encoding="utf-8"))
    live = json.loads((TESTS / "fixtures" / "misp_cve_attack_attributes_2026_11_28.json").read_text(encoding="utf-8"))
    writer, syncer = MISPWriter.__new__(MISPWriter), MISPToNeo4jSync(neo4j_client=MagicMock())
    nvd = NVDCollector.__new__(NVDCollector)
    nvd.tag = nvd.source_name = "nvd"
    kev = CISACollector.__new__(CISACollector)
    kev.tag = "cisa_kev"
    items = []
    for item, event in [
        (nvd._vulnerability_item(r), {"id": "601", "info": "EdgeGuard-nvd-2026-11-07", "Tag": []})
        for r in fixture["nvd"] + largest["nvd"]
    ] + [(kev._kev_item(e), {"id": "602", "info": "EdgeGuard-cisa_kev-2026-11-07", "Tag": []}) for e in fixture["kev"]]:
        attribute = writer.create_vulnerability_attribute(dict(item))
        attribute.update(uuid=str(uuid.uuid5(uuid.NAMESPACE_URL, event["id"] + item["cve_id"])), event_id=event["id"])
        attribute["timestamp"] = "1"
        items.append(syncer.parse_attribute(attribute, event))
    for row in live["attributes"]:
        attribute = dict(row["attribute"])
        if attribute.get("type") != "vulnerability":
            continue
        event = attribute.pop("Event")
        items.append(syncer.parse_attribute(attribute, {"id": event["id"], "info": event["info"], "Tag": []}))
    return items


@pytest.fixture(scope="module")
def real_items() -> List[Dict[str, Any]]:
    items = _nvd_items() + _hosted_items() + _source_text_items()
    # A caller other than the sync may pass a source list and a tag of its own (the sync's are the source id).
    return items + [dict(items[0], source=["alienvault_otx", "nvd"], tag="otx")]


# ---------------------------------------------------------------------------------------------- 1. the rows
class _Recorder:
    """A driver whose sessions record every statement and its parameters (no database)."""

    def __init__(self):
        self.calls: List[Tuple[str, Dict[str, Any]]] = []

    def session(self, *_a, **_k):
        recorder = self

        class _Result:
            def single(self):
                return None

            def consume(self):
                return MagicMock()

        class _Session:
            def run(self, query, *_a, **params):
                params.pop("timeout", None)
                recorder.calls.append((str(query), params))
                return _Result()

            def __enter__(self):
                return self

            def __exit__(self, *_a):
                return False

        return _Session()


def _merge_cve_parameters(data: Dict[str, Any], source_id: str) -> Dict[str, Any]:
    """The parameters of each statement ``merge_cve`` sends for the record, by statement."""
    client = nc.Neo4jClient.__new__(nc.Neo4jClient)
    client.driver = _Recorder()
    assert client.merge_cve(copy.deepcopy(data), source_id=source_id) is True
    found: Dict[str, Any] = {"cvss": {}}
    for query, params in client.driver.calls:
        if SINGLE_NODE in query:
            found["node"] = params
        elif "MERGE (n)-[r:SOURCED_FROM {edgeguard_managed: true}]->(s)" in query:
            found["edge"] = params
        elif "AS nvd_only" in query:
            found["nvd"] = params
        elif "AS kev_only" in query:
            found["kev"] = params
        elif "AS cwe_names_follow" in query:
            found["cwe_names"] = params
        elif "MERGE (n:CVSSv" in query:
            label = query.split("MERGE (n:", 1)[1].split(" ", 1)[0]
            found["cvss"][label] = params
    return found


def _single_node_statements(real_items: List[Dict[str, Any]], source_id: str, records: bool = True) -> Tuple[str, str]:
    """The node statement and the read before it that ``merge_cve`` sends for a real record given every property
    ``merge_cve`` writes (TLP, a MISP attribute id, a description and each of ``_CVE_NODE_PROPS``); *records*: with the
    item's record entries, as the sync sends it, or without, as another writer does (2026-12-24)."""
    data = dict(real_items[0], tlp="amber", misp_attribute_id="9", description="text", known_ransomware_use="Known")
    for prop in nc._CVE_NODE_PROPS:
        if not data.get(prop):
            data[prop] = ["x"] if prop in nc._NVD_OWNED_CVE_LISTS + ("status",) else "2026-10-01"
    if not records:
        data.pop("records")
        data["tlp"] = "green"  # judged by its own level, without records
    client = nc.Neo4jClient.__new__(nc.Neo4jClient)
    client.driver = _Recorder()
    client.merge_cve(data, source_id=source_id)
    (single,) = [q for q, _ in client.driver.calls if SINGLE_NODE in q]
    (read,) = [q for q, _ in client.driver.calls if "as existing_confidence" in q]
    return single, read


def _assignment_clauses(statement: str) -> Dict[str, set]:
    """For each node property a statement assigns (``n.<prop> = …`` as an item of a ``SET`` list), the clauses
    that assign it: ``ON CREATE SET``, ``ON MATCH SET`` or ``SET`` (every write; the ``SET`` after ``WITH`` too).
    A comparison inside an expression (``n.cwe = ''``) is not an item, so it is not counted."""
    text = re.sub(r"//[^\n]*", "", statement)  # comments
    keywords = list(re.finditer(r"ON CREATE SET|ON MATCH SET|\bSET\b|\bWITH\b", text))
    clauses: Dict[str, set] = {}
    for keyword, following in zip(keywords, keywords[1:] + [None], strict=True):
        if keyword.group() == "WITH":
            continue
        segment = text[keyword.start() : following.start() if following else len(text)]
        for prop in re.findall(r"(?:\bSET\s+|,\s*)n\.(\w+)\s*=", segment):
            clauses.setdefault(prop, set()).add(keyword.group())
    return clauses


class TestRowsAreMergeCveParameters:
    """For every real record, the batch's rows (``_prepare_cve_write``) hold the values ``merge_cve`` passes its
    statements: the node's (its set and filled properties, TLP and ranked description included), the
    ``SOURCED_FROM`` edge's, each CVSS sub-node's and NVD's data."""

    def test_every_record(self, real_items):
        assert len(real_items) > 70
        for item in real_items:
            source_id = item.get("tag", "misp")
            single = _merge_cve_parameters(item, source_id)
            row = nc._prepare_cve_write(copy.deepcopy(item), source_id)
            assert row is not None, item["cve_id"]

            node = dict(single["node"])
            expected_node = {
                "open": node_view.values_open(item),
                "create_tlp": node.pop("create_tlp", None),
                "cve_id": node.pop("cve_id"),
                "node_uuid": node.pop("node_uuid"),
                "confidence": node.pop("confidence"),
                "source_array": node.pop("source_array"),
                "zone": node.pop("zone"),
                "tag_array": node.pop("tag_array"),
                "tag_value": node.pop("tag_value"),
                "source_id": node.pop("source_id"),
                "misp_event_id": node.pop("misp_event_id", None),
                "misp_attribute_id": node.pop("misp_attribute_id", None),
                "tlp": node.pop("tlp", None),
                "description": node.pop("ranked_description", None),
                "description_source": node.pop("ranked_description_source", None),
                "description_rank": node.pop("ranked_description_rank", None),
                "description_truncated": node.pop("ranked_description_truncated", None),
                "description_length": node.pop("ranked_description_length", None),
                "fill_props": {k[len("fill_") :]: node.pop(k) for k in list(node) if k.startswith("fill_")},
            }
            expected_node["set_props"] = node  # what is left: the properties the record sets
            assert row["node"] == expected_node, item["cve_id"]
            assert set(node) <= set(nc._CVE_NODE_PROPS)
            # (2026-12-20, S2c follow-up: the entry form's parameters are the statement's, not the row's)
            single_edge = {k: v for k, v in single["edge"].items() if k not in link_records.ENTRY_PARAMS}
            assert row["edge"] == single_edge, item["cve_id"]
            assert {label: {**r["cvss"], **{k: v for k, v in r.items() if k != "cvss"}} for label, r in row["cvss"].items()} == single["cvss"]  # fmt: skip
            assert row["nvd"] == single.get("nvd"), item["cve_id"]
            # 2026-11-28: KEV's own facts and the CWE names, each the parameters of the single write's statement.
            assert row["kev"] == single.get("kev"), item["cve_id"]
            assert row["cwe_names"] == single.get("cwe_names"), item["cve_id"]
            if row["nvd"] is not None:
                assert set(nc._NVD_ONLY_CVE_PROPS) | {"cwe_names"} <= set(row["nvd"]), item["cve_id"]

    def test_the_records_cover_what_a_row_can_carry(self, real_items):
        """Not vacuous: the records set and fill properties, carry TLP, descriptions of several sources, every
        CVSS version and NVD's data with SSVC."""
        rows = [nc._prepare_cve_write(copy.deepcopy(i), i.get("tag", "misp")) for i in real_items]
        assert any(r["node"]["fill_props"] for r in rows) and any(r["node"]["set_props"] for r in rows)
        assert any(r["node"]["create_tlp"] for r in rows)
        assert {r["node"]["description_source"] for r in rows} >= {"nvd", "cisa_kev", "cisa_ics"}
        assert {label for r in rows for label in r["cvss"]} == {"CVSSv40", "CVSSv31", "CVSSv30", "CVSSv2"}
        assert any(r["nvd"] and r["nvd"]["ssvc_exploitation"] for r in rows)
        assert any("status" in r["node"]["set_props"] for r in rows)

    def test_the_records_cover_the_source_facts(self, real_items):
        """2026-11-28: not vacuous for the source facts either: rows with each tagged list and a list cut at its cap
        (CVE-2014-6271's 15 Exploit URLs, CVE-2023-44487's 22 Patch URLs), ranked reference URLs cut at 10, CWE names,
        KEV's notes, a KEV short description cut at 500, a cut description and a scorer; and every real record of
        NVD, KEV, CISA ICS and OTX batches."""
        rows = {i["cve_id"] + "|" + i["tag"]: nc._prepare_cve_write(copy.deepcopy(i), i["tag"]) for i in real_items}
        assert all(row is not None for row in rows.values())
        assert {key.split("|")[1] for key in rows} >= {"nvd", "cisa_kev", "cisa_ics", "alienvault_otx"}
        nvd = [r["nvd"] for r in rows.values() if r["nvd"]]
        kev = [r["kev"] for r in rows.values() if r["kev"]]
        assert any(r["exploit_urls"] for r in nvd) and any(r["advisory_urls"] for r in nvd)
        assert rows["CVE-2014-6271|nvd"]["nvd"]["exploit_urls_truncated"] is True
        assert rows["CVE-2023-44487|nvd"]["nvd"]["patch_urls_truncated"] is True
        assert any(r["reference_urls_truncated"] for r in nvd) and any(r["cna_products"] for r in nvd)
        assert any(r["cwe_names"] for r in nvd) and any(
            r["cwe_names"]["cwe_names"] for r in rows.values() if r["cwe_names"]
        )
        assert any(r["cisa_notes"] for r in kev) and any(r["cisa_short_description_truncated"] for r in kev)
        assert any(r["node"]["description_truncated"] for r in rows.values())
        assert any(c["scored_by"] for r in rows.values() for c in r["cvss"].values())
        # ICS and OTX records carry no NVD-only or KEV-only fact; KEV records no NVD-only one.
        for key, row in rows.items():
            source = key.split("|")[1]
            if source in ("cisa_ics", "alienvault_otx", "cisa_kev"):
                assert row["nvd"] is None, key
            assert (row["kev"] is not None) is (source == "cisa_kev"), key

    @pytest.mark.parametrize("level", ["amber", "red"])
    def test_a_restricted_record_gives_the_node_and_its_sub_nodes_no_value(self, real_items, level):
        """The values of a record above green stay on its own edge: in a row or a statement of the node, its CVSS
        nodes, NVD's or KEV's facts, they would show on a node an open record of the CVE shares."""
        carried = set()
        for item in real_items:
            source_id = item.get("tag", "misp")
            open_row = nc._prepare_cve_write(copy.deepcopy(item), source_id)
            carried |= {key for key in ("cvss", "nvd", "kev", "cwe_names") if open_row[key]}
            carried |= {key for key in ("set_props", "fill_props", "description") if open_row["node"][key]}
            restricted = dict(item, tlp=level, records=[dict(r, l=level) for r in item["records"]])
            row = nc._prepare_cve_write(copy.deepcopy(restricted), source_id)
            node = row["node"]
            assert (node["open"], node["create_tlp"]) == (False, level), item["cve_id"]
            assert (node["set_props"], node["fill_props"], node["description"]) == ({}, {}, None), item["cve_id"]
            assert (row["cvss"], row["nvd"], row["kev"], row["cwe_names"]) == ({}, None, None, None), item["cve_id"]
            # The single write: the node and the record's own edge, no sub-write and no property of the record.
            single = _merge_cve_parameters(restricted, source_id)
            assert set(single) == {"node", "edge", "cvss"} and single["cvss"] == {}, item["cve_id"]
            props = {key.removeprefix("fill_") for key in single["node"]}
            assert not props & set(nc._CVE_NODE_PROPS), item["cve_id"]
            assert "ranked_description" not in props, item["cve_id"]
        assert carried == {"cvss", "nvd", "kev", "cwe_names", "set_props", "fill_props", "description"}

    def test_raw_data_holds_no_derived_source_fact(self, real_items):
        """2026-11-28 (B59): both paths build the same ``SOURCED_FROM.raw_data`` (``test_every_record``), the record
        without ``cve_source_facts.CVE_SOURCE_FACT_KEYS``: the node holds those facts, MISP the source. One constant
        serves both writers, and the records carry the facts it names."""
        import inspect as _inspect

        carried = set()
        for item in real_items:
            carried |= set(item) & set(nc.CVE_SOURCE_FACT_KEYS)
            row = nc._prepare_cve_write(copy.deepcopy(item), item.get("tag", "misp"))
            raw = json.loads(row["edge"]["raw_data"])
            assert not set(raw) & set(nc.CVE_SOURCE_FACT_KEYS), item["cve_id"]
            assert "version_constraints" not in raw and "reference_urls" in raw
        assert carried >= {"nvd_vuln_status", "exploit_urls", "cwe_names", "kev_record", "cvss_scorers", "cisa_notes"}
        for writer in (nc.Neo4jClient.merge_cve, nc._prepare_cve_write):
            assert "CVE_SOURCE_FACT_KEYS" in _inspect.getsource(writer), writer.__name__

    def test_cve_node_props_lists_every_property_the_records_give(self, real_items):
        for item in real_items:
            for source_id in (item.get("tag", "misp"), "cisa_kev", "nvd", "alienvault_otx"):
                extra, fill = nc._cve_node_props(dict(item), source_id)
                assert set(extra) | set(fill) <= set(nc._CVE_NODE_PROPS)

    @pytest.mark.parametrize("source_id", ["nvd", "cisa_kev", "alienvault_otx"])
    def test_the_node_statement_assigns_what_the_single_write_assigns(self, real_items, source_id):
        """The batch's node statement is written for CVEs (a CASE per row where ``merge_node_with_source`` adds a
        clause per record), so a property the single write gains must reach it too: for a record carrying every
        property ``merge_cve`` writes, both statements assign the same node properties, and the read before the
        write returns the same ones."""
        single, read = _single_node_statements(real_items, source_id)
        bare, _read = _single_node_statements(real_items, source_id, records=False)

        def assigned(statement: str) -> set:
            return set(re.findall(r"\bn\.(\w+)\s*=", statement))

        # One batch statement serves both sorts of rows; a record's tags are the node compile's (``node_view``).
        assert assigned(nc._CVE_BATCH_NODE_QUERY) == assigned(single) | assigned(bare)
        assert assigned(bare) - assigned(single) == {"tag"}
        assert {"tlp", "misp_attribute_ids", "description", *nc._CVE_NODE_PROPS} <= assigned(single)
        assert set(re.findall(r"\bn\.(\w+)", nc._CVE_BATCH_AUDIT_QUERY)) == set(re.findall(r"\bn\.(\w+)", read))

    @pytest.mark.parametrize("source_id", ["nvd", "cisa_kev", "alienvault_otx"])
    def test_each_property_is_assigned_in_the_clause_the_single_write_uses(self, real_items, source_id):
        """2026-11: where a property is assigned matters as much as that it is: ``first_imported_at`` is set when
        the node is created only, ``last_updated`` on every write. Both statements give each property the same
        clauses (``ON CREATE SET``, ``ON MATCH SET`` or ``SET``, which runs on every write)."""
        single, _read = _single_node_statements(real_items, source_id)
        bare, _read = _single_node_statements(real_items, source_id, records=False)
        batch = _assignment_clauses(nc._CVE_BATCH_NODE_QUERY)
        # Of these, only a write with records sets the mark in ``SET`` too (``node_view.unjudged_item``).
        assert _assignment_clauses(bare) == {**batch, "edgeguard_enriched": {"ON MATCH SET"}}
        assert batch == {**_assignment_clauses(single), "tag": {"SET"}}
        # The write-time stamps of the node, named: what the parity test on a real Neo4j compares by presence only.
        assert batch["first_imported_at"] == {"ON CREATE SET"}
        assert batch["last_updated"] == {"SET"}
        # Not vacuous: the split finds the create-only, match-only and every-write items of the statement.
        assert {p for p, c in batch.items() if c == {"ON CREATE SET"}} == {
            "first_imported_at",
            "edgeguard_managed",
            "active",
        }
        assert batch["edgeguard_enriched"] == {"ON MATCH SET", "SET"} and batch["uuid"] == {"ON CREATE SET", "SET"}
        assert {"confidence_score", "source", "tlp", "description", *nc._CVE_NODE_PROPS} <= {
            p for p, c in batch.items() if c == {"SET"}
        }

    @pytest.mark.parametrize(
        "change",
        [
            {"cve_id": None, "value": None, "type": "vulnerability"},  # no resolvable CVE id
            {"cvss_v31_data": "CVSS:3.1/AV:N"},  # a payload that is not a dict
            {"cvss_v31_data": {"base_score": 9.8, "uuid": "x"}},  # a payload naming a parameter
            {"cvss_v31_data": {"base_score": 9.8, "self": "x"}},  # an argument of session.run (2026-11)
            {"cvss_v31_data": {"base score": 9.8}},  # not a property name
            {"cvss_v31_data": {"base_score": 9.8, "base_severity\n": "CRITICAL"}},  # a name ending in a newline
        ],
    )
    def test_a_record_the_batch_does_not_write_as_merge_cve_gets_no_row(self, real_items, change):
        item = dict(real_items[0], **change)
        assert nc._prepare_cve_write(item, "nvd") is None


# ---------------------------------------------------------------------------------------------- 2. the writes
@pytest.fixture(autouse=True)
def _no_waiting(monkeypatch):
    monkeypatch.setattr(nc.time, "sleep", lambda *_a, **_k: None)


@pytest.fixture
def bolt():
    opened = []

    def start(*rules):
        server = FakeBolt(list(rules))
        client = nc.Neo4jClient(uri=server.uri, user="neo4j", password="pw")
        opened.append((server, client))
        assert client.connect() is True
        return server, client

    yield start
    for server, client in opened:
        client.close()
        server.close()


def _cve(n: int, **extra) -> Dict[str, Any]:
    return {
        "type": "vulnerability",
        "cve_id": f"CVE-2026-{1000 + n}",
        "tag": "nvd",
        "zone": ["global"],
        "nvd_record": True,
        "misp_event_id": "501",
        "cwe": ["CWE-79"],
        "cvss_v31_data": {"vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "base_score": 9.8},
        **extra,
    }


def _records(*items: Dict[str, Any]) -> List[Tuple[Dict[str, Any], str]]:
    return [(item, item.get("tag", "misp")) for item in items]


def _transactions(events: List[Tuple[str, Any]]) -> Tuple[List[Tuple[Dict[str, Any], List[str], str]], List[str]]:
    """The explicit transactions in ``FakeBolt.events``, each as ``(BEGIN's extra, its statements, how it ended)``
    (``COMMIT``, ``ROLLBACK``, or ``RESET``, with which the driver ends a transaction a statement of which failed),
    and the statements run outside a transaction (auto-commit)."""
    transactions: List[Tuple[Dict[str, Any], List[str], str]] = []
    auto_commit: List[str] = []
    current = None
    for name, payload in events:
        if name == "BEGIN":
            current = (payload or {}, [])
        elif name == "RUN" and current is not None:
            current[1].append(payload)
        elif name == "RUN":
            auto_commit.append(payload)
        elif current is not None:  # COMMIT, ROLLBACK, RESET
            transactions.append((current[0], current[1], name))
            current = None
    assert current is None, "a transaction was left open"
    return transactions, auto_commit


def _fallback_count(reason: str) -> float:
    """``edgeguard_neo4j_cve_batch_fallback_total{reason}`` as the metrics endpoint reports it."""
    from prometheus_client import REGISTRY

    return REGISTRY.get_sample_value("edgeguard_neo4j_cve_batch_fallback_total", {"reason": reason}) or 0.0


FALLBACK_REASONS = ("non_retryable", "retries_exhausted", "batch_writer_error")
TIMED_OUT = "Neo.ClientError.Transaction.TransactionTimedOutClientConfiguration"


class TestOneTransactionPerBatch:
    def test_a_batch_is_one_statement_per_write(self, bolt):
        server, client = bolt()
        records = _records(_cve(1), _cve(2, cvss_v40_data={"base_score": 9.3}), _cve(3, nvd_record=False))
        assert client.merge_cves_batch(records) == [True, True, True]
        assert count(server.runs, "MATCH (n:CVE {cve_id: cve_id})\nRETURN") == 1  # the read before the write
        for statement in (
            BATCH_NODE,
            "MERGE (n)-[r:SOURCED_FROM {edgeguard_managed: true}]->(s)",
            "MERGE (n:CVSSv40",
            "MERGE (n:CVSSv31",
        ):
            assert count(server.runs, statement) == 1, statement
        assert count(server.runs, "AS nvd_only") == 1 and count(server.runs, BATCH_SCORE) == 1
        assert count(server.runs, SINGLE_NODE) == 0, "no CVE was written alone"
        nvd = next(p for q, p in zip(server.runs, server.parameters, strict=True) if "AS nvd_only" in q)
        assert [r["cve_id"] for r in nvd["rows"]] == ["CVE-2026-1001", "CVE-2026-1002"]  # NVD's records only

    def test_the_statements_of_a_batch_are_one_explicit_transaction(self, bolt):
        """2026-11: one BEGIN, every statement of the batch, one COMMIT; the transaction carries the timeout, which
        covers its statements together. Nothing is written in auto-commit statements."""
        server, client = bolt()
        start = len(server.events)  # after the connection check
        assert client.merge_cves_batch(_records(_cve(1), _cve(2, nvd_record=False))) == [True, True]
        transactions, auto_commit = _transactions(server.events[start:])
        assert auto_commit == []
        ((begin, statements, end),) = transactions
        assert end == "COMMIT"
        assert begin.get("tx_timeout") == nc.NEO4J_READ_TIMEOUT * 1000  # milliseconds
        # The read, the node, SOURCED_FROM, the CWE names (``_cve()`` carries ``cwe``), CVSS v3.1, NVD's data and the
        # score, in merge_cve's order (2026-11-28: the names follow ``cwe`` after the node write).
        heads = [
            BATCH_AUDIT,
            BATCH_NODE,
            BATCH_SOURCED_FROM,
            "AS cwe_names_follow",
            "MERGE (n:CVSSv31",
            "AS nvd_only",
            BATCH_SCORE,
        ]
        assert [next(h for h in heads if h in s) for s in statements] == heads

    def test_batches_hold_at_most_cve_batch_size(self, bolt, monkeypatch):
        monkeypatch.setattr(nc, "CVE_BATCH_SIZE", 2)
        server, client = bolt()
        assert client.merge_cves_batch(_records(*(_cve(i) for i in range(5)))) == [True] * 5
        assert count(server.runs, BATCH_NODE) == 3

    def test_a_cve_held_twice_starts_the_next_batch_in_order(self, bolt):
        """KEV's record of CVE-2026-1001 after NVD's: written in the next batch, after it, as merge_cve writes
        them in turn; CVE-2026-1002 joins the second batch."""
        server, client = bolt()
        kev = _cve(1, tag="cisa_kev", nvd_record=False, cisa_exploit_add="2026-10-01")
        assert client.merge_cves_batch(_records(_cve(1), kev, _cve(2))) == [True, True, True]
        batches = [p["rows"] for q, p in zip(server.runs, server.parameters, strict=True) if BATCH_NODE in q]
        assert [[(r["cve_id"], r["source_id"]) for r in rows] for rows in batches] == [
            [("CVE-2026-1001", "nvd")],
            [("CVE-2026-1001", "cisa_kev"), ("CVE-2026-1002", "nvd")],
        ]

    def test_a_record_without_a_cve_id_is_false_and_writes_nothing(self, bolt, caplog):
        server, client = bolt()
        with caplog.at_level(logging.WARNING, logger="neo4j_client"):
            results = client.merge_cves_batch(_records(_cve(1), {"type": "vulnerability", "tag": "nvd"}, _cve(2)))
        assert results == [True, False, True]
        assert any("merge_cve: missing resolvable cve_id" in r.getMessage() for r in caplog.records)
        assert count(server.runs, SINGLE_NODE) == 0

    def test_a_record_the_batch_cannot_hold_is_written_by_merge_cve_in_its_place(self, bolt):
        server, client = bolt()
        odd = _cve(2, cvss_v31_data={"base_score": 9.8, "uuid": "x"})
        assert client.merge_cves_batch(_records(_cve(1), odd, _cve(3))) == [True, True, True]
        order = [q for q in server.runs if BATCH_NODE in q or SINGLE_NODE in q]
        assert [BATCH_NODE in q for q in order] == [True, False, True]

    def test_a_payload_entry_named_like_an_argument_of_session_run_gets_merge_cves_result(self, bolt):
        """2026-11: ``merge_cve`` passes a CVSS payload to ``session.run`` as keyword arguments, so an entry named
        ``self`` fails its CVSS write (False); the batch nests the payload in its rows and had written it. Such a
        record is now written by ``merge_cve``, so both give the same result. The sync drops the entry when it reads
        the attribute (``_meta_cvss_payload``), so only a direct caller meets it."""
        _server, client = bolt()
        odd = _cve(2, cvss_v31_data={"base_score": 9.8, "self": "x"})
        assert client.merge_cves_batch(_records(odd)) == [client.merge_cve(copy.deepcopy(odd), source_id="nvd")]
        named = inspect.signature(nc._TimeoutSession.run).parameters.values()
        arguments = {p.name for p in named if p.kind not in (p.VAR_POSITIONAL, p.VAR_KEYWORD)}
        assert arguments == {"self", "query", "parameters", "timeout"}
        assert arguments <= nc.CVSS_PAYLOAD_RESERVED_NAMES


class TestUnbatchedRecords:
    """2026-11-28: a record the batch cannot take (``_prepare_cve_write`` returns None or raises) is written alone by
    ``merge_cve``, at the per-record rate; ``on_unbatched`` names it, and the sync counts it (a code defect for a record
    it built). A record without a resolvable CVE id is not counted: ``merge_cve`` refuses it as before."""

    def test_on_unbatched_names_each_record_the_batch_cannot_take(self, bolt, monkeypatch):
        server, client = bolt()
        named: List[str] = []
        attribute = "5d7c3b0e-3d6b-4c39-9a51-0f3b2f6b1002"
        bad_payload = _cve(2, cvss_v31_data="9.8", misp_attribute_id=attribute)  # a payload that is no object: refused
        reserved = _cve(3, cvss_v31_data={"base_score": 9.8, "scored_by": "x@example.org"})  # a reserved name
        no_id = {"type": "vulnerability", "tag": "nvd"}
        real_prepare = nc._prepare_cve_write

        def prepare(data, source_id):
            if data.get("cve_id") == "CVE-2026-1004":
                raise ValueError("constructed")
            return real_prepare(data, source_id)

        monkeypatch.setattr(nc, "_prepare_cve_write", prepare)
        results = client.merge_cves_batch(
            _records(_cve(1), bad_payload, reserved, _cve(4), no_id, _cve(5)), on_unbatched=named.append
        )
        # by the record's MISP attribute, else by the CVE node's uuid (2026-12-27): the sync logs what it gets
        nodes = [nc.compute_node_uuid("CVE", {"cve_id": f"CVE-2026-{n}"}) for n in (1003, 1004)]
        assert named == [attribute, *nodes]
        # merge_cve answers for each as it always did: its CVSS write fails on the payload that is no object.
        assert results == [True, False, True, True, False, True]
        assert count(server.runs, SINGLE_NODE) == 3, "the three written alone"

    def test_no_real_record_is_unbatched(self, bolt, real_items):
        """Every real record (NVD, CISA KEV, CISA ICS, OTX and the 2026-11-07 source-text records) takes the batch."""
        assert {i["tag"] for i in real_items} >= {"nvd", "cisa_kev", "cisa_ics", "alienvault_otx"}
        _server, client = bolt()
        named: List[str] = []
        results = client.merge_cves_batch(_records(*copy.deepcopy(real_items)), on_unbatched=named.append)
        assert named == []
        assert results == [True] * len(real_items)

    def test_the_sync_counts_them(self, bolt):
        _server, client = bolt()
        sync = MISPToNeo4jSync(neo4j_client=client)
        reserved = {"base_score": 9.8, "score_type": "Primary"}  # a payload naming a reserved name
        assert (
            sync._merge_cves([_cve(1), _cve(2, cvss_v31_data=reserved), _cve(3, cvss_v31_data=reserved)]) == [True] * 3
        )
        assert sync.stats["cve_unbatched_records"] == 2 and sync.stats["cve_unbatched_first"] == (
            nc.compute_node_uuid("CVE", {"cve_id": "CVE-2026-1002"})
        )


class TestRetryAndFallback:
    def test_a_deadlock_retries_the_whole_batch(self, bolt):
        server, client = bolt(fail(BATCH_NODE, DEADLOCK))
        assert client.merge_cves_batch(_records(_cve(1), _cve(2))) == [True, True]
        assert count(server.runs, BATCH_NODE) == 2 and count(server.committed, BATCH_NODE) == 1
        assert count(server.runs, SINGLE_NODE) == 0

    @pytest.mark.parametrize("rule", [fail(BATCH_SCORE, TYPE_ERROR), fail(BATCH_NODE, DEADLOCK, times=4)])
    def test_a_failed_batch_is_written_by_merge_cve(self, bolt, caplog, rule):
        """A terminal error, or a retryable one that outlasts the retries: the transaction wrote nothing and
        each CVE is written alone, with merge_cve's result."""
        server, client = bolt(rule)
        with caplog.at_level(logging.WARNING, logger="neo4j_client"):
            assert client.merge_cves_batch(_records(_cve(1), _cve(2))) == [True, True]
        assert count(server.runs, SINGLE_NODE) == 2
        (line,) = [r for r in caplog.records if "[CVE-BATCH-FALLBACK]" in r.getMessage()]
        assert "batched write of 2 CVEs failed" in line.getMessage()
        assert line.levelno == logging.WARNING, "every CVE is still written: a warning, as the sync's own marker"

    def test_a_failed_statement_rolls_the_whole_batch_back(self, bolt):
        """2026-11: the node statement succeeded and the SOURCED_FROM statement after it failed: the transaction
        ends without a COMMIT (the driver resets the connection, which rolls it back), so neither statement's
        writes stay, and merge_cve then writes each CVE in auto-commit statements of its own."""
        server, client = bolt(fail(BATCH_SOURCED_FROM, TYPE_ERROR))
        start = len(server.events)
        assert client.merge_cves_batch(_records(_cve(1), _cve(2))) == [True, True]
        transactions, auto_commit = _transactions(server.events[start:])
        ((_begin, statements, end),) = transactions
        assert end in ("ROLLBACK", "RESET"), end
        assert [BATCH_NODE in s for s in statements[1:]] == [True, False] and BATCH_SOURCED_FROM in statements[2]
        assert count(server.committed, BATCH_NODE) == 1, "the node statement itself succeeded"
        assert count(auto_commit, SINGLE_NODE) == 2 and count(auto_commit, BATCH_NODE) == 0

    def test_a_batch_at_its_transaction_timeout_logs_the_timeout_line(self, bolt, caplog):
        """2026-11: the batch's statements bypass the session proxy that logs ``[NEO4J-TIMEOUT]``, so the batch
        names itself: once, with its size and the setting that limits it; its CVEs are then written alone."""
        server, client = bolt(fail(BATCH_NODE, TIMED_OUT))
        with caplog.at_level(logging.WARNING, logger="neo4j_client"):
            assert client.merge_cves_batch(_records(_cve(1), _cve(2))) == [True, True]
        (timeout,) = [r for r in caplog.records if "[NEO4J-TIMEOUT]" in r.getMessage()]
        assert timeout.levelno == logging.ERROR
        assert "[CVE-BATCH] batched write of 2 CVEs" in timeout.getMessage()
        assert f"{nc.NEO4J_READ_TIMEOUT} s transaction timeout" in timeout.getMessage()
        assert "EDGEGUARD_NEO4J_READ_TIMEOUT" in timeout.getMessage()
        assert count(server.runs, BATCH_NODE) == 1, "a timeout is not retried"
        assert count(server.runs, SINGLE_NODE) == 2

    def test_a_batch_that_does_not_time_out_logs_no_timeout_line(self, bolt, caplog):
        _server, client = bolt(fail(BATCH_NODE, TYPE_ERROR))
        with caplog.at_level(logging.WARNING, logger="neo4j_client"):
            assert client.merge_cves_batch(_records(_cve(1))) == [True]
        assert not [r for r in caplog.records if "[NEO4J-TIMEOUT]" in r.getMessage()]

    @pytest.mark.parametrize(
        "statement, code, times, reason",
        [
            (BATCH_SCORE, TYPE_ERROR, 1, "non_retryable"),
            (BATCH_NODE, DEADLOCK, 4, "retries_exhausted"),
            (BATCH_NODE, TIMED_OUT, 1, "non_retryable"),
        ],
    )
    def test_a_fallback_is_counted_with_its_reason(self, bolt, statement, code, times, reason):
        """2026-11: each batch that falls back adds one to ``edgeguard_neo4j_cve_batch_fallback_total{reason}`` and
        reports its CVEs to the caller (``on_fallback``). A batch at its transaction timeout is not retried and counts
        as ``non_retryable`` (the RUNBOOK's failure mode 5 sends that case to its timeout section)."""
        assert nc._record_cve_batch_fallback is not None, "prometheus_client is a declared dependency"
        before = {r: _fallback_count(r) for r in FALLBACK_REASONS}
        _server, client = bolt(fail(statement, code, times=times))
        reported: List[int] = []
        assert client.merge_cves_batch(_records(_cve(1), _cve(2), _cve(3)), on_fallback=reported.append) == [True] * 3
        assert reported == [3]
        after = {r: _fallback_count(r) for r in FALLBACK_REASONS}
        assert {r: after[r] - before[r] for r in FALLBACK_REASONS} == {
            r: (1.0 if r == reason else 0.0) for r in FALLBACK_REASONS
        }

    def test_batches_that_are_written_count_nothing(self, bolt, monkeypatch):
        """Control: a retried deadlock that clears, and batches that commit, are no fallback."""
        monkeypatch.setattr(nc, "CVE_BATCH_SIZE", 2)
        before = {r: _fallback_count(r) for r in FALLBACK_REASONS}
        _server, client = bolt(fail(BATCH_NODE, DEADLOCK))
        reported: List[int] = []
        assert (
            client.merge_cves_batch(_records(*(_cve(i) for i in range(5))), on_fallback=reported.append) == [True] * 5
        )
        assert reported == []
        assert {r: _fallback_count(r) for r in FALLBACK_REASONS} == before

    def test_merge_cve_results_and_exceptions_are_returned_per_record(self, bolt):
        """After a failed batch: a CVE whose retries run out returns the exception merge_cve raised, one whose
        own write fails terminally returns False, the other is True."""
        server, client = bolt(
            fail(BATCH_NODE, TYPE_ERROR),
            fail("SET c.cvss_score = best[0].base_score", DEADLOCK, times=4),  # the first CVE's score
            fail("MERGE (n:CVSSv31", TYPE_ERROR),  # the second CVE's CVSS (the first has none)
        )
        plain = {k: v for k, v in _cve(1).items() if k != "cvss_v31_data"}
        results = client.merge_cves_batch(_records(plain, _cve(2), _cve(3)))
        assert isinstance(results[0], nc.neo4j_exceptions.TransientError)
        assert results[1:] == [False, True]

    def test_the_clamp_warning_is_logged_once_per_record(self, bolt, caplog):
        _server, client = bolt()
        with caplog.at_level(logging.WARNING, logger="neo4j_client"):
            assert client.merge_cves_batch(_records(_cve(1, confidence_score="1e309"))) == [True]
        lines = [r.getMessage() for r in caplog.records if "confidence_score rejected by clamp" in r.getMessage()]
        assert lines == ["confidence_score rejected by clamp for CVE/nvd (claimed='1e309') — falling back to 0.5. "
                         "Compromised feed?"]  # fmt: skip


# ---------------------------------------------------------------------------------------------- 3. the sync
class TestTheSyncWritesCvesInBatches:
    def test_a_chunk_of_rich_and_plain_cves_is_two_batches(self, bolt):
        server, client = bolt()
        sync = MISPToNeo4jSync(neo4j_client=client)
        plain = {k: v for k, v in _cve(3).items() if k != "cvss_v31_data"}
        assert sync._sync_to_neo4j_chunk([_cve(1), _cve(2), plain]) == (3, 0)
        assert sync.stats["vulnerabilities_synced"] == 3
        assert count(server.runs, BATCH_NODE) == 2 and count(server.runs, SINGLE_NODE) == 0
        assert sync.stats["cve_batch_fallbacks"] == 0 and sync.stats["cve_batch_fallback_cves"] == 0

    def test_a_batch_that_falls_back_is_counted_in_the_sync_stats(self, bolt):
        """2026-11: the rich CVEs' batch fails on the server and is written one CVE at a time; the plain CVEs' batch
        is written. The stats count one fallback of two CVEs; the CVEs count as synced, not as errors."""
        server, client = bolt(fail("MERGE (n:CVSSv31 {cve_id: row.cve_id})", TYPE_ERROR))
        sync = MISPToNeo4jSync(neo4j_client=client)
        plain = {k: v for k, v in _cve(3).items() if k != "cvss_v31_data"}
        assert sync._sync_to_neo4j_chunk([_cve(1), _cve(2), plain]) == (3, 0)
        assert sync.stats["vulnerabilities_synced"] == 3
        assert sync.stats["cve_batch_fallbacks"] == 1 and sync.stats["cve_batch_fallback_cves"] == 2
        assert count(server.runs, SINGLE_NODE) == 2 and count(server.committed, BATCH_NODE) == 2

    def test_a_batch_that_raises_is_written_one_cve_at_a_time(self, caplog):
        """The rest of the chunk is written whatever ``merge_cves_batch`` meets; each CVE gets merge_cve's result.
        2026-11: logged at WARNING like the client's fallback, counted in the stats and the metric."""
        neo4j = MagicMock()
        neo4j.merge_cves_batch.side_effect = RuntimeError("unexpected")
        neo4j.merge_cve.side_effect = [True, False, nc.neo4j_exceptions.TransientError("lock")]
        sync = MISPToNeo4jSync(neo4j_client=neo4j)
        before = _fallback_count("batch_writer_error")
        with caplog.at_level(logging.WARNING, logger="run_misp_to_neo4j"):
            results = sync._merge_cves([_cve(1), _cve(2), _cve(3)])
        assert results[:2] == [True, False] and isinstance(results[2], nc.neo4j_exceptions.TransientError)
        assert [c.kwargs["source_id"] for c in neo4j.merge_cve.call_args_list] == ["nvd"] * 3
        (line,) = [r for r in caplog.records if "[CVE-BATCH-FALLBACK]" in r.getMessage()]
        assert "merge_cves_batch raised RuntimeError" in line.getMessage() and "the 3 CVEs" in line.getMessage()
        assert line.levelno == logging.WARNING
        assert sync.stats["cve_batch_fallbacks"] == 1 and sync.stats["cve_batch_fallback_cves"] == 3
        assert _fallback_count("batch_writer_error") == before + 1

    def test_the_sync_hands_its_counter_to_the_batch_writer(self):
        """The client's fallbacks reach the stats through ``on_fallback``: a batch writer reporting one fallback of
        two CVEs is counted once."""
        neo4j = MagicMock()

        def batch(records, on_fallback=None, **_kw):
            on_fallback(2)
            return [True] * len(records)

        neo4j.merge_cves_batch.side_effect = batch
        sync = MISPToNeo4jSync(neo4j_client=neo4j)
        assert sync._merge_cves([_cve(1), _cve(2)]) == [True, True]
        assert sync.stats["cve_batch_fallbacks"] == 1 and sync.stats["cve_batch_fallback_cves"] == 2

    def test_the_integration_tests_per_cve_writer_takes_the_syncs_call(self, bolt, caplog):
        """``tests/test_cve_batch_sync_neo4j.py`` (a real Neo4j, in CI) compares the sync with ``merge_cves_batch``
        replaced by ``_one_cve_at_a_time``, a loop of ``merge_cve``. The sync calls that stand-in as it calls the batch
        writer; a stand-in without one of its arguments would raise, send the per-CVE pass down the sync's fallback
        and fail that comparison on its stats and log lines, which a run without a Neo4j cannot show."""
        from test_cve_batch_sync_neo4j import _one_cve_at_a_time

        server, client = bolt()
        sync = MISPToNeo4jSync(neo4j_client=client)
        with (
            patch.object(nc.Neo4jClient, "merge_cves_batch", _one_cve_at_a_time),
            caplog.at_level(logging.WARNING, logger="run_misp_to_neo4j"),
        ):
            assert sync._merge_cves([_cve(1), _cve(2)]) == [True, True]
        assert not [r for r in caplog.records if "[CVE-BATCH-FALLBACK]" in r.getMessage()]
        assert sync.stats["cve_batch_fallbacks"] == 0 and sync.stats["cve_batch_fallback_cves"] == 0
        assert count(server.runs, SINGLE_NODE) == 2 and count(server.runs, BATCH_NODE) == 0

    def test_an_exception_result_is_an_error_in_both_loops(self, caplog):
        """``_merge_cves`` returns the exception merge_cve raised for a CVE (2026-11); each loop raises it again where
        it counts and logs an error, so it is never counted as synced (an exception object is truthy). The other CVEs
        of the chunk are counted as before: True synced, False an error with [MERGE-RETURNED-FALSE]."""
        rich = [_cve(n, misp_attribute_id=f"a-{n}") for n in (1, 2, 3)]
        plain = [
            {k: v for k, v in _cve(n, misp_attribute_id=f"a-{n}").items() if k != "cvss_v31_data"} for n in (4, 5, 6)
        ]
        neo4j = MagicMock()
        neo4j.merge_cves_batch.side_effect = [
            [True, False, nc.neo4j_exceptions.TransientError("rich lock")],
            [True, nc.neo4j_exceptions.TransientError("plain lock"), False],
        ]
        sync = MISPToNeo4jSync(neo4j_client=neo4j)
        with caplog.at_level(logging.WARNING, logger="run_misp_to_neo4j"):
            assert sync._sync_to_neo4j_chunk(rich + plain) == (2, 4)
        assert sync.stats["vulnerabilities_synced"] == 2
        messages = [r.getMessage() for r in caplog.records]
        place = r" at run_misp_to_neo4j\.py:\d+"  # not the text: no server code names the error (2026-12-27)
        (rich_line,) = [m for m in messages if m.startswith("merge_cve error")]
        assert re.fullmatch(r"merge_cve error \(attribute=a-3\): TransientError" + place, rich_line)
        (plain_line,) = [m for m in messages if "Error syncing plain CVE" in m]
        assert re.fullmatch(r"\[WARN\] Error syncing plain CVE \(attribute=a-5\): TransientError" + place, plain_line)
        assert [m.split(" source=")[0] for m in messages if "[MERGE-RETURNED-FALSE]" in m] == [
            "[MERGE-RETURNED-FALSE] rich CVE (attribute=a-2)",
            "[MERGE-RETURNED-FALSE] plain CVE (attribute=a-6)",
        ]
        assert "CVE-2026-" not in " ".join(messages), "2026-12-27: no line names a CVE (B3 rule 6)"

    def test_a_client_with_the_wrong_number_of_results_fails_the_chunk(self):
        neo4j = MagicMock()
        neo4j.merge_cves_batch.return_value = [True]
        with pytest.raises(RuntimeError, match="returned 1 results for 2 CVEs"):
            MISPToNeo4jSync(neo4j_client=neo4j)._merge_cves([_cve(1), _cve(2)])


# ---------------------------------------------------------------------------------------------- 4. the run summary
# The CVE attributes of event 138 ("EdgeGuard-nvd-2026-10-13") as the hosted MISP held them on 2026-10-14: 5 with CVSS,
# 2 without.
_EVENT_138 = [
    {k: v for k, v in attribute.items() if k != "_event"}
    for attribute in json.loads((TESTS / "test_cvss_real_payloads.json").read_text())["misp"].values()
    if attribute["event_id"] == "138"
]


class TestTheRunSummaryReportsFallbacks:
    """2026-11: the real ``run()`` over the real event, MISP faked below the event fetch, Neo4j a fake server. The run
    summary always reports the CVE batches written one CVE at a time (0 when none fell back); a fallback leaves the
    run green, since every CVE is written."""

    @pytest.fixture
    def run_sync(self, bolt, monkeypatch):
        import run_misp_to_neo4j

        monkeypatch.setenv("EDGEGUARD_MISP_EVENT_FETCH_THROTTLE_SEC", "0")
        monkeypatch.setattr(run_misp_to_neo4j.time, "sleep", lambda *_a, **_k: None)
        outcomes: Dict[str, Any] = {"success": 0, "failure": []}
        monkeypatch.setattr(
            run_misp_to_neo4j, "record_collection_success", lambda *_a, **_k: outcomes.__setitem__("success", 1)
        )
        monkeypatch.setattr(
            run_misp_to_neo4j, "record_collection_failure", lambda _s, msg=None: outcomes["failure"].append(msg)
        )
        monkeypatch.setitem(run_misp_to_neo4j.INDEX_FETCH_STATE, "truncated", False)

        def run(*rules, stats: Optional[Dict[str, int]] = None) -> Tuple[MISPToNeo4jSync, bool, Dict[str, Any]]:
            _server, client = bolt(*rules)
            sync = MISPToNeo4jSync(neo4j_client=client)
            sync.stats.update(stats or {})  # counts the summary reports, as if the run had met them
            monkeypatch.setattr(sync, "check_services_available", lambda: (True, "ok"))
            monkeypatch.setattr(sync, "connect", lambda: True)
            info = "EdgeGuard-nvd-2026-10-13"
            monkeypatch.setattr(
                sync,
                "fetch_edgeguard_events",
                lambda since=None, sector=None: [{"id": "138", "info": info, "attribute_count": str(len(_EVENT_138))}],
            )
            monkeypatch.setattr(
                sync, "fetch_event_details", lambda _id: {"id": "138", "info": info, "Attribute": _EVENT_138, "Tag": []}
            )
            return sync, sync.run(incremental=False), outcomes

        return run

    @staticmethod
    def _summary(caplog) -> List[logging.LogRecord]:
        return [r for r in caplog.records if r.getMessage().startswith("CVE batches written one CVE at a time")]

    def test_a_fallback_is_in_the_run_summary(self, run_sync, caplog):
        with caplog.at_level(logging.INFO):
            sync, ok, outcomes = run_sync(fail(BATCH_NODE, TYPE_ERROR))  # the first batch: the 5 CVEs with CVSS
        assert ok is True and outcomes == {"success": 1, "failure": []}
        assert sync.stats["vulnerabilities_synced"] == 7 and sync.stats["errors"] == 0
        assert sync.stats["cve_batch_fallbacks"] == 1 and sync.stats["cve_batch_fallback_cves"] == 5
        (line,) = self._summary(caplog)
        assert line.getMessage().startswith(
            "CVE batches written one CVE at a time after a failed batched write: 1 (5 CVEs; grep -F '[CVE-BATCH-FALLBACK]'"
        )
        assert line.levelno == logging.WARNING

    def test_unbatched_records_are_a_warning_in_the_run_summary(self, run_sync, caplog):
        """2026-11-28: a record the batch could not take is a code defect; the summary names the count and the first
        record's attribute (here as if the run had met two), and a run without one prints no such line."""
        with caplog.at_level(logging.INFO):
            run_sync(stats={"cve_unbatched_records": 2, "cve_unbatched_first": "a-2"})
        (line,) = [r for r in caplog.records if r.getMessage().startswith("[CVE-UNBATCHED]")]
        assert line.levelno == logging.WARNING and "2 CVE record(s)" in line.getMessage()
        assert "first attribute: a-2" in line.getMessage()
        caplog.clear()
        with caplog.at_level(logging.INFO):
            sync, ok, _outcomes = run_sync()
        assert ok is True and sync.stats["cve_unbatched_records"] == 0
        assert not [r for r in caplog.records if r.getMessage().startswith("[CVE-UNBATCHED]")]

    def test_values_a_bound_left_out_are_one_info_line(self, run_sync, caplog):
        """2026-11-28 (PR13-3.8): the source facts a bound left out (counted at parse, ``_count_cve_source_skips``)
        are one INFO line per run with the count and the first attribute per field, ids and counts only; event 138's records
        are within every bound, so a run without such values counts nothing and prints no such line."""
        skipped = {
            "cve_source_values_skipped": {"reference_urls": 7, "exploit_urls": 1},
            "cve_source_values_skipped_first": {"reference_urls": "a-1", "exploit_urls": "a-2"},
        }
        with caplog.at_level(logging.INFO):
            run_sync(stats=skipped)
        (line,) = [r for r in caplog.records if r.getMessage().startswith("[CVE-SOURCE-FACTS]")]
        assert line.levelno == logging.INFO
        assert line.getMessage().endswith("exploit_urls: 1 (a-2), reference_urls: 7 (a-1)")
        caplog.clear()
        with caplog.at_level(logging.INFO):
            sync, ok, _outcomes = run_sync()
        assert ok is True and sync.stats["cve_source_values_skipped"] == {}
        assert not [r for r in caplog.records if r.getMessage().startswith("[CVE-SOURCE-FACTS]")]

    def test_attack_values_left_out_are_one_info_line(self, run_sync, caplog):
        """2026-11-28 (PR13-8, B57): ATT&CK property values the parse left out (``platform:None``, a bound; counted by
        ``_count_attack_skips``) are one INFO line per run with the count and the first MISP attribute per field; a run
        without an ATT&CK record prints no such line."""
        skipped = {
            "attack_property_values_skipped": {"platforms_none": 14, "platforms": 1},
            "attack_property_values_skipped_first": {"platforms_none": "uuid-1", "platforms": "uuid-2"},
        }
        with caplog.at_level(logging.INFO):
            run_sync(stats=skipped)
        (line,) = [r for r in caplog.records if r.getMessage().startswith("[ATTACK-PROPERTIES]")]
        assert line.levelno == logging.INFO
        assert line.getMessage().endswith("platforms: 1 (uuid-2), platforms_none: 14 (uuid-1)")
        caplog.clear()
        with caplog.at_level(logging.INFO):
            sync, ok, _outcomes = run_sync()
        assert ok is True and not sync.stats.get("attack_property_values_skipped")
        assert not [r for r in caplog.records if r.getMessage().startswith("[ATTACK-PROPERTIES]")]

    def test_a_run_without_fallbacks_reports_zero(self, run_sync, caplog):
        with caplog.at_level(logging.INFO):
            sync, ok, _outcomes = run_sync()
        assert ok is True and sync.stats["vulnerabilities_synced"] == 7
        (line,) = self._summary(caplog)
        assert line.getMessage().startswith(
            "CVE batches written one CVE at a time after a failed batched write: 0 (0 CVEs"
        )
        assert line.levelno == logging.INFO

    def test_list_source_values_not_lifted_are_in_the_summary_and_leave_the_run_green(self, run_sync, caplog):
        """2026-11-28: values ``feed_facts.parse`` did not lift are counted per source, property and reason; the
        summary names them with the grep hint, as a WARNING, and the run's verdict is unchanged."""
        drops = {"threatfox|ports|type": 2, "urlhaus|feed_tags|over_cap": 1}
        with caplog.at_level(logging.INFO):
            sync, ok, outcomes = run_sync(stats={"feed_facts_dropped": dict(drops)})
        assert ok is True and outcomes == {"success": 1, "failure": []} and sync.stats["errors"] == 0
        (line,) = [r for r in caplog.records if r.getMessage().startswith("List-source values not lifted")]
        assert line.levelno == logging.WARNING
        assert line.getMessage() == (
            "List-source values not lifted into the graph: 3 (threatfox|ports|type ×2, urlhaus|feed_tags|over_cap ×1; "
            "grep -F '[FEED-FACT]'; MISP keeps them; not counted as errors)"
        )
        json.dumps(sync.stats["feed_facts_dropped"])
        with caplog.at_level(logging.INFO):
            caplog.clear()
            run_sync()
        assert not [r for r in caplog.records if r.getMessage().startswith("List-source values not lifted")]

    def test_every_grep_hint_of_the_summary_finds_its_marker(self, run_sync, caplog, tmp_path):
        """2026-11: each grep the run summary and the failure reason print, run with the system grep over a log of
        real lines of the 730-day baseline's sync (``tests/test_grep_hints.py``) holding a line of every marker,
        prints exactly the lines of its own markers. Without ``-F`` each hint printed every line of the log, and
        ``[BATCH-PERMANENT-FAILURE]`` stopped grep with an error. Every CVE write fails here (merge/load errors),
        and the other counts the summary reports are set before the run."""
        from test_grep_hints import REAL_MARKER_LINES, assert_finds_exactly, attack_value_line, grep_commands, log_line

        stats = {
            "curated_claims_unattached": 1,
            "curated_claims_not_held_back": 2,
            "items_unroutable": 1,
            "attack_values_skipped": 1,
            "events_paged_incomplete": 1,
            "placeholder_rejections": 2,
            "curated_facts_failed": 3,
            "feed_facts_dropped": {"threatfox|ports|type": 2},
        }
        with caplog.at_level(logging.INFO):
            sync, ok, outcomes = run_sync(
                fail(BATCH_NODE, TYPE_ERROR), fail(SINGLE_NODE, TYPE_ERROR, times=7), stats=stats
            )
        assert ok is False and sync.stats["vulnerabilities_synced"] == 2, "the 5 CVEs with CVSS failed"
        messages = [r.getMessage() for r in caplog.records]
        (reason,) = outcomes["failure"]
        hints = [cmd for text in [*messages, reason] for cmd in grep_commands(text)]
        markers = {arg for cmd in hints for arg in cmd[1:] if not arg.startswith("-")}
        assert markers == {
            "[CURATED]",
            "[CURATED-ORDER]",
            "[ITEM-UNROUTABLE]",
            "[ATTACK-VALUE]",
            "[PAGED-FETCH-INCOMPLETE]",
            "[MERGE-PLACEHOLDER-REJECTED]",
            "[MERGE-RETURNED-FALSE]",
            "[MERGE-REJECT]",
            "[CURATED-FACTS]",
            "[BATCH-PERMANENT-FAILURE]",
            "[CVE-BATCH-FALLBACK]",
            "[FEED-FACT]",
        }, "the run printed every hint"

        def emitted(marker: str) -> str:
            line = next(m for m in messages if m.startswith(f"[{marker}]"))
            return log_line(line, "warning", "neo4j_client")

        lines = {marker: list(found) for marker, found in REAL_MARKER_LINES.items()}
        lines["CVE-BATCH-FALLBACK"] = [emitted("CVE-BATCH-FALLBACK")]
        lines["MERGE-RETURNED-FALSE"] = [emitted("MERGE-RETURNED-FALSE")]
        lines["ATTACK-VALUE"] = [attack_value_line()]
        lines["CURATED"] = [
            log_line(
                "[CURATED] 117 of 118 curated claim(s) attached; 1 did not: subject or object not in the graph by exact name or id, nothing written for them. Missing (sample): example"
            )
        ]
        lines["CURATED-ORDER"] = [
            log_line(
                "[CURATED-ORDER] event 178 sent 2 curated claim(s), 0 not attached, without being held back to the end "
                "of the run: its listing row names no registered curated source tag; a claim whose subject or object "
                "an event after it creates attaches at the next full sync",
                "warning",
            )
        ]
        lines["ITEM-UNROUTABLE"] = [
            log_line("[ITEM-UNROUTABLE] Item not synced (unknown, example): no merge path accepted it")
        ]
        lines["PAGED-FETCH-INCOMPLETE"] = [
            log_line(
                "[PAGED-FETCH-INCOMPLETE] Event 145: /attributes/restSearch returned 99 attribute rows (top-level and object), the MISP index lists 100."
            )
        ]
        lines["FEED-FACT"] = [
            log_line(
                "[FEED-FACT] event 147: 2 value(s) not lifted (threatfox.ports type ×2; first uuids "
                "f7dd6a36-0ff7-4e8f-97c6-31b5d4672cac); MISP keeps them"
            )
        ]
        lines["CURATED-FACTS"] = [
            log_line(
                "[CURATED-FACTS] the facts of 3 of 40 curated attribute(s) were not written (permanent batch failures); the run fails",
                "warning",
            )
        ]
        lines["BATCH-PERMANENT-FAILURE"] = [
            log_line(
                "[BATCH-PERMANENT-FAILURE] label=Indicator source=threatfox batch_len=3 — non-retryable error TypeError",
                "error",
                "neo4j_client",
            )
        ]
        for command in hints:
            named = [arg.strip("[]") for arg in command[1:] if not arg.startswith("-")]
            wanted = [line for marker in named for line in lines[marker]]
            others = [line for marker, found in lines.items() if marker not in named for line in found]
            assert_finds_exactly(command, wanted, others, tmp_path)
