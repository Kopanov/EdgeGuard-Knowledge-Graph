"""A refreshed MISP attribute on a real Neo4j (2026-10): what the sync does with it.

``MISPWriter`` edits the stored copy of an indicator a source reports again
(``tests/test_misp_reobserved_indicator_refresh.py``): MISP stamps it anew and the source's dates
stay. The edited attribute is parsed as the sync parses it and merged with
``merge_indicators_batch`` onto a node that decay retired. Since 2026-10-16 the node ages from the
source's own last-report date capped at the MISP time (``indicator_aging``): an edit that keeps an
old source date moves ``last_updated`` but leaves the decay retirement, and an edit with a recent
source date lifts it in the same write; ``first_imported_at`` and both claims of the source stay
where they were. Several-actor marks travel only in the OTX attributes the writer pushes, never added to
a stored copy (2026-10, ``tests/test_attribution_single_actor_reports.py``): the copies merged over four
runs leave each node with the union of its marks, a batch row without marks clears none, a held IOC keeps
the pair of a pulse later edited to name several actors while the pulse's new IOC carries the mark, and
the query build_relationships step 2d and the acceptance check read returns the marks of every node.
Last, every enrichment field of an item reaches its own property of the node.
Same guards as ``tests/test_actor_alias_merge_neo4j.py``: runs only with
``EDGEGUARD_IT_NEO4J_URI``, writes only nodes labelled ``EdgeGuardIT``, refuses any other node.
"""

from __future__ import annotations

import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from test_actor_alias_merge_neo4j import LABEL, URI, open_test_database  # noqa: E402  (same guards)

import neo4j_client  # noqa: E402
import node_view  # noqa: E402

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

FIXTURE = f"""
CREATE (s:Source:{LABEL} {{source_id: 'feodo_tracker'}})
CREATE (i:Indicator:{LABEL} {{indicator_type: 'ipv4', value: '203.0.113.10', uuid: 'u-i', source: ['feodo_tracker'],
        zone: ['global'], confidence_score: 0.4, edgeguard_managed: true,
        first_imported_at: datetime('2025-09-01T00:00:00Z'), last_updated: datetime('2025-09-01T00:00:00Z'),
        active: false, retired_at: datetime('2026-09-02T00:00:00Z'), retired_by: 'decay'}})
CREATE (i)-[:SOURCED_FROM {{source: 'feodo_tracker', source_reported_first_at: datetime('2024-05-01T10:00:00Z'),
        source_reported_last_at: datetime('2024-06-01T00:00:00Z')}}]->(s)
CREATE (:Source:{LABEL} {{source_id: 'alienvault_otx'}})
CREATE (:Indicator:{LABEL} {{indicator_type: 'domain', value: 'held.it.example', uuid: 'u-held', source: ['alienvault_otx'],
        zone: ['global'], confidence_score: 0.5, edgeguard_managed: true, active: true,
        pulse_malware_actor_pairs: ['Crutch::Turla::p6']}})
CREATE (:Indicator:{LABEL} {{indicator_type: 'domain', value: 'other.it.example', uuid: 'u-other', source: ['alienvault_otx'],
        zone: ['global'], confidence_score: 0.5, edgeguard_managed: true, active: true}})
"""


@pytest.fixture(scope="module")
def raw_driver():
    yield from open_test_database()


@pytest.fixture
def client(raw_driver):
    with raw_driver.session() as session:
        session.run(f"MATCH (n:{LABEL}) DETACH DELETE n")
        session.run(FIXTURE)
    c = neo4j_client.Neo4jClient(
        URI, os.getenv("EDGEGUARD_IT_NEO4J_USER", "neo4j"), os.getenv("EDGEGUARD_IT_NEO4J_PASSWORD", "")
    )
    assert c.connect()
    yield c
    c.close()


def _edited_attribute(refreshed: datetime, last_seen: str = "2024-06-01T00:00:00.000000+00:00") -> dict:
    """The stored Feodo Tracker attribute after the refresh, as MISP 2.5 lists it: a new timestamp,
    the source's ``first_seen`` / ``last_seen`` unchanged (or, second case, a later ``last_seen``
    the source now claims)."""
    return {
        "id": "1203",
        "event_id": "41",
        "type": "ip-dst",
        "category": "Network activity",
        "to_ids": False,
        "uuid": "6f3c1d5e-0000-4000-8000-000000001203",
        "timestamp": str(int(refreshed.timestamp())),
        "comment": 'TF_META:{"malware_family": "Emotet", "last_seen": "2024-06-01", "last_online": "2024-06-01"}',
        "first_seen": "2024-05-01T10:00:00.000000+00:00",
        "last_seen": last_seen,
        "value": "203.0.113.10",
        "Tag": [{"name": "source:Feodo-Tracker"}, {"name": "tlp:white"}, {"name": "zone:Global"}],
    }


def _merge_refreshed(client, refreshed: datetime, last_seen: str) -> None:
    from run_misp_to_neo4j import MISPToNeo4jSync

    event = {"id": 41, "info": "EdgeGuard-feodo_tracker-2025-09-01", "date": "2025-09-01", "Tag": []}
    item = MISPToNeo4jSync(neo4j_client=MagicMock()).parse_attribute(_edited_attribute(refreshed, last_seen), event)
    ok, errors = client.merge_indicators_batch([item], source_id="feodo_tracker")
    assert (ok, errors) == (1, 0)


_NODE_AND_EDGE = (
    f"MATCH (i:Indicator:{LABEL} {{value: '203.0.113.10'}})-[r:SOURCED_FROM]->(:Source {{source_id: 'feodo_tracker'}}) "
    "RETURN i.last_updated AS lu, i.first_imported_at AS fi, i.active AS active, i.retired_at AS ra, "
    "i.retired_by AS rb, i.last_decayed_tier AS tier, i.last_reported_at AS reported, "
    "r.source_reported_first_at AS first_at, r.source_reported_last_at AS last_at"
)


def test_a_refresh_that_keeps_an_old_source_date_moves_last_updated_and_keeps_the_retirement(client, raw_driver):
    refreshed = (datetime.now(timezone.utc) - timedelta(minutes=5)).replace(microsecond=0)
    before = datetime.now(timezone.utc)
    _merge_refreshed(client, refreshed, "2024-06-01T00:00:00.000000+00:00")
    with raw_driver.session() as session:
        row = session.run(_NODE_AND_EDGE).single()
    assert row["lu"].to_native() >= before - timedelta(seconds=5), "last_updated moves to the sync's time"
    assert row["fi"].to_native() == datetime(2025, 9, 1, tzinfo=timezone.utc), "first import stays"
    assert row["reported"].to_native() == datetime(2024, 6, 1, tzinfo=timezone.utc), "the source's own date"
    assert (row["active"], row["rb"]) == (False, "decay"), "more than 730 days since the source's last report"
    assert row["ra"].to_native() == datetime(2026, 6, 1, tzinfo=timezone.utc), "the source date + 730 days"
    assert row["tier"] is None
    assert row["first_at"].to_native() == datetime(2024, 5, 1, 10, tzinfo=timezone.utc), "first-seen claim stays"
    assert row["last_at"].to_native() == datetime(2024, 6, 1, tzinfo=timezone.utc), (
        "the last-seen claim stays the source's, not the time of the refresh"
    )


def test_a_refresh_with_a_recent_source_date_lifts_the_decay_retirement(client, raw_driver):
    refreshed = (datetime.now(timezone.utc) - timedelta(minutes=5)).replace(microsecond=0)
    recent = (refreshed - timedelta(days=3)).replace(hour=0, minute=0, second=0)
    _merge_refreshed(client, refreshed, recent.strftime("%Y-%m-%dT%H:%M:%S.000000+00:00"))
    with raw_driver.session() as session:
        row = session.run(_NODE_AND_EDGE).single()
    assert (row["active"], row["ra"], row["rb"]) == (True, None, None)
    assert row["reported"].to_native() == recent
    assert row["fi"].to_native() == datetime(2025, 9, 1, tzinfo=timezone.utc), "first import stays"
    assert row["last_at"].to_native() == recent, "the latest last-seen claim"


def _otx_copy(value: str, uuid: str, comment: str) -> dict:
    """An OTX indicator's stored copy as MISP 2.5 lists it, with the given comment."""
    return {
        "id": "1300",
        "event_id": "42",
        "type": "domain",
        "category": "Network activity",
        "to_ids": True,
        "uuid": uuid,
        "timestamp": str(int(datetime.now(timezone.utc).timestamp()) - 60),
        "comment": comment,
        "first_seen": None,
        "last_seen": None,
        "value": value,
        "Tag": [{"name": "source:AlienVault-OTX"}, {"name": "tlp:green"}, {"name": "zone:Global"}],
    }


def test_several_actor_marks_accumulate_on_the_indicator_and_the_step_2d_query_reads_them(client, raw_driver):
    import canonical_threat_actors
    from collectors.misp_writer import MISPWriter
    from run_misp_to_neo4j import MISPToNeo4jSync

    writer = MISPWriter(url="http://127.0.0.1:9", api_key="dummy", verify_ssl=False)
    otx = {"tag": "alienvault_otx", "source": ["alienvault_otx"], "zone": ["global"], "confidence_score": 0.5}
    event = {"id": 42, "info": "EdgeGuard-alienvault_otx-2026-10-01", "date": "2026-10-01", "Tag": []}
    syncer = MISPToNeo4jSync(neo4j_client=MagicMock())

    def parsed(value: str, uuid: str, comment: str) -> dict:
        item = syncer.parse_attribute(_otx_copy(value, uuid, comment), event)
        return item

    def stored(value: str, **fields) -> str:
        return writer.create_attribute({**otx, "indicator_type": "domain", "value": value, **fields})["comment"]

    # Run 1: the copy written while p6 named Turla alone; MISP keeps it as written (2026-10: the writer
    # adds no mark to a stored copy when p6 is later edited to name several actors).
    held = parsed(
        "held.it.example",
        "6f3c1d5e-0000-4000-8000-000000001300",
        stored("held.it.example", pulse_id="p6", pulse_malware_actor_pairs=["Crutch::Turla::p6"]),
    )
    assert "several_actor_pulses" not in held
    assert client.merge_indicators_batch([held], source_id="alienvault_otx") == (1, 0)
    # Run 2: a later pulse naming several actors lists the IOC; run 3 another one.
    for n, pulse in ((1301, "p7"), (1302, "p10")):
        later = parsed(
            "held.it.example",
            f"6f3c1d5e-0000-4000-8000-00000000{n}",
            stored("held.it.example", pulse_id=pulse, several_actor_pulses=[pulse]),
        )
        assert client.merge_indicators_batch([later], source_id="alienvault_otx") == (1, 0)
    # Run 4: one batch, the IOC in a pulse naming one actor (a row without marks) and a new IOC of the
    # edited p6, which carries p6's mark in the attribute the writer pushed.
    unmarked = parsed(
        "held.it.example", "6f3c1d5e-0000-4000-8000-000000001303", stored("held.it.example", pulse_id="p8")
    )
    assert "several_actor_pulses" not in unmarked
    other = parsed(
        "other.it.example",
        "6f3c1d5e-0000-4000-8000-000000001304",
        stored("other.it.example", pulse_id="p6", several_actor_pulses=["p6"]),
    )
    assert client.merge_indicators_batch([unmarked, other], source_id="alienvault_otx") == (2, 0)
    assert node_view.compile_nodes(client, client.read_link_levels()).ok  # the settle: the node's lists

    with raw_driver.session() as session:
        marks = {
            r["v"]: sorted(r["marks"] or [])
            for r in session.run(
                f"MATCH (i:Indicator:{LABEL}) WHERE i.indicator_type = 'domain' "
                "RETURN i.value AS v, i.several_actor_pulses AS marks"
            )
        }
        pairs = session.run(
            f"MATCH (i:Indicator:{LABEL} {{value: 'held.it.example'}}) RETURN i.pulse_malware_actor_pairs AS p"
        ).single()["p"]
        row = session.run(canonical_threat_actors.INDICATOR_MARKED_REPORTS_QUERY).single()
    assert marks == {"held.it.example": ["p10", "p7"], "other.it.example": ["p6"]}, "accumulated, never overwritten"
    assert pairs == ["Crutch::Turla::p6"], "the pair written while p6 named one actor stays; step 2d skips it"
    assert sorted(row["pulses"]) == ["p10", "p6", "p7"] and row["indicators"] == 2, "p6 through its new IOC"


# Every enrichment field an item of any source can carry, each with a value no other field has.
ENRICHMENT = {
    "indicator_role": "C2",
    "last_online": "2026-10-01",
    "yara_rules": ["Rule_A"],
    "sigma_rules": ["Suspicious service"],
    "threat_label": "trojan.testmal",
    "targeted_countries": ["Bulgaria"],
    "malware_family": "testmal",
    "malware_malpedia": "win.testmal",
    "reference": "https://example.com/reference",
    "reporter": "reporter-a",
    "domain": "a.example.com",
    "hostnames": ["host.example.com"],
}


def test_each_enrichment_field_reaches_its_own_node_property_and_stays(client, raw_driver):
    """The API serves these fields from the node. One that is not written, or is filled from another field, shows
    nothing or a wrong value; an item of a source that does not state a field must not clear it."""

    def properties() -> dict:
        with raw_driver.session() as session:
            node = session.run("MATCH (i:Indicator {value: '203.0.113.77'}) RETURN i {.*} AS i").single()["i"]
        return {key: node.get(key) for key in ENRICHMENT}

    item = {"indicator_type": "ipv4", "value": "203.0.113.77", "zone": ["global"]}
    with raw_driver.session() as session:  # the node the writer merges onto carries the test label
        session.run(f"CREATE (:Indicator:{LABEL} {{indicator_type: 'ipv4', value: $value}})", value=item["value"])
    assert client.merge_indicators_batch([{**item, **ENRICHMENT}], source_id="alienvault_otx") == (1, 0)
    assert properties() == ENRICHMENT
    blank = {key: type(value)() for key, value in ENRICHMENT.items()}
    for later in (item, {**item, **blank}):
        assert client.merge_indicators_batch([dict(later)], source_id="feodo_tracker") == (1, 0)
        assert properties() == ENRICHMENT
