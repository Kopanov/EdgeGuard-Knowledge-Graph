"""Campaigns and TLP levels on a real Neo4j (2026-12-24, build spec L5): what a restricted record gives reaches no open
campaign, and a partner's campaign links stay as they are. Every caller of the ``campaign_evidence`` fragments is asked:
the builder's steps, the shared-malware list, the postcheck's count and the acceptance checks 13c, 13d, 13f and 18d.
Skipped without ``EDGEGUARD_IT_NEO4J_URI``."""

from __future__ import annotations

import os
import random
import sys
from datetime import date, timedelta
from pathlib import Path

import pytest

TESTS = Path(__file__).resolve().parent
for _path in (TESTS, TESTS.parent / "src"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from test_campaign_shared_malware_neo4j import (  # noqa: E402, F401
    CLEAN,
    LABEL,
    URI,
    _acceptance,
    _build,
    _load,
    _one,
    _shared,
    client,
    raw_driver,
)

import campaign_evidence as ce  # noqa: E402
import link_records  # noqa: E402

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

OTX, TF = "alienvault_otx", "threatfox"


class Graph:
    """The ``CREATE`` text of a small graph."""

    def __init__(self) -> None:
        self.text = "".join(f"CREATE (s_{s}:Source:{LABEL} {{source_id: '{s}'}})\n" for s in (OTX, TF))
        self.n = 0

    def node(self, label: str, name: str, tlp: str = "white", **props: str) -> str:
        self.n += 1
        extra = "".join(f", {k}: {v}" for k, v in props.items())
        self.text += (
            f"CREATE (n{self.n}:{label}:{LABEL} {{name: '{name}', uuid: 'u-{name}', tlp: '{tlp}', "
            f"edgeguard_managed: true{extra}}})\n"
        )
        return f"n{self.n}"

    def link(self, start: str, rel: str, end: str, tlp: str = "white", refs=(), restricted=(), **props: str) -> None:
        extra = "".join(f", {k}: {v}" for k, v in props.items())
        held = f", restricted_refs: {list(restricted)}, restricted_event_ids: ['9']" if restricted else ""
        self.text += (
            f"CREATE ({start})-[:{rel} {{tlp: '{tlp}', source_refs: {list(refs)}, "
            f"sources: {sorted({r.split(':')[0] for r in refs})}, misp_event_ids: ['1'], confidence_score: 0.8, "
            f"edgeguard_managed: true{held}{extra}}}]->({end})\n"
        )

    def indicator(self, value: str, records, tlp: str = "white", active: bool = True, zone=()) -> str:
        """An indicator with one edge per feed; *records*: (feed, level, ref, first day, last day)."""
        self.n += 1
        var = f"n{self.n}"
        self.text += (
            f"CREATE ({var}:Indicator:{LABEL} {{indicator_type: 'domain', value: '{value}', uuid: 'u-{value}', "
            f"tlp: '{tlp}', active: {str(active).lower()}, zone: {list(zone)}, edgeguard_managed: true, "
            "first_imported_at: datetime('2026-11-01T00:00:00Z')})\n"
        )
        for feed in sorted({r[0] for r in records}):
            own = [r for r in records if r[0] == feed]
            entries = sorted(
                link_records.encode(
                    {
                        "a": f"00000000-0000-4000-8000-{self.n:06d}{k:06d}",
                        "e": "1",
                        "l": level,
                        "r": [ref],
                        "fs": f"{first}T00:00:00Z",
                        "ls": f"{last}T10:00:00Z",
                    }
                )
                for k, (_feed, level, ref, first, last) in enumerate(own)
            )
            assert all(link_records.has_entry_form(e, link_records.RECORD_TLPS) for e in entries), entries
            self.text += (
                f"CREATE ({var})-[:SOURCED_FROM {{source: '{feed}', source_refs: {sorted(r[2] for r in own)}, "
                f"record_tlps: {entries!r}, tlp: 'white', edgeguard_managed: true, "
                "updated_at: datetime('2026-12-01T00:00:00Z'), last_recorded_at: datetime('2026-12-01T00:00:00Z'), "
                f"source_reported_first_at: datetime('{min(r[3] for r in own)}T00:00:00Z'), "
                f"source_reported_last_at: datetime('{max(r[4] for r in own)}T10:00:00.511Z')}}]->(s_{feed})\n"
            )
        return var


def _rows(raw_driver, query: str) -> list:  # noqa: F811
    with raw_driver.session() as session:
        return [dict(r) for r in session.run(query)]


def _campaign(raw_driver, actor: str = "actor") -> dict:  # noqa: F811
    rows = _rows(
        raw_driver,
        f"MATCH (c:Campaign {{actor_name: '{actor}'}}) RETURN c.tlp AS tlp, c.indicator_count AS count, c.zone AS zone, "
        "toString(date(c.first_seen)) AS first, toString(date(c.last_seen)) AS last, c.tags AS tags, "
        "apoc.coll.sort([(i:Indicator)-[:PART_OF_CAMPAIGN]->(c) | i.value]) AS members, "
        "apoc.coll.sort([(m:Malware)-[:PART_OF_CAMPAIGN]->(c) | m.name]) AS malware",
    )
    return rows[0] if rows else {}


def _agrees(raw_driver, monkeypatch) -> None:  # noqa: F811
    assert _acceptance(raw_driver, monkeypatch)[1] == CLEAN


def test_an_open_campaign_counts_nothing_a_restricted_record_gives(client, raw_driver, monkeypatch):  # noqa: F811
    """L5-T3, T9, T11: in an open campaign an indicator only amber records give, one whose ``INDICATES`` link is amber,
    and the amber record beside an open one give no count, date, zone or member; a green indicator stays."""
    g = Graph()
    actor, fam = g.node("ThreatActor", "actor", tag="'mitre'", tags="['mitre_attck']"), g.node("Malware", "fam")
    g.link(fam, "ATTRIBUTED_TO", actor, refs=["alienvault_otx:p"])
    both = [
        (TF, "white", "threatfox:1", "2025-06-01", "2025-06-10"),
        (OTX, "amber", "alienvault_otx:a", "2024-01-01", "2026-10-30"),
    ]
    g.link(g.indicator("both.example", both, zone=["energy"]), "INDICATES", fam, refs=["threatfox:1"])
    green = [(TF, "green", "threatfox:2", "2025-07-01", "2025-07-02")]
    g.link(
        g.indicator("green.example", green, tlp="green", zone=["finance"]), "INDICATES", fam, "green", ["threatfox:2"]
    )
    amber = [(OTX, "amber", "alienvault_otx:a", "2023-01-01", "2026-10-30")]
    for k in range(40):
        i = g.indicator(f"amber-{k}.example", amber, tlp="amber", zone=["healthcare"])
        g.link(i, "INDICATES", fam, "amber", restricted=["amber|alienvault_otx:a"])
    named = [(TF, "white", "threatfox:3", "2022-01-01", "2022-01-02"), *amber]
    i = g.indicator("amber-link.example", named, zone=["healthcare"])
    g.link(i, "INDICATES", fam, "amber", restricted=["amber|alienvault_otx:a"])
    _load(raw_driver, g.text)
    results = _build(client, raw_driver, monkeypatch)
    assert _campaign(raw_driver) == {
        "tlp": "white",
        "count": 2,
        "zone": ["energy", "finance"],
        "first": "2025-06-01",
        "last": "2025-07-02",
        "tags": ["mitre_attck"],
        "members": ["both.example", "green.example"],
        "malware": ["fam"],
    }
    assert _one(raw_driver, ce.QUALIFYING_ACTORS_QUERY, [])["qualifying_actors"] == results["campaigns_created"] == 1
    _agrees(raw_driver, monkeypatch)


def test_an_amber_campaign_counts_amber_and_no_red(client, raw_driver, monkeypatch):  # noqa: F811
    """L5-T3, T6: a campaign on an amber claim counts amber indicators and dates and no red one; its links name the
    amber record in the restricted lists only."""
    g = Graph()
    actor, fam = g.node("ThreatActor", "actor"), g.node("Malware", "fam")
    g.link(actor, "USES_MALWARE", fam, "amber", restricted=["amber|coreideas:c-1"])
    mixed = [
        (OTX, "amber", "alienvault_otx:a", "2025-01-01", "2025-02-01"),
        (OTX, "red", "alienvault_otx:r", "2020-01-01", "2026-10-30"),
    ]
    i = g.indicator("amber.example", mixed, tlp="amber")
    g.link(i, "INDICATES", fam, "amber", restricted=["amber|alienvault_otx:a"])
    red = [(OTX, "red", "alienvault_otx:r", "2020-01-01", "2026-10-30")]
    g.link(g.indicator("red.example", red, tlp="red"), "INDICATES", fam, "red", restricted=["red|alienvault_otx:r"])
    _load(raw_driver, g.text)
    _build(client, raw_driver, monkeypatch)
    c = _campaign(raw_driver)
    assert (c["tlp"], c["count"], c["members"]) == ("amber", 1, ["amber.example"])
    assert (c["first"], c["last"]) == ("2025-01-01", "2025-02-01")
    links = _rows(
        raw_driver,
        "MATCH (n)-[r:RUNS|PART_OF_CAMPAIGN]->(:Campaign) RETURN labels(n)[0] AS n, r.tlp AS tlp, r.sources AS sources, "
        "r.source_refs AS refs, r.restricted_refs AS restricted ORDER BY n",
    )
    own, item = ["amber|coreideas:c-1"], ["amber|alienvault_otx:a", "amber|coreideas:c-1"]
    assert [(x["tlp"], x["sources"], x["refs"], x["restricted"]) for x in links] == [
        ("amber", [], [], item),
        ("amber", [], [], own),
        ("amber", [], [], own),
    ]
    _agrees(raw_driver, monkeypatch)


def test_an_actor_whose_only_active_indicator_is_restricted_has_no_open_campaign(client, raw_driver, monkeypatch):  # noqa: F811
    """L5-T4: the postcheck's count agrees with the builder."""
    g = Graph()
    actor, fam = g.node("ThreatActor", "actor"), g.node("Malware", "fam")
    g.link(fam, "ATTRIBUTED_TO", actor, refs=["alienvault_otx:p"])
    amber = [(OTX, "amber", "alienvault_otx:a", "2025-01-01", "2025-02-01")]
    i = g.indicator("amber.example", amber, tlp="amber")
    g.link(i, "INDICATES", fam, "amber", restricted=["amber|alienvault_otx:a"])
    _load(raw_driver, g.text)
    results = _build(client, raw_driver, monkeypatch)
    assert _campaign(raw_driver) == {} and results["campaigns_created"] == 0
    assert _one(raw_driver, ce.QUALIFYING_ACTORS_QUERY, [])["qualifying_actors"] == 0


@pytest.mark.parametrize("restricted", ["actor", "fam"])
def test_an_open_claim_about_a_restricted_node_makes_no_open_campaign(client, raw_driver, monkeypatch, restricted):  # noqa: F811
    """A curated white claim may name a node only an amber pulse gives. The node is served nowhere, so a campaign that
    rests on it (and carries the actor's name) is amber, and so are its links."""
    g = Graph()
    tlp = {"actor": "white", "fam": "white", restricted: "amber"}
    actor, fam = g.node("ThreatActor", "actor", tlp["actor"]), g.node("Malware", "fam", tlp["fam"])
    g.link(actor, "USES_MALWARE", fam, refs=["coreideas:c-1"])
    i = g.indicator("open.example", [(TF, "white", "threatfox:1", "2025-01-01", "2025-02-01")])
    g.link(i, "INDICATES", fam, refs=["threatfox:1"])
    _load(raw_driver, g.text)
    _build(client, raw_driver, monkeypatch)
    assert _campaign(raw_driver)["tlp"] == "amber"
    assert _rows(raw_driver, "MATCH ()-[r:RUNS|PART_OF_CAMPAIGN]->(:Campaign) RETURN DISTINCT r.tlp AS tlp") == [
        {"tlp": "amber"}
    ]
    assert _shared(raw_driver, 2) == [] and _one(raw_driver, ce.SHARED_LINKS_QUERY, [])["links"] == 1
    _agrees(raw_driver, monkeypatch)


def _shared_family(g: Graph, claim_tlp: str = "white") -> str:
    """``shared``, a malware seven open actors use."""
    fam = g.node("Malware", "shared")
    for k in range(7):
        g.link(g.node("ThreatActor", f"user-{k}"), "USES_MALWARE", fam, refs=[f"mitre_attck:G{k}"])
    return fam


@pytest.mark.parametrize(
    "refs, restricted, record, joins",
    [
        (["alienvault_otx:p"], [], (OTX, "white", "alienvault_otx:p"), True),
        # the pulse is open, but the record that lists the indicator in it is amber
        (["alienvault_otx:p"], [], (OTX, "amber", "alienvault_otx:p"), False),
        # the link cites the amber pulse in its restricted list; an open link scopes by its open refs only
        (["alienvault_otx:p"], ["amber|alienvault_otx:a"], (OTX, "white", "alienvault_otx:a"), False),
    ],
    ids=["open record", "amber record of an open pulse", "amber ref of an open link"],
)
def test_an_open_link_scopes_a_shared_family_by_open_records_only(
    client,  # noqa: F811
    raw_driver,  # noqa: F811
    monkeypatch,
    refs,
    restricted,
    record,
    joins,
):
    """L5-T2: an indicator of a shared malware joins through a report of the link only when the link cites the report
    openly and an open record of the indicator names it."""
    g = Graph()
    fam = _shared_family(g)
    g.link(fam, "ATTRIBUTED_TO", g.node("ThreatActor", "actor"), refs=refs, restricted=restricted)
    i = g.indicator(
        "shared.example",
        [(*record, "2025-01-01", "2025-02-01"), (TF, "white", "threatfox:1", "2025-03-01", "2025-03-02")],
    )
    g.link(i, "INDICATES", fam, refs=["threatfox:1"])
    _load(raw_driver, g.text)
    _build(client, raw_driver, monkeypatch)
    assert _shared(raw_driver) == ["shared"]
    assert _campaign(raw_driver).get("members", []) == (["shared.example"] if joins else [])
    assert _one(raw_driver, ce.QUALIFYING_ACTORS_QUERY, ["shared"])["qualifying_actors"] == int(joins)
    if joins:
        _agrees(raw_driver, monkeypatch)


def test_an_amber_link_scopes_its_amber_records(client, raw_driver, monkeypatch):  # noqa: F811
    """L5-T2: an amber-only attribution scopes the indicator its amber pulse lists; the campaign is amber."""
    g = Graph()
    fam = _shared_family(g)
    g.link(fam, "ATTRIBUTED_TO", g.node("ThreatActor", "actor"), "amber", restricted=["amber|alienvault_otx:a"])
    listed = [(OTX, "amber", "alienvault_otx:a", "2025-01-01", "2025-02-01")]
    i = g.indicator("listed.example", listed, tlp="amber")
    g.link(i, "INDICATES", fam, "amber", restricted=["amber|alienvault_otx:a"])
    other = g.indicator("other.example", [(TF, "white", "threatfox:1", "2025-03-01", "2025-03-02")])
    g.link(other, "INDICATES", fam, refs=["threatfox:1"])
    _load(raw_driver, g.text)
    _build(client, raw_driver, monkeypatch)
    c = _campaign(raw_driver)
    assert (c["tlp"], c["members"], c["count"]) == ("amber", ["listed.example"], 1)
    _agrees(raw_driver, monkeypatch)


def test_an_amber_indicates_to_a_shared_family_takes_no_open_indicator_out(client, raw_driver, monkeypatch):  # noqa: F811
    """L5-T10."""
    g = Graph()
    shared, own = _shared_family(g), g.node("Malware", "own")
    g.link(own, "ATTRIBUTED_TO", g.node("ThreatActor", "actor"), refs=["alienvault_otx:p"])
    records = [
        (TF, "white", "threatfox:1", "2025-01-01", "2025-02-01"),
        (OTX, "amber", "alienvault_otx:a", "2025-01-01", "2025-02-01"),
    ]
    i = g.indicator("own.example", records)
    g.link(i, "INDICATES", own, refs=["threatfox:1"])
    g.link(i, "INDICATES", shared, "amber", restricted=["amber|alienvault_otx:a"])
    _load(raw_driver, g.text)
    _build(client, raw_driver, monkeypatch)
    assert _campaign(raw_driver)["members"] == ["own.example"]
    _agrees(raw_driver, monkeypatch)


def test_only_open_links_between_open_nodes_count_toward_sharing(raw_driver):  # noqa: F811
    """L5-T1: ATT&CK's link with an amber claim beside it counts, an amber-only claim, an amber attribution and an open
    claim of a restricted-only actor do not."""
    g = Graph()
    fam = g.node("Malware", "fam")
    g.link(
        g.node("ThreatActor", "a1"), "USES_MALWARE", fam, refs=["mitre_attck:G1"], restricted=["amber|coreideas:c-1"]
    )
    g.link(g.node("ThreatActor", "a2"), "USES_MALWARE", fam, "amber", restricted=["amber|coreideas:c-2"])
    g.link(fam, "ATTRIBUTED_TO", g.node("ThreatActor", "a3"), "amber", restricted=["amber|alienvault_otx:a"])
    g.link(g.node("ThreatActor", "a4", "amber"), "USES_MALWARE", fam, refs=["coreideas:c-4"])
    g.link(g.node("ThreatActor", "a5"), "USES_MALWARE", fam, refs=["coreideas:c-5"])
    _load(raw_driver, g.text)
    with raw_driver.session() as session:
        row = session.run(ce.SHARED_MALWARE_QUERY, min_actors=2).single()
    assert [(m["name"], m["actors"]) for m in row["malware"]] == [("fam", 2)]


def test_a_date_goes_when_no_indicator_gives_it_and_stays_when_the_indicator_expires(client, raw_driver, monkeypatch):  # noqa: F811
    """An expired indicator's dates stay on the campaign; those of a record that is now restricted or gone do not."""
    g = Graph()
    actor, fam = g.node("ThreatActor", "actor"), g.node("Malware", "fam")
    g.link(fam, "ATTRIBUTED_TO", actor, refs=["alienvault_otx:p"])
    for value, first, last in (
        ("old", "2023-01-01", "2023-02-01"),
        ("mid", "2024-01-01", "2026-10-30"),
        ("new", "2025-01-01", "2025-02-01"),
    ):
        i = g.indicator(f"{value}.example", [(TF, "white", f"threatfox:{value}", first, last)])
        g.link(i, "INDICATES", fam, refs=[f"threatfox:{value}"])
    _load(raw_driver, g.text)

    def dates() -> tuple:
        _build(client, raw_driver, monkeypatch)
        c = _campaign(raw_driver)
        return c["count"], c["first"], c["last"]

    assert dates() == (3, "2023-01-01", "2026-10-30")
    _rows(raw_driver, "MATCH (i:Indicator {value: 'mid.example'}) SET i.active = false")
    assert dates() == (2, "2023-01-01", "2026-10-30"), "an expired indicator keeps its dates"
    _rows(
        raw_driver, "MATCH (i:Indicator {value: 'old.example'})-[r:INDICATES]->() SET i.tlp = 'amber', r.tlp = 'amber'"
    )
    assert dates() == (1, "2024-01-01", "2026-10-30"), "a restricted one does not"
    _rows(raw_driver, "MATCH (i:Indicator {value: 'mid.example'})-[r:INDICATES]->() DELETE r")
    assert dates() == (1, "2025-01-01", "2025-02-01"), "one that is no indicator of the campaign does not"
    _rows(raw_driver, "MATCH (i:Indicator {value: 'new.example'}) SET i.active = false")
    assert dates() == (0, "2025-01-01", "2025-02-01")
    _rows(raw_driver, "MATCH (i:Indicator {value: 'new.example'}) DETACH DELETE i")
    assert dates() == (0, None, None)
    _agrees(raw_driver, monkeypatch)


def test_an_inactive_campaign_follows_its_actor_s_feeds_and_names(client, raw_driver, monkeypatch):  # noqa: F811
    """Step 3c: a feed whose record of the actor is now restricted, and the names it gave, leave the campaign, also
    when no active indicator is left."""
    g = Graph()
    actor = g.node("ThreatActor", "actor", tags=[OTX, TF], aliases=["one", "two"])
    fam = g.node("Malware", "fam")
    g.link(fam, "ATTRIBUTED_TO", actor, refs=["threatfox:1"])
    i = g.indicator("a.example", [(TF, "white", "threatfox:1", "2025-01-01", "2025-02-01")])
    g.link(i, "INDICATES", fam, refs=["threatfox:1"])
    _load(raw_driver, g.text)
    read = "MATCH (c:Campaign) RETURN c.tags AS tags, c.aliases AS aliases, toString(c.last_updated) AS stamp"
    _build(client, raw_driver, monkeypatch)
    assert _campaign(raw_driver)["count"] == 1
    _rows(
        raw_driver,
        "MATCH (i:Indicator) SET i.active = false WITH count(i) AS _c "
        f"MATCH (a:ThreatActor) SET a.tags = ['{TF}'], a.aliases = ['one']",
    )
    _build(client, raw_driver, monkeypatch)
    (row,) = _rows(raw_driver, read)
    assert _campaign(raw_driver)["count"] == 0 and (row["tags"], row["aliases"]) == ([TF], ["one"])
    _build(client, raw_driver, monkeypatch)
    assert _rows(raw_driver, read) == [row], "a run that changes nothing leaves the time"


@pytest.mark.parametrize(
    "own, evidence, after",
    [
        ("TLP:AMBER", "white", "TLP:AMBER"),
        (" amber ", "green", " amber "),
        ("TLP:AMBER", "red", "red"),
        ("TLP:RED", "amber+strict", "TLP:RED"),
        ("TLP:GREEN", "green", "TLP:GREEN"),
        ("TLP:GREEN", "amber", "amber"),
        ("green", "amber", "amber"),
        (None, "white", None),
        (None, "amber", "amber"),
    ],
)
def test_a_partner_s_campaign_keeps_its_stricter_level(client, raw_driver, monkeypatch, own, evidence, after):  # noqa: F811
    """However the level is written: one that is no level counts as amber."""
    g = Graph()
    actor, fam = g.node("ThreatActor", "actor"), g.node("Malware", "fam")
    held = [] if evidence in ("white", "green") else [f"{evidence}|alienvault_otx:p"]
    g.link(fam, "ATTRIBUTED_TO", actor, evidence, refs=["alienvault_otx:p"], restricted=held)
    i = g.indicator("a.example", [(TF, "white", "threatfox:1", "2025-01-01", "2025-02-01")])
    g.link(i, "INDICATES", fam, refs=["threatfox:1"])
    g.text += f"CREATE (pc:Campaign:{LABEL} {{name: 'actor Campaign'{'' if own is None else f', tlp: {own!r}'}}})\n"
    _load(raw_driver, g.text)
    for _ in range(2):
        _build(client, raw_driver, monkeypatch)
        assert _rows(raw_driver, "MATCH (c:Campaign) RETURN c.tlp AS tlp") == [{"tlp": after}]
    # Without an active indicator only the level step reaches it, and the level does not change.
    _rows(raw_driver, "MATCH (i:Indicator) SET i.active = false")
    stamp = "MATCH (c:Campaign) SET c.last_updated = datetime('2026-12-01T00:00:00Z')"
    _rows(raw_driver, stamp)
    _build(client, raw_driver, monkeypatch)
    (row,) = _rows(raw_driver, "MATCH (c:Campaign) RETURN c.tlp AS tlp, toString(date(c.last_updated)) AS day")
    assert row == {"tlp": after, "day": "2026-12-01"}


@pytest.mark.parametrize("runs", [True, False], ids=["their RUNS", "ours"])
def test_a_partner_s_enriched_campaign_follows_its_evidence(client, raw_driver, monkeypatch, runs):  # noqa: F811
    """It holds values of the actor and its indicators, so a stricter level reaches it, whoever wrote the ``RUNS``,
    also after its last indicator expired."""
    g = Graph()
    actor, fam = g.node("ThreatActor", "actor"), g.node("Malware", "fam")
    g.link(fam, "ATTRIBUTED_TO", actor, "white", refs=["alienvault_otx:p"])
    i = g.indicator("a.example", [(TF, "white", "threatfox:1", "2025-01-01", "2025-02-01")])
    g.link(i, "INDICATES", fam, refs=["threatfox:1"])
    g.text += f"CREATE (pc:Campaign:{LABEL} {{name: 'actor Campaign'}})\n"
    if runs:
        g.text += f"CREATE ({actor})-[:RUNS]->(pc)\n"
    _load(raw_driver, g.text)
    _build(client, raw_driver, monkeypatch)
    level = "MATCH (c:Campaign) RETURN c.tlp AS tlp, c.edgeguard_enriched AS ours"
    assert _rows(raw_driver, level) == [{"tlp": None, "ours": True}]
    _rows(
        raw_driver,
        "MATCH (i:Indicator) SET i.active = false WITH count(i) AS _c "
        "MATCH (:Malware)-[r:ATTRIBUTED_TO]->() SET r.tlp = 'amber', r.source_refs = [], "
        "r.restricted_refs = ['amber|alienvault_otx:p']",
    )
    _build(client, raw_driver, monkeypatch)
    assert _rows(raw_driver, level) == [{"tlp": "amber", "ours": True}]


def test_a_runs_link_is_stamped_when_its_evidence_changes(client, raw_driver, monkeypatch):  # noqa: F811
    """Also at the same level and without an active indicator: the exports of changes select on the time. A run that
    changes nothing leaves it."""
    g = Graph()
    actor, fam = g.node("ThreatActor", "actor"), g.node("Malware", "fam")
    g.link(fam, "ATTRIBUTED_TO", actor, "white", refs=["alienvault_otx:p"])
    i = g.indicator("a.example", [(TF, "white", "threatfox:1", "2025-01-01", "2025-02-01")])
    g.link(i, "INDICATES", fam, refs=["threatfox:1"])
    _load(raw_driver, g.text)
    _build(client, raw_driver, monkeypatch)
    _rows(raw_driver, "MATCH (i:Indicator) SET i.active = false")
    _rows(raw_driver, "MATCH ()-[r:RUNS]->() SET r.updated_at = datetime('2026-12-01T00:00:00Z')")
    read = "MATCH ()-[r:RUNS]->() RETURN r.source_refs AS refs, toString(date(r.updated_at)) = '2026-12-01' AS kept"
    _build(client, raw_driver, monkeypatch)
    assert _rows(raw_driver, read) == [{"refs": ["alienvault_otx:p"], "kept": True}]
    _rows(
        raw_driver,
        "MATCH (:Malware)-[r:ATTRIBUTED_TO]->() SET r.source_refs = ['alienvault_otx:p', 'alienvault_otx:q']",
    )
    _build(client, raw_driver, monkeypatch)
    assert _rows(raw_driver, read) == [{"refs": ["alienvault_otx:p", "alienvault_otx:q"], "kept": False}]


@pytest.mark.parametrize("active", [True, False], ids=["active", "all expired"])
def test_a_restricted_record_s_date_goes_also_from_within_the_range(client, raw_driver, monkeypatch, active):  # noqa: F811
    """Indicators on both sides of the date still count, and the campaign's level never moves."""
    g = Graph()
    actor, fam = g.node("ThreatActor", "actor"), g.node("Malware", "fam")
    g.link(fam, "ATTRIBUTED_TO", actor, refs=["alienvault_otx:p"])
    for value, first, last in (("open", "2024-01-01", "2025-06-01"), ("late", "2025-01-01", "2025-02-01")):
        i = g.indicator(f"{value}.example", [(TF, "white", f"threatfox:{value}", first, last)], active=value == "late")
        g.link(i, "INDICATES", fam, refs=[f"threatfox:{value}"])
    records = [
        (TF, "white", "threatfox:w", "2024-06-01", "2024-06-02"),
        (OTX, "white", "alienvault_otx:x", "2024-03-01", "2025-05-05"),
    ]
    g.link(g.indicator("both.example", records), "INDICATES", fam, refs=["threatfox:w"])
    _load(raw_driver, g.text)
    _build(client, raw_driver, monkeypatch)
    before = _campaign(raw_driver)
    assert (before["first"], before["last"]) == ("2024-03-01", "2025-05-05")
    _rows(
        raw_driver,
        "MATCH (:Indicator {value: 'both.example'})-[r:SOURCED_FROM {source: 'alienvault_otx'}]->() "
        'SET r.record_tlps = [x IN r.record_tlps | replace(x, \'"l":"white"\', \'"l":"amber"\')], r.tlp = \'amber\'',
    )
    if not active:
        _rows(raw_driver, "MATCH (i:Indicator) SET i.active = false")
    assert _acceptance(raw_driver, monkeypatch)[1] != CLEAN, "check 18d finds the date before the build"
    _build(client, raw_driver, monkeypatch)
    after = _campaign(raw_driver)
    assert (after["tlp"], after["first"], after["last"]) == (before["tlp"], "2024-01-01", "2025-06-01")
    _agrees(raw_driver, monkeypatch)


def test_an_amber_indicates_makes_no_shared_family_a_member_of_an_open_campaign(client, raw_driver, monkeypatch):  # noqa: F811
    g = Graph()
    actor, fam, own = g.node("ThreatActor", "actor"), _shared_family(g), g.node("Malware", "own")
    for malware in (fam, own):
        g.link(malware, "ATTRIBUTED_TO", actor, refs=["alienvault_otx:p"])
    i = g.indicator("a.example", [(OTX, "white", "alienvault_otx:p", "2025-01-01", "2025-02-01")])
    g.link(i, "INDICATES", own, refs=["alienvault_otx:p"])
    g.link(i, "INDICATES", fam, tlp="amber", restricted=["amber|alienvault_otx:q"])
    _load(raw_driver, g.text)
    _build(client, raw_driver, monkeypatch)
    assert _campaign(raw_driver)["malware"] == ["own"]
    assert _rows(raw_driver, "MATCH (c:Campaign {actor_name: 'actor'}) RETURN c.malware_count AS n") == [{"n": 1}]
    _agrees(raw_driver, monkeypatch)


def test_the_log_names_no_restricted_campaign_and_no_restricted_spelling(client, raw_driver, monkeypatch, caplog):  # noqa: F811
    caplog.set_level("INFO")
    g = Graph()
    _shared_family(g)
    g.node("Malware", "sha-red", tlp="red")
    _load(raw_driver, g.text)
    for name, tlp, link in (("openone", "white", "managed"), ("secret", "amber", "partner")):
        _rows(
            raw_driver,
            f"CREATE (c:Campaign:{LABEL} {{name: '{name} Campaign', actor_name: '{name}', uuid: 'u-{name}', tlp: '{tlp}', "
            f"edgeguard_managed: true}}) CREATE (c)<-[:RUNS {{edgeguard_managed: {str(link == 'managed').lower()}}}]-"
            f"(:ThreatActor:{LABEL} {{name: '{name}', uuid: 'a-{name}'}})",
        )
    _build(client, raw_driver, monkeypatch)
    assert "deleted 2 campaigns" in caplog.text and "1 links of a partner" in caplog.text
    assert "openone Campaign" in caplog.text and "secret" not in caplog.text
    assert "most shared: shared (7)" in caplog.text and "sha-red" not in caplog.text


PARTNER = "edgeguard_managed: false, note: 'partner'"


def test_a_campaign_without_an_active_indicator_gets_its_runs_and_its_level(client, raw_driver, monkeypatch):  # noqa: F811
    """Its actor's node is removed and comes back, on amber evidence now, while every indicator has expired: Step 1
    does not reach the campaign, and it still has one ``RUNS`` and the level of its evidence, with a partner's ``RUNS``
    beside it too."""
    g = Graph()
    actor, fam = g.node("ThreatActor", "actor"), g.node("Malware", "fam")
    g.link(fam, "ATTRIBUTED_TO", actor, refs=["alienvault_otx:p"])
    i = g.indicator("a.example", [(OTX, "white", "alienvault_otx:p", "2025-01-01", "2025-02-01")])
    g.link(i, "INDICATES", fam, refs=["alienvault_otx:p"])
    _load(raw_driver, g.text)
    _build(client, raw_driver, monkeypatch)
    assert _campaign(raw_driver)["tlp"] == "white"
    _rows(raw_driver, "MATCH (i:Indicator) SET i.active = false")
    _rows(raw_driver, "MATCH (a:ThreatActor) DETACH DELETE a")
    again = Graph()
    again.text = ""
    actor, other = again.node("ThreatActor", "actor"), again.node("Malware", "other")
    again.link(actor, "USES_MALWARE", other, "amber", restricted=["amber|coreideas:c-1"])
    _rows(raw_driver, again.text)
    runs = (
        "MATCH (a:ThreatActor)-[r:RUNS]->(c:Campaign) RETURN r.edgeguard_managed AS own, r.tlp AS tlp, "
        "r.restricted_refs AS refs, r.created_at IS NOT NULL AND r.updated_at IS NOT NULL AS dated"
    )
    for _ in range(2):
        _build(client, raw_driver, monkeypatch)
        c = _campaign(raw_driver)
        assert (c["tlp"], c["count"], c["members"], c["malware"]) == ("amber", 0, [], ["other"])
        assert _rows(raw_driver, runs) == [
            {"own": True, "tlp": "amber", "refs": ["amber|coreideas:c-1"], "dated": True}
        ]
        _agrees(raw_driver, monkeypatch)
    _rows(raw_driver, "MATCH (:ThreatActor)-[r:RUNS]->(:Campaign) SET r.edgeguard_managed = null, r.tlp = 'white'")
    _rows(raw_driver, "MATCH (:ThreatActor)-[r:USES_MALWARE]->(:Malware) SET r.tlp = 'red'")
    _build(client, raw_driver, monkeypatch)
    assert _campaign(raw_driver)["tlp"] == "red", "the level of EdgeGuard's campaign follows with a partner's RUNS"
    assert [(r["own"], r["tlp"]) for r in _rows(raw_driver, runs)] == [(None, "white")]


def test_a_partner_s_campaign_links_are_never_written_or_deleted(client, raw_driver, monkeypatch):  # noqa: F811
    """P-T5: a partner's campaign of the builder's name keeps its links from a malware and an indicator, and
    EdgeGuard's ``RUNS`` to it survives; a partner's link into EdgeGuard's own campaign stays as it is, and EdgeGuard
    writes none beside it. A partner campaign EdgeGuard has no part in is not touched at all."""
    g = Graph()
    actor, fam = g.node("ThreatActor", "actor"), g.node("Malware", "fam")
    other, own = g.node("ThreatActor", "other"), g.node("Malware", "own")
    for malware, who in ((fam, actor), (own, other)):
        g.link(malware, "ATTRIBUTED_TO", who, refs=["alienvault_otx:p"])
    record = [(TF, "white", "threatfox:1", "2025-01-01", "2025-02-01")]
    a, b = g.indicator("a.example", record), g.indicator("b.example", record)
    g.link(a, "INDICATES", fam, refs=["threatfox:1"])
    g.link(b, "INDICATES", own, refs=["threatfox:1"])
    g.text += (
        f"CREATE (pc:Campaign:{LABEL} {{name: 'actor Campaign', tlp: 'amber', first_seen: datetime('2019-01-01T00:00:00Z')}})\n"
        f"CREATE (pu:Campaign:{LABEL} {{name: 'their own'}}) CREATE (:Campaign:{LABEL} {{name: 'their empty one'}})\n"
        f"CREATE ({fam})-[:PART_OF_CAMPAIGN {{{PARTNER}}}]->(pc)\n"
        f"CREATE ({a})-[:PART_OF_CAMPAIGN {{{PARTNER}}}]->(pc)\n"
        f"CREATE ({b})-[:PART_OF_CAMPAIGN {{{PARTNER}}}]->(pu)\n"
        f"CREATE ({actor})-[:RUNS {{{PARTNER}}}]->(pu)\n"
    )
    _load(raw_driver, g.text)
    links = (
        "MATCH (n)-[r:RUNS|PART_OF_CAMPAIGN]->(c:Campaign) WHERE coalesce(r.edgeguard_managed, false) = %s "
        "RETURN c.name AS campaign, type(r) AS type, coalesce(n.name, n.value) AS n, properties(r) AS props, "
        "toString(r.created_at) AS created ORDER BY campaign, type, n"
    )
    partner = _rows(raw_driver, links % "false")
    assert len(partner) == 4
    _build(client, raw_driver, monkeypatch)
    own_links = [(x["campaign"], x["type"], x["n"]) for x in _rows(raw_driver, links % "true")]
    assert own_links == [
        ("actor Campaign", "RUNS", "actor"),
        ("other Campaign", "PART_OF_CAMPAIGN", "b.example"),
        ("other Campaign", "PART_OF_CAMPAIGN", "own"),
        ("other Campaign", "RUNS", "other"),
    ]
    created = {(x["campaign"], x["n"]): x["created"] for x in _rows(raw_driver, links % "true")}
    untouched = "MATCH (c:Campaign) WHERE c.name STARTS WITH 'their' RETURN properties(c) AS p ORDER BY c.name"
    assert [r["p"] for r in _rows(raw_driver, untouched)] == [{"name": "their empty one"}, {"name": "their own"}]
    held = _rows(
        raw_driver, "MATCH (c:Campaign {name: 'actor Campaign'}) RETURN c.tlp AS tlp, toString(date(c.first_seen)) AS f"
    )
    assert held == [{"tlp": "amber", "f": "2019-01-01"}], "a partner's level is not lowered, its dates are not cut"
    # the partner links EdgeGuard's own campaign too: EdgeGuard's links there yield
    _rows(
        raw_driver,
        "MATCH (c:Campaign {name: 'other Campaign'}), (m:Malware {name: 'own'}), (i:Indicator {value: 'b.example'}), "
        f"(o:ThreatActor {{name: 'other'}}) CREATE (m)-[:PART_OF_CAMPAIGN {{{PARTNER}}}]->(c) "
        f"CREATE (i)-[:PART_OF_CAMPAIGN {{{PARTNER}}}]->(c) CREATE (o)-[:RUNS {{{PARTNER}}}]->(c)",
    )
    partner = _rows(raw_driver, links % "false")
    assert len(partner) == 7
    for _ in range(2):
        _build(client, raw_driver, monkeypatch)
        assert _rows(raw_driver, links % "false") == partner
        after = _rows(raw_driver, links % "true")
        assert [(x["campaign"], x["type"], x["n"]) for x in after] == [("actor Campaign", "RUNS", "actor")]
        assert after[0]["created"] == created[("actor Campaign", "actor")]
    _agrees(raw_driver, monkeypatch)


@pytest.mark.parametrize(
    "planted, differs",
    [
        ("c.indicator_count = 9", "indicator_count"),
        ("c.zone = ['energy', 'healthcare']", "zone"),
        ("c.first_seen = datetime('2020-01-01T00:00:00Z')", "dates"),
        ("c.last_seen = datetime('2026-12-01T00:00:00Z')", "dates"),
        ("c.first_seen = datetime('2025-01-15T00:00:00Z')", "dates"),
        ("c.tlp = 'amber'", "level"),
    ],
)
def test_check_18d_finds_a_planted_difference_and_judges_no_campaign_changed_since(
    client,  # noqa: F811
    raw_driver,  # noqa: F811
    monkeypatch,
    planted,
    differs,
):
    g = Graph()
    actor, fam = g.node("ThreatActor", "actor"), g.node("Malware", "fam")
    g.link(fam, "ATTRIBUTED_TO", actor, refs=["alienvault_otx:p"])
    i = g.indicator("i.example", [(TF, "white", "threatfox:1", "2025-01-01", "2025-02-01")], zone=["energy"])
    g.link(i, "INDICATES", fam, refs=["threatfox:1"])
    _load(raw_driver, g.text)
    _build(client, raw_driver, monkeypatch)
    _agrees(raw_driver, monkeypatch)
    _rows(raw_driver, f"MATCH (c:Campaign) SET {planted}")
    row = _one(raw_driver, ce.CAMPAIGN_AGGREGATES_CHECK_QUERY, [])
    assert (row["campaigns"], row["changed_since"], row["differing"]) == (1, 0, 1)
    assert row["examples"] == [{"campaign": "actor Campaign", "differs": [differs]}]
    _rows(raw_driver, "MATCH (i:Indicator) SET i.last_updated = datetime() + duration('PT1M')")
    row = _one(raw_driver, ce.CAMPAIGN_AGGREGATES_CHECK_QUERY, [])
    assert (row["changed_since"], row["differing"]) == (1, 0)


def test_check_13f_counts_a_member_above_its_campaign(client, raw_driver, monkeypatch):  # noqa: F811
    """L5-T5: an indicator that a later record left amber only is above its open campaign until the next build."""
    g = Graph()
    actor = g.node("ThreatActor", "actor", tags="['alienvault_otx', 'mitre_attck']")
    fam = g.node("Malware", "fam")
    g.link(fam, "ATTRIBUTED_TO", actor, refs=["alienvault_otx:p"])
    for value in ("a", "b"):
        i = g.indicator(f"{value}.example", [(TF, "white", "threatfox:1", "2025-01-01", "2025-02-01")])
        g.link(i, "INDICATES", fam, refs=["threatfox:1"])
    _load(raw_driver, g.text)
    _build(client, raw_driver, monkeypatch)
    _rows(raw_driver, "MATCH (i:Indicator {value: 'a.example'}) SET i.tlp = 'amber'")
    _rows(raw_driver, "MATCH (a:ThreatActor) SET a.tags = ['mitre_attck']")
    row = _one(raw_driver, ce.INDICATOR_MEMBERSHIP_CHECK_QUERY, [])
    assert (row["indicator_links"], row["above_level"]) == (2, 1)
    _build(client, raw_driver, monkeypatch)
    after = _campaign(raw_driver)
    assert (after["members"], after["tags"]) == (["b.example"], ["mitre_attck"]), "a tag the actor lost goes"
    _agrees(raw_driver, monkeypatch)


# ------------------------------------------------------------------------------------------------ against plain Python
RANK = {"white": 1, "green": 2, "amber": 3, "amber+strict": 4, "red": 5}
SETS = int(os.getenv("EDGEGUARD_CAMPAIGN_LEVEL_SETS", "12"))
MIN_ACTORS = 2


class Case:
    """A random graph as Python data, and the campaigns the rules of ``campaign_evidence`` give for it, computed here
    without its fragments."""

    def __init__(self, seed: int) -> None:
        rnd = random.Random(seed)
        open_share = rnd.choice([6, 20, 60])  # most graphs hold open campaigns with a restricted record beside them
        levels = ["white"] * open_share + ["green"] * (open_share // 3) + ["amber"] * 4 + ["amber+strict", "red"]
        level = lambda: rnd.choice(levels)  # noqa: E731
        ref = lambda: f"alienvault_otx:p{rnd.randrange(4)}"  # noqa: E731
        self.actors = {f"a{k}": level() for k in range(rnd.randint(1, 4))}
        self.malware = {f"m{k}": level() for k in range(rnd.randint(1, 4))}
        self.links = []  # (type, actor, malware, tlp, open refs, [(level, ref)])
        for actor in self.actors:
            for name in self.malware:
                for kind in ("ATTRIBUTED_TO", "USES_MALWARE"):
                    if rnd.random() < 0.35:
                        tlp = level()
                        refs = [ref()] if RANK[tlp] <= 2 else []
                        held = [(tlp, ref())] if RANK[tlp] > 2 else []
                        held += [(rnd.choice(["amber", "red"]), ref())] if rnd.random() < 0.3 else []
                        self.links.append((kind, actor, name, tlp, refs, held))
        self.indicators = {}  # value -> (tlp, active, zones, [(feed, level, ref, first, last)], {malware: tlp})
        for k in range(rnd.randint(1, 7)):
            records = []
            for _ in range(rnd.randint(1, 3)):
                feed = rnd.choice([OTX, OTX, TF])
                first, days = date(2025, 1, 1) + timedelta(days=rnd.randrange(300)), rnd.randrange(200)
                cited = ref() if feed == OTX else f"threatfox:{rnd.randrange(4)}"
                records.append((feed, level(), cited, str(first), str(first + timedelta(days=days))))
            tags = {m: level() for m in self.malware if rnd.random() < 0.5}
            zones = sorted(rnd.sample(["energy", "finance", "healthcare"], rnd.randint(0, 2)))
            tlp = min((r[1] for r in records), key=RANK.__getitem__)
            self.indicators[f"i{k}.example"] = (tlp, rnd.random() < 0.75, zones, records, tags)

    def text(self) -> str:
        g = Graph()
        nodes = {a: g.node("ThreatActor", a, tlp) for a, tlp in self.actors.items()}
        nodes |= {m: g.node("Malware", m, tlp) for m, tlp in self.malware.items()}
        for kind, actor, name, tlp, refs, held in self.links:
            start, end = (name, actor) if kind == "ATTRIBUTED_TO" else (actor, name)
            g.link(nodes[start], kind, nodes[end], tlp, refs, [f"{lv}|{r}" for lv, r in held])
        for value, (tlp, active, zones, records, tags) in self.indicators.items():
            var = g.indicator(value, records, tlp, active, zones)
            for name, tag_tlp in tags.items():
                g.link(var, "INDICATES", nodes[name], tag_tlp, refs=[records[0][2]] if RANK[tag_tlp] <= 2 else [])
        return g.text

    # -- the rules, in Python
    def shared(self) -> set:
        open_ = lambda tlp: RANK[tlp] <= 2  # noqa: E731
        users: dict = {}
        for _kind, actor, name, tlp, _refs, _held in self.links:
            if open_(tlp) and open_(self.actors[actor]) and open_(self.malware[name]):
                users.setdefault(name, set()).add(actor)
        return {name for name, actors in users.items() if len(actors) >= MIN_ACTORS}

    def scoped(self, link, value: str) -> bool:
        _kind, _actor, _name, tlp, refs, held = link
        level = max(2, RANK[tlp])
        cited = {*refs, *(r for lv, r in held if RANK[lv] <= level)}
        return any(r[2] in cited and RANK[r[1]] <= level for r in self.indicators[value][3])

    def campaign(self, actor: str) -> dict:
        shared = self.shared()
        evidence = [
            link
            for link in self.links
            if link[1] == actor
            and (
                link[2] not in shared
                or any(link[2] in i[4] and self.scoped(link, v) for v, i in self.indicators.items())
            )
        ]
        if not evidence:
            return {}
        level = max([2, RANK[self.actors[actor]], *(max(RANK[x[3]], RANK[self.malware[x[2]]]) for x in evidence)])
        members = {link[2] for link in evidence}
        counted = {}
        for value, (tlp, active, zones, records, tags) in self.indicators.items():
            within = {m for m, tag_tlp in tags.items() if RANK[tag_tlp] <= level and RANK[tlp] <= level}
            of_shared = any(m in shared and RANK[tag_tlp] <= level for m, tag_tlp in tags.items())
            if any(
                m in members and (not of_shared or any(self.scoped(x, value) for x in evidence if x[2] == m))
                for m in within
            ):
                dates = [(r[3], r[4]) for r in records if RANK[r[1]] <= level]
                counted[value] = (active, zones, dates)
        live = {v: c for v, c in counted.items() if c[0]}
        if not live:
            return {}
        return {
            "level": level,
            "count": len(live),
            "zone": sorted({z for _a, zones, _d in live.values() for z in zones}),
            "first": min(d[0] for _a, _z, dates in live.values() for d in dates),
            "last": max(d[1] for _a, _z, dates in live.values() for d in dates),
            "members": sorted(live),
            "malware": sorted(members),
        }


@pytest.mark.parametrize("seed", range(SETS))
def test_the_builder_agrees_with_the_rules_in_python(client, raw_driver, monkeypatch, seed):  # noqa: F811
    """A random graph: the campaigns are those of the rules; a second run changes nothing; and after another random
    graph's records replace these, on the same campaigns, everything but the dates (which widen within the records) is
    again that of the rules."""
    from test_campaign_shared_malware_neo4j import _snapshot

    campaigns = built = 0
    for n in range(4):
        case = Case(1000 * seed + n)
        # every second time the campaigns stay and their evidence changes
        _rows(raw_driver, f"MATCH (x:{LABEL}) WHERE {n % 2} = 0 OR NOT x:Campaign DETACH DELETE x")
        _rows(raw_driver, case.text())
        _build(client, raw_driver, monkeypatch, setting=str(MIN_ACTORS))
        assert set(_shared(raw_driver, MIN_ACTORS)) == case.shared(), seed
        for actor in case.actors:
            want, got = case.campaign(actor), _campaign(raw_driver, actor)
            campaigns += 1
            built += bool(want)
            if not want:
                assert not got or (got["count"], got["zone"], got["members"]) == (0, [], []), (seed, n, actor, got)
                continue
            level = max(2, RANK[got["tlp"] or "white"])
            have = {**{k: got[k] for k in want if k != "level"}, "level": level}
            if n % 2:
                want["first"], want["last"] = have["first"], have["last"]
            assert have == want, (seed, n, actor)
        assert _acceptance(raw_driver, monkeypatch)[1] == CLEAN, (seed, n)
        before = _snapshot(raw_driver)
        _build(client, raw_driver, monkeypatch, setting=str(MIN_ACTORS))
        assert _snapshot(raw_driver) == before, (seed, n)
    assert campaigns and built, "no campaign in the set"
