"""Campaigns and TLP levels on a real Neo4j (2026-12-24, build spec L5): what a restricted record gives reaches no open
campaign, and a partner's campaigns and campaign links stay as they are. Every caller of the ``campaign_evidence`` fragments is asked:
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
PARTNER = "edgeguard_managed: false, note: 'partner'"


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


def _two_families(second=None) -> str:
    """``actor`` with an open link to ``fam``, a second open link to it, and an indicator of ``fam``. With *second*
    ``(malware, its tlp, link tlp)``: one more link of the actor, to a malware with an open indicator of its own."""
    g = Graph()
    actor, fam = g.node("ThreatActor", "actor"), g.node("Malware", "fam")
    g.link(fam, "ATTRIBUTED_TO", actor, "green", refs=["alienvault_otx:p"])
    i = g.indicator("fam.example", [(TF, "white", "threatfox:1", "2025-01-01", "2025-02-01")], zone=["energy"])
    g.link(i, "INDICATES", fam, refs=["threatfox:1"])
    if second:
        name, node_tlp, tlp = second
        other = fam if name == "fam" else g.node("Malware", name, node_tlp)
        held = [] if RANK[tlp] <= 2 else [f"{tlp}|coreideas:c-9"]
        g.link(actor, "USES_MALWARE", other, tlp, refs=[] if held else ["coreideas:c-9"], restricted=held)
        if name != "fam":
            late = [(TF, "white", "threatfox:2", "2024-01-01", "2026-06-01")]
            i = g.indicator("other.example", late, zone=["finance"])
            g.link(i, "INDICATES", other, refs=["threatfox:2"])
    return g.text


@pytest.mark.parametrize(
    "second",
    [("other", "white", "amber"), ("other", "amber", "white"), ("other", "white", "red"), ("fam", "white", "amber")],
    ids=["amber link", "restricted malware", "red link", "amber link to the same malware"],
)
def test_a_campaign_with_an_open_link_is_the_one_of_its_open_links(client, raw_driver, monkeypatch, second):  # noqa: F811
    """A restricted link beside an open one changes nothing of the campaign: its level, members, counts, dates and
    links are those of the graph without that link."""
    from test_campaign_shared_malware_neo4j import _snapshot

    def build(text: str) -> tuple:
        _rows(raw_driver, f"MATCH (x:{LABEL}) DETACH DELETE x")
        _load(raw_driver, text)
        _build(client, raw_driver, monkeypatch)
        _agrees(raw_driver, monkeypatch)
        assert _one(raw_driver, ce.QUALIFYING_ACTORS_QUERY, [])["qualifying_actors"] == 1
        return _campaign(raw_driver), _snapshot(raw_driver)

    want = build(_two_families())
    assert (want[0]["tlp"], want[0]["malware"], want[0]["count"]) == ("green", ["fam"], 1)
    assert build(_two_families(second)) == want


def test_an_indicator_of_a_shared_malware_never_joins_through_an_amber_link(client, raw_driver, monkeypatch):  # noqa: F811
    """``fam`` is shared (two actors), so its indicator counts only through a link whose record reports it. The amber
    link of ``actor`` to ``fam`` does, its open link does not: the open campaign has the indicator of the open link."""
    from test_campaign_shared_malware_neo4j import _snapshot

    def build(with_amber: bool) -> tuple:
        g = Graph()
        actor, second, fam = g.node("ThreatActor", "actor"), g.node("ThreatActor", "second"), g.node("Malware", "fam")
        g.link(fam, "ATTRIBUTED_TO", actor, "green", refs=["alienvault_otx:p"])
        g.link(second, "USES_MALWARE", fam, refs=["mitre_attck:G1"])
        if with_amber:
            g.link(actor, "USES_MALWARE", fam, "amber", restricted=["amber|alienvault_otx:q"])
        both = [
            (OTX, "amber", "alienvault_otx:q", "2025-01-01", "2025-02-01"),
            (TF, "white", "threatfox:1", "2025-01-01", "2025-02-01"),
        ]
        for value, records in (
            ("own.example", [(OTX, "white", "alienvault_otx:p", "2025-03-01", "2025-04-01")]),
            ("amber-report.example", both),
        ):
            i = g.indicator(value, records, zone=["energy"])
            g.link(i, "INDICATES", fam, refs=["threatfox:1"])
        _rows(raw_driver, f"MATCH (x:{LABEL}) DETACH DELETE x")
        _load(raw_driver, g.text)
        _build(client, raw_driver, monkeypatch, setting="2")
        _agrees(raw_driver, monkeypatch)
        return _campaign(raw_driver), _snapshot(raw_driver)

    want = build(with_amber=False)
    assert (want[0]["tlp"], want[0]["members"], want[0]["count"]) == ("green", ["own.example"], 1)
    assert build(with_amber=True) == want


def test_a_campaign_follows_its_least_restrictive_link(client, raw_driver, monkeypatch):  # noqa: F811
    """One link goes from amber to white and back: the campaign takes in what it gives and lets it go again. With no
    open link left the campaign is restricted, at the least level of its links, and rests on those of that level."""
    _load(raw_driver, _two_families(("other", "white", "amber")))
    link = "MATCH (:ThreatActor)-[r:USES_MALWARE]->() SET r.tlp = '{}', r.source_refs = {}, r.restricted_refs = {}"
    white, amber = ("white", ["coreideas:c-9"], []), ("amber", [], ["amber|coreideas:c-9"])

    def built() -> tuple:
        _build(client, raw_driver, monkeypatch)
        _agrees(raw_driver, monkeypatch)
        c = _campaign(raw_driver)
        return c["tlp"], c["malware"], c["members"], c["count"], c["zone"]

    alone = ("green", ["fam"], ["fam.example"], 1, ["energy"])
    assert built() == alone
    _rows(raw_driver, link.format(*white))
    assert built() == ("green", ["fam", "other"], ["fam.example", "other.example"], 2, ["energy", "finance"])
    _rows(raw_driver, link.format(*amber))
    assert built() == alone, "the member and its indicator go again"
    attributed = "MATCH ()-[r:ATTRIBUTED_TO]->() SET r.tlp = 'red', r.source_refs = [], r.restricted_refs = ['red|alienvault_otx:p']"
    _rows(raw_driver, attributed)
    assert built() == ("amber", ["other"], ["other.example"], 1, ["finance"]), "amber, without what the red link gives"
    _rows(raw_driver, "MATCH (:ThreatActor)-[r:USES_MALWARE]->() DELETE r")
    assert built() == ("red", ["fam"], ["fam.example"], 1, ["energy"])


def test_an_open_link_without_an_active_indicator_shows_none_of_the_restricted_ones(client, raw_driver, monkeypatch):  # noqa: F811
    """The open part of the campaign has no active indicator: there is no campaign, whatever an amber link reaches, and
    one built before counts none."""
    _load(raw_driver, _two_families(("other", "white", "amber")))
    _build(client, raw_driver, monkeypatch)
    _rows(raw_driver, "MATCH (i:Indicator {value: 'fam.example'}) SET i.active = false, i.retired_at = datetime()")
    _build(client, raw_driver, monkeypatch)
    c = _campaign(raw_driver)
    assert (c["tlp"], c["count"], c["zone"], c["members"], c["malware"]) == ("green", 0, [], [], ["fam"])
    assert _one(raw_driver, ce.QUALIFYING_ACTORS_QUERY, [])["qualifying_actors"] == 0
    _agrees(raw_driver, monkeypatch)
    _rows(raw_driver, "MATCH (c:Campaign) DETACH DELETE c")
    _build(client, raw_driver, monkeypatch)
    assert _campaign(raw_driver) == {}


def _restricted_then_open(g: Graph, active: bool) -> None:
    """``actor`` with an amber link to ``secret``, whose indicators give a zone, an early and a late date, and a link to
    ``fam`` that is amber too, for now; *active*: whether ``fam`` has an active indicator."""
    actor, secret, fam = g.node("ThreatActor", "actor"), g.node("Malware", "secret"), g.node("Malware", "fam")
    g.link(secret, "ATTRIBUTED_TO", actor, "amber", restricted=["amber|alienvault_otx:a"])
    g.link(actor, "USES_MALWARE", fam, "amber", restricted=["amber|coreideas:c-1"])
    # not amber itself: only the link to the actor is, so nothing but the campaign ties it to the actor
    i = g.indicator("secret.example", [(TF, "white", "threatfox:1", "2020-01-01", "2026-10-30")], zone=["energy"])
    g.link(i, "INDICATES", secret, refs=["threatfox:1"])
    record = [(TF, "white", "threatfox:2", "2025-01-01", "2025-02-01")]
    g.link(g.indicator("fam.example", record, active=active, zone=["finance"]), "INDICATES", fam, refs=["threatfox:2"])


OPENS = "MATCH (:ThreatActor)-[r:USES_MALWARE]->() SET r.tlp = 'white', r.source_refs = ['coreideas:c-1'], r.restricted_refs = []"
WHOLE = (
    "MATCH (c:Campaign) RETURN apoc.map.removeKeys(properties(c), ['created_at', 'last_updated']) AS props, "
    "apoc.coll.sort(labels(c)) AS labels, "
    "apoc.coll.sort([(c)<-[r]-(n) | type(r) + ' ' + coalesce(n.name, n.value) + ' ' + coalesce(r.tlp, '')]) AS links, "
    "c.created_at > datetime() - duration('P1D') AND all(r IN [(c)<-[_r]-() | _r] WHERE "
    "r.created_at > datetime() - duration('P1D')) AS new"
)


@pytest.mark.parametrize("active", [True, False], ids=["active", "all expired"])
def test_a_campaign_whose_evidence_opens_is_built_anew(client, raw_driver, monkeypatch, active):  # noqa: F811
    """An amber campaign gets its first open link: it is the one a fresh build gives, with no value, label, link or time
    of the amber one, and none when the open link gives no active indicator."""

    def built(before: bool) -> list:
        _rows(raw_driver, f"MATCH (x:{LABEL}) DETACH DELETE x")
        g = Graph()
        _restricted_then_open(g, active)
        _load(raw_driver, g.text)
        if before:
            _build(client, raw_driver, monkeypatch)
            c = _campaign(raw_driver)
            assert (c["tlp"], c["malware"], c["first"]) == ("amber", ["fam", "secret"], "2020-01-01")
            old = "datetime('2026-01-01T00:00:00Z')"
            _rows(raw_driver, f"MATCH (c:Campaign)<-[r]-() SET c.created_at = {old}, r.created_at = {old}")
        _rows(raw_driver, OPENS)
        _build(client, raw_driver, monkeypatch)
        _agrees(raw_driver, monkeypatch) if active else None
        return _rows(raw_driver, WHOLE)

    fresh = built(before=False)
    assert built(before=True) == fresh
    if not active:
        assert fresh == []
        return
    (c,) = fresh
    assert c["new"] and c["labels"] == sorted(["Campaign", LABEL, "Finance"])
    assert c["links"] == ["PART_OF_CAMPAIGN fam ", "PART_OF_CAMPAIGN fam.example ", "RUNS actor "] or c["links"] == [
        "PART_OF_CAMPAIGN fam white",
        "PART_OF_CAMPAIGN fam.example white",
        "RUNS actor white",
    ]
    assert (c["props"]["zone"], str(c["props"]["first_seen"])[:10]) == (["finance"], "2025-01-01")


class Stop(Exception):
    """A run that ends between two of the builder's steps."""


def _build_that_stops(client, raw_driver, monkeypatch, steps: int) -> bool:  # noqa: F811
    """The builder, stopped at its pause after *steps* pauses; whether it stopped before its end."""
    import enrichment_jobs

    left = iter(range(steps))

    def pause() -> None:
        if next(left, None) is None:
            raise Stop

    stopped = False
    with monkeypatch.context() as patch:
        patch.setattr(enrichment_jobs, "query_pause", pause)
        try:
            enrichment_jobs.build_campaign_nodes(client)
        except Stop:
            stopped = True
    _rows(raw_driver, f"MATCH (c:Campaign) SET c:{LABEL}")
    return stopped


@pytest.mark.parametrize("active", [True, False], ids=["active", "all expired"])
@pytest.mark.parametrize("opens", [True, False], ids=["opens", "closes"])
def test_a_run_that_stops_at_any_step_shows_no_restricted_value(client, raw_driver, monkeypatch, opens, active):  # noqa: F811
    """The builder stops after each of its steps in turn, while the campaign's evidence opens or becomes amber: an open
    campaign never holds a value, a label or a link of the amber evidence."""
    closes = (
        "MATCH (:ThreatActor)-[r:USES_MALWARE]->() SET r.tlp = 'amber', r.source_refs = [], "
        "r.restricted_refs = ['amber|coreideas:c-1']"
    )
    stops = 0
    for step in range(20):
        _rows(raw_driver, f"MATCH (x:{LABEL}) DETACH DELETE x")
        g = Graph()
        _restricted_then_open(g, True)
        _load(raw_driver, g.text)
        if not opens:
            _rows(raw_driver, OPENS)
        _build(client, raw_driver, monkeypatch)
        assert _campaign(raw_driver)["tlp"] == ("amber" if opens else "white")
        if not active:
            _rows(
                raw_driver, "MATCH (i:Indicator {value: 'fam.example'}) SET i.active = false, i.retired_at = datetime()"
            )
        _rows(raw_driver, OPENS if opens else closes)
        stopped = _build_that_stops(client, raw_driver, monkeypatch, step)
        stops += stopped
        for c in _rows(raw_driver, WHOLE):
            if c["props"].get("tlp") == "amber":
                continue
            assert "secret" not in str([x for x in c["links"] if not x.endswith(" amber")]), step
            assert c["props"]["zone"] in (["finance"], []) and "Energy" not in c["labels"], step
            assert str(c["props"]["first_seen"])[:10] == "2025-01-01", step
            assert c["props"]["malware_count"] == 1 and c["props"]["indicator_count"] <= 1, step
        if not stopped:
            break
    assert stops >= 7, "the builder pauses after each step"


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
    _rows(raw_driver, "MATCH (i:Indicator {value: 'mid.example'}) SET i.active = false, i.retired_at = datetime()")
    assert dates() == (2, "2023-01-01", "2026-10-30"), "an expired indicator keeps its dates"
    _rows(
        raw_driver, "MATCH (i:Indicator {value: 'old.example'})-[r:INDICATES]->() SET i.tlp = 'amber', r.tlp = 'amber'"
    )
    assert dates() == (1, "2024-01-01", "2026-10-30"), "a restricted one does not"
    _rows(raw_driver, "MATCH (i:Indicator {value: 'mid.example'})-[r:INDICATES]->() DELETE r")
    assert dates() == (1, "2025-01-01", "2025-02-01"), "one that is no indicator of the campaign does not"
    _rows(raw_driver, "MATCH (i:Indicator {value: 'new.example'}) SET i.active = false, i.retired_at = datetime()")
    assert dates() == (0, "2025-01-01", "2025-02-01")
    _rows(raw_driver, "MATCH (i:Indicator {value: 'new.example'}) DETACH DELETE i")
    assert dates() == (0, None, None)
    _agrees(raw_driver, monkeypatch)


def test_an_inactive_campaign_follows_its_actor_s_feeds_and_names(client, raw_driver, monkeypatch):  # noqa: F811
    """Step 0d: a feed whose record of the actor is now restricted, and the names it gave, leave the campaign, also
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
        "MATCH (i:Indicator) SET i.active = false, i.retired_at = datetime() WITH count(i) AS _c "
        f"MATCH (a:ThreatActor) SET a.tags = ['{TF}'], a.aliases = ['one']",
    )
    _build(client, raw_driver, monkeypatch)
    (row,) = _rows(raw_driver, read)
    assert _campaign(raw_driver)["count"] == 0 and (row["tags"], row["aliases"]) == ([TF], ["one"])
    _build(client, raw_driver, monkeypatch)
    assert _rows(raw_driver, read) == [row], "a run that changes nothing leaves the time"


@pytest.mark.parametrize("active", [True, False], ids=["active", "inactive"])
@pytest.mark.parametrize("mark, taken", [(True, True), (False, False), (None, True)])
def test_a_campaign_takes_nothing_of_an_actor_whose_records_are_all_closed_or_gone(
    client,  # noqa: F811
    raw_driver,  # noqa: F811
    monkeypatch,
    mark,
    taken,
    active,
):
    """An actor another system created, open by its creator's level, still holds the names a removed record gave. Its
    campaign rests on open links and is served, but shows the actor's names only while a record of the actor is open. Those
    of an actor EdgeGuard never had a record of (no mark) are its creator's."""
    g = Graph()
    actor, fam = g.node("ThreatActor", "actor", tags=[OTX], aliases=["one", "two"]), g.node("Malware", "fam")
    g.link(fam, "ATTRIBUTED_TO", actor, refs=["threatfox:1"])
    i = g.indicator("a.example", [(TF, "white", "threatfox:1", "2025-01-01", "2025-02-01")])
    g.link(i, "INDICATES", fam, refs=["threatfox:1"])
    _load(raw_driver, g.text)
    _build(client, raw_driver, monkeypatch)
    read = "MATCH (c:Campaign) RETURN c.tags AS tags, apoc.coll.sort(c.aliases) AS aliases"
    assert _rows(raw_driver, read) == [{"tags": [OTX], "aliases": ["one", "two"]}]
    state = "null" if mark is None else str(mark).lower()
    _rows(raw_driver, f"MATCH (a:ThreatActor) SET a.edgeguard_managed = null, a.edgeguard_enriched = {state}")
    if not active:
        _rows(raw_driver, "MATCH (i:Indicator) SET i.active = false, i.retired_at = datetime()")
    if not taken:
        assert _acceptance(raw_driver, monkeypatch)[1] != CLEAN, "check 18d finds the names"
    _build(client, raw_driver, monkeypatch)
    assert _rows(raw_driver, read) == [{"tags": [OTX] if taken else [], "aliases": ["one", "two"] if taken else []}]
    _agrees(raw_driver, monkeypatch)


@pytest.mark.parametrize("evidence", ["white", "amber"])
def test_a_partner_s_campaign_is_left_as_it_is(client, raw_driver, monkeypatch, evidence):  # noqa: F811
    """A campaign a partner created with the builder's name (the name is unique) keeps its values, its level and its
    labels, whatever the evidence; the actor gets no campaign of EdgeGuard's, and a link EdgeGuard wrote to it goes."""
    g = Graph()
    actor, fam = g.node("ThreatActor", "actor"), g.node("Malware", "fam")
    held = ["amber|alienvault_otx:p"] if evidence == "amber" else []
    g.link(fam, "ATTRIBUTED_TO", actor, evidence, refs=[] if held else ["alienvault_otx:p"], restricted=held)
    i = g.indicator("a.example", [(TF, "white", "threatfox:1", "2025-01-01", "2025-02-01")], zone=["energy"])
    g.link(i, "INDICATES", fam, refs=["threatfox:1"])
    g.text += (
        f"CREATE (pc:Campaign:Finance:{LABEL} {{name: 'actor Campaign', actor_name: 'actor', tlp: 'TLP:GREEN', "
        "zone: ['healthcare'], first_seen: datetime('2019-01-01T00:00:00Z')})\n"
        f"CREATE ({actor})-[:RUNS {{edgeguard_managed: true}}]->(pc)\n"
        f"CREATE ({fam})-[:PART_OF_CAMPAIGN {{edgeguard_managed: true}}]->(pc)\n"
        f"CREATE ({i})-[:PART_OF_CAMPAIGN {{edgeguard_managed: true}}]->(pc)\n"
        f"CREATE (:Malware:{LABEL} {{name: 'theirs'}})-[:PART_OF_CAMPAIGN {{{PARTNER}}}]->(pc)\n"
    )
    _load(raw_driver, g.text)
    read = "MATCH (c:Campaign) RETURN labels(c) AS labels, properties(c) AS props"
    before = _rows(raw_driver, read)
    for _ in range(2):
        results = _build(client, raw_driver, monkeypatch)
        assert _rows(raw_driver, read) == before and results["campaigns_created"] == results["links_created"] == 0
        assert _rows(raw_driver, "MATCH ()-[r]->(:Campaign) RETURN r.note AS note") == [{"note": "partner"}]
        assert _one(raw_driver, ce.QUALIFYING_ACTORS_QUERY, [])["qualifying_actors"] == 0
    assert _one(raw_driver, ce.CAMPAIGN_EVIDENCE_CHECK_QUERY, [])["runs_without_evidence"] == 0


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
    _rows(raw_driver, "MATCH (i:Indicator) SET i.active = false, i.retired_at = datetime()")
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
    """The dates that replace it are those of the indicators that count or counted, as in a fresh build: not the wider
    ones of an indicator that had expired before the campaign was built. The campaign's level never moves."""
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
        _rows(raw_driver, "MATCH (i:Indicator) SET i.active = false, i.retired_at = datetime()")
    assert _acceptance(raw_driver, monkeypatch)[1] != CLEAN, "check 18d finds the date before the build"
    _build(client, raw_driver, monkeypatch)
    after = _campaign(raw_driver)
    assert (after["tlp"], after["first"], after["last"]) == (before["tlp"], "2024-06-01", "2025-02-01")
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
    # ``fallen``: an open campaign whose actor only restricted records give now
    for name, tlp, actor_tlp, link in (
        ("openone", "white", "white", "managed"),
        ("secret", "amber", "white", "partner"),
        ("fallen", "white", "amber", "managed"),
    ):
        _rows(
            raw_driver,
            f"CREATE (c:Campaign:{LABEL} {{name: '{name} Campaign', actor_name: '{name}', uuid: 'u-{name}', tlp: '{tlp}', "
            f"edgeguard_managed: true}}) CREATE (c)<-[:RUNS {{edgeguard_managed: {str(link == 'managed').lower()}}}]-"
            f"(:ThreatActor:{LABEL} {{name: '{name}', uuid: 'a-{name}', tlp: '{actor_tlp}'}})",
        )
    _build(client, raw_driver, monkeypatch)
    assert "deleted 3 campaigns" in caplog.text and "1 links of a partner" in caplog.text
    assert "openone Campaign" in caplog.text and "secret" not in caplog.text and "fallen" not in caplog.text
    assert "most shared: shared (7)" in caplog.text and "sha-red" not in caplog.text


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
    _rows(raw_driver, "MATCH (i:Indicator) SET i.active = false, i.retired_at = datetime()")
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
    _rows(raw_driver, "MATCH (c:Campaign) SET c.last_updated = datetime('2026-12-01T00:00:00Z')")
    stamped = []
    for _ in range(2):
        _build(client, raw_driver, monkeypatch)
        stamped += _rows(raw_driver, "MATCH (c:Campaign) RETURN c.last_updated AS at")
        c = _campaign(raw_driver)
        assert (c["tlp"], c["count"], c["members"], c["malware"]) == ("amber", 0, [], ["other"])
        assert _rows(raw_driver, runs) == [
            {"own": True, "tlp": "amber", "refs": ["amber|coreideas:c-1"], "dated": True}
        ]
        _agrees(raw_driver, monkeypatch)
    assert stamped[0]["at"].year == date.today().year and stamped[0] == stamped[1], "stamped once, with the change"
    _rows(raw_driver, "MATCH (:ThreatActor)-[r:RUNS]->(:Campaign) SET r.edgeguard_managed = null, r.tlp = 'white'")
    _rows(raw_driver, "MATCH (:ThreatActor)-[r:USES_MALWARE]->(:Malware) SET r.tlp = 'red'")
    _rows(raw_driver, "MATCH (c:Campaign) SET c.last_updated = datetime('2026-12-01T00:00:00Z')")
    _build(client, raw_driver, monkeypatch)
    assert _campaign(raw_driver)["tlp"] == "red", "the level of EdgeGuard's campaign follows with a partner's RUNS"
    only_the_level = "MATCH (c:Campaign) WHERE c.last_updated > datetime('2026-12-02T00:00:00Z') RETURN count(c) AS n"
    assert _rows(raw_driver, only_the_level) == [{"n": 1}], "a change of the level alone is stamped"
    assert [(r["own"], r["tlp"]) for r in _rows(raw_driver, runs)] == [(None, "white")]


def _two_open_families() -> str:
    """``actor`` with two open links: ``m1`` (finance, 2025) and ``m2`` (energy, 2024 to 2026)."""
    g = Graph()
    actor, m1, m2 = g.node("ThreatActor", "actor"), g.node("Malware", "m1"), g.node("Malware", "m2")
    g.link(m1, "ATTRIBUTED_TO", actor, refs=["alienvault_otx:p"])
    g.link(m2, "ATTRIBUTED_TO", actor, refs=["alienvault_otx:q"])
    one = g.indicator("i1.example", [(TF, "white", "threatfox:1", "2025-01-01", "2025-02-01")], zone=["finance"])
    two = g.indicator("i2.example", [(TF, "white", "threatfox:2", "2024-01-01", "2026-02-01")], zone=["energy"])
    g.link(one, "INDICATES", m1, refs=["threatfox:1"])
    g.link(two, "INDICATES", m2, refs=["threatfox:2"])
    return g.text


def test_a_run_that_stops_after_a_link_closed_shows_no_more_than_before(client, raw_driver, monkeypatch):  # noqa: F811
    """One of two open links of an actor becomes amber: at whichever step the run stops, its campaign holds nothing it
    did not hold before the run, a member that went is gone before anything is written, and the full run leaves the
    campaign of the other link."""
    closes = (
        "MATCH (:Malware {name: 'm2'})-[r:ATTRIBUTED_TO]->() SET r.tlp = 'amber', r.source_refs = [], r.sources = [], "
        "r.restricted_refs = ['amber|alienvault_otx:q']"
    )
    whole = (
        "MATCH (c:Campaign) RETURN c.zone AS zone, labels(c) AS labels, c.indicator_count AS count, "
        "c.malware_count AS malware, toString(date(c.first_seen)) AS first, toString(date(c.last_seen)) AS last, "
        "apoc.coll.sort([(c)<-[r]-(n) | coalesce(n.name, n.value)]) AS links, "
        "apoc.coll.toSet(apoc.coll.flatten([(c)<-[r]-() | coalesce(r.source_refs, [])])) AS refs, "
        "any(r IN [(c)<-[_r]-() | _r] WHERE coalesce(r.tlp, 'white') <> 'white') AS closed"
    )
    ends = []
    for step in range(20):
        _rows(raw_driver, f"MATCH (x:{LABEL}) DETACH DELETE x")
        _load(raw_driver, _two_open_families())
        _build(client, raw_driver, monkeypatch)
        (before,) = _rows(raw_driver, whole)
        assert (before["links"], before["first"]) == (["actor", "i1.example", "i2.example", "m1", "m2"], "2024-01-01")
        _rows(raw_driver, closes)
        stopped = _build_that_stops(client, raw_driver, monkeypatch, step)
        (now,) = _rows(raw_driver, whole)
        for shown in ("zone", "labels", "links", "refs"):
            assert set(now[shown]) <= set(before[shown]), (step, shown)
        assert now["count"] <= before["count"] and now["malware"] <= before["malware"] and not now["closed"], step
        assert before["first"] <= now["first"] <= now["last"] <= before["last"], step
        ends.append((stopped, "m2" in now["links"] or "i2.example" in now["links"], now["first"] == "2025-01-01"))
        if not stopped:
            break
    # Step 0 and Step 0b leave the members; from Step 0c on they are gone, and from Step 1 on so are the dates.
    assert ends[0] == (True, True, False) and [gone for _s, gone, _d in ends][2:] == [False] * (len(ends) - 2)
    assert ends[-1] == (False, False, True) and len(ends) > 8
    assert (now["zone"], now["count"], now["malware"]) == (["finance"], 1, 1) and "Energy" not in now["labels"]
    _agrees(raw_driver, monkeypatch)


def test_an_indicator_joins_only_by_a_link_the_campaign_rests_on(client, raw_driver, monkeypatch):  # noqa: F811
    """An indicator of a shared malware whose report the actor's open link cites, reached by an amber ``INDICATES``: the
    link gives no open campaign evidence, so it scopes nothing for the amber campaign of the actor's other link."""
    g = Graph()
    fam, actor, other = _shared_family(g), g.node("ThreatActor", "actor"), g.node("Malware", "other")
    g.link(fam, "ATTRIBUTED_TO", actor, refs=["alienvault_otx:p"])
    g.link(actor, "USES_MALWARE", other, "amber", restricted=["amber|coreideas:c-1"])
    records = [
        (OTX, "white", "alienvault_otx:p", "2025-01-01", "2025-02-01"),
        (OTX, "amber", "alienvault_otx:q", "2025-01-01", "2025-02-01"),
    ]
    g.link(g.indicator("a.example", records), "INDICATES", fam, "amber", restricted=["amber|alienvault_otx:q"])
    _load(raw_driver, g.text)
    assert _build(client, raw_driver, monkeypatch)["campaigns_created"] == 0 and _campaign(raw_driver) == {}
    assert _one(raw_driver, ce.QUALIFYING_ACTORS_QUERY, _shared(raw_driver))["qualifying_actors"] == 0
    # an indicator of the other malware makes the campaign, which holds that one only
    record = [(TF, "white", "threatfox:1", "2025-03-01", "2025-03-02")]
    g.link(g.indicator("b.example", record), "INDICATES", other, refs=["threatfox:1"])
    _rows(raw_driver, f"MATCH (x:{LABEL}) DETACH DELETE x")
    _load(raw_driver, g.text)
    assert _build(client, raw_driver, monkeypatch)["campaigns_created"] == 1
    c = _campaign(raw_driver)
    assert (c["tlp"], c["members"], c["malware"], c["count"]) == ("amber", ["b.example"], ["other"], 1)
    assert _one(raw_driver, ce.QUALIFYING_ACTORS_QUERY, _shared(raw_driver))["qualifying_actors"] == 1
    _agrees(raw_driver, monkeypatch)


def test_an_indicator_of_a_member_counts_only_by_a_link_the_campaign_rests_on(client, raw_driver, monkeypatch):  # noqa: F811
    """The actor has two links to one shared malware: an open one that gives no evidence (the indicator its report lists
    has an amber ``INDICATES`` only) and an amber one that does. The campaign rests on the amber link: it counts, dates
    and lists the indicator of that link's report, and not the one of the open link's."""
    g = Graph()
    fam, actor = _shared_family(g), g.node("ThreatActor", "actor")
    g.link(fam, "ATTRIBUTED_TO", actor, refs=["alienvault_otx:p"])
    g.link(actor, "USES_MALWARE", fam, "amber", restricted=["amber|alienvault_otx:q"])
    for value, level, ref, first, last, zone in (
        ("open-report", "white", "alienvault_otx:p", "2024-01-01", "2026-02-01", "energy"),
        ("amber-report", "amber", "alienvault_otx:q", "2025-01-01", "2025-02-01", "finance"),
    ):
        i = g.indicator(f"{value}.example", [(OTX, level, ref, first, last)], zone=[zone])
        g.link(i, "INDICATES", fam, "amber", restricted=["amber|threatfox:9"])
    _load(raw_driver, g.text)
    _build(client, raw_driver, monkeypatch)
    c = _campaign(raw_driver)
    assert (c["tlp"], c["count"], c["members"]) == ("amber", 1, ["amber-report.example"])
    assert (c["zone"], c["first"], c["last"]) == (["finance"], "2025-01-01", "2025-02-01")
    _agrees(raw_driver, monkeypatch)


def test_a_partner_s_member_keeps_no_campaign_active(client, raw_driver, monkeypatch):  # noqa: F811
    """A partner links an active indicator of its own to EdgeGuard's campaign: when the campaign's indicators have all
    expired it is inactive, the partner's link stays, and check 18d finds a wrong ``active``."""
    g = Graph()
    actor, fam = g.node("ThreatActor", "actor"), g.node("Malware", "fam")
    g.link(fam, "ATTRIBUTED_TO", actor, refs=["alienvault_otx:p"])
    record = [(TF, "white", "threatfox:1", "2025-01-01", "2025-02-01")]
    g.link(g.indicator("a.example", record, zone=["energy"]), "INDICATES", fam, refs=["threatfox:1"])
    g.indicator("theirs.example", record)
    _load(raw_driver, g.text)
    _build(client, raw_driver, monkeypatch)
    _rows(
        raw_driver,
        "MATCH (c:Campaign), (i:Indicator {value: 'theirs.example'}) "
        f"CREATE (i)-[:PART_OF_CAMPAIGN {{{PARTNER}}}]->(c)",
    )
    state = "MATCH (c:Campaign) RETURN c.active AS active, c.indicator_count AS n, c.zone AS zone"
    _build(client, raw_driver, monkeypatch)
    assert _rows(raw_driver, state) == [{"active": True, "n": 1, "zone": ["energy"]}]
    _rows(raw_driver, "MATCH (i:Indicator {value: 'a.example'}) SET i.active = false, i.retired_at = datetime()")
    assert _build(client, raw_driver, monkeypatch)["campaigns_deactivated"] == 1
    assert _build(client, raw_driver, monkeypatch)["campaigns_deactivated"] == 0
    assert _rows(raw_driver, state) == [{"active": False, "n": 0, "zone": []}]
    assert _campaign(raw_driver)["members"] == ["theirs.example"]
    _agrees(raw_driver, monkeypatch)
    _rows(raw_driver, "MATCH (c:Campaign) SET c.active = true")
    row = _one(raw_driver, ce.CAMPAIGN_AGGREGATES_CHECK_QUERY, [])
    assert row["examples"] == [{"campaign": "actor Campaign", "differs": ["active"]}]
    _rows(raw_driver, "MATCH (i:Indicator {value: 'a.example'}) SET i.active = true")
    _build(client, raw_driver, monkeypatch)
    assert _rows(raw_driver, state) == [{"active": True, "n": 1, "zone": ["energy"]}]


def test_a_replacement_date_is_none_of_an_indicator_that_never_counted(client, raw_driver, monkeypatch):  # noqa: F811
    """The indicator that gave the first date is gone: the next date comes from the indicators that count or counted, as
    in a fresh build, not from one that had expired before the campaign was built and reaches further back."""
    g = Graph()
    actor, fam = g.node("ThreatActor", "actor"), g.node("Malware", "fam")
    g.link(fam, "ATTRIBUTED_TO", actor, refs=["alienvault_otx:p"])
    for value, first, last, active in (
        ("before", "2023-01-01", "2026-11-01", False),
        ("first", "2025-06-01", "2026-06-02", True),
        ("second", "2025-07-01", "2025-07-02", True),
    ):
        i = g.indicator(f"{value}.example", [(TF, "white", f"threatfox:{value}", first, last)], active=active)
        g.link(i, "INDICATES", fam, refs=[f"threatfox:{value}"])
    _load(raw_driver, g.text)

    def dates() -> tuple:
        _build(client, raw_driver, monkeypatch)
        c = _campaign(raw_driver)
        return c["first"], c["last"]

    assert dates() == ("2025-06-01", "2026-06-02")
    _rows(raw_driver, "MATCH (i:Indicator {value: 'first.example'}) DETACH DELETE i")
    assert dates() == ("2025-07-01", "2025-07-02")
    _rows(raw_driver, "MATCH (c:Campaign) DETACH DELETE c")
    assert dates() == ("2025-07-01", "2025-07-02")
    _agrees(raw_driver, monkeypatch)


@pytest.mark.parametrize("gone", ["deleted", "restricted", "same dates"])
def test_an_indicator_that_expired_before_the_campaign_gives_no_date(client, raw_driver, monkeypatch, gone):  # noqa: F811
    """One whose dates lie within the campaign's does not either, and one with the very dates of the indicator that is
    gone does not keep them. One that expired since keeps its own. Without any other the campaign has no date."""
    never = ("2024-01-01", "2026-10-30") if gone == "same dates" else ("2024-06-01", "2026-08-01")
    g = Graph()
    actor, fam = g.node("ThreatActor", "actor"), g.node("Malware", "fam")
    g.link(fam, "ATTRIBUTED_TO", actor, refs=["alienvault_otx:p"])
    for value, first, last, active in (
        ("gives", "2024-01-01", "2026-10-30", True),
        ("other", "2025-07-01", "2025-07-02", True),
        ("since", "2025-06-01", "2025-06-02", True),
        ("never", *never, False),
    ):
        i = g.indicator(f"{value}.example", [(TF, "white", f"threatfox:{value}", first, last)], active=active)
        g.link(i, "INDICATES", fam, refs=[f"threatfox:{value}"])
    _load(raw_driver, g.text)
    expire = (
        "MATCH (i:Indicator {{value: '{}.example'}}) SET i.active = false, i.retired_at = datetime() - duration('{}')"
    )
    _rows(raw_driver, expire.format("never", "P1D"))

    def dates() -> tuple:
        _build(client, raw_driver, monkeypatch)
        _agrees(raw_driver, monkeypatch)
        c = _campaign(raw_driver)
        return c["count"], c["first"], c["last"]

    assert dates() == (3, "2024-01-01", "2026-10-30")
    _rows(raw_driver, expire.format("since", "PT0S"))
    assert dates() == (2, "2024-01-01", "2026-10-30")
    drop = "SET i.tlp = 'amber'" if gone == "restricted" else "DETACH DELETE i"
    _rows(raw_driver, f"MATCH (i:Indicator {{value: 'gives.example'}}) {drop}")
    assert dates() == (1, "2025-06-01", "2025-07-02")
    _rows(raw_driver, "MATCH (i:Indicator) WHERE i.value IN ['other.example', 'since.example'] DETACH DELETE i")
    assert dates() == (0, None, None)
    late = Graph()
    late.text = "MATCH (fam:Malware {name: 'fam'}) MATCH (s_threatfox:Source {source_id: 'threatfox'})\n"
    i = late.indicator("late.example", [(TF, "white", "threatfox:late", "2025-08-01", "2025-08-02")])
    late.link(i, "INDICATES", "fam", refs=["threatfox:late"])
    _rows(raw_driver, late.text)
    assert dates() == (1, "2025-08-01", "2025-08-02"), "the dates of a fresh build"


@pytest.mark.parametrize("spelling, level", [("TLP:GREEN", "green"), ("Green", "green"), ("TLP:CLEAR", "white")])
def test_a_level_a_partner_spells_its_way_stays_on_the_campaign(client, raw_driver, monkeypatch, spelling, level):  # noqa: F811
    """Without a ``tlp`` the exports would mark the campaign with the deployment's default."""
    g = Graph()
    actor, fam = g.node("ThreatActor", "actor"), g.node("Malware", "fam")
    g.link(fam, "ATTRIBUTED_TO", actor, spelling, refs=["alienvault_otx:p"])
    i = g.indicator("a.example", [(TF, "white", "threatfox:1", "2025-01-01", "2025-02-01")])
    g.link(i, "INDICATES", fam, refs=["threatfox:1"])
    _load(raw_driver, g.text)
    _build(client, raw_driver, monkeypatch)
    levels = "MATCH (c:Campaign) MATCH (:ThreatActor)-[r:RUNS]->(c) RETURN c.tlp AS campaign, r.tlp AS runs"
    assert _rows(raw_driver, levels) == [{"campaign": level, "runs": level}]
    _agrees(raw_driver, monkeypatch)


def test_a_text_for_a_date_on_a_partner_s_indicator_stops_no_build(client, raw_driver, monkeypatch):  # noqa: F811
    """A partner's indicator without a record is dated by its node, and the node may hold a text there."""
    g = Graph()
    actor, fam = g.node("ThreatActor", "actor"), g.node("Malware", "fam")
    g.link(fam, "ATTRIBUTED_TO", actor, refs=["alienvault_otx:p"])
    i = g.indicator("a.example", [(TF, "white", "threatfox:1", "2025-01-01", "2025-02-01")])
    g.link(i, "INDICATES", fam, refs=["threatfox:1"])
    g.text += (
        f"CREATE (own:Indicator:{LABEL} {{indicator_type: 'domain', value: 'own.example', active: true, "
        "last_updated: 'yesterday', first_imported_at: 'monday'})\n"
        f"CREATE (own)-[:INDICATES {{{PARTNER}}}]->({fam})\n"
    )
    _load(raw_driver, g.text)
    for _ in range(2):
        _build(client, raw_driver, monkeypatch)
        c = _campaign(raw_driver)
        assert (c["count"], c["first"], c["last"]) == (2, "2025-01-01", "2025-02-01")
        _agrees(raw_driver, monkeypatch)


def test_a_campaign_that_exchanged_a_malware_is_stamped(client, raw_driver, monkeypatch):  # noqa: F811
    """No indicator is active and the number of malware stays the same, so only the lost link says that the campaign
    changed: without the stamp a delta export leaves the malware on the copy."""
    g = Graph()
    actor = g.node("ThreatActor", "actor")
    fams = [g.node("Malware", f"m{k}") for k in range(3)]
    for k, fam in enumerate(fams):
        g.link(fam, "ATTRIBUTED_TO", actor, "amber" if k == 2 else "white", refs=[] if k == 2 else [f"{OTX}:p{k}"])
        i = g.indicator(f"i{k}.example", [(TF, "white", f"threatfox:{k}", "2025-01-01", "2025-02-01")])
        g.link(i, "INDICATES", fam, refs=[f"threatfox:{k}"])
    _load(raw_driver, g.text)
    _build(client, raw_driver, monkeypatch)
    _rows(raw_driver, "MATCH (i:Indicator) SET i.active = false, i.retired_at = datetime()")
    _build(client, raw_driver, monkeypatch)
    assert _campaign(raw_driver)["malware"] == ["m0", "m1"]
    _rows(raw_driver, "MATCH (c:Campaign) SET c.last_updated = datetime('2026-12-01T00:00:00Z')")
    stamp = (
        "MATCH (c:Campaign) RETURN c.last_updated > datetime('2026-12-02T00:00:00Z') AS stamped, c.malware_count AS n"
    )
    _build(client, raw_driver, monkeypatch)
    assert _rows(raw_driver, stamp) == [{"stamped": False, "n": 2}], "a run that changes nothing stamps nothing"
    level = "MATCH (:Malware {{name: '{}'}})-[r:ATTRIBUTED_TO]->() SET r.tlp = '{}'"
    _rows(raw_driver, level.format("m1", "amber"))
    _rows(raw_driver, level.format("m2", "white"))
    _build(client, raw_driver, monkeypatch)
    assert _campaign(raw_driver)["malware"] == ["m0", "m2"]
    assert _rows(raw_driver, stamp) == [{"stamped": True, "n": 2}]
    _agrees(raw_driver, monkeypatch)


def test_the_checks_judge_edgeguard_s_campaign_links_only(client, raw_driver, monkeypatch):  # noqa: F811
    """Another system may link what it likes to a campaign, its own or EdgeGuard's: checks 13 and 13e do not judge it.
    A link EdgeGuard wrote to another system's campaign is a defect, whatever the names say (13c, 13f)."""
    import re

    g = Graph()
    actor, fam = g.node("ThreatActor", "actor"), g.node("Malware", "fam")
    g.link(fam, "ATTRIBUTED_TO", actor, refs=["alienvault_otx:p"])
    i = g.indicator("a.example", [(TF, "white", "threatfox:1", "2025-01-01", "2025-02-01")])
    g.link(i, "INDICATES", fam, refs=["threatfox:1"])
    g.indicator("wide.example", [(TF, "white", "threatfox:2", "2020-01-01", "2026-11-30")])
    _load(raw_driver, g.text)
    _build(client, raw_driver, monkeypatch)
    _agrees(raw_driver, monkeypatch)
    script = (TESTS.parent / "scripts" / "verify_fresh_baseline.py").read_text()
    text = script[
        script.index('        "RETURN COUNT { ()-[p:PART_OF]') : script.index(
            '"campaign_membership_is_part_of_campaign",'
        )
    ]
    check_13 = "".join(re.findall(r'^        "(.*)"$', text, re.M))
    defects = f"CALL {{ {check_13} }} RETURN part_of_to_campaign AS a, part_of_campaign_misplaced AS b"
    _rows(
        raw_driver,
        "MATCH (c:Campaign), (w:Indicator {value: 'wide.example'}) "
        f"CREATE (t:Campaign:{LABEL} {{name: 'theirs', actor_name: 'actor'}}) "
        f"CREATE (w)-[:PART_OF_CAMPAIGN {{{PARTNER}, updated_at: datetime()}}]->(c), (t)-[:PART_OF {{{PARTNER}}}]->(c), "
        f"(t)-[:PART_OF_CAMPAIGN {{{PARTNER}}}]->(c)",
    )
    _agrees(raw_driver, monkeypatch)
    assert _rows(raw_driver, defects) == [{"a": 0, "b": 0}]
    wide = "MATCH (w:Indicator {value: 'wide.example'})-[r]->(:Campaign) SET r.edgeguard_managed = "
    _rows(raw_driver, wide + "true")
    assert _acceptance(raw_driver, monkeypatch)[1]["13e"] == (1, 1), "the same link, were it EdgeGuard's"
    _rows(raw_driver, wide + "false")
    _rows(raw_driver, "MATCH (t:Campaign {name: 'theirs'})-[r]->() SET r.edgeguard_managed = true")
    assert _rows(raw_driver, defects) == [{"a": 1, "b": 1}]
    _rows(raw_driver, "MATCH (t:Campaign {name: 'theirs'})-[r]->() DELETE r")
    _rows(
        raw_driver,
        "MATCH (t:Campaign {name: 'theirs'}), (m:Malware), (i:Indicator {value: 'a.example'}) "
        "CREATE (m)-[:PART_OF_CAMPAIGN {edgeguard_managed: true}]->(t), "
        "(i)-[:PART_OF_CAMPAIGN {edgeguard_managed: true}]->(t)",
    )
    found = _acceptance(raw_driver, monkeypatch)[1]
    assert (found["13c"], found["13f"][0]) == (1, 1)


def test_a_campaign_a_partner_creates_during_the_run_is_left_alone(client, raw_driver, monkeypatch):  # noqa: F811
    """A partner creates the campaign of the builder's name between the builder's read of the actors and its write: the
    write finds it and leaves it, with no link to it."""
    import enrichment_jobs

    g = Graph()
    actor, fam = g.node("ThreatActor", "actor"), g.node("Malware", "fam")
    g.link(fam, "ATTRIBUTED_TO", actor, refs=["alienvault_otx:p"])
    i = g.indicator("a.example", [(TF, "white", "threatfox:1", "2025-01-01", "2025-02-01")], zone=["energy"])
    g.link(i, "INDICATES", fam, refs=["threatfox:1"])
    _load(raw_driver, g.text)
    compute = enrichment_jobs.compute_node_uuid
    theirs = f"MERGE (c:Campaign:{LABEL} {{name: 'actor Campaign'}}) ON CREATE SET c.note = 'theirs'"

    def and_the_partner_writes(*args, **kwargs):
        _rows(raw_driver, theirs)
        return compute(*args, **kwargs)

    monkeypatch.setattr(enrichment_jobs, "compute_node_uuid", and_the_partner_writes)
    results = _build(client, raw_driver, monkeypatch)
    assert results["campaigns_created"] == results["links_created"] == 0
    assert _rows(raw_driver, "MATCH (c:Campaign) RETURN properties(c) AS p, COUNT { (c)--() } AS links") == [
        {"p": {"name": "actor Campaign", "note": "theirs"}, "links": 0}
    ]


def test_the_sync_and_the_checks_leave_a_partner_s_campaign_alone(client, raw_driver, monkeypatch):  # noqa: F811
    """The sync's labelling step sets no sector label on a campaign (the builder labels EdgeGuard's own); check 8 shows
    an unmarked campaign and fails only for one with the builder's values; INV-1 counts EdgeGuard's campaigns only."""
    import re

    g = Graph()
    g.node("Malware", "fam", zone="['energy']")
    _load(raw_driver, g.text + f"CREATE (:Campaign:{LABEL} {{name: 'theirs', zone: ['energy']}})")
    client.apply_sector_labels()
    labelled = "MATCH (n:Energy) WHERE NOT n:Source RETURN n.name AS name ORDER BY name"
    assert _rows(raw_driver, labelled) == [{"name": "fam"}]
    script = (TESTS.parent / "scripts" / "verify_fresh_baseline.py").read_text()
    text = script[script.index("    nodes = _post(\n") : script.index("    eg_nodes_missing = ")]
    check_8 = "".join(re.findall(r'^        "(.*)"$', text, re.M))
    missing = {r["label"]: (r["c"], r["partner"]) for r in _rows(raw_driver, check_8)}
    assert missing["Campaign"] == (1, 1) and "Malware" not in missing
    _rows(raw_driver, "MATCH (c:Campaign) SET c.malware_count = 2")
    assert {r["label"]: (r["c"], r["partner"]) for r in _rows(raw_driver, check_8)}["Campaign"] == (1, 0)
    dag = (TESTS.parent / "dags" / "edgeguard_pipeline.py").read_text()
    (count,) = re.findall(r'"(MATCH \(c:Campaign\)[^"]* AS campaigns)"', dag)
    assert _rows(raw_driver, count) == [{"campaigns": 0}]


def test_a_partner_s_campaign_links_are_never_written_or_deleted(client, raw_driver, monkeypatch):  # noqa: F811
    """P-T5: a partner's campaigns, one of the builder's name among them, keep their links from a malware and an
    indicator, and EdgeGuard adds none; a partner's link into EdgeGuard's own campaign stays as it is, and EdgeGuard
    writes none beside it."""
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
        ("other Campaign", "PART_OF_CAMPAIGN", "b.example"),
        ("other Campaign", "PART_OF_CAMPAIGN", "own"),
        ("other Campaign", "RUNS", "other"),
    ]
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
        assert _rows(raw_driver, links % "true") == []
    _agrees(raw_driver, monkeypatch)


@pytest.mark.parametrize(
    "planted, differs",
    [
        ("SET c.indicator_count = 9", "indicator_count"),
        ("SET c.malware_count = 2", "malware_count"),
        ("SET c.zone = ['energy', 'healthcare']", "zone"),
        ("SET c.first_seen = datetime('2020-01-01T00:00:00Z')", "dates"),
        ("SET c.last_seen = datetime('2026-12-01T00:00:00Z')", "dates"),
        ("SET c.first_seen = datetime('2025-01-15T00:00:00Z')", "dates"),
        ("SET c.first_seen = null, c.last_seen = null", "dates"),
        ("SET c.tlp = 'amber'", "level"),
        ("SET c.tlp = 'white'", "level"),  # its link is green
        ("SET c.tlp = null", "level"),
        ("SET c.active = false", "active"),
        ("SET c.tags = c.tags + 'x'", "names"),
        ("SET c.aliases = c.aliases + 'x'", "names"),
        ("MATCH (:Malware)-[r:PART_OF_CAMPAIGN]->(c) DELETE r", "links"),
        ("MATCH (:Malware)-[r:PART_OF_CAMPAIGN]->(c) SET r.tlp = 'white'", "links"),
        ("MATCH (:Malware)-[r:PART_OF_CAMPAIGN]->(c) SET r.sources = r.sources + 'coreideas'", "links"),
        ("MATCH ()-[r:RUNS]->(c) SET r.source_refs = r.source_refs + 'coreideas:c-1'", "links"),
        ("MATCH ()-[r:RUNS]->(c) SET r.sources = r.sources + 'coreideas'", "links"),
        ("MATCH ()-[r:RUNS]->(c) SET r.tlp = 'amber'", "links"),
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
    g.link(fam, "ATTRIBUTED_TO", actor, "green", refs=["alienvault_otx:p"])
    i = g.indicator("i.example", [(TF, "white", "threatfox:1", "2025-01-01", "2025-02-01")], zone=["energy"])
    g.link(i, "INDICATES", fam, refs=["threatfox:1"])
    _load(raw_driver, g.text)
    _build(client, raw_driver, monkeypatch)
    _agrees(raw_driver, monkeypatch)
    _rows(raw_driver, f"MATCH (c:Campaign) {'WITH c ' if planted.startswith('MATCH') else ''}{planted}")
    row = _one(raw_driver, ce.CAMPAIGN_AGGREGATES_CHECK_QUERY, [])
    assert (row["campaigns"], row["changed_since"], row["differing"]) == (1, 0, 1)
    assert row["examples"] == [{"campaign": "actor Campaign", "differs": [differs]}]
    _rows(raw_driver, "MATCH (i:Indicator) SET i.last_updated = datetime() + duration('PT1M')")
    row = _one(raw_driver, ce.CAMPAIGN_AGGREGATES_CHECK_QUERY, [])
    assert (row["changed_since"], row["differing"]) == (1, 0)


def test_check_18d_judges_a_malware_by_its_own_links(client, raw_driver, monkeypatch):  # noqa: F811
    """The link of one malware names the report of the other, or has its level; and a campaign whose indicators are not
    linked."""
    g = Graph()
    actor, one, two = g.node("ThreatActor", "actor"), g.node("Malware", "one"), g.node("Malware", "two")
    g.link(one, "ATTRIBUTED_TO", actor, refs=["alienvault_otx:p"])
    g.link(two, "ATTRIBUTED_TO", actor, "green", refs=["alienvault_otx:q"])
    for k, fam in enumerate((one, two)):
        i = g.indicator(f"i{k}.example", [(TF, "white", f"threatfox:{k}", "2025-01-01", "2025-02-01")])
        g.link(i, "INDICATES", fam, refs=[f"threatfox:{k}"])
    _load(raw_driver, g.text)
    member = "MATCH (:Malware {name: 'one'})-[r:PART_OF_CAMPAIGN]->(:Campaign) SET r."
    for planted in (
        member + "source_refs = ['alienvault_otx:q']",
        member + "tlp = 'green'",
        "MATCH ()-[r:RUNS]->(:Campaign) SET r.misp_event_ids = r.misp_event_ids + '77'",
        "MATCH (:Indicator)-[r:PART_OF_CAMPAIGN]->(:Campaign) DELETE r",
    ):
        _build(client, raw_driver, monkeypatch)
        _agrees(raw_driver, monkeypatch)
        _rows(raw_driver, planted)
        (example,) = _one(raw_driver, ce.CAMPAIGN_AGGREGATES_CHECK_QUERY, [])["examples"]
        assert example["differs"] == ["links"], planted


@pytest.mark.parametrize(
    "dates",
    [
        "last_updated: datetime('2025-03-01T00:00:00Z')",
        "first_imported_at: datetime('2025-03-01T00:00:00Z')",
        "first_imported_at: 'monday', last_updated: datetime('2025-03-01T00:00:00Z')",
        "first_imported_at: date('2025-03-01'), last_updated: localdatetime('2025-03-01T00:00:00')",
        "note: 'no date'",
    ],
)
def test_the_checks_take_a_partner_s_values_as_the_build_does(client, raw_driver, monkeypatch, dates):  # noqa: F811
    """A campaign whose only active indicator is a partner's, with one usable date or none, on a link with numbers for its
    sources, of an actor with one name as a text for its aliases: the build runs, and the checks find what it wrote right.
    An indicator that is not active and has no expiry time gives no date."""
    g = Graph()
    g.text += (
        f"CREATE (a:ThreatActor:{LABEL} {{name: 'actor', uuid: 'u-a', aliases: 'other'}}) "
        f"CREATE (m:Malware:{LABEL} {{name: 'fam', uuid: 'u-m'}}) "
        f"CREATE (m)-[:ATTRIBUTED_TO {{{PARTNER}, sources: [5, 7], source_refs: [5], misp_event_ids: ['0362', '9']}}]->(a) "
        f"CREATE (i:Indicator:{LABEL} {{indicator_type: 'domain', value: 'own.example', active: true, {dates}}}) "
        f"CREATE (j:Indicator:{LABEL} {{indicator_type: 'domain', value: 'never.example', "
        "first_imported_at: datetime('2020-01-01T00:00:00Z'), last_updated: datetime('2026-11-01T00:00:00Z')}) "
        f"CREATE (i)-[:INDICATES {{{PARTNER}}}]->(m) CREATE (j)-[:INDICATES {{{PARTNER}}}]->(m)"
    )
    _load(raw_driver, g.text)
    for _ in range(2):
        _build(client, raw_driver, monkeypatch)
        c = _campaign(raw_driver)
        first = "2025-03-01" if "first_imported_at: datetime" in dates else None
        last = "2025-03-01" if "last_updated: datetime" in dates else None
        assert (c["count"], c["first"], c["last"]) == (1, first, last)
        _agrees(raw_driver, monkeypatch)
    assert _rows(raw_driver, "MATCH (c:Campaign) RETURN c.aliases AS names") == [{"names": ["other"]}]
    _rows(raw_driver, "MATCH (c:Campaign) SET c.first_seen = 'soon', c.last_seen = 'later'")
    assert _one(raw_driver, ce.CAMPAIGN_AGGREGATES_CHECK_QUERY, [])["examples"][0]["differs"] == ["dates"]
    _build(client, raw_driver, monkeypatch)
    _agrees(raw_driver, monkeypatch)


@pytest.mark.parametrize("feed, other", [(TF, OTX), (OTX, TF)])
def test_a_partner_s_link_with_a_text_for_a_date_hides_no_other_date(client, raw_driver, monkeypatch, feed, other):  # noqa: F811
    """A partner's ``SOURCED_FROM`` link on EdgeGuard's indicator holds a text: the indicator's own record dates it,
    whichever of the two links is read first (of values that do not compare, ``apoc.coll.max`` keeps the first). A
    hundred indicators without a date, and a hundred with a text, do not take its place in the campaign."""
    g = Graph()
    actor, fam = g.node("ThreatActor", "actor"), g.node("Malware", "fam")
    g.link(fam, "ATTRIBUTED_TO", actor, refs=["alienvault_otx:p"])
    i = g.indicator("a.example", [(feed, "white", f"{feed}:1", "2024-03-01", "2025-02-01")])
    g.link(i, "INDICATES", fam, refs=[f"{feed}:1"])
    g.text += (
        f"CREATE ({i})-[:SOURCED_FROM {{{PARTNER}, tlp: 'white', source_reported_first_at: '2020', "
        "source_reported_last_at: localdatetime('2030-01-01T00:00:00'), updated_at: datetime('2026-12-01T00:00:00Z')}]"
        f"->(s_{other})\n"
        f"FOREACH (k IN range(1, 200) | CREATE (:Indicator:{LABEL} {{indicator_type: 'domain', active: true, "
        f"value: 'p' + k, first_imported_at: CASE k % 2 WHEN 0 THEN 'monday' END}})-[:INDICATES {{{PARTNER}}}]->({fam}))\n"
    )
    _load(raw_driver, g.text)
    _build(client, raw_driver, monkeypatch)
    c = _campaign(raw_driver)
    assert (c["count"], c["first"], c["last"]) == (201, "2024-03-01", "2025-02-01")
    assert len(c["members"]) == 100 and "a.example" in c["members"]
    _agrees(raw_driver, monkeypatch)


def test_a_campaign_that_lost_a_link_is_stamped(client, raw_driver, monkeypatch):  # noqa: F811
    """An inactive campaign loses the indicators a run that stopped had left, and its RUNS to a partner's."""
    g = Graph()
    _restricted_then_open(g, True)
    _load(raw_driver, g.text)
    _build(client, raw_driver, monkeypatch)
    old = "MATCH (c:Campaign) SET c.last_updated = datetime('2026-12-01T00:00:00Z')"
    stamped = "MATCH (c:Campaign) WHERE c.last_updated > datetime('2026-12-02T00:00:00Z') RETURN count(c) AS n"
    _rows(raw_driver, "MATCH (i:Indicator) SET i.active = false, i.retired_at = datetime()")
    _rows(raw_driver, "MATCH (c:Campaign) SET c.active = false, c.indicator_count = 0, c.zone = []")
    for change in ("RETURN 0", f"MATCH (a:ThreatActor)-[:RUNS]->(c:Campaign) CREATE (a)-[:RUNS {{{PARTNER}}}]->(c)"):
        _rows(raw_driver, change)
        _rows(raw_driver, old)
        _build(client, raw_driver, monkeypatch)
        assert _rows(raw_driver, stamped) == [{"n": 1}], change
        _agrees(raw_driver, monkeypatch)
        _rows(raw_driver, old)
        _build(client, raw_driver, monkeypatch)
        assert _rows(raw_driver, stamped) == [{"n": 0}], "a run that changes nothing stamps nothing"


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
LEVELS = "MATCH (c:Campaign) RETURN c.actor_name AS a, c.tlp AS tlp"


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

    def evidence(self, actor: str) -> tuple:
        """The level of the campaign of *actor* and the links it rests on."""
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
            return 0, []
        ranks = [max(2, RANK[self.actors[actor]], RANK[x[3]], RANK[self.malware[x[2]]]) for x in evidence]
        level = min(ranks)  # the campaign rests on its least restrictive links, and on those only
        return level, [x for x, rank in zip(evidence, ranks, strict=True) if rank == level]

    def campaign(self, actor: str) -> dict:
        shared = self.shared()
        level, evidence = self.evidence(actor)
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
    again that of the rules, and the dates too where the campaign was more restricted before."""
    from test_campaign_shared_malware_neo4j import _snapshot

    campaigns = built = anew = 0
    for n in range(4):
        case = Case(1000 * seed + n)
        # every second time the campaigns stay and their evidence changes
        _rows(raw_driver, f"MATCH (x:{LABEL}) WHERE {n % 2} = 0 OR NOT x:Campaign DETACH DELETE x")
        _rows(raw_driver, case.text())
        stored = {c["a"]: max(2, RANK[c["tlp"] or "white"]) for c in _rows(raw_driver, LEVELS)}
        _build(client, raw_driver, monkeypatch, setting=str(MIN_ACTORS))
        assert set(_shared(raw_driver, MIN_ACTORS)) == case.shared(), seed
        for actor in case.actors:
            want, got = case.campaign(actor), _campaign(raw_driver, actor)
            campaigns += 1
            built += bool(want)
            opened = stored.get(actor, 0) > case.evidence(actor)[0]  # built anew
            anew += opened
            if not want:
                assert not got or not opened and (got["count"], got["zone"], got["members"]) == (0, [], []), (
                    seed,
                    n,
                    actor,
                    got,
                )
                continue
            level = max(2, RANK[got["tlp"] or "white"])
            have = {**{k: got[k] for k in want if k != "level"}, "level": level}
            if n % 2 and not opened:
                want["first"], want["last"] = have["first"], have["last"]
            assert have == want, (seed, n, actor)
        assert _acceptance(raw_driver, monkeypatch)[1] == CLEAN, (seed, n)
        before = _snapshot(raw_driver)
        _build(client, raw_driver, monkeypatch, setting=str(MIN_ACTORS))
        assert _snapshot(raw_driver) == before, (seed, n)
    assert campaigns and built, "no campaign in the set"
