"""The fuzz of the compiled kinds on the real writers (2026-12-19, build spec slice S2c: S2-T6; adapted from the L3
reference branch's fuzz harness ``l3_reference/fuzz/test_zz_fuzz_neo4j.py``), and the slice goal's self-check.

The writers are the sync's own: MISP attributes as the MISP writer leaves them (``OTX_META``, ``TF_META``,
``MITRE_USES_TECHNIQUES`` comments, ``tlp:``, ``threat-actor:`` and ``misp-galaxy:malware`` tags) go through
``MISPToNeo4jSync.parse_attribute`` and ``sync_to_neo4j`` (the node writers, ``record_tlps`` and ``link_facts``);
OTX report records go through ``report_records.build_record``, ``Neo4jClient.merge_reports_batch`` and
``write_report_links`` (the report phase's writers; the refs it relinked are noted as the phase notes them); a sync
ends with its settle (``MISPToNeo4jSync._settle_link_tlp``); a build compiles the kinds (``compile_kind`` per kind).

One kind at a time (K5 ``ATTRIBUTED_TO`` Malware->ThreatActor, K6 ``INDICATES`` Indicator->Malware, K7 ``INDICATES``
Indicator->CVE): each scenario draws the MISP inputs of its kind and a random history of syncs (re-tags, a pulse
moved, families, pairs and several-actor marks changed, report levels and members changed, reports deleted and back),
settles and builds, partner links added at random points, and the failure classes of the gate's G1 injected at random
(a failed batch, a refused deletion, a raising generator, a failed settle). Then, after one clean pass (share 1, no
fault):

* incremental equals fresh on every field but times (hard): the final inputs written once and built once, the kinds
  in a shuffled order (a shuffled kind order gives the same graph: GC-P-ORDER);
* a second build writes no link;
* the settle gives the build's values: after every clean settle the links of its visited start nodes are the fresh
  value;
* every partner pair holds the partner link only;
* after a failure no link is more open than fresh (I-snap-2); every pass holds I-snap-1;
* check 18e (``link_compiler.check_kind``) reports no defect.

``EDGEGUARD_LINK_FUZZ_SCENARIOS`` sets the scenarios per kind (per PR: 2; the nightly job: 200).

The self-check of the slice goal (``test_the_slice_goal_on_a_graph_the_sync_the_settle_and_the_build_wrote``): on a
graph the sync, the settle and the build wrote from synthetic MISP records (all three kinds, amber and white, partner
links, an alias merge), check 18e reports 0 defects for K5-K7 (the gate's G3a) and a second build writes 0 links of
them (G3b).

Same guards as ``tests/test_actor_alias_merge_neo4j.py``: every node written gets the test label.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import os
import random
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import pytest

TESTS = Path(__file__).resolve().parent
ROOT = TESTS.parent
for _p in (ROOT / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import link_compiler_history as hist  # noqa: E402
from test_actor_alias_merge_neo4j import LABEL, URI, open_test_database  # noqa: E402  (same guards)

import link_compiler as lc  # noqa: E402
import link_tlp  # noqa: E402
import neo4j_client  # noqa: E402
import report_links as rl  # noqa: E402
import report_nodes as rn  # noqa: E402
import report_records as rr  # noqa: E402
import run_misp_to_neo4j as rm  # noqa: E402
from canonical_threat_actors import load_canonical_reference  # noqa: E402
from node_identity import compute_node_uuid  # noqa: E402

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

SEED = 20261219
SCENARIOS = hist.scenarios("EDGEGUARD_LINK_FUZZ_SCENARIOS", 5)
G1_SCENARIOS, G1_PER_CLASS = 200, 20  # the gate's G1: 200 scenarios per kind, each failure class in 20 of them
# The scenarios each failure class occurred in, per kind (the gate's G1 count); written as JSON to
# EDGEGUARD_LINK_FUZZ_REPORT when set (the nightly job keeps it).
OCCURRED: Dict[str, Dict[str, Set[int]]] = {}
K5, K6, K7 = hist.KINDS
SOURCES = ("alienvault_otx", "threatfox", "misp", "nvd", "cisa_ics", "mitre_attck")
PIDS = [f"{i:024x}" for i in range(0xF1, 0xF5)]
LEVELS = ["white", "white", "green", "amber", "amber+strict", "red"]
REPORT_LEVELS = ["white", "white", "green", "amber", "red"]
FAMILIES = ["fuzzfam-a", "fuzzfam-b", "fuzzfam-c"]
ACTORS = ["turla", "kimsuky", "fin7"]  # canonical names of the reference
DOMAINS = [f"d{i}.fuzz.example" for i in range(4)]
CVES = ["CVE-2026-7001", "CVE-2026-7002"]


def _tag(source_id: str) -> str:
    return next(f"source:{k}" for k, v in rm.MISPToNeo4jSync.SOURCE_MAPPING.items() if v == source_id)


# --------------------------------------------------------------------------- #
# The MISP inputs
# --------------------------------------------------------------------------- #


@dataclass
class Attr:
    """One MISP attribute: *kind* is ``otx_ind``, ``tf_ind``, ``misp_ind``, ``otx_mal``, ``misp_mal``, ``otx_act`` or
    ``otx_cve``."""

    uuid: str
    kind: str
    value: str
    event: str
    level: str
    meta: Dict[str, Any] = field(default_factory=dict)
    tags: List[str] = field(default_factory=list)

    def misp(self) -> Dict[str, Any]:
        source = {"otx": "alienvault_otx", "tf_": "threatfox", "mis": None}[self.kind[:3]]
        tags = ([_tag(source)] if source else []) + [f"tlp:{self.level}"] + list(self.tags)
        mtype = {"ind": "domain", "mal": "malware-type", "act": "threat-actor", "cve": "vulnerability"}[self.kind[-3:]]
        comment = ""
        if self.kind in ("otx_ind", "otx_cve"):
            comment = "OTX_META:" + json.dumps(self.meta, sort_keys=True)
        elif self.kind == "tf_ind":
            comment = "TF_META:" + json.dumps(self.meta, sort_keys=True)
        elif self.kind in ("otx_mal", "otx_act"):
            comment = "MITRE_USES_TECHNIQUES:" + json.dumps({"t": [], **self.meta}, sort_keys=True)
        return {
            "type": mtype,
            "value": self.value,
            "uuid": self.uuid,
            "id": str(int(self.uuid[-6:], 16)),
            "category": "Network activity" if mtype == "domain" else "Other",
            "comment": comment,
            "Tag": [{"name": t} for t in tags],
        }


@dataclass
class Pulse:
    pid: str
    tlp: str
    indicators: List[str] = field(default_factory=list)
    cves: List[str] = field(default_factory=list)
    malware: List[str] = field(default_factory=list)
    adversary: str = ""

    @property
    def ref(self) -> str:
        return f"alienvault_otx:{self.pid}"

    def record(self) -> Dict[str, Any]:
        given = {
            "record_id": self.pid,
            "title": "Fuzz report",
            "description": "A generated report.",
            "published": "2026-12-01T10:00:00+00:00",
            "last_modified": "2026-12-01T10:00:00+00:00",
            "revision": 1,
            "tlp": self.tlp,
            "author": "fuzz",
            "industries": [],
            "targeted_countries": [],
            "tags": [],
            "references": [],
            "adversary": self.adversary,
            "malware_families": list(self.malware),
            "attack_ids": [],
            "cve_ids": list(self.cves),
            "indicators": [["domain", v] for v in self.indicators],
            "indicator_count": len(self.indicators),
        }
        return rr.build_record(rr.SOURCE_OTX, given, max_indicators=rr.INDICATORS_HARD_MAX)


@dataclass
class Inputs:
    attrs: Dict[str, Attr] = field(default_factory=dict)
    pulses: Dict[str, Pulse] = field(default_factory=dict)
    partners: List[Tuple[link_tlp.Kind, str, str]] = field(default_factory=list)
    serial: int = 0

    def uuid(self) -> str:
        self.serial += 1
        return f"77777777-7777-4777-8777-{self.serial:012x}"


def _event(attr: Attr) -> Dict[str, Any]:
    return {"id": attr.event, "info": f"EdgeGuard-fuzz-{attr.event}", "Tag": []}


def _otx_ind_meta(rng: random.Random, kind: link_tlp.Kind) -> Dict[str, Any]:
    pid = rng.choice(PIDS)
    meta: Dict[str, Any] = {"pulse_id": pid}
    if rng.random() < 0.3:
        meta["report_ids"] = sorted({pid, rng.choice(PIDS)})
    if kind == K6 and rng.random() < 0.6:
        meta["mf"] = rng.sample(FAMILIES, rng.randint(1, 2))
    if kind == K5:
        pairs = []
        for _ in range(rng.randint(0, 2)):
            tail = f"::{rng.choice(PIDS)}" if rng.random() < 0.6 else ""
            pairs.append(f"{rng.choice(FAMILIES)}::{rng.choice(ACTORS)}{tail}")
        if pairs:
            meta["pa"] = pairs
        if rng.random() < 0.15:
            meta["sap"] = [rng.choice(PIDS)]
    return meta


def _node_meta(rng: random.Random) -> Dict[str, Any]:
    pid = rng.choice(PIDS)
    return {"pid": pid, "rids": sorted({pid, rng.choice(PIDS)})} if rng.random() < 0.3 else {"pid": pid}


def _new_attr(rng: random.Random, inputs: Inputs, kind: link_tlp.Kind, what: str, value: str) -> Attr:
    level = rng.choice(LEVELS)
    # One event per attribute: the sync dedupes the items of one event by node key, and a history that rewrites one
    # attribute of an event (where the real sync rewrites the whole event) would then differ from a fresh write.
    event = str(300 + inputs.serial + 1)
    if what == "otx_ind":
        return Attr(inputs.uuid(), what, value, event, level, _otx_ind_meta(rng, kind))
    if what == "tf_ind":
        return Attr(inputs.uuid(), what, value, event, level, {"malware_family": rng.choice(FAMILIES).upper()})
    if what == "misp_ind":
        return Attr(inputs.uuid(), what, value, event, level, tags=[f'misp-galaxy:malware="{rng.choice(FAMILIES)}"'])
    if what == "otx_cve":
        return Attr(inputs.uuid(), what, value, event, level, {"pulse_id": rng.choice(PIDS)})
    tags = [f"threat-actor:{rng.choice(ACTORS)}"] if what.endswith("_mal") and rng.random() < 0.5 else []
    meta = _node_meta(rng) if what.startswith("otx") else {}
    return Attr(inputs.uuid(), what, value, event, level, meta, tags)


def _inputs(rng: random.Random, kind: link_tlp.Kind, inputs: Optional[Inputs] = None) -> Inputs:
    inputs = inputs if inputs is not None else Inputs()

    def add(what: str, value: str) -> None:
        attr = _new_attr(rng, inputs, kind, what, value)
        inputs.attrs[attr.uuid] = attr

    if kind == K7:
        for v in DOMAINS:
            add("otx_ind", v)
        for c in CVES:
            add("otx_cve", c)
    elif kind == K6:
        for v in DOMAINS:
            for what in ("otx_ind", "tf_ind", "misp_ind"):
                if rng.random() < 0.6:
                    add(what, v)
        for name in FAMILIES:
            add("otx_mal", name)
    else:
        for name in FAMILIES:
            add("otx_mal", name)
            if rng.random() < 0.4:
                add("misp_mal", name)
        for name in ACTORS:
            add("otx_act", name)
        for v in DOMAINS:
            add("otx_ind", v)
    for pid in PIDS[:3]:
        inputs.pulses[pid] = _pulse(rng, kind, pid)
    return inputs


def _pulse(rng: random.Random, kind: link_tlp.Kind, pid: str) -> Pulse:
    pulse = Pulse(pid, rng.choice(REPORT_LEVELS))
    if kind in (K6, K7):
        pulse.indicators = rng.sample(DOMAINS, rng.randint(1, 3))
    if kind == K7:
        pulse.cves = rng.sample(CVES, rng.randint(1, 2))
    if kind in (K5, K6):
        pulse.malware = rng.sample(FAMILIES, rng.randint(1, 2))
    if kind == K5:
        pulse.adversary = rng.choice(ACTORS)
    return pulse


@dataclass
class Change:
    attrs: Set[str] = field(default_factory=set)
    pulses: Set[str] = field(default_factory=set)
    deleted: Set[str] = field(default_factory=set)


def _mutate(rng: random.Random, inputs: Inputs, kind: link_tlp.Kind, change: Change) -> None:
    op = rng.choice(["retag", "retag", "meta", "tags", "pulse_level", "pulse_members", "pulse"])
    if op.startswith("pulse"):
        pid = rng.choice(PIDS)
        if op == "pulse":
            if pid in inputs.pulses:
                del inputs.pulses[pid]
                change.deleted.add(pid)
                change.pulses.discard(pid)
            else:
                inputs.pulses[pid] = _pulse(rng, kind, pid)
                change.pulses.add(pid)
                change.deleted.discard(pid)
        elif pid in inputs.pulses:
            fresh = _pulse(rng, kind, pid)
            if op == "pulse_level":
                inputs.pulses[pid].tlp = fresh.tlp
            else:
                fresh.tlp = inputs.pulses[pid].tlp
                inputs.pulses[pid] = fresh
            change.pulses.add(pid)
        return
    attr = inputs.attrs[rng.choice(sorted(inputs.attrs))]
    change.attrs.add(attr.uuid)
    if op == "retag":
        attr.level = rng.choice(LEVELS)
        return
    fresh = _new_attr(rng, inputs, kind, attr.kind, attr.value)
    if op == "meta":
        attr.meta = fresh.meta
    else:
        attr.tags = fresh.tags


# --------------------------------------------------------------------------- #
# The writers
# --------------------------------------------------------------------------- #


@pytest.fixture(scope="module")
def raw_driver():
    yield from open_test_database()


def _cypher(driver, statement: str, **params: Any) -> List[Dict[str, Any]]:
    with driver.session() as session:
        return [dict(r) for r in session.run(statement, **params)]


def _reset(driver) -> None:
    _cypher(driver, f"MATCH (n:{LABEL}) DETACH DELETE n")
    for source_id in SOURCES:
        _cypher(
            driver,
            f"CREATE (:Source:{LABEL} {{source_id: $s, uuid: $u}})",
            s=source_id,
            u=compute_node_uuid("Source", {"source_id": source_id}),
        )


def _label_all(driver) -> None:
    _cypher(driver, f"MATCH (n) WHERE NOT n:{LABEL} SET n:{LABEL}")


@pytest.fixture
def client(raw_driver, monkeypatch):
    hist.default_settings(monkeypatch)
    monkeypatch.setattr(rm, "record_collection_success", lambda *a, **k: None)
    monkeypatch.setattr(rm, "record_collection_failure", lambda *a, **k: None)
    _reset(raw_driver)
    c = neo4j_client.Neo4jClient(
        URI, os.getenv("EDGEGUARD_IT_NEO4J_USER", "neo4j"), os.getenv("EDGEGUARD_IT_NEO4J_PASSWORD", "")
    )
    assert c.connect()
    yield c
    c.close()
    _label_all(raw_driver)
    _cypher(raw_driver, f"MATCH (n:{LABEL}) DETACH DELETE n")


def _sync(client) -> rm.MISPToNeo4jSync:
    """A sync of one run: its run start read first, as ``run()`` reads it."""
    sync = rm.MISPToNeo4jSync(neo4j_client=client)
    sync.neo4j = client
    sync.stats.update(rm._report_phase_stats())
    sync._run_start = sync._read_run_start()
    return sync


def _write(sync, driver, inputs: Inputs, attrs: List[str], pulses: List[str], deleted: List[str]) -> None:
    """The sync's writes: the attributes' items (one ``sync_to_neo4j``), the changed pulses' report nodes and links,
    the deleted pulses' report nodes removed (the reconcile); the relinked refs noted."""
    client = sync.neo4j
    for uuid in attrs:
        attr = inputs.attrs[uuid]
        item, _rows = sync.parse_attribute(attr.misp(), _event(attr))
        assert item is not None, attr.kind
        sync.sync_to_neo4j(rm._dedupe_parsed_items([item]))
    _label_all(driver)
    for pid in deleted:
        _cypher(driver, "MATCH (r:ThreatReport {record_ref: $ref}) DETACH DELETE r", ref=f"alienvault_otx:{pid}")
    records = [inputs.pulses[pid].record() for pid in pulses if pid in inputs.pulses]
    if records:
        states = {s["record_ref"]: s for s in client.report_node_states() or []}
        rows = [
            rn.node_row(
                r,
                misp_event_id="290",
                misp_report_timestamp=1764288000,
                tlp=r["tlp"],
                report_tag_tlp=r["tlp"],
                description_edited=False,
            )
            for r in records
        ]
        assert client.merge_reports_batch(rn.THREAT_REPORT, rows, states=states).failed == {}
        _label_all(driver)
        ctx = rl.load_link_context(client, reference=load_canonical_reference())
        assert ctx is not None
        result = client.write_report_links([rl.plan_links(r, ctx, misp_event_ids=["290"]) for r in records])
        assert not result.failed
        _label_all(driver)
    sync._note_report_refs_relinked([f"alienvault_otx:{p}" for p in list(pulses) + list(deleted)])


def _node_uuid(driver, label: str, key: str, value: str) -> Optional[str]:
    rows = _cypher(driver, f"MATCH (n:{label} {{{key}: $v}}) RETURN n.uuid AS u", v=value)
    return rows[0]["u"] if rows else None


_KEYS = {"Malware": "name", "ThreatActor": "name", "Indicator": "value", "CVE": "cve_id"}
_VALUES = {
    K5: (FAMILIES, ACTORS),
    K6: (DOMAINS, FAMILIES),
    K7: (DOMAINS, CVES),
}


def _partner(rng: random.Random, driver, inputs: Inputs, kind: link_tlp.Kind) -> None:
    starts, ends = _VALUES[kind]
    s = _node_uuid(driver, kind[1], _KEYS[kind[1]], rng.choice(starts))
    e = _node_uuid(driver, kind[2], _KEYS[kind[2]], rng.choice(ends))
    if s and e and (kind, s, e) not in inputs.partners:
        inputs.partners.append((kind, s, e))
        _write_partner(driver, (kind, s, e))


def _write_partner(driver, pair: Tuple[link_tlp.Kind, str, str]) -> None:
    (rel, start, end), s, e = pair
    _cypher(
        driver,
        f'MATCH (s:{start} {{uuid: $s}}), (e:{end} {{uuid: $e}}) CREATE (s)-[:{rel} {{source: "partner"}}]->(e)',
        s=s,
        e=e,
    )


def _fault(rng: random.Random, names: Tuple[str, ...], kind: link_tlp.Kind, n: int) -> Optional[hist.Fault]:
    if rng.random() >= 0.3:
        return None
    fault = hist.Fault(rng.choice(names), kind)
    OCCURRED.setdefault(lc.get_kind(kind).label, {}).setdefault(fault.name, set()).add(n)
    return fault


def _settle(sync, client, monkeypatch, fault: Optional[hist.Fault]) -> bool:
    """The sync's settle, a fault injected; whether it succeeded (no ``link_tlp_errors``)."""
    with monkeypatch.context() as m:
        if fault is not None and fault.name == "settle":
            # The settle's compile reads no levels map: every kind closes its visit set (0.8).
            m.setattr(lc, "settle_kinds", _levels_lost(lc.settle_kinds))
        with fault.active(client, monkeypatch) if fault is not None and fault.name != "settle" else _nothing():
            sync._settle_link_tlp()
    return int(sync.stats.get("link_tlp_errors", 0) or 0) == 0


def _levels_lost(real):
    def settle_kinds(client, levels, **kw):
        return real(client, None, **kw)

    return settle_kinds


class _nothing:
    def __enter__(self) -> None:
        return None

    def __exit__(self, *a: Any) -> None:
        return None


def _visit(sync, client, driver) -> Dict[link_tlp.Kind, Set[str]]:
    """The visit set the sync's settle will compile (the refs ``_settle_link_tlp`` passes)."""
    levels = client.read_link_levels()
    changed = client.read_link_tlp_changed()
    missing = {ref for refs in levels.missing.values() for ref in refs}
    refs = sorted(set(changed) | missing)
    report_refs = sorted(set(changed) | set(refs) | set(sync.__dict__.get("_report_refs_relinked") or ()))
    return hist.visit_uuids(client, driver, sync._run_start, refs, report_refs)


# --------------------------------------------------------------------------- #
# S2-T6
# --------------------------------------------------------------------------- #


def _scenario(client, raw_driver, monkeypatch, kind: link_tlp.Kind, n: int) -> None:
    rng = random.Random(SEED * 100 + hist.KINDS.index(kind) * 10_000 + n)
    inputs = _inputs(rng, kind)
    sync = _sync(client)
    _write(sync, raw_driver, inputs, sorted(inputs.attrs), sorted(inputs.pulses), [])
    assert _settle(sync, client, monkeypatch, None), "the first settle"
    assert all(r.ok for r in hist.build(client)), "the first build"
    for _ in range(rng.randint(2, 5)):
        change = Change()
        for _ in range(rng.randint(1, 3)):
            _mutate(rng, inputs, kind, change)
        sync = _sync(client)
        _write(sync, raw_driver, inputs, sorted(change.attrs), sorted(change.pulses), sorted(change.deleted))
        pre, fresh = hist.own_links(raw_driver), hist.fresh_links(client)
        visit = _visit(sync, client, raw_driver)
        written = hist.written_starts(raw_driver, sync._run_start)
        fault = _fault(rng, hist.FAULTS, kind, n)
        ok = _settle(sync, client, monkeypatch, fault)
        post = hist.own_links(raw_driver)
        assert hist.snap1(pre, post, fresh) == [], ("I-snap-1 settle", fault)
        if ok:
            # The settle gives the build's values on its visit set, which holds every start node the run wrote.
            assert all(written[k] <= visit[k] for k in hist.KINDS), "the settle visits every start node written"
            starts = {k: visit[k] | written[k] for k in hist.KINDS}
            assert hist.settled(post, fresh, starts) == [], "the settle gives the build's values"
        else:
            assert fault is not None, "only an injected fault fails the settle"
            assert hist.snap2(post, fresh) == [], ("I-snap-2 settle", fault)
        if rng.random() < 0.25:
            _partner(rng, raw_driver, inputs, kind)
            ok = False  # a build that cannot plan keeps the settle's values; a new partner link is a build input
        if rng.random() < 0.5:
            names = tuple(f for f in ("batch", "refused", "generator") if f != "generator" or ok)
            fault = _fault(rng, names, kind, n)
            pre, fresh = hist.own_links(raw_driver), hist.fresh_links(client)
            with fault.active(client, monkeypatch) if fault else _nothing():
                results = hist.build(client)
            post = hist.own_links(raw_driver)
            assert hist.snap1(pre, post, fresh) == [], ("I-snap-1 build", fault)
            if not all(r.ok for r in results):
                assert fault is not None, "only an injected fault fails the build"
                assert hist.snap2(post, fresh) == [], ("I-snap-2 build", fault)
    # One clean pass (share 1, no fault): hard equality with fresh; a second build writes nothing; 18e = 0.
    hist.clean_settings(monkeypatch)
    assert all(r.ok for r in hist.build(client)), "the clean build"
    incremental = hist.own_links(raw_driver)
    assert hist.differing(incremental, hist.fresh_links(client)) == {}, "incremental equals the fresh value"
    assert hist.written(hist.build(client)) == 0, "a second build writes nothing"
    levels = client.read_link_levels()
    for k in hist.KINDS:
        check = lc.check_kind(client, k, {"link_levels": levels})
        assert all(check[d] == 0 for d in lc.LINK_CHECK_DEFECTS), (k, check)
    held = hist.partner_pairs(raw_driver)
    for k, s, e in inputs.partners:
        assert (s, e) in held[k] and (s, e) not in incremental[k], "the pair holds the partner link only"
    # Incremental equals fresh: the final inputs written once (attributes in a shuffled order), the kinds built once
    # in a shuffled order.
    _reset(raw_driver)
    attrs = sorted(inputs.attrs)
    rng.shuffle(attrs)
    _write(_sync(client), raw_driver, inputs, attrs, sorted(inputs.pulses), [])
    for pair in inputs.partners:
        _write_partner(raw_driver, pair)
    order = list(hist.KINDS)
    rng.shuffle(order)
    assert all(r.ok for r in hist.build(client, order)), "the fresh build"
    assert hist.differing(hist.own_links(raw_driver), incremental) == {}, "incremental equals fresh"


@pytest.mark.parametrize("n", range(SCENARIOS))
@pytest.mark.parametrize("kind", hist.KINDS, ids=["K5", "K6", "K7"])
def test_s2_t6_fuzz_one_kind_at_a_time(client, raw_driver, monkeypatch, kind, n):
    _scenario(client, raw_driver, monkeypatch, kind, n)


def test_s2_t6_every_failure_class_occurred_often_enough_for_the_gate():
    """After the scenarios (this test runs after them in file order): the count of scenarios each failure class
    occurred in, per kind, written to ``EDGEGUARD_LINK_FUZZ_REPORT`` when set; at the gate's size (200 per kind) each
    class occurred in at least 20 scenarios of every kind (G1)."""
    counts = {k: {f: len(OCCURRED.get(k, {}).get(f, ())) for f in hist.FAULTS} for k in sorted(OCCURRED)}
    path = os.getenv("EDGEGUARD_LINK_FUZZ_REPORT")
    if path:
        Path(path).write_text(json.dumps({"scenarios_per_kind": SCENARIOS, "occurred": counts}, indent=2))
    if SCENARIOS < G1_SCENARIOS:
        pytest.skip(f"{SCENARIOS} scenarios per kind; the gate's count needs {G1_SCENARIOS}")
    assert len(counts) == len(hist.KINDS), counts
    for kind, per_class in counts.items():
        assert all(c >= G1_PER_CLASS for c in per_class.values()), (kind, per_class)


# --------------------------------------------------------------------------- #
# The slice goal (G3a, G3b) on a graph the sync, the settle and the build wrote
# --------------------------------------------------------------------------- #


def _vfb():
    spec = importlib.util.spec_from_file_location("vfb_fuzz_live", ROOT / "scripts" / "verify_fresh_baseline.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_the_slice_goal_on_a_graph_the_sync_the_settle_and_the_build_wrote(client, raw_driver, monkeypatch):
    """Every compiled kind from synthetic MISP records, amber and white, with partner links and an alias merge: after
    the sync (with its settle) and the build, check 18e reports 0 defects for K5-K7 and a second build writes no link
    of them."""
    import enrichment_jobs

    rng = random.Random(SEED)
    inputs = Inputs()
    for kind in hist.KINDS:
        pulses = dict(inputs.pulses)
        _inputs(rng, kind, inputs)
        for pid, pulse in pulses.items():  # one pulse names the ends of every kind
            have = inputs.pulses[pid]
            for name in ("indicators", "cves", "malware"):
                setattr(have, name, sorted(set(getattr(have, name)) | set(getattr(pulse, name))))
            have.adversary = have.adversary or pulse.adversary
    # Fixed parts whatever the draw: one white and one amber pulse of every kind's ends, and the levels of the
    # attributes the amber pulse cites.
    inputs.pulses[PIDS[0]].tlp, inputs.pulses[PIDS[1]].tlp = "white", "amber"
    for pid in PIDS[:2]:
        p = inputs.pulses[pid]
        p.indicators, p.cves = sorted(set(p.indicators) | {DOMAINS[0]}), sorted(set(p.cves) | {CVES[0]})
        p.malware, p.adversary = sorted(set(p.malware) | {FAMILIES[0]}), ACTORS[0]
    # A duplicate actor the alias merge folds into its canonical node (the reference names it a synonym).
    reference = load_canonical_reference()
    synonym = next(name for name, key in sorted(reference.owners.items()) if key == ACTORS[0] and name != key)
    dup = Attr(inputs.uuid(), "otx_act", synonym, "333", "amber", {"pid": PIDS[1]})
    inputs.attrs[dup.uuid] = dup
    sync = _sync(client)
    _write(sync, raw_driver, inputs, sorted(inputs.attrs), sorted(inputs.pulses), [])
    _cypher(raw_driver, "MATCH (a:ThreatActor {name: $n}) SET a.source = ['alienvault_otx']", n=synonym)
    assert _settle(sync, client, monkeypatch, None), "the settle"
    assert all(r.ok for r in hist.build(client)), "the build"
    for kind in hist.KINDS:
        _partner(rng, raw_driver, inputs, kind)
    merged = enrichment_jobs.merge_alias_duplicate_actors(client)
    _label_all(raw_driver)
    assert merged.get("merged", 0) >= 1 and not merged.get("errors"), merged
    assert not _cypher(raw_driver, "MATCH (a:ThreatActor {name: $n}) RETURN a", n=synonym), "the duplicate is gone"
    assert all(r.ok for r in hist.build(client)), "the build after the merge"
    links = hist.own_links(raw_driver)
    levels = {link_tlp.level_of(p.get("tlp") or "white") for k in hist.KINDS for p in links[k].values()}
    assert {"white", "amber"} <= levels, "amber and white links"
    assert all(links[k] for k in hist.KINDS), "every kind is linked"
    # G3b: a second build writes no link of K5-K7.
    assert hist.written(hist.build(client)) == 0, "a second build writes nothing"
    # G3a: check 18e, through the acceptance script, reports no defect.
    vfb = _vfb()

    def post(statement: str, p: Optional[Dict[str, Any]] = None, timeout: int = 180) -> List[Dict[str, Any]]:
        with raw_driver.session(default_access_mode="READ") as session:
            return [dict(r) for r in session.run(statement, p or {})]

    monkeypatch.setattr(vfb, "_post", post)
    rep = vfb.Report()
    vfb._link_level_checks(rep)
    checks = {c["check"]: c for c in rep.checks}
    assert checks["links_match_their_records"]["ok"] is True, copy.deepcopy(checks["links_match_their_records"])
    detail = str(checks["links_match_their_records"])
    assert all(lc.get_kind(k).label in detail for k in hist.KINDS), "18e judged every compiled kind"
    for k in hist.KINDS:
        check = lc.check_kind(client, k, {"link_levels": client.read_link_levels()})
        assert check["own"] > 0 and all(check[d] == 0 for d in lc.LINK_CHECK_DEFECTS), check
