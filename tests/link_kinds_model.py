"""Fixtures and Python models of the compiled kinds' generators (2026-12-19, slice S2b, build spec S2-T4, graft 6).

A ``World`` is a small graph of items (``Malware``, ``ThreatActor``, ``Indicator``, ``CVE``), their item edges
(``SOURCED_FROM`` to a ``Source``, with record entries, fact entries or the pre-S1 list fields) and OTX reports
(``ThreatReport`` with ``REPORTS_*`` links). ``write_world`` writes it to a test database, every node with the test
label. The models compute each generator's assertions from the ``World`` alone, by the rules of build spec 0.5, in
Python: the conformance tests compare them with ``link_compiler.debug_kind`` on the same graph.
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Tuple

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import link_records  # noqa: E402
import link_tlp  # noqa: E402
import source_registry  # noqa: E402
from canonical_threat_actors import (  # noqa: E402
    OTX_REPORT_REF_PREFIX,
    canonical_actor_names,
    several_actor_reports,
)
from node_identity import _REJECTED_PLACEHOLDER_NAMES  # noqa: E402
from report_records import TLP_LEVELS  # noqa: E402

OTX = link_tlp.OTX_FEED
MITRE = "mitre_attck"
W = "alienvault_otx:6759e5dfca3e1d4cf399f586"
A = "alienvault_otx:aaaaaaaaaaaaaaaaaaaa0001"
A2 = "alienvault_otx:aaaaaaaaaaaaaaaaaaaa0002"
REPORT_LINK = {"Malware": "REPORTS_MALWARE", "ThreatActor": "REPORTS_ACTOR", "Indicator": "REPORTS_INDICATOR"}
REPORT_LINK.update(CVE="REPORTS_CVE", Technique="REPORTS_TECHNIQUE")
AMBER = TLP_LEVELS.index(link_tlp.UNKNOWN_TLP_GATES_AS)

_KEYS = iter(range(1, 10**9))


def rkey() -> str:
    """A fresh record key of the ``"<event>/<id>"`` form."""
    return f"9/{next(_KEYS)}"


def pid(ref: str) -> str:
    return ref[len(OTX_REPORT_REF_PREFIX) :]


# --------------------------------------------------------------------------- #
# The world
# --------------------------------------------------------------------------- #


@dataclass
class Edge:
    """One item edge to *feed*'s ``Source``: record entries (maps for ``link_records.record_entry``), fact entries
    (maps for ``link_records.fact_entry``), or neither (a pre-S1 edge: ``tlp``, ``refs``, ``events``). ``corrupt``
    (2026-12-19, S2c) and ``corrupt_facts`` (2026-12-21): ``record_tlps`` and ``link_facts`` texts written as given,
    beside the edge's other entries (an entry that is not of the entry form is one the compiler skips:
    ``skips_entries``)."""

    feed: str
    records: Optional[List[Dict[str, Any]]] = None
    facts: Optional[List[Dict[str, Any]]] = None
    tlp: Optional[str] = None
    refs: List[str] = field(default_factory=list)
    events: List[str] = field(default_factory=list)
    corrupt: List[str] = field(default_factory=list)
    corrupt_facts: List[str] = field(default_factory=list)
    zones: Optional[List[str]] = None  # an edge without entries: the sectors its records gave (2026-12-23)
    stated_zones: List[str] = field(default_factory=list)
    stated_refs: List[str] = field(default_factory=list)


def skips_entries(e: Edge) -> bool:
    """Whether the compiler skips an entry of *e*, a record or a fact: one of ``corrupt`` or ``corrupt_facts`` is not of
    the entry form of its list (``link_records.has_entry_form``; 2026-12-19, S2c)."""
    texts = {link_records.RECORD_TLPS: e.corrupt, link_records.LINK_FACTS: e.corrupt_facts}
    return any(not link_records.has_entry_form(x, name) for name, xs in texts.items() for x in xs)


def entry_props(e: Edge) -> Dict[str, Any]:
    """The ``record_tlps`` and ``link_facts`` properties of *e*, its corrupt entries included."""
    props: Dict[str, Any] = {}
    if e.records is not None or e.corrupt:
        props["record_tlps"] = sorted(_entry(x) for x in e.records or []) + list(e.corrupt)
    if e.facts is not None or e.corrupt_facts:
        props["link_facts"] = sorted(link_records.fact_entry(x) for x in e.facts or []) + list(e.corrupt_facts)
    return props


@dataclass
class Node:
    label: str
    uuid: str
    name: str = ""
    aliases: List[str] = field(default_factory=list)
    pulse_ids: List[str] = field(default_factory=list)
    edges: List[Edge] = field(default_factory=list)
    props: Dict[str, Any] = field(default_factory=dict)  # other node properties (the ATT&CK kinds' inputs)


@dataclass
class Report:
    ref: str
    tlp: Optional[str] = "white"
    events: List[str] = field(default_factory=list)
    links: List[str] = field(default_factory=list)  # uuids of the nodes it links (REPORTS_* by the node's label)
    cited: Dict[str, List[str]] = field(default_factory=dict)  # by technique uuid: the ids the report named it by


@dataclass
class World:
    nodes: Dict[str, Node] = field(default_factory=dict)
    reports: Dict[str, Report] = field(default_factory=dict)

    def add(self, label: str, uuid: str, name: str = "", **kw: Any) -> Node:
        node = Node(label, uuid, name or uuid, **kw)
        self.nodes[uuid] = node
        return node

    def report(self, ref: str, tlp: Optional[str] = "white", events: Iterable[str] = (), links: Iterable[str] = ()):
        self.reports[ref] = Report(ref, tlp, list(events), list(links))
        return self.reports[ref]

    def of(self, label: str) -> List[Node]:
        return [n for n in self.nodes.values() if n.label == label]


def record(e: str, level: str, r: Iterable[str] = (), *, a: Optional[str] = None, **kw: Any) -> Dict[str, Any]:
    return {"a": a or rkey(), "e": e, "l": level, "r": list(r), **kw}


def fact(t: str, to: str, k: str, feed: str, level: str, e: str, r: Iterable[str] = (), **kw: Any) -> Dict[str, Any]:
    out = {"a": kw.pop("a", rkey()), "t": t, "to": to, "k": k, "q": kw.pop("q", "F"), "f": feed, "r": list(r)}
    out.update(l=level, e=e, **kw)
    return out


def _entry(rec: Mapping[str, Any]) -> str:
    """The ``record_tlps`` entry of *rec*; its ``x`` (a closed entry, S4-4), any value, added as the encoding writes
    it, since no writer sets it yet (2026-12-20: an ``x`` present and not ``false`` reads as closed,
    ``link_records.is_closed_entry``)."""
    entry = link_records.record_entry(rec)
    if "x" in rec:
        entry = link_records.encode({**json.loads(entry), "x": rec["x"]})
    return entry


def folded(e: Edge) -> Dict[str, Any]:
    """The ``SOURCED_FROM`` values the S1b sync computes from an item edge's record entries (build spec 0.2.2):
    ``source_refs`` the sorted union of their ``r``, ``misp_event_ids`` their ``e``, ``tlp`` the strictest ``l``
    (unknown as amber). Input health and the several-actor set read them, as on a real graph."""
    recs = e.records or []
    return {
        "source_refs": sorted({str(r) for x in recs for r in x.get("r") or []}),
        "misp_event_ids": sorted({str(x["e"]) for x in recs if x.get("e") is not None}),
        "tlp": link_tlp.strictest_total(x.get("l") for x in recs) if recs else None,
        "zones": sorted({z for x in recs for z in x.get("z") or []}) or None,
        "stated_zones": sorted({z for x in recs for z in x.get("sz") or []}) or None,
        "stated_refs": sorted({z for x in recs for z in x.get("sr") or []}) or None,
    }


def edge_refs(e: Edge) -> List[str]:
    """The ``source_refs`` an item edge holds (as ``write_world`` writes them): its own list when given (a pre-S1
    edge, or the refs a skipped entry carried), else the fold of its entries."""
    if e.refs or e.records is None:
        return list(e.refs)
    return folded(e)["source_refs"]


def write_world(driver, world: World, label: str) -> None:
    """Write *world* to the database, every node (``Source`` and ``ThreatReport`` too) with *label*. An edge with
    record entries also gets the values the sync folds from them (``folded``), unless the fixture gives its own. An open
    report has the settle's stamp: without one it counts as never settled, and every settle would visit what cites it."""
    feeds = sorted({e.feed for n in world.nodes.values() for e in n.edges})
    with driver.session() as session:
        session.run(f"UNWIND $f AS f CREATE (:Source:{label} {{source_id: f}})", f=feeds).consume()
        for n in world.nodes.values():
            session.run(
                f"CREATE (n:{n.label}:{label}) SET n.uuid = $u, n.name = $name, n.aliases = $al, n.pulse_ids = $p, "
                "n += $props",
                u=n.uuid,
                name=n.name,
                al=n.aliases,
                p=n.pulse_ids,
                props=n.props,
            ).consume()
            for e in n.edges:
                props = entry_props(e)
                if "record_tlps" in props and e.tlp is None and not e.refs and not e.events:
                    props.update({k: v for k, v in folded(e).items() if v is not None})
                if e.tlp is not None:
                    props["tlp"] = e.tlp
                if e.refs:
                    props["source_refs"] = e.refs
                if e.events:
                    props["misp_event_ids"] = e.events
                if e.zones is not None:
                    props.update(zones=e.zones, stated_zones=e.stated_zones, stated_refs=e.stated_refs)
                session.run(
                    f"MATCH (n:{n.label}:{label} {{uuid: $u}}), (s:Source:{label} {{source_id: $f}}) "
                    "CREATE (n)-[r:SOURCED_FROM]->(s) SET r = $p, r.edgeguard_managed = true",
                    u=n.uuid,
                    f=e.feed,
                    p=props,
                ).consume()
        for rp in world.reports.values():
            session.run(
                f"CREATE (r:ThreatReport:{label}) SET r.record_ref = $ref, r.tlp = $tlp, r.misp_event_ids = $ev, "
                "r.edgeguard_managed = true, r.link_tlp_settled = $settled",
                ref=rp.ref,
                tlp=rp.tlp,
                ev=rp.events,
                settled=rp.tlp if rp.tlp in ("white", "clear") else None,
            ).consume()
            for uuid in rp.links:
                node = world.nodes[uuid]
                session.run(
                    f"MATCH (r:ThreatReport:{label} {{record_ref: $ref}}), (n:{node.label}:{label} {{uuid: $u}}) "
                    f"CREATE (r)-[x:{REPORT_LINK[node.label]} {{edgeguard_managed: true}}]->(n) SET x.cited_ids = $c",
                    ref=rp.ref,
                    u=uuid,
                    c=rp.cited.get(uuid),
                ).consume()


# --------------------------------------------------------------------------- #
# The levels (0.5.3), in Python
# --------------------------------------------------------------------------- #


def ord_of(level: Any) -> int:
    """A level's position in ``TLP_LEVELS`` as the derive reads it (unknown, null, not a string: amber)."""
    if not isinstance(level, str):
        return AMBER
    text = level.strip().lower()
    if text.startswith("tlp:"):
        text = text[4:].strip()
    return TLP_LEVELS.index(text) if text in TLP_LEVELS else AMBER


@dataclass
class Levels:
    """The levels map of the pass as the compile reads it: ``link_levels`` (ref -> level), the report feeds without
    report nodes and (2026-12-19, S2c) ``unforced``, the level of each ref forced red without the forcing (``""``:
    none; ``link_tlp.LinkLevels.unforced_param``)."""

    link_levels: Mapping[str, str]
    bare_feeds: Tuple[str, ...] = ()
    unforced: Mapping[str, str] = field(default_factory=dict)

    @classmethod
    def of(cls, lv: link_tlp.LinkLevels) -> "Levels":
        return cls(lv.as_param(), lv.feeds_without_nodes, lv.unforced_param())

    def map_ord(self, ref: str, record_ord: int, unforced: bool = False) -> int:
        level = self.link_levels.get(ref)
        if unforced and ref in self.unforced:
            level = self.unforced[ref] or None
        if level is not None:
            return ord_of(level)
        if ref.split(":")[0] in self.bare_feeds:
            return record_ord
        return 0

    def raised(self, rec: Mapping[str, Any], key: str, m: int) -> int:
        lo = ord_of(rec.get("l"))
        if rec.get("x"):
            return max(m, lo, AMBER)
        others = [
            self.map_ord(s, lo, unforced=True) for s in rec.get("r") or [] if s != key and link_tlp.is_report_ref(s)
        ]
        return lo if lo > max([m] + others) else m


def asserted(entry: Mapping[str, Any], lost: bool) -> List[Dict[str, Any]]:
    """The record, fact or pair row *entry* as often as it asserts a key (2026-12-21, owner decision): once, and once
    more, red and closed, when *lost* (its edge holds an entry the compiler skips and the key is ``covered``)."""
    again = {**entry, "l": link_tlp.MALFORMED_REF_LEVEL, "x": True}
    return [dict(entry), again] if lost else [dict(entry)]


def covered(ref: Optional[str], feed: str, levels: Levels) -> bool:
    """Whether the key *ref* (None: the feed's key) of an edge to *feed* that holds an entry the compiler skips is
    asserted red: every key but a report ref of that feed while it has no report node (owner decision 2026-12-20)."""
    own = ref is not None and link_tlp.is_report_ref(ref) and ref.split(":")[0] == feed
    return not (own and feed in levels.bare_feeds)


def records_of(node: Node, feed: Optional[str] = None) -> List[Dict[str, Any]]:
    """The records of *node*'s item edges (0.2.4: a pre-S1 edge as one record per ref at its level, null as amber).
    2026-12-19 (S2c): an edge with an entry the compiler skips (``skips_entries``) gives one more record, closed, at
    ``link_tlp.MALFORMED_REF_LEVEL``, with the edge's refs (``edge_refs``), no event and no family. 2026-12-21 (owner
    decision): ``b`` says of each of its records that their edge holds one (``asserted``). 2026-12-22: ``states`` is
    false on that one more record only (it states no pair: ``cited_report``)."""
    out: List[Dict[str, Any]] = []
    for e in node.edges:
        if feed is not None and e.feed != feed:
            continue
        lost = skips_entries(e)
        if e.records is not None or e.corrupt:
            for x in e.records or []:
                closed = link_records.is_closed_entry(x)
                out.append({"l": x["l"].strip().lower(), "r": sorted(set(x.get("r") or [])), "x": closed})
                out[-1].update(es=[str(x["e"])], f=e.feed, mf=x.get("mf"), pf=sorted(set(x.get("pf") or [])), b=lost)
                out[-1].update({k: list(x.get(k) or []) for k in ("z", "sz", "sr")})
                out[-1]["states"] = True
        elif e.facts is None and not e.corrupt_facts:
            level = e.tlp if e.tlp is not None else link_tlp.UNKNOWN_TLP_GATES_AS
            for ref in e.refs or [None]:
                out.append({"l": level, "r": [ref] if ref else [], "x": False, "es": list(e.events)})
                out[-1].update(f=e.feed, mf=None, pf=[], b=False, states=True)
                out[-1].update(z=list(e.zones or []), sz=list(e.stated_zones), sr=list(e.stated_refs))
        if lost:
            out.append({"l": link_tlp.MALFORMED_REF_LEVEL, "r": sorted(set(edge_refs(e))), "x": True, "es": []})
            out[-1].update(f=e.feed, mf=None, pf=[], b=True, states=False, z=[], sz=[], sr=[])
    return out


def _a(
    g: str,
    kind: str,
    key: str,
    level: int,
    events: Iterable[str],
    stated: bool,
    feed: str = OTX,
    label: Optional[str] = "otx_pulse",
    conf: Optional[float] = 0.6,
) -> Dict[str, Any]:
    return {
        "g": g,
        "kind": kind,
        "feed": feed,
        "key": key,
        "level": TLP_LEVELS[level],
        "events": sorted(set(events)),
        "label": label,
        "conf": conf,
        "cited": [],
        "stated": stated,
    }


Pair = Tuple[str, str]  # (start uuid, end uuid)


def _add(out: Dict[Pair, List[Dict[str, Any]]], s: str, e: str, x: Dict[str, Any]) -> None:
    out.setdefault((s, e), []).append(x)


# --------------------------------------------------------------------------- #
# The report joins (K5 and K7)
# --------------------------------------------------------------------------- #


def report_join(
    world: World, kind: link_tlp.Kind, levels: Levels, several: Iterable[str] = ()
) -> Dict[Pair, List[Dict[str, Any]]]:
    """One R assertion per OTX report that links both ends (not one of *several*): the map level raised by the
    records on either end that carry the ref (K12: on the indicator, a technique's records are ATT&CK's); the report's
    events; ``stated``. A technique is ``cited`` by the ids the report named it by, its own left out."""
    skip = set(several)
    out: Dict[Pair, List[Dict[str, Any]]] = {}
    for rp in world.reports.values():
        if not rp.ref.startswith(link_tlp.OTX_REF_PREFIX) or rp.ref in skip:
            continue
        starts = [world.nodes[u] for u in rp.links if world.nodes[u].label == kind[1]]
        ends = [world.nodes[u] for u in rp.links if world.nodes[u].label == kind[2]]
        for s in starts:
            for e in ends:
                _add(out, s.uuid, e.uuid, _of_report("report_join", kind, levels, rp, s, e, True))
    return out


K12 = ("USES_TECHNIQUE", "Indicator", "Technique")


def _of_report(g: str, kind: link_tlp.Kind, levels: Levels, rp: Any, s: Node, e: Node, stated: bool) -> Dict[str, Any]:
    """The assertion of the pair *s* -> *e* by the report *rp* (``report_join``, ``cited_report``)."""
    m = ord_of(levels.link_levels.get(rp.ref, "white"))
    carriers = [c for c in records_of(s) + ([] if kind == K12 else records_of(e)) if rp.ref in c["r"]]
    level = max([m] + [levels.raised(c, rp.ref, m) for c in carriers])
    cited = sorted({x for x in rp.cited.get(e.uuid, []) if x != e.props.get("mitre_id")})
    label = {"label": "otx_attack_ids"} if kind == K12 else {}
    return {**_a(g, "R", rp.ref, level, [str(v) for v in rp.events], stated), "cited": cited, **label}


# --------------------------------------------------------------------------- #
# K5: the several-actor set, the pair table, g2d, facts
# --------------------------------------------------------------------------- #


def several_refs(world: World, reference: Any) -> List[str]:
    """The refs of the OTX pulses that name several actors: the actors the reports and the actors' OTX edges name
    (the edge's ``source_refs``: the fold of its entries, ``edge_refs``; judged with *reference*), and the ``sa``
    marks of every Indicator OTX record."""
    names: Dict[str, set] = {}
    for rp in world.reports.values():
        if rp.ref.startswith(OTX_REPORT_REF_PREFIX):
            for u in rp.links:
                if world.nodes[u].label == "ThreatActor":
                    names.setdefault(pid(rp.ref), set()).add(world.nodes[u].name)
    for actor in world.of("ThreatActor"):
        for e in actor.edges:
            if e.feed == OTX:
                for ref in edge_refs(e):
                    if ref.startswith(OTX_REPORT_REF_PREFIX):
                        names.setdefault(pid(ref), set()).add(actor.name)
    rows = [{"pid": p, "names": sorted(v)} for p, v in names.items() if len(v) > 1]
    marks = [
        str(m)
        for i in world.of("Indicator")
        for e in i.edges
        if e.feed == OTX and e.records
        for x in e.records
        for m in x.get("sa") or []
    ]
    return [OTX_REPORT_REF_PREFIX + p for p in several_actor_reports(rows, marks, reference)]


def doubtful_refs(world: World, several: Iterable[str]) -> List[str]:
    """The refs of the OTX pulses that may name several actors (2026-12-21, owner decision): those of an Indicator OTX
    edge with an entry the compiler skips, but the ones of *several*."""
    edges = [e for i in world.of("Indicator") for e in i.edges if e.feed == OTX and skips_entries(e)]
    return sorted({r for e in edges for r in edge_refs(e) if r.startswith(OTX_REPORT_REF_PREFIX)} - set(several))


def otx_pids(node: Node) -> List[str]:
    """The OTX pulse ids *node*'s OTX item edges cite (their ``source_refs``, ``edge_refs``)."""
    return [
        pid(r) for e in node.edges if e.feed == OTX for r in edge_refs(e) if str(r).startswith(OTX_REPORT_REF_PREFIX)
    ]


def pair_table(
    world: World, reference: Any, several: Iterable[str], doubtful: Iterable[str] = ()
) -> Dict[str, List[Dict[str, Any]]]:
    """The pair table (0.5.5) keyed by the malware's uuid: one row per ``pp`` entry of every Indicator OTX record,
    after the name resolution (no software ids or folded names in these fixtures: a family is found by its name) and
    the several-actor filter (a bare pair by the pulses both nodes' OTX records cite, ``otx_pids``). ``skipped``: the
    row's Indicator OTX edge holds an entry the compiler skips (``skips_entries``). ``doubt``: every pulse of the row
    names several actors or may (*doubtful*)."""
    sev, maybe = {pid(r) for r in several}, {pid(r) for r in doubtful}
    placeholders = set(_REJECTED_PLACEHOLDER_NAMES)
    canonical = canonical_actor_names(reference)
    malware = {n.name: n for n in world.of("Malware")}
    actors = {n.name: n for n in world.of("ThreatActor")}
    out: Dict[str, List[Dict[str, Any]]] = {}
    for ind in world.of("Indicator"):
        for e in ind.edges:
            if e.feed != OTX or not e.records:
                continue
            for rec in e.records:
                for pair in sorted(set(rec.get("pp") or [])):
                    parts = pair.split("::")
                    if len(parts) not in (2, 3):
                        continue
                    fam, aname = parts[0].strip().lower(), parts[1].strip().lower()
                    p = parts[2].strip() if len(parts) == 3 and parts[2].strip() else None
                    if not fam or not aname or fam in placeholders or aname in placeholders:
                        continue
                    m = malware.get(fam)
                    a = actors.get(aname) or actors.get(canonical.get(aname, aname))
                    if m is None or a is None:
                        continue
                    # 2026-12-19 (S2c, follow-up e): the pulses both nodes' OTX records cite, not their pulse_ids.
                    pulses = {p} if p else set(otx_pids(m)) & set(otx_pids(a))
                    if pulses and pulses <= sev:
                        continue
                    rp = world.reports.get(OTX_REPORT_REF_PREFIX + p) if p else None
                    out.setdefault(m.uuid, []).append(
                        {
                            "a": a.uuid,
                            "pid": p,
                            "e": str(rec["e"]),
                            "l": rec["l"],
                            "r": sorted(set(rec.get("r") or [])),
                            "x": link_records.is_closed_entry(rec),
                            "has_report": rp is not None,
                            "report_events": [str(v) for v in rp.events] if rp else [],
                            "skipped": skips_entries(e),
                            "doubt": bool(pulses) and pulses <= sev | maybe,
                        }
                    )
    return out


def g2d(world: World, levels: Levels, pairs: Mapping[str, List[Dict[str, Any]]]) -> Dict[Pair, List[Dict[str, Any]]]:
    """g2d (0.5.5, 0.5.6): a pid row is R at the R level (the pid among the carrying record's refs), the pid
    report's events or the record's, ``stated`` when above white and a report states the pair with the ref; a row
    without a pid is F at the strictest of the carrying record (``l``, its refs' map levels, amber when closed) and
    the two nodes' OTX record levels (``l``, amber when closed), with the events both nodes' OTX records share. A row
    whose indicator's edge holds an entry the compiler skips is asserted once more, red (``asserted``, ``covered``).
    ``doubt`` as the row's (``settled_doubt``)."""
    out: Dict[Pair, List[Dict[str, Any]]] = {}
    for m_uuid, rows in pairs.items():
        m_node = world.nodes[m_uuid]
        keyed = [(OTX_REPORT_REF_PREFIX + x["pid"] if x["pid"] else None, x) for x in rows]
        for key, row in [(k, y) for k, x in keyed for y in asserted(x, x["skipped"] and covered(k, OTX, levels))]:
            a_node = world.nodes[row["a"]]
            lo = ord_of(row["l"])
            if key is not None:
                if key in levels.link_levels:
                    m = ord_of(levels.link_levels[key])
                elif OTX in levels.bare_feeds:
                    m = lo
                else:
                    m = 0 if row["has_report"] else AMBER
                level = levels.raised(row, key, m)
                events = row["report_events"] if row["has_report"] else [row["e"]]
                stated_refs = {
                    rp.ref for rp in world.reports.values() if m_uuid in rp.links and a_node.uuid in rp.links
                }
                stated = link_tlp.TLP_RANK[TLP_LEVELS[level]] > 1 and key in stated_refs
                x = _a("g2d", "R", key, level, events, stated)
            else:
                mr, ar = records_of(m_node, OTX), records_of(a_node, OTX)
                ords = [lo] + [levels.map_ord(s, lo) for s in row["r"] if link_tlp.is_report_ref(s)]
                ords += [AMBER] if row["x"] else []
                ords += [max(ord_of(c["l"]), AMBER) if c["x"] else ord_of(c["l"]) for c in mr + ar]
                a_events = {v for c in ar for v in c["es"]}
                events = sorted({v for c in mr for v in c["es"] if v in a_events})
                x = _a("g2d", "F", OTX, max(ords), events, False)
            _add(out, m_uuid, a_node.uuid, {**x, "doubt": row["doubt"]})
    return out


def facts(
    world: World,
    kind: link_tlp.Kind,
    levels: Levels,
    exclude: Iterable[str] = (),
    names_of: Optional[Callable[[Node], List[str]]] = None,
    named: Optional[str] = None,
) -> Dict[Pair, List[Dict[str, Any]]]:
    """The tag facts of the start nodes (0.5.3): ``t`` the kind's type, ``to`` the end label (*named*: another one the
    facts hold), the end by name or alias (a technique by its id; *names_of*: by what it gives, 2026-12-23); one
    assertion per ref, else one keyed by the fact's feed. A ref of *exclude* asserts
    nothing (K5's several-actor set; 2026-12-19, S2c, owner decision). A key of a fact whose edge holds an entry the
    compiler skips is asserted once more, red (``asserted``, ``covered``)."""
    skip = set(exclude)
    out: Dict[Pair, List[Dict[str, Any]]] = {}
    for n in world.of(kind[1]):
        for e in n.edges:
            for f in e.facts or []:
                if f["t"] != kind[0] or f["to"] != (named or kind[2]):
                    continue
                for end in world.of(kind[2]):
                    names = [end.props["mitre_id"]] if end.label == "Technique" else [end.name, *end.aliases]
                    names = names_of(end) if names_of is not None else names
                    if f["k"] not in names:
                        continue
                    for ref in sorted(set(f.get("r") or [])) or [None]:
                        if ref is not None and ref in skip:
                            continue
                        is_r = ref is not None and f["q"] != "C" and link_tlp.is_report_ref(ref)
                        for y in asserted(f, skips_entries(e) and covered(ref if is_r else None, e.feed, levels)):
                            lo = ord_of(y["l"])
                            x = {
                                "g": "facts",
                                "kind": "C" if f["q"] == "C" else ("R" if is_r else "F"),
                                "feed": f["f"],
                                "key": ref if ref is not None else f["f"],
                                "level": TLP_LEVELS[levels.raised(y, ref, levels.map_ord(ref, lo)) if is_r else lo],
                                "events": [str(f["e"])],
                                "label": f.get("m"),
                                "conf": f.get("c"),
                                "cited": sorted(set(f.get("ci") or [])),
                                "stated": False,
                            }
                            _add(out, n.uuid, end.uuid, x)
    return out


def settled_doubt(xs: Iterable[Mapping[str, Any]], doubtful: Iterable[str]) -> List[Dict[str, Any]]:
    """The assertions *xs* of one pair (2026-12-21, owner decision): one of a pulse that may name several actors (its
    key in *doubtful*, or a pair-table row that says so, ``doubt``) reads red; none when they all are."""
    maybe = set(doubtful)
    judged = [(x, x.get("doubt") or x["key"] in maybe) for x in xs]
    if all(doubt for _x, doubt in judged):
        return []
    return [{**x, "level": link_tlp.MALFORMED_REF_LEVEL} if doubt else dict(x) for x, doubt in judged]


def k5(world: World, levels: Levels, reference: Any) -> Dict[Pair, List[Dict[str, Any]]]:
    several = several_refs(world, reference)
    doubtful = doubtful_refs(world, several)
    out: Dict[Pair, List[Dict[str, Any]]] = {}
    for part in (
        report_join(world, ("ATTRIBUTED_TO", "Malware", "ThreatActor"), levels, several),
        g2d(world, levels, pair_table(world, reference, several, doubtful)),
        facts(world, ("ATTRIBUTED_TO", "Malware", "ThreatActor"), levels, several),
    ):
        for pair, xs in part.items():
            out.setdefault(pair, []).extend(xs)
    return {pair: kept for pair, xs in out.items() if (kept := settled_doubt(xs, doubtful))}


# --------------------------------------------------------------------------- #
# K7: the report join and the reports that no longer list the indicator
# --------------------------------------------------------------------------- #

K7 = ("INDICATES", "Indicator", "CVE")


def cited_report(
    world: World, kind: link_tlp.Kind, levels: Levels, joined: Iterable[Pair]
) -> Dict[Pair, List[Dict[str, Any]]]:
    """cited_report (2026-12-22, owner decision; 2026-12-23 for K6 and K12): per OTX report that names an end of *kind* and does
    not list the indicator while a record of the indicator's OTX edge cites it, one R assertion of the pair, unless a
    report joins it (*joined*): the level and the events are the report join's, ``stated`` false."""
    skip = set(joined)
    out: Dict[Pair, List[Dict[str, Any]]] = {}
    for rp in world.reports.values():
        if not rp.ref.startswith(link_tlp.OTX_REF_PREFIX):
            continue
        for ind in world.of("Indicator"):
            if ind.uuid in rp.links or not any(c["states"] and rp.ref in c["r"] for c in records_of(ind, OTX)):
                continue
            for end in (world.nodes[u] for u in rp.links if world.nodes[u].label == kind[2]):
                if (ind.uuid, end.uuid) not in skip:
                    _add(out, ind.uuid, end.uuid, _of_report("cited_report", kind, levels, rp, ind, end, False))
    return out


def k7(world: World, levels: Levels) -> Dict[Pair, List[Dict[str, Any]]]:
    """The two generators never state one pair: a pair a report joins gets nothing from ``cited_report``."""
    joined = report_join(world, K7, levels)
    return {**joined, **cited_report(world, K7, levels, joined)}


def k12(world: World, levels: Levels) -> Dict[Pair, List[Dict[str, Any]]]:
    """K7's two generators over the techniques the reports name, labelled ``otx_attack_ids``."""
    joined = report_join(world, K12, levels)
    return {**joined, **cited_report(world, K12, levels, joined)}


# --------------------------------------------------------------------------- #
# K6: g9, g9b (per record), the report join and the facts
# --------------------------------------------------------------------------- #

K6 = ("INDICATES", "Indicator", "Malware")


def stated_refs(world: World, start: str, end: str) -> set:
    """The refs of the reports that link both nodes (the lazy join of 0.5.6)."""
    return {rp.ref for rp in world.reports.values() if start in rp.links and end in rp.links}


def _per_record(
    world: World,
    levels: Levels,
    g: str,
    ind: Node,
    rec: Mapping[str, Any],
    ends: Iterable[Node],
    label: str,
    conf: float,
) -> Dict[Pair, List[Dict[str, Any]]]:
    """One record's assertions to each of *ends* (0.5.3, 0.5.4, 0.5.6): a report ref R at its map level raised by
    the record, with the report's events (the record's when the ref has no report), ``stated`` only above white
    when a report links both ends with it; another ref, or the feed when it has none, F at the record's level
    (amber at least when closed) with the record's event. A key of a record whose edge holds an entry the compiler skips
    is asserted once more, red (``asserted``, ``covered``)."""
    out: Dict[Pair, List[Dict[str, Any]]] = {}
    lost = rec["b"]
    keyed = [(ref, y) for ref in rec["r"] or [None] for y in asserted(rec, lost and covered(ref, rec["f"], levels))]
    for end in ends:
        for ref, rec in keyed:
            lo = ord_of(rec["l"])
            if ref is not None and link_tlp.is_report_ref(ref):
                level = levels.raised(rec, ref, levels.map_ord(ref, lo))
                rp = world.reports.get(ref)
                events = [str(v) for v in rp.events] if rp is not None else rec["es"]
                stated = link_tlp.TLP_RANK[TLP_LEVELS[level]] > 1 and ref in stated_refs(world, ind.uuid, end.uuid)
                _add(out, ind.uuid, end.uuid, _a(g, "R", ref, level, events, stated, rec["f"], label, conf))
            else:
                level = max(lo, AMBER) if rec["x"] else lo
                key = ref if ref is not None else rec["f"]
                _add(out, ind.uuid, end.uuid, _a(g, "F", key, level, rec["es"], False, rec["f"], label, conf))
    return out


def g9(world: World, levels: Levels, targets: Mapping[str, List[str]]) -> Dict[Pair, List[Dict[str, Any]]]:
    """g9 (S2-4.2): every record with ``mf`` asserts its refs, or its feed, to the nodes *targets* names for the
    label (``malware_family`` 0.8)."""
    by_name = {n.name: n for n in world.of("Malware")}
    out: Dict[Pair, List[Dict[str, Any]]] = {}
    for ind in world.of("Indicator"):
        for rec in records_of(ind):
            mf = rec.get("mf")
            if not isinstance(mf, str) or not mf.strip():
                continue
            ends = [by_name[x] for x in targets.get(mf, []) if x in by_name]
            for pair, xs in _per_record(world, levels, "g9", ind, rec, ends, "malware_family", 0.8).items():
                out.setdefault(pair, []).extend(xs)
    return out


def g9b(world: World, levels: Levels) -> Dict[Pair, List[Dict[str, Any]]]:
    """g9b (S2-4.3): every OTX record with ``pf`` asserts its refs, or ``alienvault_otx``, to each family's node; a
    report ref that has a report node is left to the report's own links (2026-12-23) (found by its lower-case trimmed name; no software ids or folded names in these fixtures)."""
    by_name = {n.name: n for n in world.of("Malware")}
    placeholders = set(_REJECTED_PLACEHOLDER_NAMES)
    out: Dict[Pair, List[Dict[str, Any]]] = {}
    for ind in world.of("Indicator"):
        for rec in records_of(ind, OTX):
            names = sorted({f.strip().lower() for f in rec["pf"]} - placeholders - {""})
            ends = [by_name[x] for x in names if x in by_name]
            for pair, xs in _per_record(world, levels, "g9b", ind, rec, ends, "otx_pulse", 0.6).items():
                left = [x for x in xs if not (x["kind"] == "R" and x["key"] in world.reports)]
                if left:
                    out.setdefault(pair, []).extend(left)
    return out


def k6(world: World, levels: Levels, targets: Mapping[str, List[str]]) -> Dict[Pair, List[Dict[str, Any]]]:
    out: Dict[Pair, List[Dict[str, Any]]] = {}
    joined = report_join(world, K6, levels)
    for part in (
        joined,
        cited_report(world, K6, levels, joined),
        g9(world, levels, targets),
        g9b(world, levels),
        facts(world, K6, levels),
    ):
        for pair, xs in part.items():
            out.setdefault(pair, []).extend(xs)
    return out


# --------------------------------------------------------------------------- #
# The kinds of ATT&CK's own records (K1, K2, K16), those of the techniques of an actor and a malware (K13, K15) and those
# of an actor's software and of the CVEs a curated package claims (K3, K4, K10, K11), and those of the CVE an indicator's
# own tag names (K8, K9)
# --------------------------------------------------------------------------- #


def _attack(
    world: World, levels: Levels, g: str, start: Node, ends: Iterable[Tuple[Node, List[str]]], label: str, conf: float
) -> Dict[Pair, List[Dict[str, Any]]]:
    """Every ``mitre_attck`` record of *start* asserts its refs, or its feed, to each of *ends* (an end node with the ids
    it is cited by, when they are not its own)."""
    out: Dict[Pair, List[Dict[str, Any]]] = {}
    for rec in records_of(start, MITRE):
        for end, cited in ends:
            for pair, xs in _per_record(world, levels, g, start, rec, [end], label, conf).items():
                out.setdefault(pair, []).extend({**x, "cited": list(cited)} for x in xs)
    return out


def _domain(node: Node) -> str:
    return node.props.get("attack_domain") or "enterprise"


def k1(world: World, levels: Levels) -> Dict[Pair, List[Dict[str, Any]]]:
    """A technique and each tactic of its domain whose short name is one of its phases, in any case."""
    out: Dict[Pair, List[Dict[str, Any]]] = {}
    for t in world.of("Technique"):
        phases = {str(p).lower() for p in t.props.get("tactic_phases") or []}
        ends = [
            (x, [])
            for x in world.of("Tactic")
            if (x.props.get("shortname") or "").lower() in phases and _domain(x) == _domain(t)
        ]
        out.update(_attack(world, levels, "g1", t, ends, "kill_chain_phase", 1.0))
    return out


def k2(world: World, levels: Levels) -> Dict[Pair, List[Dict[str, Any]]]:
    """A dotted technique id and the technique its part before the dot names, of the same domain."""
    by_id = {t.props.get("mitre_id"): t for t in world.of("Technique")}
    out: Dict[Pair, List[Dict[str, Any]]] = {}
    for t in world.of("Technique"):
        parent, dot, _ = str(t.props.get("mitre_id") or "").partition(".")
        end = by_id.get(parent) if dot else None
        if end is not None and _domain(end) == _domain(t):
            out.update(_attack(world, levels, "g1b", t, [(end, [])], "mitre_explicit", 1.0))
    return out


def _uses_techniques(
    world: World, levels: Levels, revoked: Mapping[str, str], g: str, start: str
) -> Dict[Pair, List[Dict[str, Any]]]:
    """A *start* node and each technique it lists, a revoked id read as its successor and kept as ``cited``."""
    by_id = {t.props.get("mitre_id"): t for t in world.of("Technique")}
    out: Dict[Pair, List[Dict[str, Any]]] = {}
    for node in world.of(start):
        named: Dict[str, set] = {}
        for x in node.props.get("uses_techniques") or []:
            named.setdefault(revoked.get(x, x), set()).add(x)
        ends = [(by_id[i], sorted(xs - {i})) for i, xs in named.items() if i in by_id]
        out.update(_attack(world, levels, g, node, ends, "mitre_explicit", 0.95))
    return out


def k16(world: World, levels: Levels, revoked: Mapping[str, str]) -> Dict[Pair, List[Dict[str, Any]]]:
    return _uses_techniques(world, levels, revoked, "g10", "Tool")


K13 = ("EMPLOYS_TECHNIQUE", "ThreatActor", "Technique")
K15 = ("IMPLEMENTS_TECHNIQUE", "Malware", "Technique")


def techniques(
    world: World, kind: link_tlp.Kind, levels: Levels, revoked: Mapping[str, str]
) -> Dict[Pair, List[Dict[str, Any]]]:
    """K13 and K15: ATT&CK's list, the OTX reports that link both ends, and the start node's facts."""
    out: Dict[Pair, List[Dict[str, Any]]] = {}
    for part in (
        _uses_techniques(world, levels, revoked, {K13: "g5", K15: "g6"}[kind], kind[1]),
        report_join(world, kind, levels),
        facts(world, kind, levels),
    ):
        for pair, xs in part.items():
            out.setdefault(pair, []).extend(xs)
    return out


K3 = ("USES_MALWARE", "ThreatActor", "Malware")
K4 = ("USES_TOOL", "ThreatActor", "Tool")
K10 = ("EXPLOITS", "ThreatActor", "CVE")
K11 = ("EXPLOITS", "Malware", "CVE")


def _uses_software(world: World, levels: Levels, kind: link_tlp.Kind) -> Dict[Pair, List[Dict[str, Any]]]:
    """ATT&CK's software lists of an actor: each malware of ``uses_malware`` by its lower-case trimmed name, each tool
    of ``uses_tools`` by its id."""
    out: Dict[Pair, List[Dict[str, Any]]] = {}
    for node in world.of("ThreatActor"):
        if kind == K3:
            named = {str(x).strip().lower() for x in node.props.get("uses_malware") or []}
            ends = [(e, []) for e in world.of("Malware") if e.name in named]
        else:
            named = {str(x) for x in node.props.get("uses_tools") or []}
            ends = [(e, []) for e in world.of("Tool") if e.props["mitre_id"] in named]
        out.update(_attack(world, levels, {K3: "g2b", K4: "g2c"}[kind], node, ends, "mitre_explicit", 0.95))
    return out


def claimed(
    world: World, kind: link_tlp.Kind, levels: Levels, folded: Mapping[str, str]
) -> Dict[Pair, List[Dict[str, Any]]]:
    """K3, K4, K10 and K11: ATT&CK's list (K3, K4) and the start node's facts, whose end is found by its key alone: a
    malware by its name or one the twin merge folded into it (*folded*: folded name -> the node's name), never by an
    alias; a tool by its id; a CVE by its id."""

    def names_of(end: Node) -> List[str]:
        if end.label == "Malware":
            return [end.name, *(name for name, kept in folded.items() if kept == end.name)]
        return [end.props[{"Tool": "mitre_id", "CVE": "cve_id"}[end.label]]]

    out: Dict[Pair, List[Dict[str, Any]]] = {}
    for part in (
        _uses_software(world, levels, kind) if kind in (K3, K4) else {},
        facts(world, kind, levels, names_of=names_of),
    ):
        for pair, xs in part.items():
            out.setdefault(pair, []).extend(xs)
    return out


K8 = ("EXPLOITS", "Indicator", "Vulnerability")
K9 = ("EXPLOITS", "Indicator", "CVE")


def tagged(world: World, kind: link_tlp.Kind, levels: Levels) -> Dict[Pair, List[Dict[str, Any]]]:
    """K8 and K9: the CVE tags of an indicator's own attribute. A fact says ``Vulnerability`` for both kinds; each end
    node with the CVE id gets a link, every finding of one CVE too."""
    return facts(world, kind, levels, names_of=lambda end: [end.props["cve_id"]], named="Vulnerability")


def sectors(world: World, kind: link_tlp.Kind, levels: Levels) -> Dict[Pair, List[Dict[str, Any]]]:
    """The sector kinds (2026-12-23): each record gives the sectors of its zones. A sector its source stated rests on the
    refs that stated it (``sr``), any other on all refs of the record; a guess from the text of a record that cites
    several reports reads at the strictest one's level, and when that is restricted rests on the reports of that level. An indicator's and a CVE's sector tag is a fact. A
    finding (K21) has the sectors of its CVE."""
    if kind[1] == "Vulnerability":
        of_cve = sectors(world, ("AFFECTS", "CVE", "Sector"), levels)
        cves = {n.uuid: n.props.get("cve_id") for n in world.of("CVE")}
        findings = [n for n in world.of("Vulnerability") if n.props.get("cve_id")]
        return {
            (n.uuid, sector): [dict(x) for x in xs]
            for (cve, sector), xs in of_cve.items()
            for n in findings
            if n.props["cve_id"] == cves[cve]
        }
    tagged_kind = kind[1] in ("Indicator", "CVE")
    out = facts(world, kind, levels, names_of=lambda end: [end.name]) if tagged_kind else {}
    ends = {n.name: n.uuid for n in world.of("Sector")}
    for n in world.of(kind[1]):
        for rec in records_of(n):
            for zone in ("energy", "finance", "healthcare"):
                if not rec["states"] or zone not in rec["z"]:
                    continue
                label, conf = "zone_classification", 0.5
                if zone in rec["sz"] and (kind[0], rec["f"]) == ("TARGETS", OTX):
                    label, conf = "otx_industries", 0.6
                if zone in rec["sz"] and (kind[0], rec["f"]) == ("AFFECTS", "cisa_ics"):
                    label, conf = "advisory_sector", 0.9
                given = [x[len(zone) + 1 :] for x in rec["sr"] if x.startswith(zone + "|")]
                for ref in given or rec["r"] or [None]:
                    for y in asserted(rec, rec["b"] and covered(ref, rec["f"], levels)):
                        lo = ord_of(y["l"])
                        rp = world.reports.get(ref) if ref is not None and link_tlp.is_report_ref(ref) else None
                        events = [str(v) for v in rp.events] if rp is not None else rec["es"]
                        if ref is not None and link_tlp.is_report_ref(ref):
                            level = levels.raised(y, ref, levels.map_ord(ref, lo))
                            if not given:
                                folded_in = [r for r in rec["r"] if link_tlp.is_report_ref(r)]
                                strictest = max([level, *(levels.map_ord(r, lo) for r in folded_in)])
                                if level < strictest and strictest >= AMBER:
                                    continue
                                level = strictest
                            x = _a("zones", "R", ref, level, events, False, rec["f"], label, conf)
                        else:
                            level = max(lo, AMBER) if y["x"] else lo
                            x = _a("zones", "F", ref or rec["f"], level, events, False, rec["f"], label, conf)
                        _add(out, n.uuid, ends[zone], x)
    return out


def findings(world: World, kind: link_tlp.Kind) -> Dict[Pair, List[Dict[str, Any]]]:
    """K23 and K24 (2026-12-23): a scanner's finding and the CVE whose id it holds, in both directions. EdgeGuard states
    the link itself: always white, no record, label, confidence or event."""
    x = _a("cve_id", "F", "edgeguard", 0, [], False, "edgeguard", None, None)
    ends = world.of(kind[2])
    out: Dict[Pair, List[Dict[str, Any]]] = {}
    for n in world.of(kind[1]):
        for e in ends:
            if n.props.get("cve_id") and n.props["cve_id"] == e.props.get("cve_id"):
                _add(out, n.uuid, e.uuid, dict(x))
    return out


def item_sector_links(*items: Mapping[str, Any]) -> Dict[Tuple[str, str], Tuple[str, float, List[str], List[str]]]:
    """The sector links the kinds give one node that the sync's parsed *items* (one entity) write: by ``(type, sector)``
    the label and confidence of the strongest assertion, the feeds and the record refs of all. Each item is an edge to its
    feed with the record and the facts the sync puts on it (``item["records"]``, ``item["facts"]``)."""
    labels = {"vulnerability": "CVE", "malware": "Malware", "actor": "ThreatActor"}
    (label,) = {labels.get(str(i.get("type")), "Indicator") for i in items}
    world = World()
    node = world.add(label, "n")
    for i in items:
        feed = source_registry.canonical_source_id(i["tag"])
        node.edges.append(Edge(feed, records=list(i["records"]), facts=list(i.get("facts") or [])))
    for sector in ("energy", "finance", "healthcare"):
        world.add("Sector", sector, sector)
    rel_type = "AFFECTS" if label == "CVE" else "TARGETS"
    out = {}
    for (_n, sector), xs in sectors(world, (rel_type, label, "Sector"), Levels.of(link_tlp.EMPTY_LINK_LEVELS)).items():
        best = max(xs, key=lambda x: (x["conf"], x["label"]))
        refs = sorted({x["key"] for x in xs if x["key"] != x["feed"]})
        out[(rel_type, sector)] = (best["label"], best["conf"], sorted({x["feed"] for x in xs}), refs)
    return out


def lazy(xs: Iterable[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """*xs* with ``stated`` false on a broad R assertion at white or clear (0.5.6: the lazy join runs only above
    white; the derive reads ``stated`` of a key above white only). The golden corpus states some white ones."""
    out = []
    for x in xs:
        x = dict(x)
        if x.get("g") != "report_join" and x.get("kind") == "R" and link_tlp.TLP_RANK.get(x.get("level"), 9) <= 1:
            x["stated"] = False
        out.append(x)
    return out


# --------------------------------------------------------------------------- #
# Comparison
# --------------------------------------------------------------------------- #


def norm(x: Mapping[str, Any]) -> Tuple[Any, ...]:
    """An assertion as a comparable tuple (``rec`` left out and events as a set: the derive reads them so)."""
    conf = x.get("conf")
    return (
        x.get("g"),
        x.get("kind"),
        x.get("feed"),
        x.get("key"),
        x.get("level"),
        tuple(sorted({str(v) for v in x.get("events") or []})),  # a set: the derive reads repeats once
        x.get("label"),
        float(conf) if isinstance(conf, (int, float)) and not isinstance(conf, bool) else conf,
        tuple(sorted(x.get("cited") or [])),
        x.get("stated"),
    )


def bag(xs: Iterable[Mapping[str, Any]]) -> List[Tuple[Any, ...]]:
    return sorted((norm(x) for x in xs), key=repr)


def debug_bags(rows: Iterable[Mapping[str, Any]]) -> Dict[Pair, List[Tuple[Any, ...]]]:
    return {(r["start_uuid"], r["end_uuid"]): bag(r["assertions"]) for r in rows}


def model_bags(model: Mapping[Pair, List[Dict[str, Any]]]) -> Dict[Pair, List[Tuple[Any, ...]]]:
    return {pair: bag(xs) for pair, xs in model.items() if xs}
