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
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import link_records  # noqa: E402
import link_tlp  # noqa: E402
from canonical_threat_actors import (  # noqa: E402
    OTX_REPORT_REF_PREFIX,
    canonical_actor_names,
    several_actor_reports,
)
from node_identity import _REJECTED_PLACEHOLDER_NAMES  # noqa: E402
from report_records import TLP_LEVELS  # noqa: E402

OTX = link_tlp.OTX_FEED
W = "alienvault_otx:6759e5dfca3e1d4cf399f586"
A = "alienvault_otx:aaaaaaaaaaaaaaaaaaaa0001"
A2 = "alienvault_otx:aaaaaaaaaaaaaaaaaaaa0002"
REPORT_LINK = {"Malware": "REPORTS_MALWARE", "ThreatActor": "REPORTS_ACTOR", "Indicator": "REPORTS_INDICATOR"}
REPORT_LINK["CVE"] = "REPORTS_CVE"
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
    (maps for ``link_records.fact_entry``), or neither (a pre-S1 edge: ``tlp``, ``refs``, ``events``)."""

    feed: str
    records: Optional[List[Dict[str, Any]]] = None
    facts: Optional[List[Dict[str, Any]]] = None
    tlp: Optional[str] = None
    refs: List[str] = field(default_factory=list)
    events: List[str] = field(default_factory=list)


@dataclass
class Node:
    label: str
    uuid: str
    name: str = ""
    aliases: List[str] = field(default_factory=list)
    pulse_ids: List[str] = field(default_factory=list)
    edges: List[Edge] = field(default_factory=list)


@dataclass
class Report:
    ref: str
    tlp: Optional[str] = "white"
    events: List[str] = field(default_factory=list)
    links: List[str] = field(default_factory=list)  # uuids of the nodes it links (REPORTS_* by the node's label)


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
    """The ``record_tlps`` entry of *rec*; ``x`` (a closed entry, S4-4) added as the encoding writes it, since no
    writer sets it yet."""
    entry = link_records.record_entry(rec)
    if rec.get("x") is True:
        entry = link_records.encode({**json.loads(entry), "x": True})
    return entry


def write_world(driver, world: World, label: str) -> None:
    """Write *world* to the database, every node (``Source`` and ``ThreatReport`` too) with *label*."""
    feeds = sorted({e.feed for n in world.nodes.values() for e in n.edges})
    with driver.session() as session:
        session.run(f"UNWIND $f AS f CREATE (:Source:{label} {{source_id: f}})", f=feeds).consume()
        for n in world.nodes.values():
            session.run(
                f"CREATE (n:{n.label}:{label}) SET n.uuid = $u, n.name = $name, n.aliases = $al, n.pulse_ids = $p",
                u=n.uuid,
                name=n.name,
                al=n.aliases,
                p=n.pulse_ids,
            ).consume()
            for e in n.edges:
                props: Dict[str, Any] = {}
                if e.records is not None:
                    props["record_tlps"] = sorted(_entry(x) for x in e.records)
                if e.facts is not None:
                    props["link_facts"] = sorted(link_records.fact_entry(x) for x in e.facts)
                if e.tlp is not None:
                    props["tlp"] = e.tlp
                if e.refs:
                    props["source_refs"] = e.refs
                if e.events:
                    props["misp_event_ids"] = e.events
                session.run(
                    f"MATCH (n:{n.label}:{label} {{uuid: $u}}), (s:Source:{label} {{source_id: $f}}) "
                    "CREATE (n)-[r:SOURCED_FROM]->(s) SET r = $p",
                    u=n.uuid,
                    f=e.feed,
                    p=props,
                ).consume()
        for rp in world.reports.values():
            session.run(
                f"CREATE (r:ThreatReport:{label}) SET r.record_ref = $ref, r.tlp = $tlp, r.misp_event_ids = $ev",
                ref=rp.ref,
                tlp=rp.tlp,
                ev=rp.events,
            ).consume()
            for uuid in rp.links:
                node = world.nodes[uuid]
                session.run(
                    f"MATCH (r:ThreatReport:{label} {{record_ref: $ref}}), (n:{node.label}:{label} {{uuid: $u}}) "
                    f"CREATE (r)-[:{REPORT_LINK[node.label]} {{edgeguard_managed: true}}]->(n)",
                    ref=rp.ref,
                    u=uuid,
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
    """The levels map of the pass as the compile reads it: ``link_levels`` (ref -> level) and the report feeds
    without report nodes."""

    link_levels: Mapping[str, str]
    bare_feeds: Tuple[str, ...] = ()

    def map_ord(self, ref: str, record_ord: int) -> int:
        if ref in self.link_levels:
            return ord_of(self.link_levels[ref])
        if ref.split(":")[0] in self.bare_feeds:
            return record_ord
        return 0

    def raised(self, rec: Mapping[str, Any], key: str, m: int) -> int:
        lo = ord_of(rec.get("l"))
        if rec.get("x"):
            return max(m, lo, AMBER)
        others = [self.map_ord(s, lo) for s in rec.get("r") or [] if s != key and link_tlp.is_report_ref(s)]
        return lo if lo > max([m] + others) else m


def records_of(node: Node, feed: Optional[str] = None) -> List[Dict[str, Any]]:
    """The records of *node*'s item edges (0.2.4: a pre-S1 edge as one record per ref at its level, null as amber)."""
    out: List[Dict[str, Any]] = []
    for e in node.edges:
        if feed is not None and e.feed != feed:
            continue
        if e.records is not None:
            for x in e.records:
                out.append({"l": x["l"].strip().lower(), "r": sorted(set(x.get("r") or [])), "x": x.get("x") is True})
                out[-1]["es"] = [str(x["e"])]
        elif e.facts is None:
            level = e.tlp if e.tlp is not None else link_tlp.UNKNOWN_TLP_GATES_AS
            for ref in e.refs or [None]:
                out.append({"l": level, "r": [ref] if ref else [], "x": False, "es": list(e.events)})
    return out


def _a(g: str, kind: str, key: str, level: int, events: Iterable[str], stated: bool) -> Dict[str, Any]:
    return {
        "g": g,
        "kind": kind,
        "feed": OTX,
        "key": key,
        "level": TLP_LEVELS[level],
        "events": sorted(set(events)),
        "label": "otx_pulse",
        "conf": 0.6,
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
    records on either end that carry the ref; the report's events; ``stated``."""
    skip = set(several)
    out: Dict[Pair, List[Dict[str, Any]]] = {}
    for rp in world.reports.values():
        if not rp.ref.startswith(link_tlp.OTX_REF_PREFIX) or rp.ref in skip:
            continue
        starts = [world.nodes[u] for u in rp.links if world.nodes[u].label == kind[1]]
        ends = [world.nodes[u] for u in rp.links if world.nodes[u].label == kind[2]]
        for s in starts:
            for e in ends:
                m = ord_of(levels.link_levels.get(rp.ref, "white"))
                carriers = [c for c in records_of(s) + records_of(e) if rp.ref in c["r"]]
                level = max([m] + [levels.raised(c, rp.ref, m) for c in carriers])
                events = [str(v) for v in rp.events]
                _add(out, s.uuid, e.uuid, _a("report_join", "R", rp.ref, level, events, True))
    return out


# --------------------------------------------------------------------------- #
# K5: the several-actor set, the pair table, g2d, facts
# --------------------------------------------------------------------------- #


def several_refs(world: World, reference: Any) -> List[str]:
    """The refs of the OTX pulses that name several actors: the actors the reports and the actors' OTX edges name
    (judged with *reference*), and the ``sa`` marks of every Indicator OTX record."""
    names: Dict[str, set] = {}
    for rp in world.reports.values():
        if rp.ref.startswith(OTX_REPORT_REF_PREFIX):
            for u in rp.links:
                if world.nodes[u].label == "ThreatActor":
                    names.setdefault(pid(rp.ref), set()).add(world.nodes[u].name)
    for actor in world.of("ThreatActor"):
        for e in actor.edges:
            if e.feed == OTX:
                for ref in e.refs:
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


def pair_table(world: World, reference: Any, several: Iterable[str]) -> Dict[str, List[Dict[str, Any]]]:
    """The pair table (0.5.5) keyed by the malware's uuid: one row per ``pp`` entry of every Indicator OTX record,
    after the name resolution (no software ids or folded names in these fixtures: a family is found by its name) and
    the several-actor filter."""
    sev = {pid(r) for r in several}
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
                    if p is not None and p in sev:
                        continue
                    m = malware.get(fam)
                    a = actors.get(aname) or actors.get(canonical.get(aname, aname))
                    if m is None or a is None:
                        continue
                    shared = [x for x in m.pulse_ids if x in a.pulse_ids]
                    if p is None and shared and all(x in sev for x in shared):
                        continue
                    rp = world.reports.get(OTX_REPORT_REF_PREFIX + p) if p else None
                    out.setdefault(m.uuid, []).append(
                        {
                            "a": a.uuid,
                            "pid": p,
                            "e": str(rec["e"]),
                            "l": rec["l"],
                            "r": sorted(set(rec.get("r") or [])),
                            "x": rec.get("x") is True,
                            "has_report": rp is not None,
                            "report_events": [str(v) for v in rp.events] if rp else [],
                        }
                    )
    return out


def g2d(world: World, levels: Levels, pairs: Mapping[str, List[Dict[str, Any]]]) -> Dict[Pair, List[Dict[str, Any]]]:
    """g2d (0.5.5, 0.5.6): a pid row is R at the R level (the pid among the carrying record's refs), the pid
    report's events or the record's, ``stated`` when above white and a report states the pair with the ref; a row
    without a pid is F at the strictest of the carrying record (``l``, its refs' map levels, amber when closed) and
    the two nodes' OTX record levels, with the events both nodes' OTX records share."""
    out: Dict[Pair, List[Dict[str, Any]]] = {}
    for m_uuid, rows in pairs.items():
        m_node = world.nodes[m_uuid]
        for row in rows:
            a_node = world.nodes[row["a"]]
            lo = ord_of(row["l"])
            if row["pid"] is not None:
                key = OTX_REPORT_REF_PREFIX + row["pid"]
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
                _add(out, m_uuid, a_node.uuid, _a("g2d", "R", key, level, events, stated))
            else:
                mr, ar = records_of(m_node, OTX), records_of(a_node, OTX)
                ords = [lo] + [levels.map_ord(s, lo) for s in row["r"] if link_tlp.is_report_ref(s)]
                ords += [AMBER] if row["x"] else []
                ords += [ord_of(c["l"]) for c in mr + ar]
                a_events = {v for c in ar for v in c["es"]}
                events = sorted({v for c in mr for v in c["es"] if v in a_events})
                _add(out, m_uuid, a_node.uuid, _a("g2d", "F", OTX, max(ords), events, False))
    return out


def facts(world: World, kind: link_tlp.Kind, levels: Levels) -> Dict[Pair, List[Dict[str, Any]]]:
    """The tag facts of the start nodes (0.5.3): ``t`` the kind's type, ``to`` the end label, the end by name or
    alias; one assertion per ref, else one keyed by the fact's feed."""
    out: Dict[Pair, List[Dict[str, Any]]] = {}
    for n in world.of(kind[1]):
        for e in n.edges:
            for f in e.facts or []:
                if f["t"] != kind[0] or f["to"] != kind[2]:
                    continue
                for end in world.of(kind[2]):
                    if not (end.name == f["k"] or f["k"] in end.aliases):
                        continue
                    for ref in sorted(set(f.get("r") or [])) or [None]:
                        is_r = ref is not None and f["q"] != "C" and link_tlp.is_report_ref(ref)
                        lo = ord_of(f["l"])
                        if is_r:
                            rec = {"l": f["l"], "r": sorted(set(f.get("r") or [])), "x": False}
                            level = levels.raised(rec, ref, levels.map_ord(ref, lo))
                        else:
                            level = lo
                        x = {
                            "g": "facts",
                            "kind": "C" if f["q"] == "C" else ("R" if is_r else "F"),
                            "feed": f["f"],
                            "key": ref if ref is not None else f["f"],
                            "level": TLP_LEVELS[level],
                            "events": [str(f["e"])],
                            "label": f.get("m"),
                            "conf": f.get("c"),
                            "cited": sorted(set(f.get("ci") or [])),
                            "stated": False,
                        }
                        _add(out, n.uuid, end.uuid, x)
    return out


def k5(world: World, levels: Levels, reference: Any) -> Dict[Pair, List[Dict[str, Any]]]:
    several = several_refs(world, reference)
    out: Dict[Pair, List[Dict[str, Any]]] = {}
    for part in (
        report_join(world, ("ATTRIBUTED_TO", "Malware", "ThreatActor"), levels, several),
        g2d(world, levels, pair_table(world, reference, several)),
        facts(world, ("ATTRIBUTED_TO", "Malware", "ThreatActor"), levels),
    ):
        for pair, xs in part.items():
            out.setdefault(pair, []).extend(xs)
    return out


def k7(world: World, levels: Levels) -> Dict[Pair, List[Dict[str, Any]]]:
    return report_join(world, ("INDICATES", "Indicator", "CVE"), levels)


# --------------------------------------------------------------------------- #
# Comparison
# --------------------------------------------------------------------------- #


def norm(x: Mapping[str, Any]) -> Tuple[Any, ...]:
    """An assertion as a comparable tuple (``rec`` left out: the derive ignores it)."""
    conf = x.get("conf")
    return (
        x.get("g"),
        x.get("kind"),
        x.get("feed"),
        x.get("key"),
        x.get("level"),
        tuple(sorted(str(v) for v in x.get("events") or [])),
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
