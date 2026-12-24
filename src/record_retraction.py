"""What a sync takes off the graph because MISP no longer holds it (2026-12-24, S4).

Every ``SOURCED_FROM`` edge lists the MISP attributes that state it: record entries (``record_tlps``) and facts
(``link_facts``), each with its attribute ``a`` and its MISP event ``e``. A sync reads the attributes of every event it
lists, so an entry of such an event whose attribute is not among them was deleted in MISP, and an entry whose attribute
now writes another node or feed was moved. Both leave the graph, as in a fresh build. The absence is the sign: it needs no
read of MISP's deleted rows, so it works for every key and for hard deletes.

``plan`` decides from what the run read and wrote (``EventRead``) and from the entries the graph holds (``Neo4jClient.
record_entry_owners``); it reads nothing itself. It never removes on doubt:

* an event read incompletely (fewer rows than the index lists) removes nothing. An entry it does not list is **closed**
  (``x``, at least amber, ``closed_text``): the assertions it feeds stay, restricted;
* an event with a write that failed is left as it is; the run fails and the next one reads it again;
* a moved entry goes only when the graph also holds the attribute's entry where this run wrote it, or when the finished
  write of the attribute states nothing any more (a curated package attribute without a claim);
* the entries of an event MISP no longer lists go on a full sync only, once MISP confirms that the event is gone.

The enrichment merges move the entries of a duplicate (an actor's alias, a malware twin) to the node they fold it into. A
sync that writes the attribute again creates the duplicate again and its entry there, until the next merge. The entry on
the merged node then goes too, or the merge would leave it beside the new one, but nothing changed in MISP: it is counted
apart (``unmerged``), and the cap does not hold it back.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, FrozenSet, Iterable, List, Mapping, Optional, Set, Tuple

import link_records
import link_tlp

__all__ = ["CLOSED_LEVEL", "EdgeEntries", "EventRead", "Plan", "Target", "closed_text", "plan"]

# The level a closed entry has at least (``link_tlp`` reads a closed entry as restricted).
CLOSED_LEVEL = "amber"

# Where an attribute's entry is: the uuid of the node and the feed of its ``SOURCED_FROM`` edge.
Target = Tuple[str, str]


@dataclass
class EventRead:
    """What a run read of one MISP event: the record keys of all its live attributes, whether the listing was complete,
    the keys of the attributes it parsed (an incremental run parses the changed ones only), those of them that gave no
    item (``empty``: a fresh build writes no node for them) and whether every write of the event succeeded."""

    live: Set[str] = field(default_factory=set)
    parsed: Set[str] = field(default_factory=set)
    empty: Set[str] = field(default_factory=set)
    complete: bool = True
    written: bool = True


@dataclass(frozen=True)
class EdgeEntries:
    """One ``SOURCED_FROM`` edge with the entries of the events asked for: ``(attribute, event)`` pairs. *name* and
    *merged_from* of an actor or malware node: its name and the names of the nodes folded into it, at any level."""

    edge: str
    node: str
    source: str
    entries: Tuple[Tuple[str, str], ...]
    name: Optional[str] = None
    merged_from: FrozenSet[str] = frozenset()

    @property
    def target(self) -> Target:
        return (self.node, self.source)


@dataclass
class Plan:
    """What ``plan`` decided, by edge id: the attributes whose entries go (``remove``) and those whose entries are
    closed (``close``). ``unmerge``: the entries that go because the attribute is on a duplicate again that was merged
    into this node. The counts are entries: an attribute's record and its facts on one edge are one."""

    remove: Dict[str, Set[str]] = field(default_factory=dict)
    unmerge: Dict[str, Set[str]] = field(default_factory=dict)
    close: Dict[str, Set[str]] = field(default_factory=dict)
    events: Set[str] = field(default_factory=set)
    by_feed: Dict[str, int] = field(default_factory=dict)
    deleted: int = 0
    moved: int = 0
    gone: int = 0
    closed: int = 0
    moved_unconfirmed: int = 0
    unmerged: int = 0

    @property
    def removals(self) -> int:
        """What the cap counts: the entries that go because MISP changed."""
        return self.deleted + self.moved + self.gone

    def removed_keys(self) -> Dict[str, Set[str]]:
        """The attributes whose entries go, by edge id."""
        out = {edge: set(keys) for edge, keys in self.remove.items()}
        for edge, keys in self.unmerge.items():
            out.setdefault(edge, set()).update(keys)
        return out

    def refuse(self) -> None:
        """Turn every removal into a closing (the cap was passed): nothing leaves the graph, and what MISP no longer
        states is restricted. The counts of the removals stay, for the message."""
        for edge, keys in self.remove.items():
            self.close.setdefault(edge, set()).update(keys)
        self.remove = {}


def plan(
    edges: Iterable[EdgeEntries],
    reads: Mapping[str, EventRead],
    written: Mapping[str, Set[Target]],
    gone: Optional[Set[str]] = None,
) -> Plan:
    """The entries of *edges* that go or are closed. *reads*: per event id, what the run read; an event that is not in it
    was not read and its entries stay, unless it is in *gone* (events MISP confirmed gone) or the run wrote the attribute
    elsewhere. *written*: per attribute, every edge this run wrote its entry on; empty when its finished write put none
    anywhere."""
    out = Plan()
    held = list(edges)
    gone = gone or set()
    present: Dict[str, Set[Target]] = {}
    names = {item.node: item.name for item in held if item.name}
    for item in held:
        for a, _event in item.entries:
            if a in written:
                present.setdefault(a, set()).add(item.target)

    def elsewhere(item: EdgeEntries, a: str) -> bool:
        """Whether the run wrote *a*, not on this edge, and the graph shows it (or the write states nothing)."""
        targets = written.get(a)
        if targets is None or item.target in targets:
            return False
        return not targets or bool(targets & present.get(a, set()))

    def move(item: EdgeEntries, a: str, event: str) -> None:
        """The entry is stated elsewhere now: on a duplicate merged into this node, or moved in MISP."""
        nodes = {node for node, _source in written.get(a, set()) & present.get(a, set())}
        if nodes and all(names.get(node) in item.merged_from for node in nodes):
            out.unmerge.setdefault(item.edge, set()).add(a)
            out.unmerged += 1
            return
        remove(item, a, event)
        out.moved += 1

    def remove(item: EdgeEntries, a: str, event: str) -> None:
        out.remove.setdefault(item.edge, set()).add(a)
        out.events.add(event)
        out.by_feed[item.source] = out.by_feed.get(item.source, 0) + 1

    for item in held:
        for a, event in sorted(set(item.entries)):
            read = reads.get(event)
            if read is None:
                if elsewhere(item, a):
                    move(item, a, event)
                elif event in gone and a not in written:
                    remove(item, a, event)
                    out.gone += 1
                continue
            if a not in read.live:
                if a in written:
                    # Listed under another event this run (a value copied over with its uuid): the write decides below.
                    if elsewhere(item, a):
                        move(item, a, event)
                    continue
                if not read.complete:
                    out.close.setdefault(item.edge, set()).add(a)
                    out.closed += 1
                elif read.written:
                    remove(item, a, event)
                    out.deleted += 1
                continue
            if a not in read.parsed or not read.written or item.target in written.get(a, ()):
                continue
            if a not in read.empty and not elsewhere(item, a):
                out.moved_unconfirmed += 1  # its item was not written, or is not found where it was: keep what is there
                continue
            move(item, a, event)
    return out


def closed_text(text: str, list_name: str) -> Optional[str]:
    """The entry *text* closed: its level at least ``CLOSED_LEVEL`` (red stays red) and, for a record entry, ``x``. None
    when it is no entry (``link_records.decode``): the readers read such a text as red already, so it stays."""
    obj: Optional[Dict[str, Any]] = link_records.decode(text)
    if obj is None:
        return None
    obj["l"] = link_tlp.most_restrictive([link_tlp.level_of(obj.get("l")), CLOSED_LEVEL])
    if list_name == link_records.RECORD_TLPS:
        obj["x"] = True
    return link_records.encode(obj)


def close_lists(record_tlps: Iterable[str], link_facts: Iterable[str], keys: Set[str]) -> Tuple[List[str], List[str]]:
    """The closed texts of the entries of *keys* among an edge's two lists (``Neo4jClient.replace_record_entries``)."""
    prefixes = tuple(link_records.record_prefix(a) for a in sorted(keys))
    out: Tuple[List[str], List[str]] = ([], [])
    for texts, name, into in (
        (record_tlps, link_records.RECORD_TLPS, out[0]),
        (link_facts, link_records.LINK_FACTS, out[1]),
    ):
        for text in texts or ():
            if prefixes and isinstance(text, str) and text.startswith(prefixes):
                into.append(closed_text(text, name) or text)
    return out
