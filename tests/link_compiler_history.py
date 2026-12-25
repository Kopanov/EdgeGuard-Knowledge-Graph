"""Shared pieces of the link compiler's history tests (2026-12-19, build spec slice S2c: S2-T5 the model test, S2-T6 the
fuzz on the real writers, the slice goal's self-check).

A history test reads the own links of the kinds it names (``NAMES``) as snapshots, keyed by kind
and pair (start uuid, end uuid), and judges them against the fresh value of the inputs the graph holds at that moment:
``fresh_links`` reads it with the debug entry (``link_compiler.debug_kind``: the generators and the derive, nothing
written), leaving out the pairs a partner link holds (the pair keeps the partner link only, O-C8). The invariants of
S2-T5 (build spec 0.8):

* I-snap-1 (``snap1``): after a pass every link is its pre-pass value, the fresh value, or the closed form of its
  pre-pass value (``link_tlp.closed_form``);
* I-snap-2 (``snap2``): after a failure no link is more open than fresh (``more_open``);
* I-snap-3 (``snap3``): in the sync window (the inputs written, the settle not yet run) only the links of nodes the
  run touched may be more open than fresh, and every one of them starts at a node of the settle's visit set.

``Fault`` injects the failure classes of S2-T5 and the gate's G1: a failed batch (every attempt of one kind's compile
batches raises), a refused deletion (the share guard at 0.001 with the floor 0), a raising generator (the kind's first
generator fails), a failed settle (the levels map unreadable: the settle closes the visit sets); and (2026-12-19, S2c
review) two more of 0.8: a per-run parameter read that fails (``params``: the kind's ``read_params`` raises) and a
settle lookup that fails on the per-run values (``lookup``: the kind's ``visit_lookup`` raises when given them).
``fired`` says whether a drawn fault made its pass fail (a fault over a pass with nothing to do changes nothing): the
gate counts the faults that fired. Times are never compared. Counts, kinds and uuids only in the messages.

2026-12-22: every helper takes the kinds it reads, builds or judges, without a default, and a snapshot that lacks one of
them is an error (never "no link"): a kind the compiler takes next adds no work to the scenarios of another, and none is
left out of a judgement unseen. ``scenario_kinds`` says which kinds a one-kind scenario covers (``SHARED_INPUTS``); the
fuzz's mixed scenarios cover every kind on one graph.
"""

from __future__ import annotations

import contextlib
import dataclasses
import os
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Mapping, Optional, Sequence, Set, Tuple

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import link_compiler as lc  # noqa: E402
import link_tlp  # noqa: E402
import node_view  # noqa: E402

# The compiled kinds by their name in the build spec, in build order. A kind the compiler takes gets its name here
# (``tests/test_link_compiler.py`` compares this with ``link_tlp.COMPILED_KINDS``), its inputs in the fuzz and its shard
# in the nightly job. The model test and the real-kinds tests have worlds written for the kinds of ``MODEL_KINDS`` and
# ``REAL_KINDS``; a kind they do not hold is named in ``OUTSIDE`` with the reason (the same unit test asks for one or
# the other).
NAMES: Dict[str, link_tlp.Kind] = {
    "K5": ("ATTRIBUTED_TO", "Malware", "ThreatActor"),
    "K6": ("INDICATES", "Indicator", "Malware"),
    "K7": ("INDICATES", "Indicator", "CVE"),
    "K1": ("IN_TACTIC", "Technique", "Tactic"),
    "K2": ("SUBTECHNIQUE_OF", "Technique", "Technique"),
    "K16": ("IMPLEMENTS_TECHNIQUE", "Tool", "Technique"),
    "K13": ("EMPLOYS_TECHNIQUE", "ThreatActor", "Technique"),
    "K15": ("IMPLEMENTS_TECHNIQUE", "Malware", "Technique"),
    "K12": ("USES_TECHNIQUE", "Indicator", "Technique"),
    "K3": ("USES_MALWARE", "ThreatActor", "Malware"),
    "K4": ("USES_TOOL", "ThreatActor", "Tool"),
    "K10": ("EXPLOITS", "ThreatActor", "CVE"),
    "K11": ("EXPLOITS", "Malware", "CVE"),
    "K8": ("EXPLOITS", "Indicator", "Vulnerability"),
    "K9": ("EXPLOITS", "Indicator", "CVE"),
    "K17": ("TARGETS", "Indicator", "Sector"),
    "K18": ("TARGETS", "ThreatActor", "Sector"),
    "K19": ("TARGETS", "Malware", "Sector"),
    "K22": ("AFFECTS", "CVE", "Sector"),
    "K21": ("AFFECTS", "Vulnerability", "Sector"),
    "K23": ("REFERS_TO", "Vulnerability", "CVE"),
    "K24": ("REFERS_TO", "CVE", "Vulnerability"),
}
# The kinds whose pairs come from a list the node keeps (``tactic_phases``, ``uses_techniques``, ``uses_malware``,
# ``uses_tools``): the sync only adds to it, so a claim MISP no longer holds stays (GAP-13, before S4).
NODE_LIST_KINDS: Tuple[str, ...] = ("K1", "K16", "K13", "K15", "K3", "K4")
# The kinds that share a kind's inputs: those whose generators state a pair in the worlds the fuzz draws for it alone. A
# one-kind scenario builds, settles, reads and checks them too. An indicator of a K5 world cites the report of its
# pair, and the report names the malware, so a K5 world states K6 links (``cited_report``). A finding takes the
# sectors of its CVE, so a K21 world states K22 links; a world with findings and CVE nodes (K21, K23, K24) links both
# ways. No other: a K5 world has no technique and no CVE, a K6 world no actor and no CVE, a K7 world no malware, a K1
# world no sub-technique, a K2 world no kill-chain phase, a K16 world neither, a K13 world no malware and no tool, a
# K15 world no actor and no tool, a K12 world no malware, no actor and no CVE, a K3, K4, K10 or K11 world no report,
# no technique and the claims of its own kind only, a K8 world no CVE node, a K9 world no finding, and only the worlds
# of the sector kinds hold a sector, each on the nodes of its own kind (measured on drawn worlds by
# ``test_s2_t6_the_table_of_shared_inputs_is_what_the_worlds_state``, for every kind against every other).
SHARED_INPUTS: Dict[str, Tuple[str, ...]] = {
    **{name: () for name in NAMES},
    "K5": ("K6",),
    "K21": ("K22", "K23", "K24"),
    "K23": ("K24",),
    "K24": ("K23",),
}
MODEL_KINDS: Tuple[str, ...] = ("K5", "K6", "K7")
REAL_KINDS: Tuple[str, ...] = ("K5", "K6", "K7")
_ATTACK_KIND = (
    "no report join, no fact and no pulse: one record of the node states the pair; the fuzz draws its histories and "
    "tests/test_link_kinds_attack_neo4j.py compares its generators with their Python models"
)
_TECHNIQUE_KIND = (
    "the generators of K16 (ATT&CK's list), K7 (the report join) and K5 (the facts) together; the fuzz draws its "
    "histories and tests/test_link_kinds_techniques_neo4j.py compares its generators with their Python models"
)
_INDICATOR_TECHNIQUE_KIND = (
    "K7's two generators over the techniques the reports name; the fuzz draws its histories and "
    "tests/test_link_kinds_indicator_techniques_neo4j.py compares its generators with their Python model"
)
_CLAIM_KIND = (
    "the generators of K16 (ATT&CK's list) and K5 (the facts) alone, no report join; the fuzz draws its histories and "
    "tests/test_link_kinds_curated_claims_neo4j.py compares its generators with their Python models"
)
_TAG_KIND = (
    "the generator of K5's facts alone; the fuzz draws its histories and tests/test_link_kinds_cve_tag_neo4j.py compares "
    "it with its Python model"
)
_SECTOR_KIND = (
    "one generator over the sectors of the feeds' records and, for K17, K22 and K21, that of K5's facts, no report join; "
    "the fuzz draws its histories and tests/test_link_kinds_sectors_neo4j.py compares its generators with their Python "
    "models"
)
_FINDING_KIND = (
    "no record, no fact and no report join: two nodes with one CVE id state the pair; the fuzz draws its histories and "
    "tests/test_link_kinds_findings_neo4j.py compares its generator with its Python model"
)
_OUTSIDE = {
    **dict.fromkeys(("K1", "K2", "K16"), _ATTACK_KIND),
    **dict.fromkeys(("K13", "K15"), _TECHNIQUE_KIND),
    "K12": _INDICATOR_TECHNIQUE_KIND,
    **dict.fromkeys(("K3", "K4", "K10", "K11"), _CLAIM_KIND),
    **dict.fromkeys(("K8", "K9"), _TAG_KIND),
    **dict.fromkeys(("K17", "K18", "K19", "K22", "K21"), _SECTOR_KIND),
    **dict.fromkeys(("K23", "K24"), _FINDING_KIND),
}
OUTSIDE: Dict[str, Dict[str, str]] = {"model": dict(_OUTSIDE), "real kinds": dict(_OUTSIDE)}
Kinds = Sequence[link_tlp.Kind]
Pair = Tuple[str, str]
Links = Dict[link_tlp.Kind, Dict[Pair, Dict[str, Any]]]
FAULTS: Tuple[str, ...] = ("batch", "refused", "generator", "settle", "params", "lookup")
# The failure classes the gate's G1 names (each in at least 20 scenarios of every kind it can hit, ``faults_for``); the
# others are counted too.
G1_FAULTS: Tuple[str, ...] = ("batch", "refused", "generator", "settle")
SETTLE_ONLY_FAULTS: Tuple[str, ...] = ("settle", "lookup")
_SHARE_ENVS = ("EDGEGUARD_LINK_REMOVAL_MAX_SHARE", "EDGEGUARD_OTX_TECHNIQUE_REMOVAL_MAX_SHARE")
_FLOOR_ENV = "EDGEGUARD_LINK_REMOVAL_MIN_LINKS"


def named(*names: str) -> Tuple[link_tlp.Kind, ...]:
    """The kinds of *names* (``NAMES``), in the order given; an unknown name raises."""
    return tuple(NAMES[name] for name in names)


def scenario_kinds(name: str) -> Tuple[link_tlp.Kind, ...]:
    """The kinds a one-kind scenario of *name* covers: its own and those of its ``SHARED_INPUTS`` row, in build
    order."""
    covered = {name, *SHARED_INPUTS[name]}
    assert covered <= set(NAMES), sorted(covered - set(NAMES))
    return tuple(kind for other, kind in NAMES.items() if other in covered)


def selected(env: str, names: Sequence[str]) -> Tuple[str, ...]:
    """The *names* the variable *env* selects (comma separated; the nightly job's shard), all of them when it is unset.
    A name that is not one of them raises: a shard never runs nothing under a wrong name."""
    wanted = [x.strip() for x in os.getenv(env, "").split(",") if x.strip()]
    unknown = sorted(set(wanted) - set(names))
    if unknown:
        raise ValueError(f"{env}: {unknown} not in {list(names)}")
    return tuple(name for name in names if not wanted or name in wanted)


def scenarios(env: str, default: int) -> int:
    """The scenario count of a history test: *env* when set (by the nightly job), else *default* (per PR)."""
    raw = os.getenv(env, "").strip()
    return int(raw) if raw.isdigit() and int(raw) > 0 else default


# --------------------------------------------------------------------------- #
# Snapshots
# --------------------------------------------------------------------------- #


def _rows(driver: Any, statement: str, **params: Any) -> List[Dict[str, Any]]:
    with driver.session() as session:
        return [dict(r) for r in session.run(statement, **params)]


def own_links(driver: Any, kinds: Kinds) -> Links:
    """The own links (``edgeguard_managed: true``) of *kinds*, by pair, with their properties. Two own links on one
    pair fail the read (no writer leaves one)."""
    out: Links = {}
    for kind in kinds:
        rel, start, end = kind
        out[kind] = {}
        for r in _rows(
            driver,
            f"MATCH (s:{start})-[r:{rel}]->(e:{end}) WHERE r.edgeguard_managed = true "
            "RETURN s.uuid AS s, e.uuid AS e, properties(r) AS p",
        ):
            pair = (r["s"], r["e"])
            assert pair not in out[kind], f"two own links on one pair of {link_tlp.kind_label(kind)}"
            out[kind][pair] = dict(r["p"])
    return out


def partner_pairs(driver: Any, kinds: Kinds) -> Dict[link_tlp.Kind, Set[Pair]]:
    """The pairs of *kinds* a partner link (no EdgeGuard marker) joins."""
    out: Dict[link_tlp.Kind, Set[Pair]] = {}
    for kind in kinds:
        rel, start, end = kind
        out[kind] = {
            (r["s"], r["e"])
            for r in _rows(
                driver,
                f"MATCH (s:{start})-[r:{rel}]->(e:{end}) WHERE coalesce(r.edgeguard_managed, false) <> true "
                "RETURN s.uuid AS s, e.uuid AS e",
            )
        }
    return out


@contextlib.contextmanager
def _nodes_compiled(client: Any, levels: link_tlp.LinkLevels) -> Iterator[None]:
    """The graph with every node compiled (``node_view``: the ATT&CK facts a kind reads off a node are those of its open
    records), as the settle and the build have it when they compile the links. The nodes are put back as they were, so a
    node the settle under test does not compile keeps its old facts and the comparison shows it."""
    with client.driver.session() as session:
        before = [(r["id"], r["p"]) for r in session.run("MATCH (n) RETURN elementId(n) AS id, properties(n) AS p")]
    assert node_view.compile_nodes(client, levels).ok
    try:
        yield
    finally:
        with client.driver.session() as session:
            session.run(
                "UNWIND $rows AS row MATCH (n) WHERE elementId(n) = row[0] SET n = row[1]",
                rows=[list(b) for b in before],
            ).consume()


def fresh_links(client: Any, kinds: Kinds) -> Links:
    """The fresh value of every stated pair of *kinds* on the current inputs (the debug entry's derived fields, read
    after the node compile), the pairs a partner link holds left out."""
    levels = client.read_link_levels()
    out: Links = {}
    with _nodes_compiled(client, levels):
        for kind in kinds:
            out[kind] = {}
            for row in lc.debug_kind(client, kind, {"link_levels": levels}):
                if row.get("partner") or row.get("end_uuid") is None:
                    continue
                out[kind][(row["start_uuid"], row["end_uuid"])] = dict(row["derived"])
    return out


def fields(props: Optional[Mapping[str, Any]], names: Sequence[str] = link_tlp.DERIVED_FIELDS) -> Dict[str, Any]:
    return {f: (props or {}).get(f) for f in names}


def _same_value(a: Any, b: Any) -> bool:
    """Equal in value and in type, lists item by item (a confidence of ``1`` is not ``1.0``)."""
    if type(a) is not type(b):
        return False
    if isinstance(a, list):
        return len(a) == len(b) and all(_same_value(x, y) for x, y in zip(a, b, strict=True))
    return bool(a == b)


def same(a: Optional[Mapping[str, Any]], b: Optional[Mapping[str, Any]]) -> bool:
    """Two links (or two absent links) with the same derived fields, value and type; times are not compared."""
    if a is None or b is None:
        return a is None and b is None
    return all(_same_value(a.get(f), b.get(f)) for f in link_tlp.DERIVED_FIELDS)


def differing(a: Links, b: Links) -> Dict[str, List[str]]:
    """Per kind label, the pairs (``"<start> -> <end>"``) where *a* and *b* differ (presence or a derived field). Both
    are snapshots of the same kinds."""
    assert set(a) == set(b) and a, (sorted(a), sorted(b))
    out: Dict[str, List[str]] = {}
    for kind in a:
        xa, xb = a[kind], b[kind]
        bad = sorted(f"{s} -> {e}" for (s, e) in set(xa) | set(xb) if not same(xa.get((s, e)), xb.get((s, e))))
        if bad:
            out[link_tlp.kind_label(kind)] = bad
    return out


def closed(pre: Mapping[str, Any]) -> Dict[str, Any]:
    """The closed form of the stored link *pre* (0.6.3): its other derived fields kept."""
    return {**fields(pre), **link_tlp.closed_form(pre)}


def visible(props: Optional[Mapping[str, Any]]) -> bool:
    """A link an open reader is served: present with a level of green or below (null reads white)."""
    return props is not None and link_tlp.TLP_RANK.get(link_tlp.level_of(props.get("tlp") or "white"), 9) <= 2


def _open_view(props: Optional[Mapping[str, Any]]) -> Set[str]:
    p = props or {}
    return (
        {f"ref:{x}" for x in p.get("source_refs") or []}
        | {f"feed:{x}" for x in p.get("sources") or []}
        | {f"event:{x}" for x in p.get("misp_event_ids") or []}
    )


def more_open(cur: Optional[Mapping[str, Any]], fresh: Optional[Mapping[str, Any]]) -> bool:
    """Whether the stored link *cur* shows more than the fresh value *fresh* (None: no link): an open ref, feed or
    event fresh does not show, or a lower level while both are served (served while fresh is not)."""
    if cur is None:
        return False
    if _open_view(cur) - _open_view(fresh):
        return True
    if not visible(cur):
        return False
    if not visible(fresh):
        return True
    assert fresh is not None
    rank = link_tlp.TLP_RANK
    return rank[link_tlp.level_of(cur.get("tlp") or "white")] < rank[link_tlp.level_of(fresh.get("tlp") or "white")]


def snap1(pre: Links, post: Links, fresh: Links, kinds: Kinds) -> List[str]:
    """I-snap-1: the pairs of *kinds* whose post-pass link is neither its pre-pass value, nor the fresh value, nor the
    closed form of its pre-pass value."""
    out = []
    for kind in kinds:
        a, b, f = pre[kind], post[kind], fresh[kind]
        for pair in set(a) | set(b) | set(f):
            p, q, v = a.get(pair), b.get(pair), f.get(pair)
            if same(q, p) or same(q, v) or (p is not None and q is not None and same(q, closed(p))):
                continue
            out.append(f"{link_tlp.kind_label(kind)} {pair[0]} -> {pair[1]}")
    return sorted(out)


def snap2(
    post: Links, fresh: Links, kinds: Kinds, skip: Optional[Mapping[link_tlp.Kind, Set[Pair]]] = None
) -> List[str]:
    """I-snap-2: the links of *kinds* more open than fresh; the pairs of *skip* (a partner link holds them: the own link
    beside one yields at the next pass that visits its start node, a partner link being no record) left out."""
    return sorted(
        f"{link_tlp.kind_label(kind)} {s} -> {e}"
        for kind in kinds
        for (s, e), props in post[kind].items()
        if (skip is None or (s, e) not in skip[kind]) and more_open(props, fresh[kind].get((s, e)))
    )


def visit_uuids(
    client: Any, driver: Any, run_start: Any, refs: Iterable[str], report_refs: Iterable[str], kinds: Kinds
) -> Dict[link_tlp.Kind, Set[str]]:
    """The settle's visit set per kind of *kinds* (``read_touched`` and ``visit_set`` as ``settle_kinds`` reads them),
    as start node uuids."""
    specs = [lc.get_kind(k) for k in kinds]
    touched = lc.read_touched(client, specs, run_start, refs, report_refs)
    out: Dict[link_tlp.Kind, Set[str]] = {}
    for spec in specs:
        values = dict(spec.read_params(client)) if spec.read_params is not None else {}
        ids = lc.visit_set(client, spec, touched, values)
        out[spec.kind] = {
            r["u"] for r in _rows(driver, "MATCH (n) WHERE elementId(n) IN $ids RETURN n.uuid AS u", ids=ids)
        }
    return out


def written_starts(driver: Any, run_start: Any, kinds: Kinds) -> Dict[link_tlp.Kind, Set[str]]:
    """The start nodes per kind whose item edge the run wrote (a ``SOURCED_FROM`` edge stamped at or after
    *run_start*), read by the test itself (0.7.2), not through ``read_touched``: the settle visits each of them."""
    return {
        kind: {
            r["u"]
            for r in _rows(
                driver,
                f"MATCH (n:{kind[1]})-[sf:SOURCED_FROM]->(:Source) WHERE sf.updated_at >= $t RETURN DISTINCT n.uuid AS u",
                t=run_start,
            )
        }
        for kind in kinds
    }


def settled(post: Links, fresh: Links, starts: Mapping[link_tlp.Kind, Set[str]], kinds: Kinds) -> List[str]:
    """After a clean settle: the links (or missing links) of *starts*, per kind of *kinds*, that differ from fresh."""
    return sorted(
        f"{link_tlp.kind_label(kind)} {s} -> {e}"
        for kind in kinds
        for (s, e) in set(post[kind]) | set(fresh[kind])
        if s in starts[kind] and not same(post[kind].get((s, e)), fresh[kind].get((s, e)))
    )


def snap3(links: Links, fresh: Links, visit: Mapping[link_tlp.Kind, Set[str]], kinds: Kinds) -> List[str]:
    """I-snap-3: the links of *kinds* more open than fresh whose start node the settle does not visit."""
    return sorted(
        f"{link_tlp.kind_label(kind)} {s} -> {e}"
        for kind in kinds
        for (s, e), props in links[kind].items()
        if more_open(props, fresh[kind].get((s, e))) and s not in visit[kind]
    )


# --------------------------------------------------------------------------- #
# Fault injection
# --------------------------------------------------------------------------- #


def faults_for(kind: link_tlp.Kind, names: Sequence[str] = FAULTS) -> Tuple[str, ...]:
    """The faults of *names* that can hit *kind*: ``params`` only for a kind with per-run values, ``lookup`` only for a
    kind with a settle lookup, ``refused`` only for a kind the removal share guards (2026-12-25; that it does not guard
    the others is a test of ``test_link_kinds_findings_neo4j``)."""
    spec = lc.get_kind(kind)
    out = []
    for name in names:
        if name == "params" and spec.read_params is None:
            continue
        if name == "lookup" and spec.visit_lookup is None:
            continue
        if name == "refused" and not spec.share_guard:
            continue
        out.append(name)
    return tuple(out)


# The stages a fired fault fails its kind's pass with (``CompileResult.failed``).
_FIRED_STAGES = {
    "batch": {"batch"},
    "generator": {"batch", "plan"},
    "refused": {"refused"},
    "params": {"plan"},
    "lookup": {"plan"},
    "settle": {"plan"},
}


def fired(fault: "Fault", results: Sequence[lc.CompileResult]) -> bool:
    """Whether *fault* made its kind's pass fail with its stage (a drawn fault over a pass with nothing to do, an
    empty visit set or no lost link, changes nothing and does not count)."""
    label = lc.get_kind(fault.kind).label
    return any(r.kind == label and not r.ok and set(r.failed) & _FIRED_STAGES[fault.name] for r in results)


@dataclasses.dataclass
class Fault:
    """One failure of a pass: *name* of ``FAULTS``, *kind* the kind it hits (every kind for ``refused`` and
    ``settle``)."""

    name: str
    kind: link_tlp.Kind

    @contextlib.contextmanager
    def active(self, client: Any, monkeypatch: Any) -> Iterator[None]:
        with monkeypatch.context() as m:
            if self.name in ("params", "lookup"):
                spec = lc.get_kind(self.kind)
                if self.name == "params":

                    def broken_params(_client: Any) -> Dict[str, Any]:
                        raise RuntimeError("injected per-run read fault")

                    m.setitem(lc._REGISTRY, spec.kind, dataclasses.replace(spec, read_params=broken_params))
                else:
                    real_lookup = spec.visit_lookup
                    assert real_lookup is not None

                    def broken_lookup(c: Any, touched: Any, values: Any) -> Any:
                        if values is not None:
                            raise RuntimeError("injected lookup fault")
                        return real_lookup(c, touched, values)

                    m.setitem(lc._REGISTRY, spec.kind, dataclasses.replace(spec, visit_lookup=broken_lookup))
            if self.name == "batch":
                statement = lc.compile_statement(lc.get_kind(self.kind))
                real = client.run_strict

                def failing(query: str, params: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
                    if query == statement:
                        raise RuntimeError("injected batch fault")
                    return real(query, params)

                m.setattr(client, "run_strict", failing)
            elif self.name == "refused":
                for env in _SHARE_ENVS:
                    m.setenv(env, "0.001")
                m.setenv(_FLOOR_ENV, "0")
            elif self.name == "generator":
                spec = lc.get_kind(self.kind)
                first = spec.generators[0]
                raising = dataclasses.replace(
                    first,
                    body='WITH n WHERE apoc.util.validatePredicate(true, "injected generator fault", []) ' + first.body,
                )
                m.setitem(
                    lc._REGISTRY,
                    spec.kind,
                    dataclasses.replace(spec, generators=(raising, *spec.generators[1:])),
                )
            yield


def clean_settings(monkeypatch: Any) -> None:
    """The clean pass of a scenario's end: share 1 (every stale link deleted), the default floor."""
    for env in _SHARE_ENVS:
        monkeypatch.setenv(env, "1")
    monkeypatch.delenv(_FLOOR_ENV, raising=False)


def default_settings(monkeypatch: Any) -> None:
    for env in (*_SHARE_ENVS, _FLOOR_ENV):
        monkeypatch.delenv(env, raising=False)


# --------------------------------------------------------------------------- #
# The passes
# --------------------------------------------------------------------------- #


def build(client: Any, kinds: Kinds) -> List[lc.CompileResult]:
    """The build's compile of the nodes (step 1c), then of *kinds*, in that order (step 2d compiles ``COMPILED_KINDS`` in
    order; a shuffled order must give the same graph)."""
    levels = client.read_link_levels()
    assert node_view.compile_nodes(client, levels).ok
    return [lc.compile_kind(client, kind, {"link_levels": levels}, pass_name="build") for kind in kinds]


def written(results: Sequence[lc.CompileResult]) -> int:
    """The links a pass wrote, deleted or closed."""
    return sum(r.stats["written"] + r.stats["deleted"] + r.stats["closed"] for r in results)
