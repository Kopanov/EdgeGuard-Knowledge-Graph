"""Shared pieces of the link compiler's history tests (2026-12-19, build spec slice S2c: S2-T5 the model test, S2-T6 the
fuzz on the real writers, the slice goal's self-check).

A history test reads the own links of the compiled kinds (``link_tlp.COMPILED_KINDS``) as snapshots, keyed by kind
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

KINDS: Tuple[link_tlp.Kind, ...] = tuple(tuple(k) for k in link_tlp.COMPILED_KINDS)  # type: ignore[misc]
Pair = Tuple[str, str]
Links = Dict[link_tlp.Kind, Dict[Pair, Dict[str, Any]]]
FAULTS: Tuple[str, ...] = ("batch", "refused", "generator", "settle", "params", "lookup")
# The failure classes the gate's G1 names (each in at least 20 scenarios per kind); the others are counted too.
G1_FAULTS: Tuple[str, ...] = ("batch", "refused", "generator", "settle")
SETTLE_ONLY_FAULTS: Tuple[str, ...] = ("settle", "lookup")
_SHARE_ENVS = ("EDGEGUARD_LINK_REMOVAL_MAX_SHARE", "EDGEGUARD_OTX_TECHNIQUE_REMOVAL_MAX_SHARE")
_FLOOR_ENV = "EDGEGUARD_LINK_REMOVAL_MIN_LINKS"


def scenarios(env: str, default: int) -> int:
    """The scenario count of a history test: *env* when set (the nightly job sets 200), else *default* (per PR)."""
    raw = os.getenv(env, "").strip()
    return int(raw) if raw.isdigit() and int(raw) > 0 else default


# --------------------------------------------------------------------------- #
# Snapshots
# --------------------------------------------------------------------------- #


def _rows(driver: Any, statement: str, **params: Any) -> List[Dict[str, Any]]:
    with driver.session() as session:
        return [dict(r) for r in session.run(statement, **params)]


def own_links(driver: Any, kinds: Sequence[link_tlp.Kind] = KINDS) -> Links:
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


def partner_pairs(driver: Any, kinds: Sequence[link_tlp.Kind] = KINDS) -> Dict[link_tlp.Kind, Set[Pair]]:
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


def fresh_links(client: Any, kinds: Sequence[link_tlp.Kind] = KINDS) -> Links:
    """The fresh value of every stated pair of *kinds* on the current inputs (the debug entry's derived fields), the
    pairs a partner link holds left out."""
    levels = client.read_link_levels()
    out: Links = {}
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
    """Per kind label, the pairs (``"<start> -> <end>"``) where *a* and *b* differ (presence or a derived field)."""
    out: Dict[str, List[str]] = {}
    for kind in set(a) | set(b):
        xa, xb = a.get(kind, {}), b.get(kind, {})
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


def snap1(pre: Links, post: Links, fresh: Links) -> List[str]:
    """I-snap-1: the pairs whose post-pass link is neither its pre-pass value, nor the fresh value, nor the closed form
    of its pre-pass value."""
    out = []
    for kind in KINDS:
        a, b, f = pre.get(kind, {}), post.get(kind, {}), fresh.get(kind, {})
        for pair in set(a) | set(b) | set(f):
            p, q, v = a.get(pair), b.get(pair), f.get(pair)
            if same(q, p) or same(q, v) or (p is not None and q is not None and same(q, closed(p))):
                continue
            out.append(f"{link_tlp.kind_label(kind)} {pair[0]} -> {pair[1]}")
    return sorted(out)


def snap2(post: Links, fresh: Links, skip: Optional[Mapping[link_tlp.Kind, Set[Pair]]] = None) -> List[str]:
    """I-snap-2: the links more open than fresh; the pairs of *skip* (a partner link holds them: the own link beside
    one yields at the next pass that visits its start node, a partner link being no record) left out."""
    return sorted(
        f"{link_tlp.kind_label(kind)} {s} -> {e}"
        for kind in KINDS
        for (s, e), props in post.get(kind, {}).items()
        if (s, e) not in (skip or {}).get(kind, set()) and more_open(props, fresh.get(kind, {}).get((s, e)))
    )


def visit_uuids(client: Any, driver: Any, run_start: Any, refs: Iterable[str], report_refs: Iterable[str]) -> Dict:
    """The settle's visit set per kind (``read_touched`` and ``visit_set`` as ``settle_kinds`` reads them), as start
    node uuids."""
    specs = [lc.get_kind(k) for k in KINDS]
    touched = lc.read_touched(client, specs, run_start, refs, report_refs)
    out: Dict[link_tlp.Kind, Set[str]] = {}
    for spec in specs:
        values = dict(spec.read_params(client)) if spec.read_params is not None else {}
        ids = lc.visit_set(client, spec, touched, values)
        out[spec.kind] = {
            r["u"] for r in _rows(driver, "MATCH (n) WHERE elementId(n) IN $ids RETURN n.uuid AS u", ids=ids)
        }
    return out


def written_starts(driver: Any, run_start: Any, kinds: Sequence[link_tlp.Kind] = KINDS) -> Dict:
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


def settled(post: Links, fresh: Links, starts: Mapping[link_tlp.Kind, Set[str]]) -> List[str]:
    """After a clean settle: the links (or missing links) of *starts* that differ from fresh."""
    return sorted(
        f"{link_tlp.kind_label(kind)} {s} -> {e}"
        for kind in KINDS
        for (s, e) in set(post.get(kind, {})) | set(fresh.get(kind, {}))
        if s in starts.get(kind, set()) and not same(post[kind].get((s, e)), fresh[kind].get((s, e)))
    )


def snap3(links: Links, fresh: Links, visit: Mapping[link_tlp.Kind, Set[str]]) -> List[str]:
    """I-snap-3: the links more open than fresh whose start node the settle does not visit."""
    return sorted(
        f"{link_tlp.kind_label(kind)} {s} -> {e}"
        for kind in KINDS
        for (s, e), props in links.get(kind, {}).items()
        if more_open(props, fresh.get(kind, {}).get((s, e))) and s not in visit.get(kind, set())
    )


# --------------------------------------------------------------------------- #
# Fault injection
# --------------------------------------------------------------------------- #


def faults_for(kind: link_tlp.Kind, names: Sequence[str] = FAULTS) -> Tuple[str, ...]:
    """The faults of *names* that can hit *kind*: ``params`` only for a kind with per-run values, ``lookup`` only for a
    kind with a settle lookup."""
    spec = lc.get_kind(kind)
    out = []
    for name in names:
        if name == "params" and spec.read_params is None:
            continue
        if name == "lookup" and spec.visit_lookup is None:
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


def build(client: Any, kinds: Sequence[link_tlp.Kind] = KINDS) -> List[lc.CompileResult]:
    """The build's compile of *kinds*, in that order (step 2d compiles ``COMPILED_KINDS`` in order; a shuffled order
    must give the same graph)."""
    levels = client.read_link_levels()
    return [lc.compile_kind(client, kind, {"link_levels": levels}, pass_name="build") for kind in kinds]


def written(results: Sequence[lc.CompileResult]) -> int:
    """The links a pass wrote, deleted or closed."""
    return sum(r.stats["written"] + r.stats["deleted"] + r.stats["closed"] for r in results)
