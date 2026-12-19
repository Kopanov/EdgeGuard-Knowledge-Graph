"""A synthetic link kind for the link compiler's framework tests (2026-12-19, build spec slice S2a, S2-2).

S2a registers no real kind, so the tests exercise ``link_compiler`` with this kind only, registered inside the tests:
``INDICATES`` from ``LcStart`` to ``LcEnd`` (test labels; every node also holds the integration tests' label). Its
two generators read fixture assertions from the start node: ``t1`` from ``n.lc_in`` and ``t2`` (R assertions of the
OTX feed, a report join) from ``n.lc_in2``, each a list of JSON maps with the fields of ``link_tlp.Assertion`` and
``to``, the uuid of the end node. A start node with ``lc_fault = true`` makes the generators raise (a failed batch).
"""

from __future__ import annotations

import json
from typing import Any, Dict, Iterable, List, Optional

import link_compiler as lc

KIND = ("INDICATES", "LcStart", "LcEnd")
START, END = "LcStart", "LcEnd"
FIELDS = ("kind", "feed", "key", "level", "events", "label", "conf", "cited", "stated", "rec")


def _body(gid: str, prop: str) -> str:
    v = f"_{gid}_m"
    fields = ", ".join(f"{f}: {v}.{f}" for f in FIELDS)
    return (
        f"UNWIND coalesce(n.{prop}, []) AS _{gid}_s "
        f"WITH n, apoc.convert.fromJsonMap(_{gid}_s) AS {v} "
        'WHERE apoc.util.validatePredicate(coalesce(n.lc_fault, false), "synthetic generator fault", []) '
        f"MATCH (e:{END} {{uuid: {v}.to}}) "
        f'RETURN e, {{g: "{gid}", {fields}}} AS a'
    )


def generator(gid: str, prop: str, report_feeds: Iterable[str] = (), report_join: bool = False) -> lc.Generator:
    return lc.Generator(
        gid=gid,
        body=_body(gid, prop),
        starts=f"MATCH (n:{START}) WHERE n.{prop} IS NOT NULL RETURN n",
        reads=(lc.Reads(START, f"{prop}: fixture assertions"),),
        report_feeds=tuple(report_feeds),
        report_join=report_join,
    )


def synthetic_kind(batch_size: Optional[int] = None, report_feeds: Iterable[str] = ("alienvault_otx",)) -> lc.LinkKind:
    return lc.LinkKind(
        rel_type=KIND[0],
        start=START,
        end=END,
        generators=(generator("t1", "lc_in"), generator("t2", "lc_in2", report_feeds, report_join=True)),
        batch_size=batch_size,
    )


def assertion(
    to: str,
    key: str,
    level: Any = "white",
    *,
    kind: Optional[str] = None,
    feed: Optional[str] = None,
    events: Iterable[Any] = ("1",),
    label: Optional[str] = "malware_family",
    conf: Optional[float] = 0.8,
    cited: Iterable[Any] = (),
    stated: Optional[bool] = None,
    rec: str = "",
) -> Dict[str, Any]:
    """One fixture assertion for the pair (start, *to*); *kind* defaults to R for a report ref, else F."""
    if kind is None:
        kind = "R" if key.startswith(("alienvault_otx:", "cisa_ics:")) else "F"
    return {
        "to": to,
        "kind": kind,
        "feed": feed if feed is not None else key.split(":", 1)[0],
        "key": key,
        "level": level,
        "events": list(events),
        "label": label,
        "conf": conf,
        "cited": list(cited),
        "stated": stated,
        "rec": rec,
    }


def encode(assertions: Iterable[Dict[str, Any]]) -> Optional[List[str]]:
    out = [json.dumps(a, ensure_ascii=False, sort_keys=True) for a in assertions]
    return out or None
