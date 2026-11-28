"""The threat-actor names an OTX pulse states (2026-11-28).

An OTX pulse's ``adversary`` is free text: one name, a composite (``"UAC-0099, Sandworm"``), a description
(``"Multiple Russian state-backed groups"``) or a name that is no actor (``"ClickFix"``, a technique). The OTX collector
makes one ``ThreatActor`` item of each name this module keeps, and the MISP -> Neo4j sync links a ``ThreatReport`` to
the actors of the same names, so both read the adversary through ``report_actor_names``, in this order:

1. ``actor_name_hygiene.clean_actor_names``: composites split, descriptions, junk and country or state names dropped;
2. a name the canonical threat-actor reference lists as no actor (``reference.is_not_actor``) dropped
   (``adversaries_not_listed_as_no_actors``);
3. a name the same pulse also lists as a malware family (``pulse_family_keys``) dropped unless the reference resolves
   it to an actor (``adversaries_not_named_as_pulse_families``);
4. the country and state names step 1 dropped, for the collector's ``[ACTOR-NAMES]`` line
   (``actor_name_hygiene.dropped_geopolitical_names``).

Without the reference (``None``), steps 2 and 3 drop nothing. The names are not capped: every kept name becomes an
actor item. The collector passes the pulse's ``adversary`` and ``malware_families`` as OTX answers them; the sync
passes those of the pulse's report record (``report_records.otx_pulse_record``: the adversary as one line, at most 500
characters, the family names trimmed and de-duplicated), which give the same names.

Pure: no network, no database, no configuration read.
"""

from __future__ import annotations

from typing import Any, List, NamedTuple, Optional, Set, Tuple

from actor_name_hygiene import clean_actor_names, dropped_geopolitical_names, strip_trailing_parenthetical
from attack_software_names import split_attack_software_id
from canonical_threat_actors import CanonicalReference, name_key


class ReportActorNames(NamedTuple):
    """The adversary names of one pulse: ``kept`` (the actor names, in the adversary's order), ``not_actors`` (dropped
    as no actor by the reference), ``named_as_family`` (dropped because the pulse lists them as a malware family and
    the reference does not resolve them) and ``geopolitical`` (the country and state names the hygiene dropped)."""

    kept: List[str]
    not_actors: List[str]
    named_as_family: List[str]
    geopolitical: List[str]


def family_entry_name(entry: Any) -> str:
    """The name of one ``malware_families`` entry: a string, or an object named by ``name``,
    ``display_name`` or, last, ``id`` (OTX gives a malware family the family name as its id, the
    ``/malware/<id>`` path; no recorded pulse in the repository carries an object entry, so all three
    keys are read); ``""`` for anything else."""
    if isinstance(entry, str):
        return entry.strip()
    if isinstance(entry, dict):
        for key in ("name", "display_name", "id"):
            value = entry.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
    return ""


def pulse_family_keys(families: Any) -> Set[str]:
    """The ``ThreatActor`` keys (``canonical_threat_actors.name_key``, whitespace collapsed) of every
    family name a pulse lists, as given, without its ATT&CK software id, and without a trailing
    parenthetical as the actor-name hygiene drops it (``"Lumma Stealer (LummaC2)"`` is also
    ``lumma stealer``) (2026-10-18). Every entry counts, not only the first ones the collector stamps on
    the pulse's indicators: each one becomes a malware item."""
    keys: Set[str] = set()
    for fam in families or []:
        raw = family_entry_name(fam)
        if not raw:
            continue
        base, _attack_id = split_attack_software_id(raw)
        base = " ".join(base.split())
        for name in (raw, base, strip_trailing_parenthetical(base)):
            key = name_key(" ".join(name.split()))
            if key:
                keys.add(key)
    return keys


def adversaries_not_named_as_pulse_families(
    adversaries: List[str], families: Any, reference: Optional[CanonicalReference]
) -> Tuple[List[str], List[str]]:
    """``(kept, dropped)`` of a pulse's adversary names (2026-10-18).

    A name the same pulse lists both as adversary and as a malware family (equal ``name_key``,
    ``pulse_family_keys``) is an actor only when the canonical threat-actor reference resolves it
    (``reference.canonical_for``): "Kimsuky" or "Akira" stay actors, "Lumma Stealer" or "AsyncRAT"
    are dropped and stay the pulse's malware item. A name the reference lists as ambiguous or
    never_merge (``winnti``, ``golden chickens``, ``lumma stealer``) does not resolve and counts as
    unknown. A name only another pulse lists as a family is kept. Without the reference (``None``)
    the rule cannot decide and every name is kept. An actor the reference lacks is added through
    ``src/reference/canonical_threat_actor_overrides.json``."""
    if reference is None or not adversaries:
        return list(adversaries), []
    family_keys = pulse_family_keys(families)
    if not family_keys:
        return list(adversaries), []
    kept: List[str] = []
    dropped: List[str] = []
    for name in adversaries:
        if name_key(name) in family_keys and reference.canonical_for(name) is None:
            dropped.append(name)
        else:
            kept.append(name)
    return kept, dropped


def adversaries_not_listed_as_no_actors(
    adversaries: List[str], reference: Optional[CanonicalReference]
) -> Tuple[List[str], List[str]]:
    """``(kept, dropped)`` of a pulse's adversary names (2026-11-05): a name the canonical threat-actor
    reference lists as no actor (``reference.is_not_actor``: a technique, malware, a kit, a hosting
    network, a forum, a company or a campaign that a report gave as its adversary, reviewed in
    ``src/reference/canonical_threat_actor_overrides.json``) is dropped, whatever families the pulse
    lists. Without the reference (``None``) nothing is dropped."""
    if reference is None or not adversaries:
        return list(adversaries), []
    kept: List[str] = []
    dropped: List[str] = []
    for name in adversaries:
        (dropped if reference.is_not_actor(name) else kept).append(name)
    return kept, dropped


def report_actor_names(adversary: Any, families: Any, reference: Optional[CanonicalReference]) -> ReportActorNames:
    """The actor names of a pulse whose ``adversary`` text is *adversary* and whose ``malware_families`` are
    *families* (strings or OTX's family objects), judged with the canonical threat-actor *reference* (``None`` when
    unavailable): the chain of the module docstring. ``kept`` is never capped."""
    text = adversary or ""
    names, not_actors = adversaries_not_listed_as_no_actors(clean_actor_names(text), reference)
    kept, named_as_family = adversaries_not_named_as_pulse_families(names, families, reference)
    return ReportActorNames(kept, not_actors, named_as_family, dropped_geopolitical_names(text))


__all__ = [
    "ReportActorNames",
    "adversaries_not_listed_as_no_actors",
    "adversaries_not_named_as_pulse_families",
    "family_entry_name",
    "pulse_family_keys",
    "report_actor_names",
]
