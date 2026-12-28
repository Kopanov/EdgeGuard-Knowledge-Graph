"""Campaign evidence: what an EdgeGuard campaign rests on (2026-10).

A campaign is EdgeGuard's grouping of one threat actor's malware and those malware's active
indicators, not a source's claim. It rests on the links between its actor and a malware, each read in
the direction its claim is made:

* ``(Malware)-[:ATTRIBUTED_TO]->(ThreatActor)``: the malware is attributed to the actor;
* ``(ThreatActor)-[:USES_MALWARE]->(Malware)``: the actor uses the malware (MITRE's explicit
  ``uses`` relationships, ``mitre_explicit`` 0.95; curated-package
  claims, 0.85; written by the link compiler, ``relationship_provenance.CURATED_PREDICATES``).

An actor with either link has a campaign (``enrichment_jobs.build_campaign_nodes``, once a member
malware has an active indicator); a malware with either link to the actor is a member; an indicator
joins through ``INDICATES`` to a member malware. A campaign whose actor has no campaign evidence left
(no link, or since 2026-11-06 links to shared malware only that count for none of their indicators) is
deleted. The builder, the baseline postcheck (``dags/edgeguard_pipeline.py``, INV-1) and the
acceptance checks (``scripts/verify_fresh_baseline.py``) read the definition from this module, so
they cannot use different ones.

Shared malware (2026-11-06). A malware that many actors are linked to (Cobalt Strike, PlugX, a
leaked ransomware builder) says nothing about which of them an indicator of it belongs to: a link of
the actor to such a malware made every indicator of the family evidence of the actor's campaign
(30 ATT&CK groups that use Cobalt Strike each had all its 2,238 active indicators as candidates on the
730-day graph of 2026-11-03). A malware is shared when at least ``EDGEGUARD_CAMPAIGN_SHARED_MALWARE_ACTORS``
(default 7) distinct actors have either link to it, from any source, counting only open links (2026-11-28,
``open_tlp``); names that differ only by spaces, hyphens, underscores or
dots ("cobalt strike", "cobaltstrike") are one malware for that count, and every Malware node of such a name
is shared, whatever links it has (``SHARED_MALWARE_QUERY``). An indicator that ``INDICATES`` a shared malware
(a source tagged it with the family, often beside other families) is evidence of an actor's campaign only
through a link that a record reporting it cites: one of the link's ``source_refs`` is on one of the
indicator's ``SOURCED_FROM`` edges (an OTX pulse that attributes the malware to the actor and lists the
indicator). That holds whichever member the indicator reaches, so a family does not come back through a
malware that is not shared and that a pulse lists beside it, or through an alias name the same indicator
carries. A version or suffix name a source gives on its own ("lockbit 3.0", "havoc demon") is a malware of
its own and counts by its own actors. A link to a shared
malware makes it a member only while it counts for one of its indicators, and RUNS and the campaign's TLP
rest on it only then; an ATT&CK ``uses`` or a curated claim cites no indicator's record, so a link of that
kind to a shared malware is no campaign evidence. Links to other malware count as before, for every
indicator that ``INDICATES`` no shared malware. The names of the shared malware reach every statement as
``$shared_malware``; an empty list (setting 0) turns the rule off. The acceptance checks judge each
campaign with the list the build recorded on it (``recorded_shared_malware``).

Levels (2026-12-24). A campaign rests on the least restrictive of its actor's evidence links, and on those only
(``campaign_links``): with one open link it is open and holds what its open links give, as if the restricted ones were
not there; it is restricted only when every link is, and then rests on those of the least level. The level of a link is
the most restrictive one of the link and its two nodes (``link_level``; a node only restricted records give is served
nowhere, so a link to it cannot make an open campaign). A green node alone makes no campaign green: the
record that states a white link names both nodes. A node without a ``tlp`` counts as white here, whatever
``EDGEGUARD_DEFAULT_TLP``; only one a partner created and no record of EdgeGuard's names has none. What a campaign counts is within its level, and never below what is open:

* an indicator counts only when its own ``tlp`` and its ``INDICATES`` link are within the level
  (``indicator_within``): an open campaign holds no indicator, and no family of one, that only restricted records
  give, while an amber campaign also counts amber ones and no red one;
* a record scopes an indicator of a shared malware (``report_scoped``) only within the level of the evidence link
  that cites it, on both sides: the link's ``restricted_refs`` above that level do not count, and neither does an
  entry of the indicator's ``SOURCED_FROM`` edge above it;
* an ``INDICATES`` link above the campaign's level does not mark the indicator as one of a shared malware;
* only open links between open nodes count toward sharing (``open_tlp``), so a restricted record moves no list.

A campaign whose evidence is less restricted than before is built anew, not changed, so nothing its restricted
evidence gave stays on it, and none exists that open evidence alone does not give.

A campaign a partner created is left as it is, whatever its name (``partner_campaign``), and EdgeGuard links nothing to
it. A partner's campaign link (``edgeguard_managed`` not true) is never written, marked or deleted: a pair that holds
one is left to the partner, and EdgeGuard's own link there goes (``partner_holds``). It goes only with a campaign of
EdgeGuard's own that is deleted (no evidence left, or built anew).

Standard library only: the acceptance script imports it without the driver or the configuration
(``report_records``, for the open TLP levels, and ``source_registry``, for the curated sources, import the
standard library only).
The fragments hold single quotes only, so they also run inside the double-quoted statements of
``apoc.periodic.iterate``; most need APOC. A statement that reads them takes ``params(shared_malware)``.

``open_tlp`` is also the API's rule for links and campaigns (2026-11-29): the REST actor summary, the actors and
attacks views of ``/graph/explore``, ``/search/indicator`` (``query_api``) and the alert enrichment
(``alert_processor``) read a link only when it is open, and a campaign only when its own ``tlp`` is open; the node
lists that read campaigns (``/zone/{zone}``, the natural-language ``/query`` and the GraphQL ``campaigns`` list) list
and count a campaign only when its own ``tlp`` is open.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

import indicator_seen_dates
from link_records import ENTRY_PARAMS, RECORD_TLPS, cypher_entries_of_form
from link_tlp import CURATED_SOURCES  # noqa: F401  re-exported
from relationship_provenance import capped_event_ids, entry_key, entry_level, level_rank, record_entry_rank
from report_records import PUBLIC_TLP, TLP_LEVELS, TLP_RANK

# The relationship types a campaign rests on, between its actor and a malware.
CAMPAIGN_EVIDENCE_TYPES: Tuple[str, ...] = ("ATTRIBUTED_TO", "USES_MALWARE")

# 2026-11-06: the setting and its default. On the 730-day graph of 2026-11-03 every malware with 7 or more
# actors is a family many groups use (commodity, open-source or leaked tooling, malware or ransomware sold
# as a service, the PlugX and ShadowPad families Chinese groups share) but InvisibleFerret, whose actors
# are mostly six names of one North Korean cluster that the canonical actor reference keeps apart. The
# number of actors cannot tell such a lineage from a commodity family, so 7 is a trade-off, not a
# boundary: at 6 BeaverTail, of the same cluster, would be shared too, and so would Mirai, Meterpreter
# and AnyDesk, which at 7 still fill the samples of campaigns linked to them (Mirai all 100 of APT28's).
SHARED_MALWARE_ACTORS_SETTING = "EDGEGUARD_CAMPAIGN_SHARED_MALWARE_ACTORS"
SHARED_MALWARE_ACTORS_DEFAULT = 7


def shared_malware_actors(value: Optional[str]) -> int:
    """The number of distinct actors from which a malware is shared, from the setting's text
    ``value``: unset, blank or not an integer gives the default; 0 or less gives 0 (the rule is off:
    every linked malware counts for all its indicators); 1 gives 2 (at 1 every linked malware would be
    shared)."""
    text = (value or "").strip()
    try:
        n = int(text) if text else SHARED_MALWARE_ACTORS_DEFAULT
    except ValueError:
        n = SHARED_MALWARE_ACTORS_DEFAULT
    return 0 if n <= 0 else max(2, n)


# The list of shared malware names the fragments below read: the run's list in the builder and INV-1;
# ``recorded_shared_malware`` in the acceptance checks.
SHARED = "$shared_malware"


def recorded_shared_malware(campaign: str) -> str:
    """Cypher: the shared malware the build that last wrote ``campaign`` judged with (2026-11-06,
    ``c.shared_malware``), else ``$shared_malware`` (a campaign built before)."""
    return f"coalesce({campaign}.shared_malware, $shared_malware)"


def params(shared_malware: Iterable[str]) -> Dict[str, Any]:
    """The parameters of a statement that reads the fragments of this module: ``$shared_malware`` and those the
    readers of record entries take (``link_records.ENTRY_PARAMS``)."""
    return {"shared_malware": list(shared_malware), **ENTRY_PARAMS}


def single_quoted(fragment: str) -> str:
    """The Cypher *fragment* with its string literals in single quotes, for a statement inside the double-quoted ones of
    ``apoc.periodic.iterate``."""
    if "'" in fragment:
        raise ValueError(f"a fragment with single quotes: {fragment[:80]!r}")
    return fragment.replace('"', "'")


# The rank up to which a level is open (white, clear, green): the least level a campaign's evidence is judged at.
OPEN_RANK = max(TLP_RANK[level] for level in PUBLIC_TLP)


def rank(value: str) -> str:
    """Cypher: the rank of the level ``value`` (``report_records.TLP_RANK``): white when there is none (a link or node
    without a level is open), amber for a text that is no level. A partner may write it with a ``TLP:`` prefix."""
    return single_quoted(level_rank(f'replace(toLower(toString(coalesce({value}, "white"))), "tlp:", "")'))


def level_of(node_or_link: str) -> str:
    """Cypher: the level, as a rank and never below ``OPEN_RANK``, up to which ``node_or_link`` (a campaign, an evidence
    link) may rest on restricted evidence."""
    return f"apoc.coll.max([{OPEN_RANK}, {rank(f'{node_or_link}.tlp')}])"


def link_level(link: str) -> str:
    """Cypher: the level (as ``level_of``) of an evidence link: the most restrictive one of ``link`` and its nodes."""
    ranks = ", ".join(rank(f"{part}.tlp") for part in (link, f"startNode({link})", f"endNode({link})"))
    return f"apoc.coll.max([{OPEN_RANK}, {ranks}])"


def links_level(links: str) -> str:
    """Cypher: the level of what rests on every link of the list ``links``: the most restrictive ``link_level``."""
    return f"reduce(_lm = {OPEN_RANK}, _ll IN {links} | apoc.coll.max([_lm, {link_level('_ll')}]))"


def restricted_level_name(level: str) -> str:
    """Cypher: the ``tlp`` of the rank ``level``; null when it is open."""
    names = ", ".join(f"'{name}'" for name in TLP_LEVELS if TLP_RANK[name] > OPEN_RANK)
    return f"CASE WHEN {level} > {OPEN_RANK} THEN [{names}][{level} - {OPEN_RANK + 1}] END"


def links_tlp(links: str) -> str:
    """Cypher: the ``tlp`` of what rests on the list of links ``links`` (a campaign, a campaign link): the name of
    ``links_level`` when it is restricted, else green when one of the links is, white when one has a ``tlp``, and null
    when none has. Read by the builder and check 18d; single quotes only (``apoc.periodic.iterate``)."""
    green = f"any(_lg IN {links} WHERE {rank('_lg.tlp')} = {OPEN_RANK})"
    open_name = f"CASE WHEN {green} THEN 'green' WHEN any(_lg IN {links} WHERE _lg.tlp IS NOT NULL) THEN 'white' END"
    return f"[_ll_r IN [{links_level(links)}] | coalesce({restricted_level_name('_ll_r')}, {open_name})][0]"


def partner_holds(start: str, rel_type: str, end: str) -> str:
    """Cypher predicate: a partner's ``rel_type`` link (``edgeguard_managed`` not true) joins ``start`` and ``end``."""
    return f"EXISTS {{ MATCH ({start})-[_ph:{rel_type}]->({end}) WHERE NOT coalesce(_ph.edgeguard_managed = true, false) }}"


def own_campaign_of(actor: str, campaign: str) -> str:
    """Cypher predicate: ``campaign`` is the one EdgeGuard built for ``actor``. One a partner created is no actor's,
    whatever its name."""
    return f"coalesce({campaign}.edgeguard_managed = true AND {campaign}.actor_name = {actor}.name, false)"


def partner_campaign(actor: str) -> str:
    """Cypher predicate: a campaign a partner created has the name the builder gives the campaign of ``actor``. It is
    left as it is, and the actor gets no other (the name is unique)."""
    named = f"(_pc:Campaign {{name: {actor}.name + ' Campaign'}})"
    return f"EXISTS {{ MATCH {named} WHERE NOT coalesce(_pc.edgeguard_managed = true, false) }}"


def indicator_within(indicator: str, indicates: str, level: str) -> str:
    """Cypher predicate: ``indicator`` and its ``INDICATES`` link ``indicates`` are within the campaign level ``level``
    (a rank, ``level_of``)."""
    return f"({rank(f'{indicator}.tlp')} <= {level} AND {rank(f'{indicates}.tlp')} <= {level})"


def report_scoped(link: str, indicator: str) -> str:
    """Cypher predicate: ``indicator`` was reported in a record the evidence link ``link`` cites: a ref of the link is on
    one of the indicator's ``SOURCED_FROM`` edges. Only refs and record entries within the link's level count
    (2026-12-24, module docstring); an edge without entries counts at its own level."""
    level = level_of(link)
    entry = "_re"
    within = f"{single_quoted(level_rank(entry_level(entry)))} <= {level}"
    cited = (
        f"(coalesce({link}.source_refs, []) + [{entry} IN coalesce({link}.restricted_refs, []) "
        f"WHERE {within} | {single_quoted(entry_key(entry))}])"
    )
    entries = single_quoted(cypher_entries_of_form(f"_rs.{RECORD_TLPS}", "_rq", RECORD_TLPS))
    return (
        f"EXISTS {{ MATCH ({indicator})-[_rs:SOURCED_FROM]->(:Source) "
        f"WHERE any(_rr IN coalesce(_rs.source_refs, []) WHERE _rr IN {cited}) "
        f"AND CASE WHEN _rs.{RECORD_TLPS} IS NULL THEN {single_quoted(level_rank('_rs.tlp'))} <= {level} "
        f"ELSE any(_rm IN [_rt IN {entries} | apoc.convert.fromJsonMap(_rt)] "
        f"WHERE {single_quoted(record_entry_rank('_rm'))} <= {level} AND any(_rr IN _rm.r WHERE _rr IN {cited})) END }}"
    )


def indicates_shared(indicator: str, shared: str = SHARED, level: str = str(OPEN_RANK)) -> str:
    """Cypher predicate: ``indicator`` ``INDICATES`` a shared malware, whichever malware it is reached
    through (2026-11-06), by a link within the campaign level ``level``."""
    return (
        f"EXISTS {{ MATCH ({indicator})-[_sk:INDICATES]->(_sx:Malware) "
        f"WHERE _sx.name IN {shared} AND {rank('_sk.tlp')} <= {level} }}"
    )


def counts_for(link: str, indicator: str, shared: str = SHARED, level: str = str(OPEN_RANK)) -> str:
    """Cypher predicate: the evidence link ``link`` counts for ``indicator``, an indicator of the link's
    malware: always when the indicator ``INDICATES`` no shared malware, else when the link's record
    reported it."""
    return f"(NOT {indicates_shared(indicator, shared, level)} OR {report_scoped(link, indicator)})"


def link_counts(link: str, malware: str, shared: str = SHARED) -> str:
    """Cypher predicate: the evidence link ``link`` to ``malware`` is campaign evidence: the malware is
    not shared, or the link counts for one of its indicators (active or not) within the link's level."""
    return (
        f"(NOT {malware}.name IN {shared} OR "
        f"EXISTS {{ MATCH ({malware})<-[_sx:INDICATES]-(_si:Indicator) WHERE {report_scoped(link, '_si')} "
        f"AND {indicator_within('_si', '_sx', level_of(link))} }})"
    )


def campaign_links(actor: str, shared: str = SHARED) -> str:
    """Cypher list of the links the campaign of ``actor`` rests on: of its evidence links to a malware (``link_counts``)
    those of the least restrictive level among them (2026-12-24, module docstring), so ``links_level`` of the list is
    the campaign's level. Empty when the actor has no evidence."""
    links = (
        f"[({actor})<-[_ev:ATTRIBUTED_TO]-(_em:Malware) WHERE {link_counts('_ev', '_em', shared)} | _ev] + "
        f"[({actor})-[_ev:USES_MALWARE]->(_em:Malware) WHERE {link_counts('_ev', '_em', shared)} | _ev]"
    )
    least = f"apoc.coll.min([_ll IN _al | {link_level('_ll')}])"
    kept = f"[_cl IN _al WHERE {link_level('_cl')} = _lv]"
    return f"[_al IN [{links}] | [_lv IN [{least}] | {kept}][0]][0]"


def malware_of(links: str) -> str:
    """Cypher list of the malware at the ends of the evidence links ``links`` (``campaign_links``), each once: the
    members of the campaign."""
    end = "CASE type(_ml) WHEN 'USES_MALWARE' THEN endNode(_ml) ELSE startNode(_ml) END"
    return f"apoc.coll.toSet([_ml IN {links} | {end}])"


def links_of(links: str, malware: str) -> str:
    """Cypher list of those of the evidence links ``links`` that join ``malware``."""
    return f"[_ol IN {links} WHERE {malware} IN [startNode(_ol), endNode(_ol)]]"


def has_evidence(actor: str, shared: str = SHARED) -> str:
    """Cypher predicate: ``actor`` has an evidence link to a malware, at any level (``link_counts``): it has a campaign."""
    return (
        f"(EXISTS {{ MATCH ({actor})<-[_hv:ATTRIBUTED_TO]-(_hm:Malware) WHERE {link_counts('_hv', '_hm', shared)} }} OR "
        f"EXISTS {{ MATCH ({actor})-[_hv:USES_MALWARE]->(_hm:Malware) WHERE {link_counts('_hv', '_hm', shared)} }})"
    )


def actor_tags(actor: str) -> str:
    """Cypher list: the ``tags`` of the campaign of ``actor``, the actor's own (``_of_actor``)."""
    return _of_actor(actor, "tags")


def actor_aliases(actor: str) -> str:
    """Cypher list: the ``aliases`` of the campaign of ``actor``, the actor's own (``_of_actor``)."""
    return f"apoc.coll.toSet([] + {_of_actor(actor, 'aliases')})"


def _of_actor(actor: str, prop: str) -> str:
    """Cypher list: ``prop`` of ``actor``; empty for one of another system's that EdgeGuard had records of and none is
    open (``edgeguard_enriched`` false; 2026-12-27): it can still hold what a restricted or removed record gave. What an
    actor EdgeGuard never had a record of holds is its creator's."""
    return f"CASE WHEN coalesce({actor}.edgeguard_enriched, true) THEN coalesce({actor}.{prop}, []) ELSE [] END"


def indicator_joins(indicator: str, malware: str, links: str, shared: str = SHARED, level: str = str(OPEN_RANK)) -> str:
    """Cypher predicate: ``indicator``, which ``INDICATES`` the member ``malware``, joins the campaign that rests on the
    evidence links ``links`` (``campaign_links``) through it: the indicator ``INDICATES`` no shared malware, or one of
    those links to the member counts for it (``counts_for``)."""
    joined = f"{malware} IN [startNode(_jv), endNode(_jv)] AND {report_scoped('_jv', indicator)}"
    return f"(NOT {indicates_shared(indicator, shared, level)} OR any(_jv IN {links} WHERE {joined}))"


def indicator_paths(indicator: str, actor: str, links: str, shared: str = SHARED, level: str = str(OPEN_RANK)) -> str:
    """Cypher list of the paths from ``indicator`` to ``actor`` through a member malware, each as
    ``[INDICATES link, evidence link]``: the first within the campaign level ``level``, the second one of the evidence
    links ``links`` the campaign rests on (``campaign_links``) that counts for the indicator."""
    where = f"{rank('_xi.tlp')} <= {level} AND _xa IN {links} AND {counts_for('_xa', indicator, shared, level)}"
    return (
        f"[({indicator})-[_xi:INDICATES]->(_xm:Malware)-[_xa:ATTRIBUTED_TO]->({actor}) WHERE {where} | [_xi, _xa]] + "
        f"[({indicator})-[_xi:INDICATES]->(_xm:Malware)<-[_xa:USES_MALWARE]-({actor}) WHERE {where} | [_xi, _xa]]"
    )


def has_active_candidate(members: str, links: str, level: str, shared: str = SHARED) -> str:
    """Cypher predicate: an active indicator counts for the campaign that rests on the evidence links ``links``, through
    one of its members ``members`` (``malware_of``): the builder builds the campaign, and one that exists is active."""
    return (
        f"any(_am IN {members} WHERE EXISTS {{ MATCH (_am)<-[_cx:INDICATES]-(_ci:Indicator) WHERE _ci.active = true "
        f"AND {indicator_within('_ci', '_cx', level)} AND {indicator_joins('_ci', '_am', links, shared, level)} }})"
    )


def candidates(members: str, links: str, level: str, shared: str = SHARED) -> str:
    """Cypher clauses: one row per malware of the list ``members`` and indicator ``i`` that counts for the campaign that
    rests on the evidence links ``links`` through it, active or not (``i`` null for a member without one). The builder and
    check 18d read them."""
    return (
        f"UNWIND {members} AS _member OPTIONAL MATCH (_member)<-[_ix:INDICATES]-(i:Indicator) "
        f"WHERE {indicator_within('i', '_ix', level)} AND {indicator_joins('i', '_member', links, shared, level)} "
    )


def seen_dates(indicator: str, level: str) -> str:
    """Cypher list of ``{f, l}``: the seen dates of the records of ``indicator`` within the campaign level ``level``
    (``indicator_seen_dates.served_dates``), so no date of a restricted record reaches an open campaign."""
    return single_quoted(indicator_seen_dates.served_dates(indicator, level))


def edge_within(edge: str, level: str) -> str:
    """Cypher predicate: every record of the ``SOURCED_FROM`` edge ``edge`` is within the campaign level ``level``
    (``indicator_seen_dates.whole_edge_within``)."""
    return single_quoted(indicator_seen_dates.whole_edge_within(edge, level))


def is_date(value: str) -> str:
    """Cypher predicate: ``value`` is a date with a time zone, as every EdgeGuard writer stores one."""
    return f"{value} IS :: ZONED DATETIME NOT NULL"


def dated(keep: str, level: str, campaign: str) -> str:
    """Cypher clauses: ``i_first`` and ``i_last``, the first and last seen date of the indicator ``i`` of each row
    (``indicator_seen_dates``; over its records first, then the fallback on the node), beside the variables ``keep``.
    Null for an indicator that never counted for ``campaign``: it is not active, and no ``retired_at`` says that it expired
    since the campaign was built. A value that is no date with a time zone is left out: a partner may store a text on
    its own indicator or link, which no comparison and no ``truncate`` takes."""
    first, last = indicator_seen_dates.first_seen("_rf", "i"), indicator_seen_dates.last_seen("_rl", "i")
    return (
        f"WITH {keep}, i, CASE WHEN i IS NULL THEN [] ELSE {seen_dates('i', level)} END AS _dates "
        f"WITH {keep}, i, apoc.coll.min([_d IN _dates WHERE {is_date('_d.f')} | _d.f]) AS _rf, "
        f"apoc.coll.max([_d IN _dates WHERE {is_date('_d.l')} | _d.l]) AS _rl "
        f"WITH {keep}, i, {first} AS _first, {last} AS _last, "
        f"coalesce(i.active = true, false) OR coalesce(i.retired_at >= {campaign}.created_at, false) AS _counted "
        f"WITH {keep}, i, CASE WHEN _counted AND {is_date('_first')} THEN _first END AS i_first, "
        f"CASE WHEN _counted AND {is_date('_last')} THEN _last END AS i_last "
    )


def date_given(campaign: str, prop: str, value: str) -> str:
    """Cypher aggregate, a boolean: whether some row's date ``value`` (``i_first`` or ``i_last`` of ``dated``) is, to the
    second, the date ``prop`` stored on ``campaign``. A stored date that
    no indicator of the campaign gives any more came from evidence that is gone or above the campaign's level."""
    stored = f"{campaign}.{prop}"
    both = f"{value} IS NOT NULL AND {is_date(stored)}"
    same = f"datetime.truncate('second', {value}) = datetime.truncate('second', {stored})"
    # A CASE in a CASE: ``truncate`` raises on a null or a text, and AND does not stop at its first false operand.
    return f"coalesce(max(CASE WHEN {both} THEN CASE WHEN {same} THEN 1 END END) = 1, false)"


def date_left(campaign: str, prop: str, value: str, active: str = "false") -> str:
    """Cypher aggregate: the date that replaces one no indicator gives any more (``date_given``): the earliest
    (``first_seen``) or latest ``value`` of the indicators that are ``active``, and of the expired ones whose date lies
    within the stored one. An expired indicator outside it joined after it expired (the dates only widen), so its date
    would be one the campaign never had; it is taken only when no other indicator is left. Null when none is left that
    has a date (``dated``)."""
    pick, beyond = ("min", "<") if prop == "first_seen" else ("max", ">")
    return f"coalesce({pick}(CASE WHEN {active} OR NOT {value} {beyond} {campaign}.{prop} THEN {value} END), {pick}({value}))"


def evidence_types(links: str) -> str:
    """Cypher: the relationship types of the links in the list ``links``, each once, sorted, so
    the value does not depend on the order the links were read in."""
    return f"apoc.coll.sort(apoc.coll.toSet([_et IN {links} | type(_et)]))"


# 2026-11-06: the characters by which spellings of one malware name differ ("cobalt strike" and
# "cobaltstrike", "lumma stealer" and "lummastealer", "winos4.0" and "winos 4.0"): names equal without
# them are one malware when the actors are counted. On the 730-day graph of 2026-11-03 six shared families
# had such a spelling linked to actors of its own (cobaltstrike, gh0strat, lummastealer, netsupportrat,
# quasar rat, valley rat), and the indicators of a campaign could be all of one of them.
MALWARE_NAME_SEPARATORS: Tuple[str, ...] = (" ", "-", "_", ".")


def malware_key(name: str) -> str:
    """Cypher: the malware name ``name`` lower-cased and without ``MALWARE_NAME_SEPARATORS``. It holds
    quotes, so only ``SHARED_MALWARE_QUERY`` reads it, never a statement of ``apoc.periodic.iterate``."""
    key = f"toLower({name})"
    for separator in MALWARE_NAME_SEPARATORS:
        key = f"replace({key}, '{separator}', '')"
    return key


def open_tlp(link: str) -> str:
    """Cypher predicate (2026-11-28): the link ``link`` is at an open TLP: it has no ``tlp``, or one of
    ``report_records.PUBLIC_TLP`` (white, clear, green), compared without case. Amber, amber+strict, red and any other
    value are not open. A link's ``tlp`` is the least level of its assertions (``link_tlp``), so a restricted claim on a
    link an open source asserts leaves it open. The API readers (``query_api``, ``alert_processor``, ``graphql_api``)
    gate links and campaigns with it, a node variable in place of a link."""
    levels = ", ".join(f"'{level}'" for level in sorted(PUBLIC_TLP))
    return f"({link}.tlp IS NULL OR toLower(toString({link}.tlp)) IN [{levels}])"


# 2026-11-06: the shared malware, those with an evidence link from at least ``$min_actors`` distinct
# actors (both link types and every source together; an actor with both links counts once; the names
# of one ``malware_key`` together), most shared first, then by name. ``$min_actors`` 0 (the rule off)
# gives none. One row: ``malware``, a list of ``{name, names, open_names, actors}`` (``name`` the first of
# ``names``, ``open_names`` those of open nodes, for the log); ``shared_malware_names`` gives the ``$shared_malware`` of every other statement here.
# 2026-11-28: only open links between open nodes count (``open_tlp``), so a restricted claim does not change which
# malware are shared, and with them the members, counts, dates and sector labels of the campaigns that carry no TLP.
# The ``names`` of a shared key are those of every Malware node with that key, read after the count and without its
# links, so a spelling that only a restricted claim reaches is shared with its family.
SHARED_MALWARE_QUERY = (
    "MATCH (a:ThreatActor) WHERE " + open_tlp("a") + " "
    "UNWIND [(a)<-[_sl:ATTRIBUTED_TO]-(_sm:Malware) WHERE " + open_tlp("_sl") + " AND " + open_tlp("_sm") + " | _sm] + "
    "[(a)-[_sl:USES_MALWARE]->(_sm:Malware) WHERE " + open_tlp("_sl") + " AND " + open_tlp("_sm") + " | _sm] AS m "
    "WITH a, m.name AS name WHERE name IS NOT NULL "
    "WITH a, " + malware_key("name") + " AS key "
    "WITH key, count(DISTINCT a) AS actors "
    "WHERE $min_actors > 0 AND actors >= $min_actors "
    "MATCH (_sn:Malware) WHERE _sn.name IS NOT NULL AND " + malware_key("_sn.name") + " = key "
    "WITH key, actors, _sn.name AS name, " + open_tlp("_sn") + " AS open ORDER BY name "
    "WITH key, actors, collect(DISTINCT name) AS names, collect(DISTINCT CASE WHEN open THEN name END) AS open_names "
    "WITH names, open_names, actors ORDER BY actors DESC, names[0] "
    "RETURN collect({name: names[0], names: names, open_names: open_names, actors: actors}) AS malware"
)


def shared_malware_names(malware: Optional[Iterable[Mapping[str, Any]]]) -> List[str]:
    """The names of the shared malware of ``SHARED_MALWARE_QUERY``'s ``malware`` (every spelling of
    each), the ``$shared_malware`` of the other statements."""
    names: List[str] = []
    for m in malware or []:
        for name in m.get("names") or [m.get("name")]:
            if name and name not in names:
                names.append(name)
    return names


# 2026-11-06: the evidence links per type (the builder's log line): all of them, those to a shared
# malware (``shared_links``), and of those, the links that count for an indicator of their own
# records (``report_scoped_links``). One row per type that has links.
SHARED_LINKS_QUERY = (
    "CALL { MATCH (m:Malware)-[l:ATTRIBUTED_TO]->(:ThreatActor) RETURN m, l "
    "UNION ALL MATCH (:ThreatActor)-[l:USES_MALWARE]->(m:Malware) RETURN m, l } "
    "WITH m, l, m.name IN $shared_malware AS shared "
    "WITH type(l) AS link_type, shared, CASE WHEN shared THEN EXISTS { MATCH (m)<-[_sx:INDICATES]-(_si:Indicator) WHERE "
    + report_scoped("l", "_si")
    + " AND "
    + indicator_within("_si", "_sx", level_of("l"))
    + " } ELSE false END AS scoped "
    "RETURN link_type, count(*) AS links, sum(CASE WHEN shared THEN 1 ELSE 0 END) AS shared_links, "
    "sum(CASE WHEN scoped THEN 1 ELSE 0 END) AS report_scoped_links ORDER BY link_type"
)

# The actors ``build_campaign_nodes`` builds a campaign for: those with evidence for which an active indicator counts
# (``has_active_candidate``, which the builder reads too), but not one whose campaign a partner created. The baseline
# postcheck counts them (INV-1: such actors and no campaign of EdgeGuard's mean the builder failed). Parameters:
# ``params``.
QUALIFYING_ACTORS_QUERY = (
    "MATCH (a:ThreatActor) WHERE NOT "
    + partner_campaign("a")
    + " AND "
    + has_evidence("a")
    + " WITH a, "
    + campaign_links("a")
    + " AS _links WITH a, _links, "
    + malware_of("_links")
    + " AS _members, "
    + links_level("_links")
    + " AS _level WHERE "
    + has_active_candidate("_members", "_links", "_level")
    + " RETURN count(a) AS qualifying_actors"
)

# 2026-11-06: the shared-malware rule each EdgeGuard campaign was built with (``build_campaign_nodes``
# records ``c.shared_malware_actors`` and ``c.shared_malware`` at the end of a run), one row per rule
# with its number of campaigns; ``min_actors`` null for the campaigns without one (built before).
RECORDED_SHARED_MALWARE_QUERY = (
    "MATCH (c:Campaign) WHERE c.edgeguard_managed = true "
    "WITH c.shared_malware_actors AS min_actors, c.shared_malware AS names, count(c) AS campaigns "
    "RETURN min_actors, names, campaigns ORDER BY campaigns DESC"
)

# Acceptance (``scripts/verify_fresh_baseline.py``): every malware EdgeGuard linked to a campaign has one of the
# links the campaign rests on (``campaign_links``; ``build_campaign_nodes`` Step 0c removes the others).
# 2026-11-06: judged with the shared malware the campaign's build recorded (``$shared_malware``, the
# list when the check runs, for a campaign without one). One EdgeGuard linked to a campaign it did not create has no
# evidence, here and in the next check.
MALWARE_MEMBERSHIP_CHECK_QUERY = (
    "MATCH (m:Malware)-[r:PART_OF_CAMPAIGN]->(c:Campaign) WHERE r.edgeguard_managed = true "
    "WITH c, collect(m) AS linked OPTIONAL MATCH (a:ThreatActor {name: c.actor_name}) WHERE c.edgeguard_managed = true "
    "WITH linked, CASE WHEN a IS NULL THEN [] ELSE "
    + malware_of(campaign_links("a", recorded_shared_malware("c")))
    + " END AS members "
    "RETURN sum(size(linked)) AS malware_links, "
    "sum(size([m IN linked WHERE NOT m IN members])) AS without_evidence"
)

# Acceptance (2026-11-06): every indicator EdgeGuard linked to a campaign has a path to the campaign's actor
# through one of the links the campaign rests on that counts for it (``indicator_paths``; ``build_campaign_nodes``
# Step 3a links only such indicators, Step 0c removes the rest), judged as the malware members are. 2026-12-24:
# ``above_level``: the members whose own level is above the campaign's, or that no ``INDICATES`` link within it joins.
INDICATOR_MEMBERSHIP_CHECK_QUERY = (
    "MATCH (i:Indicator)-[r:PART_OF_CAMPAIGN]->(c:Campaign) WHERE r.edgeguard_managed = true "
    "WITH c, collect(i) AS _linked, " + level_of("c") + " AS _cl "
    "OPTIONAL MATCH (a:ThreatActor {name: c.actor_name}) WHERE c.edgeguard_managed = true "
    "WITH c, a, _linked, _cl, CASE WHEN a IS NULL THEN [] ELSE "
    + campaign_links("a", recorded_shared_malware("c"))
    + " END AS _links UNWIND _linked AS i "
    "RETURN count(*) AS indicator_links, "
    "sum(CASE WHEN a IS NULL THEN 1 WHEN size("
    + indicator_paths("i", "a", "_links", recorded_shared_malware("c"), "_cl")
    + ") = 0 THEN 1 ELSE 0 END) AS without_evidence, "
    "sum(CASE WHEN NOT EXISTS { MATCH (i)-[_ai:INDICATES]->(:Malware) WHERE "
    + indicator_within("i", "_ai", "_cl")
    + " } THEN 1 ELSE 0 END) AS above_level"
)

# Acceptance: no campaign EdgeGuard built exists without evidence (its actor gone, or without a link
# that is campaign evidence; Step 0 deletes such campaigns), each has the RUNS of its actor, and no
# RUNS EdgeGuard wrote comes from an actor that is not the campaign's or has no evidence (Step 0b removes them), judged
# as the malware members are (the RUNS by the list of the campaign it ends at).
CAMPAIGN_EVIDENCE_CHECK_QUERY = (
    "MATCH (c:Campaign) WHERE c.edgeguard_managed = true "
    "WITH count(c) AS campaigns, "
    "sum(CASE WHEN NOT EXISTS { MATCH (a:ThreatActor {name: c.actor_name}) WHERE "
    + has_evidence("a", shared=recorded_shared_malware("c"))
    + " } THEN 1 ELSE 0 END) AS without_evidence, "
    "sum(CASE WHEN NOT EXISTS { MATCH (:ThreatActor {name: c.actor_name})-[:RUNS]->(c) } THEN 1 ELSE 0 END) "
    "AS without_runs "
    "RETURN campaigns, without_evidence, without_runs, "
    "COUNT { MATCH (a:ThreatActor)-[rr:RUNS]->(rc:Campaign) WHERE rr.edgeguard_managed = true AND NOT ("
    + own_campaign_of("a", "rc")
    + " AND "
    + has_evidence("a", shared=recorded_shared_malware("rc"))
    + ") } AS runs_without_evidence"
)


def _states_its_links(campaign_link: str, links: str) -> str:
    """Cypher predicate: ``campaign_link`` has the ``tlp`` that ``links`` give (``links_tlp``), and none of its ``sources``,
    ``source_refs`` and ``misp_event_ids`` is one that no link of ``links`` names, in the form the builder writes
    them (text, and the event ids of ``capped_event_ids``)."""
    lists = " AND ".join(
        f"all(_sv IN coalesce({campaign_link}.{prop}, []) WHERE any(_sl IN {links} WHERE _sv IN "
        f"[_so IN [] + coalesce(_sl.{prop}, []) | toString(_so)]))"
        for prop in ("sources", "source_refs")
    )
    named = capped_event_ids(f"reduce(_su = [], _sl IN {links} | _su + coalesce(_sl.misp_event_ids, []))")
    events = f"any(_se IN [{named}] WHERE all(_sv IN coalesce({campaign_link}.misp_event_ids, []) WHERE _sv IN _se))"
    return f"(coalesce({campaign_link}.tlp, '') = coalesce({links_tlp(links)}, '') AND {lists} AND {events})"


# Acceptance (2026-12-24, check 18d): each campaign EdgeGuard built has the ``tlp`` its evidence gives, the count and the
# zones of the active indicators that count for it (``active`` while there is one), the count of its malware, the tags and
# aliases of its actor, and dates that one of its indicators gives, active or expired since the campaign was built, from
# records within its level, and no narrower than those of the active ones. Each malware that is evidence is linked to it,
# and so is an indicator when one counts; its RUNS and malware links have the ``tlp`` of the links they rest on and name
# no source, report or event that those do not (``links``). ``changed_since``: campaigns with an indicator written after
# the build stamped them, which are not judged. A link, a name or tag of the actor, or an indicator that a sync changed or
# removed since the build reads as a difference, so the check is for a graph whose enrichment ran after its last sync.
CAMPAIGN_AGGREGATES_CHECK_QUERY = (
    "MATCH (c:Campaign) WHERE c.edgeguard_managed = true MATCH (a:ThreatActor {name: c.actor_name}) WHERE "
    + has_evidence("a", shared=recorded_shared_malware("c"))
    + " WITH DISTINCT c, a "
    "WITH c, a, "
    + campaign_links("a", recorded_shared_malware("c"))
    + " AS _links WITH c, a, _links, "
    + malware_of("_links")
    + " AS _members, "
    + links_level("_links")
    + " AS _level "
    "WITH c, _links, _members, _level, coalesce(c.tlp, '') <> coalesce("
    + links_tlp("_links")
    + ", '') AS level, NOT coalesce(c.malware_count = size(_members), false) AS members, "
    "NOT coalesce(c.tags = " + actor_tags("a") + " AND c.aliases = " + actor_aliases("a") + ", false) AS named, "
    "any(_m IN _members WHERE NOT EXISTS { MATCH (_m)-[:PART_OF_CAMPAIGN]->(c) }) "
    "OR EXISTS { MATCH (a)-[_cr:RUNS]->(c) WHERE _cr.edgeguard_managed = true AND NOT "
    + _states_its_links("_cr", "_links")
    + " } OR EXISTS { MATCH (_cm:Malware)-[_cr:PART_OF_CAMPAIGN]->(c) WHERE _cr.edgeguard_managed = true AND NOT "
    + _states_its_links("_cr", links_of("_links", "_cm"))
    + " } AS linked "
    + candidates("_members", "_links", "_level", recorded_shared_malware("c"))
    + "WITH DISTINCT c, _level, level, members, named, linked, i "
    + dated("c, _level, level, members, named, linked", "_level", "c")
    + "WITH c, level, members, named, linked, i, i_first, i_last, coalesce(i.active = true, false) AS _on "
    "WITH c, level, members, named, linked, count(CASE WHEN _on THEN i END) AS n, "
    "apoc.coll.sort(apoc.coll.toSet(apoc.coll.flatten(collect(CASE WHEN _on THEN coalesce(i.zone, []) END)))) AS zones, "
    "min(CASE WHEN _on THEN i_first END) AS first, max(CASE WHEN _on THEN i_last END) AS last, "
    + date_given("c", "first_seen", "i_first")
    + " AS first_given, "
    + date_given("c", "last_seen", "i_last")
    + " AS last_given, count(i_first) AS firsts, count(i_last) AS lasts, "
    "max(CASE WHEN " + is_date("i.last_updated") + " THEN i.last_updated END) AS touched "
    "WITH c, level, members, named, linked OR (n > 0 AND NOT EXISTS { MATCH (:Indicator)-[:PART_OF_CAMPAIGN]->(c) }) "
    "AS linked, coalesce(touched > c.last_updated, false) AS changed, "
    "NOT coalesce(c.indicator_count = n, false) AS counted, "
    "NOT coalesce(c.zone = zones, false) AS zoned, NOT coalesce(c.active = (n > 0), false) AS activity, "
    "CASE WHEN firsts = 0 THEN c.first_seen IS NOT NULL "
    "ELSE NOT first_given OR coalesce(c.first_seen > first, false) END "
    "OR CASE WHEN lasts = 0 THEN c.last_seen IS NOT NULL "
    "ELSE NOT last_given OR coalesce(c.last_seen < last, false) END AS dated "
    "WITH c, changed, CASE WHEN changed THEN [] ELSE [_x IN [[level, 'level'], [counted, 'indicator_count'], "
    "[members, 'malware_count'], [zoned, 'zone'], [activity, 'active'], [dated, 'dates'], [named, 'names'], "
    "[linked, 'links']] WHERE _x[0] | _x[1]] END AS wrong "
    "ORDER BY c.name "
    "RETURN count(c) AS campaigns, sum(CASE WHEN changed THEN 1 ELSE 0 END) AS changed_since, "
    "sum(CASE WHEN size(wrong) > 0 THEN 1 ELSE 0 END) AS differing, "
    "collect(CASE WHEN size(wrong) > 0 THEN {campaign: c.name, differs: wrong} END)[0..5] AS examples"
)
