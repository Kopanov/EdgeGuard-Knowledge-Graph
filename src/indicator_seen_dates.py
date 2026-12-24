"""Seen dates of an indicator: when it is first and last known to have been reported (2026-10-25).

An indicator's dates live on its ``SOURCED_FROM`` edges, one per source (``docs/TIMESTAMPS.md``):

* ``r.source_reported_first_at`` / ``r.source_reported_last_at``, the source's own first-seen and
  last-seen claims, from the sources on the reliable first-seen allowlist only
  (``source_truthful_timestamps``; OTX is not on it, so an OTX edge has neither);
* ``r.last_reported_at``, the source's latest report of the indicator, on every indicator edge the
  MISP -> Neo4j sync writes (the one writer of an indicator's ``SOURCED_FROM`` edges; an alert writes
  none): the source's own last-report date capped at the MISP record time, or the MISP record time
  when the source gave none (``indicator_aging``);
* ``r.last_recorded_at``, the MISP record time of the source's latest record, on the same edges.
  The edge does not store which kind of date its report is; a report earlier than the record time
  is the source's own date (the two are equal only when the source's date is the record time
  itself), a report equal to it is the record time.

Reading the claims alone left every indicator without them undated, and a campaign whose indicators
all came from OTX took EdgeGuard's import time as its first and last seen. The seen dates read
every edge:

* first seen: per edge, the source's first-seen claim, else its latest report; the earliest over the
  edges, and never later than the indicator's ``first_imported_at`` (EdgeGuard has had the indicator
  since then, from a source or an alert, while an edge keeps only the source's latest report, which
  a later report moves past the import); ``first_imported_at`` when no edge dates it.
* last seen: per edge, the source's own date (2026-11-02): its last-seen claim, else its latest
  report when that is a date the source gave, else its first-seen claim, else its latest report
  (the MISP record time); the latest over the edges; ``last_updated`` only when no edge dates the
  indicator (one no source reported, such as an indicator an alert created). A feed that sends no
  last-seen date (MalwareBazaar, SSL Blacklist, often ThreatFox) has the MISP record time, the time
  of the push, as the latest report of every item; its first-seen claim dates such an edge instead.

The indicator's own ``last_reported_at`` is not a fallback: every writer records the same report on
that source's edge (the sync's batch write in the same statement), so it is the latest of its edges'
reports, and an indicator without a dated edge has none.

The campaign build (``enrichment_jobs.build_campaign_nodes``) and the alert enrichment
(``alert_processor``) read the definition from this module, so they cannot use different ones. The
campaign build also takes its sample of up to 100 indicators by the per-edge last date
(``sample_date``, 2026-11-02), so the sample and the campaign dates follow one definition. The
STIX export does not for indicators: their ``x_edgeguard_*_seen_at_source`` properties are the
sources' claims only, and ``valid_from`` without a first-seen claim stays ``first_imported_at``; a
Campaign SDO carries the campaign's dates (``stix_exporter``).

The API and the campaigns read the dates of an indicator from the records within a TLP level only (2026-12-24,
``served_dates``): the open ones for a reader, those within the campaign's level for a campaign.

Standard library only (the modules it reads the levels and the record entries from import nothing else when they are
loaded); the fragments contain no quotes, but for ``served_dates``.
"""

from __future__ import annotations

import link_tlp
from link_records import RECORD_TLPS, cypher_entries_of_form
from relationship_provenance import level_rank, record_entry_rank
from report_records import TLP_RANK


def edge_first(rel: str) -> str:
    """Cypher: the first-report date the ``SOURCED_FROM`` edge ``rel`` gives: the source's first-seen
    claim, else its latest report."""
    return f"coalesce({rel}.source_reported_first_at, {rel}.last_reported_at)"


def edge_last(rel: str) -> str:
    """Cypher: the last-report date the ``SOURCED_FROM`` edge ``rel`` gives, by the source's own dates:
    its last-seen claim; else its latest report when that is earlier than the edge's MISP record time
    (then it is a date the source gave); else its first-seen claim; else its latest report (the MISP
    record time, or the report of an edge without a record time). A null comparison (an edge
    without ``last_recorded_at``) passes to the next date."""
    return (
        f"coalesce({rel}.source_reported_last_at, "
        f"CASE WHEN {rel}.last_reported_at < {rel}.last_recorded_at THEN {rel}.last_reported_at END, "
        f"{rel}.source_reported_first_at, {rel}.last_reported_at)"
    )


def first_seen(edges_first: str, indicator: str) -> str:
    """Cypher: the first seen date of ``indicator``. ``edges_first`` names a variable that holds the
    earliest ``edge_first`` over its edges (null when no edge dates it); the result is never later
    than the indicator's ``first_imported_at``, which it is when no edge dates it."""
    return (
        f"CASE WHEN {edges_first} IS NULL OR {indicator}.first_imported_at < {edges_first} "
        f"THEN {indicator}.first_imported_at ELSE {edges_first} END"
    )


def last_seen(edges_last: str, indicator: str) -> str:
    """Cypher: the last seen date of ``indicator``. ``edges_last`` names a variable that holds the
    latest ``edge_last`` over its edges; ``last_updated`` when no edge dates the indicator."""
    return f"coalesce({edges_last}, {indicator}.last_updated)"


def sample_date(edges_last: str, indicator: str) -> str:
    """Cypher: the date by which the campaign build orders an indicator for its sample, newest first
    (2026-11-02). ``edges_last`` names a variable that holds the latest ``edge_last`` over its edges;
    ``first_imported_at`` when no edge dates the indicator (``last_updated`` moves with every write,
    so it would put each node a sync just rewrote first)."""
    return f"coalesce({edges_last}, {indicator}.first_imported_at)"


def _record_within(record: str, level: str) -> str:
    """Cypher predicate: the record entry *record* (a map, bound to ``_sd_m``) counts within *level* (``served_dates``)."""
    label = link_tlp.REPORT_LABELS[link_tlp.OTX_FEED]  # the one report feed that names indicators
    unknown_counts = f"{level} >= {TLP_RANK[link_tlp.UNKNOWN_TLP_GATES_AS]}"
    held_back = (
        f'_sd_f STARTS WITH "{link_tlp.OTX_REF_PREFIX}" AND NOT EXISTS {{ MATCH (_sd_p:{label}) '
        f"WHERE _sd_p.record_ref = _sd_f AND {level_rank('_sd_p.tlp')} <= {level} }} "
        f"AND EXISTS {{ MATCH (_sd_n:{label}) }} "
        f"AND NOT ({unknown_counts} AND NOT EXISTS {{ MATCH (_sd_u:{label}) WHERE _sd_u.record_ref = _sd_f }})"
    )
    return f"{record_entry_rank(record)} <= {level} AND none(_sd_f IN {record}.r WHERE {held_back})"


def _records(edge: str) -> str:
    """Cypher list: the record entries of the item edge *edge*, each as a map."""
    entries = cypher_entries_of_form(f"{edge}.{RECORD_TLPS}", "_sd_q", RECORD_TLPS)
    return f"[_sd_t IN {entries} | apoc.convert.fromJsonMap(_sd_t)]"


def _bare_within(edge: str, level: str) -> str:
    """Cypher predicate: the item edge *edge*, which has no record entries, counts within *level*."""
    return f"{edge}.link_facts IS NULL AND {level_rank(f'{edge}.tlp')} <= {level}"


def served_dates(node: str, level: str = str(TLP_RANK["green"])) -> str:
    """Cypher list of maps ``{f, l}``: the first and last seen date of each record of the indicator *node* within
    *level* (a rank, never below green's: the open records by default), for a reader without the levels map (build spec
    S5-11). A record is within it by its own level (at least amber when it is closed) and by the level of each report it
    cites (amber when the feed has report nodes and none for it). An item edge without entries counts as one record at
    the edge's level, with the dates of ``edge_first`` and ``edge_last``. Binds ``ENTRY_PARAMS``."""
    dated = (
        f"[_sd_m IN {_records('_sd_e')} WHERE {_record_within('_sd_m', level)} "
        "| {f: datetime(_sd_m.fs), l: datetime(_sd_m.ls)}]"
    )
    bare = (
        f"CASE WHEN {_bare_within('_sd_e', level)} "
        f"THEN [{{f: {edge_first('_sd_e')}, l: {edge_last('_sd_e')}}}] ELSE [] END"
    )
    return (
        f"reduce(_sd_a = [], _sd_e IN [({node})-[_sd_s:SOURCED_FROM]->(:Source) | _sd_s] | _sd_a + "
        f"CASE WHEN _sd_e.{RECORD_TLPS} IS NOT NULL THEN {dated} ELSE {bare} END)"
    )


def whole_edge_within(edge: str, level: str) -> str:
    """Cypher predicate: every record of the item edge *edge* counts within *level* (``served_dates`` leaves none out),
    so the dates on the edge itself are those of these records. Binds ``ENTRY_PARAMS``."""
    return (
        f"CASE WHEN {edge}.{RECORD_TLPS} IS NULL THEN {_bare_within(edge, level)} "
        f"ELSE size([_sd_m IN {_records(edge)} WHERE {_record_within('_sd_m', level)} | 1]) "
        f"= size({edge}.{RECORD_TLPS}) END"
    )
