"""The seen dates of an indicator (2026-10-25, ``indicator_seen_dates``): the statements that read them.

An indicator's ``SOURCED_FROM`` edges carry the sources' own first-seen / last-seen claims only for
the sources on the reliable first-seen allowlist (never OTX), and every source's latest report
(``r.last_reported_at``). The campaign build read the claims alone, so a campaign whose indicators
all came from OTX took EdgeGuard's import time as its first and last seen. The seen dates take per edge the claim, else the latest report; the
first seen date is never later than the indicator's first import; the indicator's own times only
when no edge dates it. The campaign build and the alert enrichment read the one definition.

2026-11-02: an edge's last date is the source's own date first: the last-seen claim, else the latest
report when it is earlier than the edge's MISP record time (then the source dated it), else the
first-seen claim, else the latest report (the record time). A feed that sends no last-seen date
(MalwareBazaar, SSL Blacklist, often ThreatFox) has the record time, the time of the push, as the
report of every item, which put its items above indicators their sources reported later in the
campaign sample and gave campaigns a last seen no source reported. The sample takes the same last date
(``sample_date``), so the sample and the campaign dates follow one definition.

Here: the fragments and the statements that carry them, without a database. What the dates come out
as on a real Neo4j (an OTX-only campaign written through the sync's write path, a report after the
first import, the guards of a stored campaign, the alert enrichment) is checked in
``tests/test_campaign_seen_dates_neo4j.py``.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from unittest.mock import MagicMock

SRC = Path(__file__).resolve().parent.parent / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from stub_cleanup import clear_graphql_api_magicmock_stubs  # noqa: E402

# tests/test_graphql_api.py replaces neo4j_client (and neo4j) with MagicMocks when it is collected first;
# enrichment_jobs and alert_processor, which bind names of both at import, are then imported afresh.
if any(isinstance(m, MagicMock) for k, m in list(sys.modules.items()) if k == "neo4j_client" or k.startswith("neo4j")):
    clear_graphql_api_magicmock_stubs()
    sys.modules.pop("enrichment_jobs", None)

import campaign_evidence  # noqa: E402
import indicator_seen_dates  # noqa: E402

FIRST_CLAIM = "coalesce(r.source_reported_first_at, r.last_reported_at)"
# 2026-11-02: the source's own date first; the latest report only when it is the source's date
# (earlier than the record time), the first-seen claim before the record time.
LAST_DATE = (
    "coalesce(r.source_reported_last_at, "
    "CASE WHEN r.last_reported_at < r.last_recorded_at THEN r.last_reported_at END, "
    "r.source_reported_first_at, r.last_reported_at)"
)


def _flat(statement: str) -> str:
    return " ".join(statement.split())


def _recording_session(rows_for):
    """A session that records every statement; ``rows_for(query)`` gives the record ``single()``
    returns (None for a statement the caller does not answer)."""
    statements = []
    session_kwargs = []

    def run(query, *args, **kwargs):
        statements.append(query)
        result = MagicMock()
        result.single.return_value = rows_for(query)
        result.__iter__ = lambda _self: iter([])
        return result

    session = MagicMock()
    session.run = run
    session.__enter__ = lambda s: s
    session.__exit__ = lambda *a: False

    def open_session(**kwargs):
        session_kwargs.append(kwargs)
        return session

    driver = MagicMock()
    driver.session.side_effect = open_session
    return driver, statements, session_kwargs


class TestFragments:
    def test_each_edge_gives_the_first_seen_claim_else_the_latest_report(self):
        assert indicator_seen_dates.edge_first("r") == FIRST_CLAIM

    def test_each_edge_gives_the_source_s_own_last_date_before_the_record_time(self):
        assert indicator_seen_dates.edge_last("r") == LAST_DATE
        assert indicator_seen_dates.edge_last("_sf") == LAST_DATE.replace("r.", "_sf.")

    def test_the_sample_falls_back_to_the_first_import_not_the_last_write(self):
        assert indicator_seen_dates.sample_date("e", "i") == "coalesce(e, i.first_imported_at)"

    def test_the_first_seen_date_is_never_later_than_the_first_import(self):
        assert indicator_seen_dates.first_seen("x", "i") == (
            "CASE WHEN x IS NULL OR i.first_imported_at < x THEN i.first_imported_at ELSE x END"
        )

    def test_the_last_seen_date_falls_back_to_the_last_write_only_without_a_dated_edge(self):
        assert indicator_seen_dates.last_seen("y", "i") == "coalesce(y, i.last_updated)"

    def test_the_fragments_contain_no_quotes(self):
        for fragment in (
            indicator_seen_dates.edge_first("r"),
            indicator_seen_dates.edge_last("r"),
            indicator_seen_dates.first_seen("x", "i"),
            indicator_seen_dates.last_seen("y", "i"),
            indicator_seen_dates.sample_date("e", "i"),
        ):
            assert "'" not in fragment and '"' not in fragment


class TestCampaignBuild:
    def test_step_1_aggregates_the_seen_dates_per_indicator_then_per_campaign(self, monkeypatch):
        import enrichment_jobs

        counts = {
            "campaigns": 0,
            "backfilled": 0,
            "deleted": 0,
            "names": [],
            "links": 0,
            "removed": 0,
            "pruned": 0,
            "added": 0,  # 2026-11-02: Step 1b, the campaigns' sector labels
            "malware": [],  # 2026-11-06: the shared malware
            "changed": 0,  # 2026-11-06: Step 0d
            "deactivated": 0,
        }
        driver, statements, _ = _recording_session(lambda q: {**counts, "count": 0})
        client = MagicMock()
        client.driver = driver
        monkeypatch.setattr(enrichment_jobs, "query_pause", lambda: None)
        enrichment_jobs.build_campaign_nodes(client)
        (create,) = [s for s in statements if "MERGE (c:Campaign" in s]
        flat = _flat(create)
        # 2026-12-24: over the indicator's records within the campaign's level (``campaign_evidence.dated``).
        per_indicator = _flat(campaign_evidence.dated("a, malware_list, _sc", "_level", "_sc"))
        assert (
            "WITH a, malware_list, _sc, i, CASE WHEN _rf IS NULL OR i.first_imported_at < _rf "
            "THEN i.first_imported_at ELSE _rf END AS _first, coalesce(_rl, i.last_updated) AS _last"
        ) in per_indicator
        assert per_indicator.endswith(
            "i, CASE WHEN _counted AND _first IS :: ZONED DATETIME NOT NULL THEN _first END AS i_first, "
            "CASE WHEN _counted AND _last IS :: ZONED DATETIME NOT NULL THEN _last END AS i_last"
        )
        edge = [d.replace("r.", "_sd_e.") for d in (FIRST_CLAIM, LAST_DATE)]
        assert f"THEN [{{f: {edge[0]}, l: {edge[1]}}}] ELSE [] END" in per_indicator, "an edge without record entries"
        per_campaign = (
            "min(CASE WHEN _active THEN i_first END) AS first_seen, max(CASE WHEN _active THEN i_last END) AS last_seen, "
            + campaign_evidence.date_left("_sc", "first_seen", "i_first", "_active")
            + " AS earliest, "
            + campaign_evidence.date_left("_sc", "last_seen", "i_last", "_active")
            + " AS latest"
        )
        assert per_indicator in flat
        assert per_campaign in flat
        # The per-indicator stage comes first (one row per indicator, whatever its number of edges),
        # and both come before the campaign is written.
        assert flat.index(per_indicator) < flat.index(per_campaign) < flat.index("MERGE (c:Campaign")
        # No aggregate reads the claims alone any more.
        assert re.search(r"min\(\s*r\.source_reported_first_at\s*\)", create) is None
        assert re.search(r"max\(\s*r\.source_reported_last_at\s*\)", create) is None
        # The stored values only move earlier / later, while an indicator of the campaign still gives them.
        assert "c.first_seen = CASE WHEN c.first_seen IS NULL OR first_seen < c.first_seen THEN first_seen" in flat
        assert "c.last_seen = CASE WHEN c.last_seen IS NULL OR last_seen > c.last_seen THEN last_seen" in flat

    def test_step_3a_takes_the_sample_by_the_same_last_date(self, monkeypatch):
        """2026-11-02: the sample of up to 100 indicators is ordered by the latest last date of the
        indicator's edges (the definition the campaign's last_seen reads), else its first import, not
        by the node's report time, which is the MISP record time for a feed that sends no last-seen
        date. The tie-break stays value, then type."""
        import enrichment_jobs

        counts = {
            "campaigns": 0,
            "backfilled": 0,
            "deleted": 0,
            "names": [],
            "links": 0,
            "removed": 0,
            "pruned": 0,
            "added": 0,
            "malware": [],  # 2026-11-06: the shared malware
            "changed": 0,  # 2026-11-06: Step 0d
            "deactivated": 0,
        }
        driver, statements, _ = _recording_session(lambda q: {**counts, "count": 0})
        client = MagicMock()
        client.driver = driver
        monkeypatch.setattr(enrichment_jobs, "query_pause", lambda: None)
        enrichment_jobs.build_campaign_nodes(client)
        (link,) = [s for s in statements if "collect(i)[0..100] AS _top" in s]
        flat = _flat(link)
        sample = (
            "WITH DISTINCT c, a, _links, _level, i WITH c, a, _links, _level, i, "
            f"apoc.coll.max([_d IN {campaign_evidence.seen_dates('i', '_level')} "
            "WHERE _d.l IS :: ZONED DATETIME NOT NULL | _d.l]) AS _records_last "
            "WITH c, a, _links, _level, i, [_sd IN [coalesce(_records_last, i.first_imported_at)] "
            "WHERE _sd IS :: ZONED DATETIME NOT NULL][0] AS _sample_date "
            "ORDER BY _sample_date IS NULL, _sample_date DESC, i.value ASC, i.indicator_type ASC "
            "WITH c, a, _links, _level, collect(i)[0..100] AS _top"
        )
        assert sample in flat
        # The node's report time no longer orders the sample.
        assert "i.last_reported_at" not in flat
        # The inner statement is one double-quoted string: the fragments add no quote to it.
        inner = flat.split('"MATCH (c:Campaign) WHERE c.edgeguard_managed = true RETURN c", "', 1)[1].split(
            '", {batchSize', 1
        )[0]
        assert '"' not in inner and sample in inner
        # One definition: Step 1 reads the same dates of the same records.
        (create,) = [s for s in statements if "MERGE (c:Campaign" in s]
        assert campaign_evidence.seen_dates("i", "_level") in _flat(create)


class TestAlertEnrichment:
    INDICATOR = {
        "value": "203.0.113.7",
        "indicator_type": "ipv4",
        "zone": ["global"],
        "confidence_score": 0.5,
        "first_imported_at": "2026-10-22T23:00:00+00:00",
        "last_updated": "2026-10-24T22:00:00+00:00",
    }

    def _enrich(self, row):
        import alert_processor

        driver, statements, session_kwargs = _recording_session(lambda q: row if "RETURN i {" in q else None)
        client = MagicMock()
        client.driver = driver
        processor = alert_processor.AlertProcessor(neo4j_client=client)
        alert = alert_processor.ResilMeshAlert.from_dict(
            {"alert_id": "a-1", "zone": "global", "threat": {"indicator": "203.0.113.7", "type": "ip"}}
        )
        out = processor._enrich_indicator("203.0.113.7", "ipv4", alert, read_only=True)
        return out["enrichment"], statements, session_kwargs

    def test_the_indicator_statement_reads_the_seen_dates(self):
        _, statements, session_kwargs = self._enrich(None)
        (query,) = [s for s in statements if "RETURN i {" in s]
        flat = _flat(query)
        # 2026-12-24 (S5): of the indicator's open records, each with its own dates (``indicator_seen_dates.served_dates``); an
        # item edge without records counts with the edge's, as before.
        assert f"{{f: {FIRST_CLAIM}, l: {LAST_DATE}}}".replace("r.", "_sd_e.") in flat
        assert "UNWIND dates AS d RETURN min(d.f) AS edges_first, max(d.l) AS edges_last" in flat
        assert (
            "CASE WHEN edges_first IS NULL OR i.first_imported_at < edges_first "
            "THEN i.first_imported_at ELSE edges_first END AS first_seen"
        ) in flat
        assert "coalesce(edges_last, i.last_updated) AS last_seen" in flat
        assert not re.search(r"\b(CREATE|MERGE|SET|DELETE|REMOVE)\b", query), "the enrichment only reads"
        import alert_processor

        assert session_kwargs and all(
            kw.get("default_access_mode") == alert_processor.READ_ACCESS for kw in session_kwargs
        )

    def test_the_payload_carries_the_statement_dates_not_the_node_times(self):
        """The statement does the fallback; the payload takes its values as they are (an OTX indicator
        imported on 22 October and reported on 15 April is first and last seen on 15 April)."""
        row = {
            "indicator": dict(self.INDICATOR),
            "first_seen": "2026-04-15T00:00:00+00:00",
            "last_seen": "2026-04-15T00:00:00+00:00",
        }
        enrichment, _, _ = self._enrich(row)
        assert enrichment["first_seen"] == "2026-04-15T00:00:00+00:00"
        assert enrichment["last_updated"] == "2026-04-15T00:00:00+00:00"
