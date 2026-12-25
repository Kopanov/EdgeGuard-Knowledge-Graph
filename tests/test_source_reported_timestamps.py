"""PR (S5) regression pins — source-truthful first_seen / last_seen.

Comprehensive test suite for the audit-driven first_seen restoration:

1. **Helper unit tests** — ``source_truthful_timestamps.extract_source_truthful_timestamps``
   per-source allowlist, three-layer resolution (MISP-native → META JSON →
   None), future-date clamp, malformed-META tolerance.

2. **STIX exporter** — ``valid_from`` no longer leaks 1970 epoch when the
   node has ``first_seen_at_source`` or ``first_imported_at``;
   ``x_edgeguard_*`` extensions added.

3. **Cypher source-grep pins** — the MIN/MAX CASE clauses are present in
   every Cypher template that PR (S5) touched; they survive future
   refactors.

4. **A source whose dates do not count** — OTX dates the pulse, so the
   extractor gives nothing for it.

5. **GraphQL schema pins** — no node type exposes or resolves the dates,
   which are per source and live on the edge.
"""

from __future__ import annotations

import importlib
import inspect
import os
import pkgutil
import sys
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import pytest

_SRC = os.path.join(os.path.dirname(__file__), "..", "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

import collectors  # noqa: E402
import source_registry  # noqa: E402


def _code_only(text: str) -> str:
    """Strip comment-only lines so source-grep pins don't false-match
    historical-fix comments that mention the old patterns."""
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))


# ===========================================================================
# 1. Helper unit tests — source_truthful_timestamps module
# ===========================================================================


def test_reliable_source_allowlist_includes_all_canonical_sources():
    """Every collector whose upstream first-seen field is canonical
    must be on the allowlist. Source-Truth Investigator audit table."""
    from source_truthful_timestamps import is_reliable_first_seen_source

    for src in (
        "nvd",
        "cisa",
        "mitre_attck",
        "mitre",
        "virustotal",
        "vt",
        "abuseipdb",
        "threatfox",
        "urlhaus",
        "feodo_tracker",
        "feodo",
        "ssl_blacklist",
        "abusech_ssl",
        # CISA: collector emits "cisa_kev" via config.SOURCE_TAGS["cisa"];
        # tests + direct callers may use the bare "cisa" form. BOTH must
        # be on the allowlist or the CISA passthrough is dead.
        # Bugbot caught the misalignment in commit ac25b07.
        "cisa_kev",
    ):
        assert is_reliable_first_seen_source(src), f"{src!r} must be on the reliable allowlist"


def _collectors():
    """Every collector of the package except the placeholders, which collect nothing."""
    for module in pkgutil.iter_modules(collectors.__path__):
        loaded = importlib.import_module(f"collectors.{module.name}")
        for name, cls in inspect.getmembers(loaded, inspect.isclass):
            if not name.endswith("Collector") or cls.__module__ != loaded.__name__:
                continue
            takes_writer = "misp_writer" in inspect.signature(cls).parameters
            collector = cls(misp_writer=MagicMock()) if takes_writer else cls()
            if not str(getattr(collector, "source_name", "")).endswith("_placeholder"):
                yield collector


def test_collector_emitted_tags_match_allowlist():
    """The dates of a source count only when the tag its collector writes is one the registry knows: under a renamed
    or unregistered tag every date of the source is dropped, and its items show the import date only."""
    from source_truthful_timestamps import is_reliable_first_seen_source

    tags = {getattr(collector, "tag", None) or collector.source_name for collector in _collectors()}
    registered = {source.canonical_id for source in source_registry.all_sources()}
    assert tags - registered == set(), "a collector writes a tag the registry does not hold"
    assert registered - tags == {"coreideas", "misp_galaxy", "stix_import"}, "imported by hand, no collector"
    # OTX dates the pulse, not the indicator; MISP dates its own records.
    assert {tag for tag in tags if not is_reliable_first_seen_source(tag)} == {"alienvault_otx", "misp"}


def test_unreliable_sources_excluded_from_allowlist():
    """OTX (pulse-publish-date) and MISP-only feeds must be EXCLUDED
    so their wrong-semantic dates don't silently corrupt
    n.first_seen_at_source."""
    from source_truthful_timestamps import is_reliable_first_seen_source

    for src in ("otx", "alienvault_otx", "misp", "sector_feed"):
        assert not is_reliable_first_seen_source(src), (
            f"{src!r} must NOT be on the allowlist — its first_seen field has wrong semantic"
        )


def test_allowlist_check_is_case_insensitive():
    """Operator might pass source_id with different casing."""
    from source_truthful_timestamps import is_reliable_first_seen_source

    assert is_reliable_first_seen_source("NVD")
    assert is_reliable_first_seen_source("  threatfox  ")  # whitespace tolerated
    assert is_reliable_first_seen_source("MITRE_ATTCK")


def test_allowlist_handles_none_and_empty():
    """Defensive: missing source_id must return False, not crash."""
    from source_truthful_timestamps import is_reliable_first_seen_source

    assert not is_reliable_first_seen_source(None)
    assert not is_reliable_first_seen_source("")
    assert not is_reliable_first_seen_source("   ")


def test_extractor_returns_none_for_unreliable_source():
    """OTX is excluded; even if attr.first_seen is populated, return None."""
    from source_truthful_timestamps import extract_source_truthful_timestamps

    attr = {"first_seen": "2026-01-15T00:00:00Z", "last_seen": "2026-04-01T00:00:00Z"}
    fs, ls = extract_source_truthful_timestamps(attr, "otx")
    assert fs is None and ls is None


def test_extractor_layer_1_misp_native_fields():
    """MISP-native attribute.first_seen / last_seen are the lossless
    round-trip path. MISPWriter populates these for every indicator."""
    from source_truthful_timestamps import extract_source_truthful_timestamps

    attr = {
        "first_seen": "2019-01-15T00:00:00+00:00",
        "last_seen": "2026-04-01T00:00:00+00:00",
    }
    fs, ls = extract_source_truthful_timestamps(attr, "nvd")
    assert fs == "2019-01-15T00:00:00+00:00"
    assert ls == "2026-04-01T00:00:00+00:00"


def test_extractor_layer_2_nvd_meta_fallback():
    """When MISP-native is missing, fall back to NVD_META.published /
    last_modified."""
    from source_truthful_timestamps import extract_source_truthful_timestamps

    attr: dict = {}  # no MISP-native fields
    nvd_meta = {"published": "2019-01-15T00:00:00+00:00", "last_modified": "2026-02-01T00:00:00+00:00"}
    fs, ls = extract_source_truthful_timestamps(attr, "nvd", nvd_meta=nvd_meta)
    assert fs == "2019-01-15T00:00:00+00:00"
    assert ls == "2026-02-01T00:00:00+00:00"


def test_extractor_layer_2_threatfox_meta_fallback():
    """ThreatFox uses TF_META.first_seen / last_seen."""
    from source_truthful_timestamps import extract_source_truthful_timestamps

    attr: dict = {}
    tf_meta = {"first_seen": "2025-12-01T00:00:00+00:00", "last_seen": "2026-03-15T00:00:00+00:00"}
    fs, ls = extract_source_truthful_timestamps(attr, "threatfox", tf_meta=tf_meta)
    assert fs == "2025-12-01T00:00:00+00:00"
    assert ls == "2026-03-15T00:00:00+00:00"


def test_extractor_layer_1_takes_precedence_over_layer_2():
    """When BOTH MISP-native AND META are present, MISP-native wins
    (it's the lossless lossless round-trip path; META is fallback only)."""
    from source_truthful_timestamps import extract_source_truthful_timestamps

    attr = {"first_seen": "2019-01-15T00:00:00+00:00"}  # MISP-native
    nvd_meta = {"published": "2025-01-01T00:00:00+00:00"}  # different value
    fs, _ = extract_source_truthful_timestamps(attr, "nvd", nvd_meta=nvd_meta)
    assert fs == "2019-01-15T00:00:00+00:00", "MISP-native must win over META fallback"


def test_extractor_returns_none_when_no_value_anywhere():
    """Reliable source but neither MISP-native nor META has a value →
    return None (signal "we don't know") not synthetic now()."""
    from source_truthful_timestamps import extract_source_truthful_timestamps

    attr: dict = {}
    fs, ls = extract_source_truthful_timestamps(attr, "nvd")
    assert fs is None and ls is None


def test_extractor_clamps_future_dates_to_now():
    """Defensive: a future-dated value (operator clock drift / upstream
    bug) must be clamped to NOW with a warning log."""
    from source_truthful_timestamps import extract_source_truthful_timestamps

    future = (datetime.now(timezone.utc) + timedelta(days=3650)).isoformat()
    attr = {"first_seen": future}
    fs, _ = extract_source_truthful_timestamps(attr, "nvd")
    assert fs is not None
    parsed = datetime.fromisoformat(fs.replace("Z", "+00:00") if fs.endswith("Z") else fs)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    # Should be approximately NOW (within 5 seconds)
    assert (datetime.now(timezone.utc) - parsed).total_seconds() < 5, (
        f"future-dated value must be clamped to NOW; got {fs}"
    )


def test_extractor_passes_through_past_dates():
    """A past date must be returned unchanged — clamp only fires for
    FUTURE dates."""
    from source_truthful_timestamps import extract_source_truthful_timestamps

    past = "2019-01-15T00:00:00+00:00"
    attr = {"first_seen": past}
    fs, _ = extract_source_truthful_timestamps(attr, "nvd")
    assert fs == past, "past dates must pass through unchanged"


# PR (S5) (bugbot LOW): the `extract_from_attribute_json`
# convenience wrapper was unused in production and only exercised by
# these two tests — bugbot flagged it as dead code. The wrapper +
# its tests are removed in the same commit; if a future caller
# needs JSON-comment auto-parsing they can re-add the helper.


# ===========================================================================
# 2. STIX exporter — valid_from no longer leaks 1970
# ===========================================================================


def test_stix_indicator_valid_from_uses_first_seen_at_source_when_present():
    """Source-grep pin on the resolution chain in
    ``stix_exporter._indicator_sdo``."""
    path = os.path.join(_SRC, "stix_exporter.py")
    with open(path) as fh:
        src = _code_only(fh.read())
    # The valid_from chain must consult first_seen_at_source first
    assert 'props.get("first_seen_at_source")' in src, (
        "stix_exporter must consult first_seen_at_source as the highest-priority valid_from source"
    )
    # Then first_imported_at as fallback
    assert 'props.get("first_imported_at")' in src
    # Legacy first_seen kept as third-line back-compat
    assert 'props.get("first_seen")' in src


def test_stix_indicator_adds_x_edgeguard_first_imported_at_extension():
    """Best-Practice pin: when first_imported_at is on the props,
    the SDO dict must carry ``x_edgeguard_first_imported_at``."""
    path = os.path.join(_SRC, "stix_exporter.py")
    with open(path) as fh:
        src = _code_only(fh.read())
    assert "x_edgeguard_first_imported_at" in src, (
        "STIX SDO must expose first_imported_at as a producer-specific custom property"
    )
    assert "x_edgeguard_last_seen_at_source" in src


def test_stix_iso_str_helper_handles_neo4j_datetime_objects():
    """PR (S5) (bugbot HIGH) regression pin.

    The neo4j Python driver returns ``neo4j.time.DateTime`` objects when
    reading a node's DateTime property. ``stix2.utils.parse_into_datetime()``
    doesn't recognize that type, so passing one as ``valid_from`` would
    crash. The fix is the ``_iso_str`` helper that coerces any date-like
    value (including neo4j DateTime + Python datetime + bare strings)
    to a plain ISO-8601 string.
    """
    from datetime import datetime, timezone

    from stix_exporter import _iso_str

    # Plain ISO string passes through
    assert _iso_str("2019-01-15T00:00:00+00:00") == "2019-01-15T00:00:00+00:00"
    # Python datetime gets isoformat()'d
    dt = datetime(2019, 1, 15, tzinfo=timezone.utc)
    assert _iso_str(dt) == "2019-01-15T00:00:00+00:00"
    # None passes through
    assert _iso_str(None) is None
    # Empty string returns None (treated as "absent")
    assert _iso_str("") is None
    assert _iso_str("   ") is None

    # Anything with isoformat() works (simulates neo4j.time.DateTime
    # which exposes isoformat())
    class _FakeNeo4jDateTime:
        def isoformat(self) -> str:
            return "2019-01-15T00:00:00+00:00"

    assert _iso_str(_FakeNeo4jDateTime()) == "2019-01-15T00:00:00+00:00"


def test_edge_cypher_wraps_source_reported_with_datetime_and_min_max_case():
    """PR (S5) (architecture redesign) regression pin.

    Per-source timestamps live on ``(n)-[r:SOURCED_FROM]->(s)`` edges,
    not on the node. The edge MERGE Cypher MUST:
    1. Wrap incoming ISO with ``datetime()`` so the stored type is
       Neo4j native DateTime (consistent with r.imported_at /
       r.updated_at).
    2. Use MIN CASE for r.source_reported_first_at — earliest source
       claim wins (correctness against stale imports + backdated
       corrections).
    3. Use MAX CASE for r.source_reported_last_at — latest claim wins.
    4. AND-guard against NULL incoming values so a source that
       doesn't report a timestamp can't NULL-out an existing claim.
    """
    path = os.path.join(_SRC, "neo4j_client.py")
    with open(path) as fh:
        src = fh.read()
    indicator_start = src.find("MERGE (n:Indicator {{indicator_type")
    assert indicator_start > 0
    # Edge MERGE block follows the node MERGE in the same Cypher string
    indicator_end = src.find('"""', indicator_start)
    block = src[indicator_start:indicator_end]
    assert "datetime(item.first_seen_at_source) < r.source_reported_first_at" in block, (
        "Edge SOURCED_FROM MUST MIN-guard r.source_reported_first_at "
        "with datetime()-wrapped comparison (architecture redesign)"
    )
    assert "datetime(item.last_seen_at_source) > r.source_reported_last_at" in block, (
        "Edge SOURCED_FROM MUST MAX-guard r.source_reported_last_at"
    )
    # Nested-CASE NULL short-circuit (Red Team v2 M3 + Bug Hunter v2 #10)
    assert "item.first_seen_at_source IS NULL" in block, (
        "Nested-CASE NULL short-circuit needed for explicit control-flow "
        "(Cypher AND is not guaranteed to short-circuit across versions)"
    )
    assert "item.last_seen_at_source IS NULL" in block
    # A node has several sources, each with its own dates, so the node itself takes neither.
    node = block[: block.index("MATCH (s:Source")]
    assert "n.first_seen_at_source" not in node and "n.last_seen_at_source" not in node


def test_campaign_builder_aggregates_per_source_edges_via_traversal():
    """PR (S5) (Bug Hunter v2 #2 MED) regression pin.

    The Campaign builder Cypher must aggregate per-source claims
    by TRAVERSING the SOURCED_FROM edges of each indicator, not
    by reading a node property. Since 2026-12-24 the stages are
    ``campaign_evidence.dated`` (shared with check 18d): the dates of
    the indicator's records within the campaign's level first, then
    the fallback of ``indicator_seen_dates``, then min / max over the
    campaign's indicators.

    The first stage gives one value per indicator, whatever the number of its sources. Falling back
    to the indicator-level `first_imported_at` / `last_updated`
    ensures indicators with NO dated SOURCED_FROM edge (one an alert
    created) still contribute SOMETHING to the campaign timeline
    rather than silently dropping out.

    This test source-greps for the specific Cypher pattern so a
    future refactor that reverts to node-level reads or breaks the
    coalesce fallback fails this assertion.
    """
    path = os.path.join(_SRC, "enrichment_jobs.py")
    with open(path) as fh:
        src = fh.read()
    campaign_block_start = src.find("MERGE (c:Campaign")
    assert campaign_block_start > 0
    # Look BEFORE the MERGE for the aggregation block — that's where
    # the Cypher pulls per-source timestamps from edges.
    pre_merge = src[:campaign_block_start]
    import campaign_evidence
    import indicator_seen_dates

    # PR (S5) (bugbot c9bb277 MED): the aggregation MUST be two-stage: per indicator over its records FIRST (a record
    # without a date never replaces another one's), THEN per campaign with the node-level DB-local fallback. A single
    # stage polluted the MAX with ``i.last_updated``, the wall clock. The dates themselves are tested in
    # tests/test_indicator_seen_dates.py, tests/test_campaign_seen_dates_neo4j.py and tests/test_campaign_levels_neo4j.py.
    assert '{campaign_evidence.dated("a, malware_list, _sc", "_level", "_sc")}' in pre_merge
    stage = campaign_evidence.dated("a, malware_list, _sc", "_level", "_sc")
    assert "SOURCED_FROM" in stage, (
        "Campaign builder MUST aggregate via SOURCED_FROM edges to preserve "
        "per-source provenance — regressing to node-level reads loses the "
        "per-source detail we built the edge architecture to capture"
    )
    dates = "{fn}([_d IN _dates WHERE _d.{key} IS :: ZONED DATETIME NOT NULL | _d.{key}]) AS _r{key}"
    records = stage.index(dates.format(fn="apoc.coll.min", key="f") + ", " + dates.format(fn="apoc.coll.max", key="l"))
    # The node-level fallback applies to the PER-INDICATOR aggregate, not to a record's value.
    first = stage.index(f"{indicator_seen_dates.first_seen('_rf', 'i')} AS _first")
    last = stage.index(f"{indicator_seen_dates.last_seen('_rl', 'i')} AS _last")
    assert records < first < last
    assert "min(CASE WHEN _active THEN i_first END) AS first_seen" in pre_merge
    assert "max(CASE WHEN _active THEN i_last END)  AS last_seen" in pre_merge


def test_campaign_builder_last_seen_has_max_guard():
    """PR (S5) (bugbot MED) regression pin.

    The campaign-builder Cypher MUST symmetric-guard ``c.last_seen``
    with ``CASE WHEN c.last_seen IS NULL OR last_seen > c.last_seen``
    the same way ``c.first_seen`` is MIN-guarded. Rationale: after
    switching aggregation to
    ``max(coalesce(i.last_seen_at_source, i.last_updated))``, the
    source-truthful ``last_seen_at_source`` can be much OLDER than
    ``last_updated`` (source observed indicator in 2020; EdgeGuard
    last sync'd in 2026) — without the MAX-guard, ``c.last_seen``
    would regress backwards on the first post-deploy enrichment run.
    """
    path = os.path.join(_SRC, "enrichment_jobs.py")
    with open(path) as fh:
        src = fh.read()
    # Source-grep pin on the MAX-guard pattern. Stripping comments
    # keeps the grep against the actual Cypher SET clause.
    # The pattern must appear in the build_campaign_nodes Cypher block.
    campaign_block_start = src.find("MERGE (c:Campaign")
    assert campaign_block_start > 0, "Campaign MERGE block missing from enrichment_jobs.py"
    campaign_block_end = src.find("MERGE (a)-[r_runs:RUNS {{edgeguard_managed: true}}]->(c)", campaign_block_start)
    assert campaign_block_end > campaign_block_start
    block = src[campaign_block_start:campaign_block_end]
    assert "c.last_seen" in block and "last_seen > c.last_seen" in block, (
        "Campaign builder c.last_seen MUST use a MAX-guard CASE "
        "(symmetric with c.first_seen) — otherwise source-truthful "
        "last_seen_at_source (often older than last_updated) can "
        "cause c.last_seen to regress backwards"
    )
    # Also assert the first_seen MIN-guard stayed in place (regression
    # protection against accidental deletion).
    assert "first_seen < c.first_seen" in block, (
        "c.first_seen MIN-guard must remain in place (symmetric with last_seen)"
    )
    # A missing aggregate never overwrites a stored date (bugbot LOW): every branch that writes one compares it to the
    # stored date, or fills an empty one, and the last branch keeps the stored date.
    assert "WHEN c.first_seen IS NULL OR first_seen < c.first_seen THEN first_seen" in block
    assert "WHEN c.last_seen IS NULL OR last_seen > c.last_seen THEN last_seen" in block
    assert "ELSE c.first_seen END" in block and "ELSE c.last_seen END" in block


def test_coerce_iso_int_epoch_bounds_reject_only_sentinels_and_overflow():
    """PR (S5) (Devil's Advocate v3 #3 + user-driven design):
    **Honest NULL > arbitrary floor**.

    Earlier we used a 1990-01-01 floor — Devil's Advocate flagged
    that this silently drops legitimate pre-1990 timestamps (CVE-1999
    series exists; CVE-1988 Morris worm is referenced in NVD; some
    CVE records reference earlier-discovered vulnerabilities). Per
    user's principle "if we can't identify the date of the origin,
    we don't use ambiguous naming" — silently dropping real data
    is exactly the ambiguous fabrication the principle forbids.

    What we now reject (epoch sentinels + overflow):
    - 0 (epoch sentinel — almost certainly missing/zeroed-out value)
    - negative ints (sentinel like -1)
    - ints > year-9999 (datetime.fromtimestamp overflow)

    What we now accept (any legitimate timestamp):
    - 1 second (1970-01-01T00:00:01) → real
    - Pre-1990 dates like Morris worm (1988) → real
    - Modern epochs → real
    """
    from source_truthful_timestamps import coerce_iso

    # Sentinel rejections
    assert coerce_iso(0) is None  # epoch zero — almost certainly missing-data sentinel
    assert coerce_iso(-1) is None  # negative sentinel
    assert coerce_iso(-1700000) is None  # pre-1970 epoch (negative)
    # Overflow rejections (datetime.fromtimestamp can't represent these)
    assert coerce_iso(2**63) is None
    assert coerce_iso(253_402_300_800) is None  # year 10000 (above ceil)

    # Legitimate timestamps pass through — INCLUDING pre-1990
    assert coerce_iso(1) == "1970-01-01T00:00:01+00:00"  # epoch + 1 sec
    assert coerce_iso(1700000) is not None  # 1970-01-20 — accepted (no longer dropped)
    assert coerce_iso(631_152_000) == "1990-01-01T00:00:00+00:00"
    assert coerce_iso(1700000000) is not None  # ~2023-11

    # Pre-1990 specifically — these used to fail under the old floor
    morris_worm_epoch = 596_668_800  # 1988-11-02 UTC
    assert coerce_iso(morris_worm_epoch) is not None, (
        "Pre-1990 timestamps must be accepted (Devil's Advocate v3 #3) — "
        "honest NULL principle says we don't silently drop real data"
    )


def test_coerce_iso_rejects_invalid_full_iso_strings():
    """PR (S5) (Red Team v2 H3 HIGH) regression pin.

    Previously the FULL-STRING branch (anything not exactly 10 chars)
    just passed the value through unchecked. So
    ``coerce_iso("2024-13-99T10:00:00Z")`` (length 20 — fails the
    date-only shape check) flowed through unguarded → Cypher
    ``datetime()`` rejected → entire UNWIND batch crashed.

    Fix: validate ALL string inputs via ``datetime.fromisoformat``
    (with Z-tolerance shim); return None on parse failure.
    """
    from source_truthful_timestamps import coerce_iso

    # Invalid calendar dates in full ISO strings → None
    assert coerce_iso("2024-13-99T10:00:00Z") is None
    assert coerce_iso("2024-02-30T00:00:00Z") is None  # Feb 30
    # Valid full ISO passes through
    assert coerce_iso("2024-03-15T10:00:00Z") == "2024-03-15T10:00:00Z"
    assert coerce_iso("2024-03-15T10:00:00+00:00") == "2024-03-15T10:00:00+00:00"
    assert coerce_iso("2024-03-15T14:00:00-04:00") == "2024-03-15T14:00:00-04:00"
    # Garbage strings → None
    assert coerce_iso("not-a-date") is None
    assert coerce_iso("hello world") is None


def test_coerce_iso_normalizes_date_only_strings_to_full_iso():
    """PR (S5) (bugbot MED) regression pin.

    CISA KEV's ``dateAdded`` is universally date-only (e.g.
    ``"2026-04-16"``). Neo4j's Cypher ``datetime()`` function rejects
    bare-date strings — it requires a time component. Without
    normalization, ``datetime("2026-04-16")`` would crash the entire
    vulnerability batch MERGE inside the UNWIND query.

    ``coerce_iso`` must normalize ``YYYY-MM-DD`` → ``YYYY-MM-DDT00:00:00+00:00``
    so the value round-trips safely through Neo4j datetime().
    """
    from source_truthful_timestamps import coerce_iso

    # Date-only is normalized to UTC midnight
    assert coerce_iso("2026-04-16") == "2026-04-16T00:00:00+00:00"
    assert coerce_iso("2019-01-15") == "2019-01-15T00:00:00+00:00"
    # Already-full ISO strings pass through untouched
    assert coerce_iso("2024-03-15T12:34:56Z") == "2024-03-15T12:34:56Z"
    assert coerce_iso("2024-03-15T00:00:00+00:00") == "2024-03-15T00:00:00+00:00"
    # PR (S5) (Red Team v2 H3): garbage strings now return
    # None (was passthrough). Validating ALL strings prevents Cypher
    # ``datetime()`` from crashing on bad input mid-batch.
    assert coerce_iso("not-a-date") is None
    assert coerce_iso("abcdefghij") is None  # 10-char non-date
    # None / empty-string still return None
    assert coerce_iso(None) is None
    assert coerce_iso("") is None
    assert coerce_iso("   ") is None


def test_mispwriter_all_entity_paths_forward_first_seen_and_last_seen():
    """PR (S5) (bugbot HIGH) regression pin.

    ALL SEVEN ``create_*_attribute`` methods MUST forward
    ``first_seen`` / ``last_seen`` into the MISP attribute dict — not
    just indicators + vulnerabilities. Previously five of the seven
    (malware, actor, technique, tactic, tool) silently dropped those
    fields at the MISPWriter handoff. MITRE is the primary affected
    source: every MITRE ATT&CK SDO carries a canonical ``created``
    timestamp that the MITRE collector maps into ``item["first_seen"]``.
    Without the passthrough, MITRE-sourced Malware / ThreatActor /
    Technique / Tactic / Tool nodes got ``first_seen_at_source = NULL``
    despite MITRE being on the reliable allowlist.

    This test exercises every code path and asserts the passthrough
    works uniformly. Adding a new entity type without a passthrough
    (a regression) fails this test.
    """
    from collectors.misp_writer import MISPWriter

    writer = MISPWriter.__new__(MISPWriter)
    writer.SOURCE_TAGS = {"mitre": "mitre_attck", "cisa": "cisa_kev"}
    writer._get_zones_to_tag = lambda v: ["global"]  # type: ignore[method-assign]

    FS = "2018-04-18T00:00:00Z"
    LS = "2026-04-18T00:00:00Z"

    # 1. Indicator
    ind = {
        "indicator_type": "ipv4",
        "value": "203.0.113.5",
        "tag": "abuseipdb",
        "source": ["abuseipdb"],
        "first_seen": FS,
        "last_seen": LS,
    }
    attr = writer.create_attribute(ind)
    assert attr and attr.get("first_seen") == FS and attr.get("last_seen") == LS, (
        "indicator path must forward first_seen / last_seen"
    )

    # 2. Vulnerability
    vuln = {"cve_id": "CVE-2024-99999", "tag": "cisa", "first_seen": FS, "last_seen": LS}
    attr = writer.create_vulnerability_attribute(vuln)
    assert attr and attr.get("first_seen") == FS and attr.get("last_seen") == LS

    # 3. Malware
    mal = {"name": "WannaCry", "tag": "mitre", "first_seen": FS, "last_seen": LS}
    attr = writer.create_malware_attribute(mal)
    assert attr and attr.get("first_seen") == FS and attr.get("last_seen") == LS, (
        "malware path MUST forward first_seen/last_seen — bugbot HIGH"
    )

    # 4. Threat actor
    actor = {"name": "APT28", "tag": "mitre", "first_seen": FS, "last_seen": LS}
    attr = writer.create_actor_attribute(actor)
    assert attr and attr.get("first_seen") == FS and attr.get("last_seen") == LS, (
        "threat actor path MUST forward first_seen/last_seen — bugbot HIGH"
    )

    # 5. Technique
    tech = {"mitre_id": "T1059", "name": "Cmd Interpreter", "tag": "mitre", "first_seen": FS, "last_seen": LS}
    attr = writer.create_technique_attribute(tech)
    assert attr and attr.get("first_seen") == FS and attr.get("last_seen") == LS, (
        "technique path MUST forward first_seen/last_seen — bugbot HIGH"
    )

    # 6. Tactic
    tactic = {"mitre_id": "TA0001", "name": "Initial Access", "tag": "mitre", "first_seen": FS, "last_seen": LS}
    attr = writer.create_tactic_attribute(tactic)
    assert attr and attr.get("first_seen") == FS and attr.get("last_seen") == LS, (
        "tactic path MUST forward first_seen/last_seen — bugbot HIGH"
    )

    # 7. Tool
    tool = {"mitre_id": "S0002", "name": "Mimikatz", "tag": "mitre", "first_seen": FS, "last_seen": LS}
    attr = writer.create_tool_attribute(tool)
    assert attr and attr.get("first_seen") == FS and attr.get("last_seen") == LS, (
        "tool path MUST forward first_seen/last_seen — bugbot HIGH"
    )


def test_mispwriter_vulnerability_path_passes_first_seen_and_last_seen():
    """PR (S5) (bugbot MED) regression pin.

    ``create_vulnerability_attribute`` MUST forward the collector's
    ``first_seen`` / ``last_seen`` (or ``last_modified``) into the
    MISP attribute dict so the source-truthful extractor can recover
    the canonical timestamps for non-NVD vulnerability sources (CISA
    KEV in particular). Without this passthrough, CISA's ``dateAdded``
    is silently dropped at the MISPWriter handoff and CISA-sourced
    Vulnerability nodes get ``first_seen_at_source = NULL`` despite
    CISA being on the reliable allowlist.
    """
    from collectors.misp_writer import MISPWriter

    writer = MISPWriter.__new__(MISPWriter)
    # Bypass __init__ — we only need the method.
    writer.SOURCE_TAGS = {"cisa": "source:CISA"}
    writer._get_zones_to_tag = lambda v: ["global"]  # type: ignore[method-assign]
    vuln = {
        "cve_id": "CVE-2024-99999",
        "description": "test",
        "tag": "cisa",
        "severity": "HIGH",
        "cvss_score": 7.5,
        "first_seen": "2024-03-15T00:00:00Z",
        "last_seen": "2024-03-20T00:00:00Z",
    }
    attr = writer.create_vulnerability_attribute(vuln)
    assert attr is not None
    assert attr.get("first_seen") == "2024-03-15T00:00:00Z", (
        "vulnerability MISP attribute MUST carry first_seen so the "
        "source-truthful extractor (Layer 1 MISP-native field) can "
        "populate Vulnerability.first_seen_at_source for CISA + other "
        "non-NVD vulnerability sources"
    )
    assert attr.get("last_seen") == "2024-03-20T00:00:00Z"

    # Empty / missing values must NOT inject a falsy value into the
    # MISP attribute (PyMISP rejects empty strings on those fields).
    vuln2 = {"cve_id": "CVE-2024-88888", "tag": "cisa", "severity": "LOW", "cvss_score": 1.0}
    attr2 = writer.create_vulnerability_attribute(vuln2)
    assert attr2 is not None
    assert "first_seen" not in attr2
    assert "last_seen" not in attr2


@pytest.mark.parametrize(
    "date, first_seen",
    [
        ({"published": "2026-12-18T10:15:09.143"}, "2026-12-18T10:15:09.143000+00:00"),
        ({"published": ""}, None),
        ({}, None),
    ],
    ids=["dated, in UTC without saying so", "empty", "missing"],
)
def test_an_nvd_record_is_first_seen_when_nvd_published_it(date, first_seen):
    """Without a publication date the item has none: the time of the run would reach the graph as NVD's claim."""
    from collectors.nvd_collector import NVDCollector

    item = NVDCollector(misp_writer=MagicMock())._vulnerability_item({"cve": {"id": "CVE-2099-10001", **date}})
    assert item["first_seen"] == item["published"] == first_seen


@pytest.mark.parametrize(
    "date, first_seen",
    [({"dateAdded": "2026-12-18"}, "2026-12-18"), ({"dateAdded": ""}, None), ({}, None)],
    ids=["dated", "empty", "missing"],
)
def test_a_kev_entry_is_first_seen_when_cisa_added_it(date, first_seen):
    """Without ``dateAdded`` the item has no date: the time of the run would reach the graph as CISA's claim."""
    from collectors.cisa_collector import CISACollector

    item = CISACollector(misp_writer=MagicMock())._kev_item({"cveID": "CVE-2099-10001", **date})
    assert item["first_seen"] == first_seen


def test_coerce_iso_is_single_source_of_truth():
    """PR (S5) (bugbot LOW) regression pin.

    ``run_misp_to_neo4j`` previously had a private ``_coerce_to_iso``
    that was a character-for-character copy of
    ``source_truthful_timestamps._coerce_iso``. Bugbot correctly
    flagged the duplication as a divergence risk. The fix:
    ``run_misp_to_neo4j`` now imports the canonical helper as
    ``_coerce_to_iso`` and the local ``def`` is gone.
    """
    path = os.path.join(_SRC, "run_misp_to_neo4j.py")
    with open(path) as fh:
        src = fh.read()
    # Must NOT redefine the helper locally
    assert "def _coerce_to_iso(" not in _code_only(src), (
        "run_misp_to_neo4j must NOT redefine _coerce_to_iso — import the canonical impl from source_truthful_timestamps"
    )
    # Must import it
    assert "from source_truthful_timestamps import coerce_iso as _coerce_to_iso" in src, (
        "run_misp_to_neo4j must import the canonical coerce_iso (aliased to _coerce_to_iso for call-site compat)"
    )
    # source_truthful_timestamps must export the public name
    path2 = os.path.join(_SRC, "source_truthful_timestamps.py")
    with open(path2) as fh:
        src2 = _code_only(fh.read())
    assert "def coerce_iso(" in src2, (
        "source_truthful_timestamps must define the public coerce_iso (canonical single source of truth)"
    )


# ===========================================================================
# 3. Cypher source-grep pins — MIN/MAX CASE clauses present
# ===========================================================================


def test_upsert_sourced_relationship_writes_source_reported_with_min_max_case():
    """Standalone helper used by ``merge_node_with_source`` (which
    services Malware/Actor/Technique/etc.) MUST write per-source
    timestamps to the edge with the nested-CASE MIN/MAX + explicit
    NULL short-circuit + datetime() wrapper (Red Team v2 M3 +
    Bug Hunter v2 #10 — Cypher AND is not guaranteed short-circuit
    so we use nested CASE for explicit control-flow)."""
    # 2026-11: the statement is built by ``_sourced_from_upsert_clauses``, shared with the batched CVE
    # write; checked here as ``_upsert_sourced_relationship`` sends it.
    import neo4j_client

    client = neo4j_client.Neo4jClient.__new__(neo4j_client.Neo4jClient)
    client.driver = MagicMock()
    session = client.driver.session.return_value.__enter__.return_value
    assert client._upsert_sourced_relationship("Malware", {"name": "x"}, "alienvault_otx", "{}", 0.5) is True
    block = session.run.call_args.args[0]
    assert "r.source_reported_first_at" in block
    assert "r.source_reported_last_at" in block
    # MIN / MAX comparisons with datetime() wrapper for type safety
    assert "datetime($source_reported_first_at) < r.source_reported_first_at" in block
    assert "datetime($source_reported_last_at) > r.source_reported_last_at" in block
    # Nested-CASE NULL short-circuit (explicit, not AND-based)
    assert "$source_reported_first_at IS NULL" in block, (
        "Nested-CASE NULL short-circuit must be present (Red Team v2 M3)"
    )
    assert "$source_reported_last_at IS NULL" in block


def test_first_imported_at_only_set_on_create():
    """first_imported_at must use ON CREATE SET ONLY — never overwritten
    on re-touch. This is the user's explicit baseline+incremental
    correctness constraint.

    Note: the source uses f-string ``{{indicator_type: ...}}`` syntax so
    the rendered Cypher has single braces; our grep matches the rendered
    portion (post-escape).
    """
    path = os.path.join(_SRC, "neo4j_client.py")
    with open(path) as fh:
        src = fh.read()
    # The Cypher-template f-string uses {{...}} for Cypher braces. Grep
    # the f-string template with the doubled braces.
    indicator_start = src.find("MERGE (n:Indicator {{indicator_type")
    assert indicator_start > 0, "could not locate Indicator batch UNWIND template"
    indicator_end = src.find("MATCH (s:Source", indicator_start)
    indicator_block = src[indicator_start:indicator_end]
    assert "ON CREATE SET n.first_imported_at = datetime()" in indicator_block, (
        "first_imported_at must be set on ON CREATE"
    )
    # The SET (not ON CREATE SET) section must NOT re-set first_imported_at.
    # Locate the SET section that follows the ON CREATE SET block.
    on_create_end = indicator_block.find("\n                SET ")
    set_section = indicator_block[on_create_end:]
    # The bare 'n.first_imported_at = datetime()' MUST NOT appear in SET section
    # (only as ON CREATE SET above)
    assert "n.first_imported_at = datetime()" not in set_section, (
        "first_imported_at must NOT be re-assigned in the SET clause — that would overwrite "
        "the original first-touch time on every re-import"
    )


# ===========================================================================
# 4. A source whose dates do not count
# ===========================================================================


def test_extraction_returns_none_for_otx_even_with_first_seen():
    """User's "ensure proper updates" — OTX pulse re-import (excluded
    source) must NOT overwrite a previous reliable-source value because
    the extractor returns None for OTX. The Cypher AND-guard then
    preserves the existing value."""
    from source_truthful_timestamps import extract_source_truthful_timestamps

    # OTX collector pulled an indicator that was previously seen by NVD/CISA.
    # OTX's pulse "created" date would mislead — must be excluded.
    attr = {"first_seen": "2026-04-15T00:00:00+00:00"}  # OTX pulse-create date
    fs, _ = extract_source_truthful_timestamps(attr, "otx")
    assert fs is None, "OTX must return None so the Cypher MIN guard preserves any existing reliable-source value"


# ===========================================================================
# 5. GraphQL schema + resolver pins
# ===========================================================================


def test_graphql_schema_does_not_expose_node_level_source_truthful_fields():
    """PR (S5) (architecture redesign): no GraphQL type may
    expose ``first_seen_at_source`` / ``last_seen_at_source`` as a
    node property — they live on the SOURCED_FROM edge now."""
    path = os.path.join(_SRC, "graphql_schema.py")
    with open(path) as fh:
        src = fh.read()
    assert "first_seen_at_source: Optional" not in src, (
        "GraphQL schema MUST NOT expose first_seen_at_source on any node type — "
        "moved to SOURCED_FROM edge in the architecture redesign"
    )
    assert "last_seen_at_source: Optional" not in src


def test_graphql_resolvers_no_longer_populate_node_level_source_truthful():
    """PR (S5) (architecture redesign): no resolver may read
    ``n.first_seen_at_source`` / ``n.last_seen_at_source`` from a node
    Cypher result — those fields no longer exist on nodes."""
    path = os.path.join(_SRC, "graphql_api.py")
    with open(path) as fh:
        src = fh.read()
    assert "first_seen_at_source=str(" not in src, (
        "GraphQL resolvers MUST NOT read first_seen_at_source from a node — "
        "the field lives on the SOURCED_FROM edge now"
    )
    assert "last_seen_at_source=str(" not in src
