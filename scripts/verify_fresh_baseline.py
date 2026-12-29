"""
Read-only acceptance check for a fresh EdgeGuard baseline (2026-10 PR).

Runs over the Neo4j **HTTP Query API v2** (the address and requests of
``src/neo4j_http_endpoint.py``, shared with ``scripts/run_cypher_catalog_http.py``) so it works
wherever plain HTTP(S) reaches the database, including a Cloudflare-proxied endpoint that only
speaks Bolt-over-WebSocket. Nothing is written.

What it verifies (see docs/BASELINE_LAUNCH_CHECKLIST.md § "Fresh-baseline
acceptance"): the whole-event co-occurrence edges are gone, every technique edge
labelled ``mitre_explicit`` really comes from a MITRE-sourced node, the ResilMesh
CVE list properties are on the ``CVE`` node (judged on CVEs NVD has had time to
analyse — see check 4), the ATT&CK entries that the MISP
import rule used to mangle are present, OTX actor names are clean, ``tlp`` and the
``edgeguard_managed`` marker are on every EdgeGuard node and edge, ICS techniques
link only to ICS tactics, and the ResilMesh-facing schema is unchanged. Since the
relationship-provenance, campaign-membership and CVE-score changes of 2026-10 it also
checks that every relationship type carries the provenance properties its writers
guarantee and none of the dropped ``source_id`` / ``source_ids`` / ``report_ids``,
that campaign membership is ``PART_OF_CAMPAIGN`` (``PART_OF`` stays ResilMesh's), that a
CVE's ``cvss_score`` / ``cvss_version`` / ``severity`` come from its CVSS sub-nodes, and
it reports the ``SOURCED_FROM`` count of every ``Source`` node, warning when a source
collected by default delivered nothing. Since the revoked-object change of 2026-10 it fails
when a Technique node carries an ATT&CK id the revoked-id map lists
(``src/reference/attack_revoked_ids.json``), or a ThreatActor, Malware or Tool node from MITRE
is a revoked group or piece of software, and warns when another source's actor still carries a
revoked group's name. Since the Malware twin fix of 2026-10 it fails when a Malware node from another
source is still named after an ATT&CK software id (``cobalt strike - s0154``) while the enrichment job
``merge_malware_attack_twins`` would fold it: into the MITRE Malware node of that id or base name, or,
for software without one, into the node of its base name. Since the campaign evidence change of
2026-10-16 it fails when a campaign, a campaign's malware member or a ``RUNS`` rests on no
``ATTRIBUTED_TO`` or ``USES_MALWARE`` link between the campaign's actor and a malware
(``src/campaign_evidence.py``), and when a campaign link does not name the relationship types it rests
on (``evidence_types``). Since the sector evidence change of 2026-10-16 it fails when a link to a Sector
names a feed whose ``SOURCED_FROM`` zones do not give that sector, when ``advisory_sector`` sits anywhere
but on an AFFECTS link to a sector CISA's ICS advisory stated, when a sector CISA stated is not linked as
``advisory_sector``, when a sector link cites a record of a feed that recorded its references per sector
(``stated_refs``: the CISA ICS advisories) other than those of its sector, and when a sector link's
confidence is not the one its label gives (``src/sector_evidence.py``); it reports the links by evidence
label, what CISA ICS adds per sector and the node sectors no feed gave. Since the OTX industries change of
2026-10-18 it fails when ``otx_industries`` sits anywhere but on a TARGETS link from an Indicator,
ThreatActor or Malware to a sector an OTX record stated (``stated_zones`` of the alienvault_otx
``SOURCED_FROM`` edge), when such a link cites none of the pulses that stated its sector, and when a sector
an OTX record stated is not linked as ``otx_industries`` (with ``--require-otx-industries`` also when the
OTX records give sectors and none states one); the per-sector reference check judges only the feeds whose
records state every zone they give (CISA ICS). Since 2026-10-16 it also fails
when a ranked description names no source (``description_source``) or an Indicator has no
``aging_basis`` / ``source_confidence``. Since the same-report CVE links of 2026-10-18 it reports how many
indicators are linked to a CVE named in the same OTX report (``Indicator -[:INDICATES]-> CVE``) and fails
when such a link is not labelled ``otx_pulse`` or cites no OTX report (``alienvault_otx:<pulse id>``).
Since 2026-10-25 it fails when a ``Source`` node is keyed by an alias of a registered source (``otx``,
``cisa``, ``vt``, ...) instead of its canonical id (``src/source_registry.py``), and reports a ``Source``
node whose id the registry does not know. Since the campaign seen dates of 2026-10-25 it fails when a
campaign is first seen later than the first date of one of its indicator members (a source's first-seen
claim, else its latest report, never after the member's first import) or last seen earlier than a
member's latest dated report. Since the shared-malware rule of 2026-11-06 the campaign evidence checks
take an indicator of a malware that at least ``EDGEGUARD_CAMPAIGN_SHARED_MALWARE_ACTORS`` (default 7)
actors share (since 2026-11-28 counted over open links only, ``campaign_evidence.open_tlp``) as evidence
only through a link a record reporting it cites, each campaign judged with the list of shared malware its
build recorded, and the script fails when an indicator member of a campaign has no path to the campaign's
actor through such evidence. Since 2026-11-02 it fails when an EdgeGuard
node lacks the sector label of one of its zones (``:Finance`` for ``finance``) or carries a sector label its
zones do not give (``src/sector_labels.py``). Since 2026-11-02 it also judges the shape of the graph against
the claims stored on the nodes (``src/graph_shape_checks.py``): it fails when a technique's kill-chain
phase whose Tactic exists has no ``IN_TACTIC``, when a technique MITRE says a group, a malware or a tool uses has no
``EMPLOYS_TECHNIQUE`` / ``IMPLEMENTS_TECHNIQUE`` labelled ``mitre_explicit`` while the Technique exists (or
MITRE nodes carry no such claim at all), when an ATT&CK id of an indicator's OTX report has no
``USES_TECHNIQUE`` to its existing Technique, when a sector a feed gave a node has no ``TARGETS`` /
``AFFECTS`` link to its Sector, and when fewer than half of NVD's non-rejected CVEs have a CVSS sub-node.
Since 2026-11-02 it also fails when an indicator whose feed family label names Malware nodes, as
``build_relationships`` step 9 finds them (``src/family_resolution.py``), lacks its ``INDICATES`` labelled
``malware_family`` to one of them, reports the labels that name no node, and lists the Malware nodes from
another source than MITRE that are named after an ATT&CK Tool, with their ``INDICATES`` counts. Since 2026-11-28 it
judges the CVE and ATT&CK source facts the sync lifts (group 17w): the description flags
(``description_flags_consistent``), the CWE names that follow ``cwe``, the NVD and KEV facts, the CVSS scorers, the
ATT&CK properties, ``revoked_ids`` against the map and the bounds of the lifted values
(``cve_attack_values_within_caps``); ``--require-cve-source-facts`` makes the two clauses that hold only on a freshly
built graph (``cve_kev_source_facts``, ``cvss_scorer_attribution``) fail instead of warn. It also judges the
list-source facts the sync lifts from ``TF_META`` (``src/feed_facts.py``): it fails when fewer than 99% of a
list source's Indicator edges carry a fact every item of that source gives (``list_source_edge_facts``), when a fact
holds an empty or wrongly typed, out-of-range or over-cap value (``feed_fact_shapes``), and when a fact sits where it
never belongs: on the edge of another source or of a node that is not an Indicator, a file fact on a node that is not a
hash, a node ``ip_country_code``, a URLhaus Indicator whose ``url_status`` differs from its edge's, an empty rule list
(``feed_fact_precision``).
Since 2026-11-28 it also judges the report nodes (``ThreatReport`` for an OTX pulse, ``VulnerabilityAdvisory`` for a
CISA ICS advisory; ``src/report_graph_checks.py``, whose statements the baseline postcheck runs for INV-7): it fails
when their constraints and indexes are missing or not ONLINE (17a), when a node lacks what its writer always sets,
stores a date as a string, has a ``record_ref`` other than ``<source>:record_id``, a label not of its source or not
exactly one ``SOURCED_FROM`` naming its record alone, or when a source's items are in the graph and its report
records are not (17c), when a node's uuid is not the one its ``record_ref`` gives (17d), when a text on a node or an
edge incident to one exceeds its cap or raw text is stored (17e), when a restricted (amber, red, unknown) report
holds anything but ids, dates and counts, a sector label or an edge with stated text (17f), when an OTX indicator's
copy of a pulse that is not public carries the pulse's text (17g), when a record an item cites has no report node
and is on neither of the collectors' record lists (17h), and when an EdgeGuard report node holds a key outside its
schema (17u); 17b reports the inventory. The delivery checks (10, 10i, 15) count the edges of the CVE / item nodes
only, never the report nodes' own ``SOURCED_FROM`` edges. Since the report links of 2026-11-28 (``REPORTS_INDICATOR``,
``REPORTS_CVE``, ``REPORTS_MALWARE``, ``REPORTS_ACTOR``, ``REPORTS_TECHNIQUE``, ``STATES_TARGETED_SECTOR``; an
advisory's ``ADVISES_ON_CVE`` and ``STATES_DEPLOYMENT_SECTOR``, which join the provenance contract) it fails
when a report's links are pending or do not follow the counters its node keeps (17i), when a report link does not join
its report label to its target label, name its record alone, carry its report's TLP, a link version and its type's
evidence label at that label's confidence, or carries a dropped key (17j), when a public report's stated sectors and
its STATES_TARGETED_SECTOR links differ, or its OTX items record it as stating a sector it does not state, and when a
public advisory's deployment zones and its STATES_DEPLOYMENT_SECTOR links differ, or the zones its CVE items record it
as stating differ from them (17k; a revised report or advisory is a warning), when an advisory holds a ``zone`` or a
sector label (17l), when fewer than 90% of the reports' CVE members resolve (17m; the indicator members are a
warning), when a report link points at the ``global`` marker (10a3), when an advisory does not link or count unresolved
each CVE of its record, or (with ``--require-cisa-ics``) a CVE of an advisory is unresolved (17q), when an advisory a
CVE item cites has no node or does not link that CVE (17r: one direction only; a revised advisory is a warning, the
links the CVE items do not cite are the CVE-side lag, counted), when an advisory's deployment sectors hold a value
outside CISA's names that names a tracked sector (17s; another value is a warning) and when a CVE EdgeGuard created or
enriched holds anything but CPE strings in ``affected_products`` (17t: a graph kept from an earlier release is not
supported, so the hint names the wipe and fresh baseline); 17n warns about the malware, actors and techniques no node stands for. With ``--misp`` it reads MISP's report records (``src/misp_report_reader.py``, the
standard library, read-only) and fails when a record MISP holds up to the ``--sync-state`` cutoff has no node or another
digest, timestamp or a stricter TLP, when an EdgeGuard node's record is not in MISP or does not bind (17o), and when a
sample of the records (per report label, advisories included: every capped and restricted one, 50 others) planned
again by the sync's rules differs from its links, or an uncapped report's indicator and CVE links differ from its items' citations without an explanation (17p,
``src/report_link_audit.py``).
Since 2026-11-28 it fails when the ``Vulnerability`` label, ResilMesh's scanner finding (several findings share one
``cve_id``), still holds EdgeGuard's old key ``vulnerability_key``, has no ONLINE RANGE index on ``cve_id`` alone
under any name (a composite index that starts with ``cve_id`` does not count), or holds a node EdgeGuard created (8b, ``vulnerability_schema``, ``src/constraint_shapes.py``); the TLP and
ownership checks 7 and 8 no longer judge the label. Since 2026-12-26 it fails when a node EdgeGuard created has no
``uuid``, or two nodes of a label share one (8c, ``node_uuids_are_unique``).
Since 2026-11-29 it judges the levels of the links built from records (``src/link_tlp.py``): a record is open when
its report node's ``tlp`` is white, clear or green, a ref without a report node counts as amber for a feed that has
report nodes, and a curated claim is at its ``claim_tlps`` level. It fails when an open feed or campaign link has no
open assertion (17z1, ``feed_links_rest_on_an_open_record``), when a ``source_refs`` entry names a record or claim that
is not open or a key that is also in ``restricted_refs`` (17z2, ``source_refs_name_open_records_only``), when
``restricted_refs``, ``restricted_event_ids`` or ``claim_tlps`` are not well formed (18a,
``restricted_lists_well_formed``: an entry of a known restricted level, an R entry at its node's level, one entry per
key, no empty list, at most 200 events) and when a curated claim's level and place disagree (18b,
``curated_claim_levels``). Check 12 accepts a link whose only assertions are restricted (``restricted_refs``) and
judges the new lists as lists. A node's ``SOURCED_FROM`` and a report's own links are not judged.
Since 2026-11-30 the OTX technique links (``EMPLOYS_TECHNIQUE`` from a ThreatActor, ``IMPLEMENTS_TECHNIQUE`` from a
Malware) follow the report links: it fails when an OTX report states a pair and the link is missing or does not name
the report in its open or restricted list (19a, ``otx_technique_links_complete``; a pair a partner's link joins is
shown apart), when a link with an OTX part or the ``otx_pulse`` label has no stating report or fact, cites a report that
does not state it, or names ``alienvault_otx`` in ``sources`` without an open record of it or the other way round (19b,
``otx_technique_links_supported``; every link is judged since 2026-12-23), and when such a link's ``tlp`` is not the level its lists give (18c, ``feed_link_levels_follow_records``, for these two
kinds). With ``--misp``, 17o also fails when a report event holds an Event Report newer than the event's own timestamp
(``report_event_timestamps``, judged against a second event listing read after the rows): an incremental sync would
miss that edit.
Since 2026-11-30 a Malware's or ThreatActor's ``pulse_ids`` and ``reported_techniques`` come from the report links
(build step 1c): it fails when a node's lists name other ids than step 1c's recompute, the ids of the open OTX reports
that link the node with an EdgeGuard ``REPORTS_MALWARE`` or ``REPORTS_ACTOR`` and the technique ids those reports
state, no tactic id (19c, ``otx_node_report_lists``, the statement step 1c counts with; a list in another order only is
shown apart). While the OTX feed has no report node, step 1c keeps every node's lists and 19c judges none;
``otx_node_lists_kept`` then warns.
Since 2026-12-11 18c reads the stating reports when a cited report level is above white (the link derive's
condition, ``link_tlp.r_join_applies``; it read them only for a link citing a ref of the levels map), and 18f
(``link_inputs_well_formed``) judges the record inputs of the links, ``SOURCED_FROM.record_tlps`` and
``SOURCED_FROM.link_facts`` (``src/link_records.py``): every entry one JSON object in the one encoding, first key the
record key ``a`` (a canonical uuid or ``<event>/<id>``), the required keys present, lists sorted, without repeats and
never stored empty, one entry per record and edge, one item edge per record and node, no entry on a report node's
edge and no ``record_tlps`` on a curated claim edge, within the size bounds. Informational while no edge carries
either list.
Since 2026-12-19 18e (``links_match_their_records``) compares the links of the compiled kinds (``ATTRIBUTED_TO``
Malware->ThreatActor, ``INDICATES`` Indicator->Malware and Indicator->CVE) with what their records state, through
the link compiler's read-only debug entry (``link_compiler.check_kind``): it fails on a stored link whose derived
fields differ (value or value type), a stated pair without a link, an own link no record states (closed links
included), an own link beside a partner's, a missing count, a failed read or a compiler that cannot be loaded; at most
five ``src_uuid -> trg_uuid`` examples per class. A kind with no input and no own link is "not exercised".

A check that judges a set of edges or nodes reports the size of that set (``judged_edges`` /
``judged_nodes``); the ownership check of the nodes, which scans every node and judges EdgeGuard's labels
only, reports the nodes it scanned (``examined_nodes``). A check that looks for defects in a set that may be
empty on a correct graph (a short window, a source left out) is informational (``INFO``) when the set is
empty and nothing is wrong, so a PASS always means something was judged; a defect fails whatever the set's
size. A check that looks for something that must never exist (co-occurrence edges, a link to ``global``)
passes on an empty set and reports its size.

Env (``src/neo4j_http_endpoint.py``):
  NEO4J_HTTP_URL   base URL, then NEO4J_HTTP; neither set: the local Compose Neo4j
                   http://127.0.0.1:7474 (no remote default)
  NEO4J_DATABASE   database name (default: neo4j)
  NEO4J_USER       basic-auth user (default: neo4j)
  NEO4J_PASSWORD   basic-auth password
  NEO4J_HTTP_USER_AGENT  User-Agent (default: a browser's)

Env of MISP, read with ``--misp`` only (``src/misp_report_reader.py``; 17p also loads the services' settings module
for the OTX industry table, which needs ``NEO4J_PASSWORD`` and ``MISP_API_KEY``):
  MISP_URL         base URL (default: https://localhost:8443)
  MISP_API_KEY     the writer's key (the sync's)
  MISP_HTTP_USER_AGENT     User-Agent (default: a browser's)
  EDGEGUARD_MISP_HTTP_HOST  Host header, as the services send it
  EDGEGUARD_SSL_VERIFY / SSL_VERIFY  TLS verification (default: verify)

Env of the deployment the checks follow (``src/campaign_evidence.py``):
  EDGEGUARD_CAMPAIGN_SHARED_MALWARE_ACTORS  actors on open links from which a malware is shared
                   (default 7; 0 = off):
                   the list for a campaign without the one its build recorded (one built before
                   2026-11-06), and the list the recorded ones are compared with

Usage, the Compose Neo4j (http://127.0.0.1:7474) with the credentials of .env:
  set -a; . ./.env; set +a
  python scripts/verify_fresh_baseline.py                 # human-readable
  python scripts/verify_fresh_baseline.py --json          # machine-readable
  python scripts/verify_fresh_baseline.py --require-ics --require-cisa-ics
  python scripts/verify_fresh_baseline.py --require-otx-industries   # after a baseline with OTX
  python scripts/verify_fresh_baseline.py --require-malwarebazaar   # after enabling that source
  python scripts/verify_fresh_baseline.py --require-cve-source-facts   # after a fresh baseline or a Neo4j rebuild
  # after a baseline with OTX and CISA ICS, the collectors' record lists and the sync state at hand (17h, 17b):
  python scripts/verify_fresh_baseline.py --require-cisa-ics --require-otx-reports \
      --report-state checkpoints/baseline_checkpoint.json --sync-state <sync state file> --json
  # the same, with MISP's report records compared (17o, 17p; or pause the scheduled DAGs instead of --sync-state):
  python scripts/verify_fresh_baseline.py --require-cisa-ics --require-otx-reports \
      --report-state checkpoints/baseline_checkpoint.json --sync-state <sync state file> --misp --json

Since 2026-12-24 it fails when a campaign's level, counts, zones, dates or activity are not those its evidence gives, its
tags or aliases not its actor's, a member is missing, or its RUNS or a malware link names what the links it rests on do
not (18d, ``campaigns_state_what_they_rest_on``), or when an indicator member is above its campaign's level (13f). The
checks of campaign links (13, 13c, 13e, 13f) judge those EdgeGuard wrote, and 13c and 13f fail on one that ends at another
system's campaign.
Since 2026-12-24 two warnings follow the sync's removal of what MISP no longer holds: 18f's (``link_input_events_in_misp``,
with ``--misp``) counts the entries whose MISP event is not in MISP's event listing (a full sync removes them), and 20
(``sync_read_events_completely``, with ``--sync-state``) is hit when the last sync read more than 1% of its events
incompletely, so that what they no longer list was restricted, not removed.

Another instance: source its credentials and name its address on the same line:
  set -a; . ./.env.edgeguard; set +a
  NEO4J_HTTP_URL=<instance HTTP address> python scripts/verify_fresh_baseline.py

Exit code 0 = every mandatory check passed; 1 = at least one failed; 2 = could
not reach Neo4j, NEO4J_HTTP_URL / NEO4J_HTTP is not a valid http(s) URL, a
``--report-state`` / ``--sync-state`` file cannot be read, or (``--misp``) a MISP request did not answer
HTTP 200 with JSON. A warning
(``[WARN]``; ``ok: false`` with ``mandatory: false`` in the JSON) is reported and leaves
the exit code unchanged.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Collection, Dict, List, Mapping, Optional, Sequence, Tuple

_SRC = Path(__file__).resolve().parent.parent / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

# The Neo4j address, credentials and User-Agent of every request (no remote default).
# Standard library only (no driver, no config): the revoked ATT&CK ids of check 9b, the ATT&CK
# software ids in malware family names of checks 10a4 / 10a5, and (2026-10-16) the campaign evidence
# of checks 13c / 13d / 13f, which ``build_campaign_nodes`` reads from the same module (2026-11-06: with
# the shared malware, by the same query and the same setting).
import cwe_names  # noqa: E402  — 2026-11-28, check 17w2: the names of a CVE's cwe ids, recomputed
import feed_facts  # noqa: E402  — 2026-11-28, checks 17v, 17x, 17y: the list-source facts of ``TF_META``
import link_records  # noqa: E402  — 2026-12-11, check 18f: the entry rules of SOURCED_FROM.record_tlps and link_facts
import link_tlp  # noqa: E402  — 2026-11-29: the level model of feed links and checks 17z1, 17z2, 18a, 18b
import neo4j_http_endpoint  # noqa: E402

# 2026-11-28: the report nodes and their links (checks 17a-17u): the statements and verdicts the baseline
# postcheck (INV-7) reads too, and the uuid formula of a report record (``report_records``, standard library at
# import; it reads ``node_identity`` when called). Neither imports ``config``. ``--misp`` loads the MISP reader
# (``misp_report_reader``, standard library) and 17p the sync's link rules (``report_link_audit``) when they run.
import report_graph_checks as rgc  # noqa: E402
from actor_name_hygiene import split_composite_actor_name  # noqa: E402  — check 6
from attack_revoked import load_revoked_ids  # noqa: E402
from attack_software_names import (  # noqa: E402
    CYPHER_BASE_NODES_READ,
    CYPHER_FOLDED_FAMILIES_READ,
    CYPHER_SOFTWARE_ID_SUFFIX,
    CYPHER_SUFFIXED_NAME,
    attack_software_id,
    folded_family_names,
    plan_twin_folds,
    twin_base_names,
)
from campaign_evidence import (  # noqa: E402
    CAMPAIGN_AGGREGATES_CHECK_QUERY,
    CAMPAIGN_EVIDENCE_CHECK_QUERY,
    INDICATOR_MEMBERSHIP_CHECK_QUERY,
    MALWARE_MEMBERSHIP_CHECK_QUERY,
    RECORDED_SHARED_MALWARE_QUERY,
    SHARED_MALWARE_ACTORS_SETTING,
    SHARED_MALWARE_QUERY,
    edge_within,
    is_date,
    level_of,
    open_tlp,
    shared_malware_actors,
    shared_malware_names,
)
from campaign_evidence import params as campaign_params  # noqa: E402
from canonical_threat_actors import (  # noqa: E402
    ATTRIBUTION_CHECK_QUERY,
    INDICATOR_MARKED_RECORDS_QUERY,
    OTX_REPORT_REF_PREFIX,
    REPORT_ACTORS_QUERY,
    REPORT_ATTRIBUTION_FEEDS,
    ReferenceUnavailable,
    counted_actors,
    load_canonical_reference,
    several_actor_reports,
)
from constraint_shapes import (  # noqa: E402  — 2026-11-28, check 8b
    VULNERABILITY_CONSTRAINTS_QUERY,
    VULNERABILITY_INDEXES_QUERY,
    VULNERABILITY_NODES_QUERY,
    vulnerability_params,
    vulnerability_schema_verdict,
)

# 2026-10-16: the description ranking (which labels name the source of their description, check 16a),
# the sector evidence table
# (checks 10d-10k). Standard library and ``source_registry`` only, like the modules above.
from description_ranking import ranking_for_label  # noqa: E402

# 2026-11-02: the Malware nodes a feed's family label names, as build_relationships step 9 finds them
# (check 10a10), and the Malware nodes named after an ATT&CK Tool (check 10a11). Standard library and
# ``node_identity`` only.
from family_resolution import (  # noqa: E402
    CYPHER_FEED_FAMILIES_READ,
    CYPHER_MALWARE_NAMES_READ,
    resolve_feed_families,
    tool_named_malware,
)

# 2026-11-02: the completeness of the links the writers build from the claims on the nodes, and the CVE score
# coverage (checks 9c, 10a7-10a9, 10o and 14c); the SOURCED_FROM edges per Source node (checks 12c, 12d and 15).
# The baseline DAG's postcheck runs the same statements. Standard library and ``relationship_provenance`` only.
from graph_shape_checks import (  # noqa: E402
    ALL_ENTRIES_READ,
    CVE_CVSS_COVERAGE_QUERY,
    EMPLOYS_TECHNIQUE_COMPLETE_QUERY,
    FAMILY_INDICATES_COMPLETE_QUERY,
    IMPLEMENTS_TECHNIQUE_COMPLETE_QUERIES,
    IN_TACTIC_COMPLETE_QUERY,
    MALWARE_INDICATES_COUNTS_QUERY,
    PULSE_INDICATES_COMPLETE_QUERY,
    SECTOR_LINKS_COMPLETE_QUERY,
    SOURCE_SOURCED_FROM_QUERY,
    SUBTECHNIQUE_OF_COMPLETE_QUERY,
    TOOL_NAMES_READ,
    TRANSLATED_INDICATOR_LINKS_QUERY,
    USES_TECHNIQUE_COMPLETE_QUERY,
    combined_verdict,
    cvss_coverage_verdict,
    family_indicates_verdict,
    in_tactic_verdict,
    pulse_indicates_verdict,
    pulse_params,
    sector_links_verdict,
    sector_owner,
    sector_params,
    subtechnique_of_verdict,
    technique_claims_verdict,
    technique_params,
)
from relationship_provenance import as_list as _as_list  # noqa: E402
from report_records import report_uuid  # noqa: E402
from sector_evidence import (  # noqa: E402
    ADVISORY_SECTOR,
    LABEL_CONFIDENCE,
    OTX_INDUSTRIES,
    STATED_REF_SEPARATOR,
    STATEMENT_LABELS,
    STATING_FEEDS,
)
from sector_labels import SECTOR_LABELS_CHECK_QUERY  # noqa: E402  — 2026-11-02, check 10n
from sector_labels import check_params as sector_labels_check_params  # noqa: E402
from sector_labels import check_verdict as sector_labels_verdict  # noqa: E402
from source_registry import SOURCE_REF_SEPARATOR, all_sources, get_source  # noqa: E402

# Labels and relationship types EdgeGuard writes. Anything else on a shared
# database belongs to ResilMesh and is reported, never failed on. 2026-11-28: ``Vulnerability`` is
# ResilMesh's scanner finding, judged by check 8b (``vulnerability_schema``), which fails on a
# Vulnerability node EdgeGuard created.
EDGEGUARD_LABELS = (
    "Indicator",
    "CVE",
    "CVSSv2",
    "CVSSv30",
    "CVSSv31",
    "CVSSv40",
    "Malware",
    "ThreatActor",
    "Technique",
    "Tactic",
    "Tool",
    "Campaign",
    "Source",
    "Sector",
    # Alert nodes are created by EdgeGuard's alert processor (NATS); none exist on a baseline.
    "Alert",
    # 2026-11-28: one node per report record (an OTX pulse, a CISA ICS advisory), written by the sync.
    "ThreatReport",
    "VulnerabilityAdvisory",
)
# Check 8c: per label, the nodes EdgeGuard created, those with a uuid and the distinct uuids.
NODE_UUID_COUNTS = {
    label: (
        f"MATCH (n:{label}) WHERE n.edgeguard_managed = true RETURN count(n) AS nodes, "
        "count(n.uuid) AS with_uuid, count(DISTINCT n.uuid) AS distinct_uuids"
    )
    for label in EDGEGUARD_LABELS
}
# The report link types (``report_graph_checks.REPORT_REL_SPEC``: the six ThreatReport types and the two
# VulnerabilityAdvisory types, all written by ``Neo4jClient.write_report_links``) join EDGEGUARD_REL_TYPES and the
# provenance contract (2026-11-28).
_REPORT_LINK_REL_TYPES = tuple(rgc.REPORT_REL_SPEC)
EDGEGUARD_REL_TYPES = (
    "SOURCED_FROM",
    "EMPLOYS_TECHNIQUE",
    "IMPLEMENTS_TECHNIQUE",
    "USES_TECHNIQUE",
    "ATTRIBUTED_TO",
    "INDICATES",
    "EXPLOITS",
    "TARGETS",
    "AFFECTS",
    "IN_TACTIC",
    "SUBTECHNIQUE_OF",
    "USES_MALWARE",
    "USES_TOOL",
    "RUNS",
    "PART_OF_CAMPAIGN",  # 2026-10: was PART_OF, ResilMesh's name for its asset hierarchy
    # PART_OF (IP → Subnet, OrganizationUnit hierarchy) is ResilMesh's; EdgeGuard's schema-compatible
    # helpers can write it, but no pipeline or alert path calls them, so none exist on a baseline.
    "PART_OF",
    "REFERS_TO",
    "HAS_CVSS_v2",
    "HAS_CVSS_v30",
    "HAS_CVSS_v31",
    "HAS_CVSS_v40",
    # INVOLVES (Alert → Indicator) is written by EdgeGuard's alert processor and carries the
    # marker since 2026-10; none exist on a baseline, so the checks below are vacuous until
    # alerts flow.
    "INVOLVES",
    # 2026-11-28: a report record's links (REPORTS_INDICATOR, REPORTS_MALWARE, REPORTS_ACTOR, REPORTS_CVE,
    # REPORTS_TECHNIQUE, STATES_TARGETED_SECTOR; an advisory's ADVISES_ON_CVE, STATES_DEPLOYMENT_SECTOR), written by
    # the sync's link writer.
    *_REPORT_LINK_REL_TYPES,
)
# Relationships built from the sources, which must say who asserts them (2026-10 relationship
# provenance: ``r.sources`` / ``r.source_refs`` / ``r.misp_event_ids``). Not SOURCED_FROM (the
# per-source node edge, ``r.source``), not INVOLVES (alert edges carry no source claim) and not
# PART_OF (ResilMesh's asset hierarchy).
PROVENANCE_REL_TYPES = tuple(t for t in EDGEGUARD_REL_TYPES if t not in ("SOURCED_FROM", "INVOLVES", "PART_OF"))
# What each relationship type is guaranteed to carry, by the writers of the baseline DAG (2026-10
# relationship provenance; a test derives the same table from the writers' Cypher). A list may be
# empty — ``misp_event_ids`` of a link whose records name no MISP event, ``source_refs`` of a feed
# keyed by the value itself — so the contract is presence; ``relationships_name_their_source``
# additionally requires ``sources`` to be non-empty.
_PROVENANCE_LISTS = ("sources", "source_refs", "misp_event_ids")
# ``link_kinds``, K23 and K24: the links between a scanner's finding and its CVE (REFERS_TO) name EdgeGuard itself as
# their source (``link_tlp.EDGEGUARD_MATCH``), cite no record and state no evidence label. The campaign links (RUNS,
# PART_OF_CAMPAIGN) inherit the lists of the links they are built from and, since 2026-10-15, state their evidence
# (``campaign_grouping``), so they are held to the full contract below; since 2026-10-16 they also
# name the relationship types they rest on (``evidence_types``: ATTRIBUTED_TO, USES_MALWARE and, on
# an indicator's link, INDICATES).
_MATCHED_REL_TYPES = ("REFERS_TO",)
_CAMPAIGN_REL_TYPES = ("RUNS", "PART_OF_CAMPAIGN")
# ``Neo4jClient._merge_cvss_node``: the feed and the MISP event of the score; no record id (the CVE
# is the record) and no evidence label.
_CVSS_REL_TYPES = ("HAS_CVSS_v2", "HAS_CVSS_v30", "HAS_CVSS_v31", "HAS_CVSS_v40")
REL_PROVENANCE_CONTRACT: Dict[str, Tuple[str, ...]] = {
    # Every other provenance type is written by the link compiler, which also states the evidence (``match_type``).
    **{
        t: _PROVENANCE_LISTS + ("match_type",)
        for t in PROVENANCE_REL_TYPES
        if t not in _MATCHED_REL_TYPES + _CVSS_REL_TYPES + _CAMPAIGN_REL_TYPES + _REPORT_LINK_REL_TYPES
    },
    # 2026-11-28: a report link states its record's evidence, confidence, TLP and link version (build spec §3.5;
    # ``Neo4jClient.write_report_links`` and the capped join).
    **{
        t: _PROVENANCE_LISTS + ("match_type", "confidence_score", "tlp", "link_version") for t in _REPORT_LINK_REL_TYPES
    },
    **{t: _PROVENANCE_LISTS + ("match_type", "evidence_types") for t in _CAMPAIGN_REL_TYPES},
    **{t: _PROVENANCE_LISTS for t in _MATCHED_REL_TYPES},
    **{t: ("sources", "misp_event_ids") for t in _CVSS_REL_TYPES},
    # The per-source edge of a node: the source id (``source``, a string), the source's record ids
    # and the MISP events that carried the node.
    "SOURCED_FROM": ("source", "source_refs", "misp_event_ids"),
}
# One pass over the relationships, one row per type, for checks 12b and 12c: how many edges
# EdgeGuard manages, how many of those carry each contract property (``source`` only as a string,
# the scalar it must stay; ``evidence_types`` of the campaign links since 2026-10-16; ``confidence_score``,
# ``tlp`` and ``link_version`` of the report links since 2026-11-28), how many have an empty
# ``misp_event_ids``, and how many edges carry a key dropped in 2026-10 (``source_id``, ``source_ids``,
# ``report_ids``).
_REL_PROVENANCE_SCAN = (
    "MATCH ()-[r]->() RETURN type(r) AS type, count(*) AS edges, "
    "sum(CASE WHEN r.edgeguard_managed = true THEN 1 ELSE 0 END) AS managed, "
    "sum(CASE WHEN r.edgeguard_managed = true AND r.sources IS NOT NULL THEN 1 ELSE 0 END) AS with_sources, "
    "sum(CASE WHEN r.edgeguard_managed = true AND r.source_refs IS NOT NULL THEN 1 ELSE 0 END) AS with_source_refs, "
    "sum(CASE WHEN r.edgeguard_managed = true AND r.misp_event_ids IS NOT NULL THEN 1 ELSE 0 END) "
    "AS with_misp_event_ids, "
    "sum(CASE WHEN r.edgeguard_managed = true AND r.match_type IS NOT NULL THEN 1 ELSE 0 END) AS with_match_type, "
    "sum(CASE WHEN r.edgeguard_managed = true AND r.evidence_types IS NOT NULL THEN 1 ELSE 0 END) "
    "AS with_evidence_types, "
    "sum(CASE WHEN r.edgeguard_managed = true AND r.confidence_score IS NOT NULL THEN 1 ELSE 0 END) "
    "AS with_confidence_score, "
    "sum(CASE WHEN r.edgeguard_managed = true AND r.tlp IS NOT NULL THEN 1 ELSE 0 END) AS with_tlp, "
    "sum(CASE WHEN r.edgeguard_managed = true AND r.link_version IS NOT NULL THEN 1 ELSE 0 END) "
    "AS with_link_version, "
    "sum(CASE WHEN r.edgeguard_managed = true AND r.source IS NOT NULL "
    "THEN CASE apoc.meta.cypher.type(r.source) WHEN 'STRING' THEN 1 ELSE 0 END ELSE 0 END) AS with_source, "
    "sum(CASE WHEN r.edgeguard_managed = true AND r.misp_event_ids = [] THEN 1 ELSE 0 END) AS empty_misp_event_ids, "
    "sum(CASE WHEN r.source_id IS NOT NULL OR r.source_ids IS NOT NULL OR r.report_ids IS NOT NULL "
    "THEN 1 ELSE 0 END) AS legacy_keys "
    "ORDER BY type"
)
# Labels parsed from MISP attributes — the only nodes that carry ``tlp`` (the tag travels
# with the attribute). Source/Sector/CVSS* and the ResilMesh-model nodes written on alert
# ingestion (Host, IP, Alert, …) are marker-stamped when EdgeGuard creates them but never have
# a TLP, and a Campaign carries one only when a link it rests on has one (2026-10), so the
# check is an allowlist, not a skip-list. 2026-11-28: a report node carries the TLP its record is gated at;
# ``Vulnerability`` (ResilMesh's scanner finding, check 8b) is not parsed from a MISP attribute.
_TLP_LABELS = (
    "Indicator",
    "CVE",
    "Malware",
    "ThreatActor",
    "Technique",
    "Tactic",
    "Tool",
    "ThreatReport",
    "VulnerabilityAdvisory",
)
# ATT&CK entries whose names begin with "Windows": MISP's default Import Regexp rules rewrote the
# value "<id>: Windows ..." (``T1059.003: Windows Command Shell`` → ``T1059.00%WINDIR%\Command Shell``),
# so they were missing from the graph (nine on the run of 2026-10-20). MISPWriter writes
# "<id> - <name>" (``src/attack_values.py``), which the rules leave unchanged.
_MANGLED_TECHNIQUES = (
    "T1059.003",
    "T1047",
    "T1021.006",
    "T1543.003",
    "T1222.001",
    "T1546.003",
    "T1555.004",
    "T1686.003",
)
_MANGLED_TOOLS_HINT = (
    "the sync skips an ATT&CK value with no valid ATT&CK id: grep -F '[ATTACK-VALUE]' in the sync log and "
    "check the value MISP stored and its Import Regexp rules (docs/BASELINE_LAUNCH_CHECKLIST.md § [6], step 1)"
)
# NVD analysis lag: reference tags + CPE configurations appear weeks after publication.
_NVD_ANALYSIS_LAG_DAYS = 45
_MIN_ANALYSED_CVES = 100
_MANGLED_TOOLS = ("S0005",)
# CVE score (2026-10): a CVE takes ``cvss_score`` / ``cvss_version`` / ``severity`` from the first of
# its CVSS sub-nodes, in this order, whose ``base_score`` is a number in [0, 10]; without one the
# score and version are null and the severity is UNKNOWN (``cvss_selection.CVSS_VERSIONS``,
# ``Neo4jClient._cve_cvss_selection_cypher``; both pinned by a test).
_CVSS_SELECTION_ORDER = (
    ("HAS_CVSS_v31", "CVSSv31", "3.1"),
    ("HAS_CVSS_v30", "CVSSv30", "3.0"),
    ("HAS_CVSS_v2", "CVSSv2", "2.0"),
    ("HAS_CVSS_v40", "CVSSv40", "4.0"),
)
_CVSS_RATINGS = ("NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL")
_CVE_BEST_CVSS = (
    "head([p IN ["
    + ", ".join(
        f"[head([(c)-[:{rel}]->(x:{label}) WHERE x.base_score >= 0.0 AND x.base_score <= 10.0 | x]), '{version}']"
        for rel, label, version in _CVSS_SELECTION_ORDER
    )
    + "] WHERE p[0] IS NOT NULL]) AS best"
)
# Campaign seen dates (2026-10-25, check 13e): ``build_campaign_nodes`` stores a campaign's first_seen
# no later than the first date of any active indicator it counts, and its last_seen no earlier than
# the latest dated report of one; the stored values only move earlier / later. A member's first date
# is, per SOURCED_FROM edge, the source's first-seen claim, else its latest report
# (``r.last_reported_at``), and never later than the member's first import; its last date, per edge,
# the source's own date (2026-11-02): the last-seen claim, else the latest report when it is earlier
# than the edge's MISP record time (``r.last_recorded_at``; then the source dated it), else the
# first-seen claim, else the latest report (docs/TIMESTAMPS.md, "Seen dates of an indicator").
# Written here apart from ``indicator_seen_dates``, so the check also catches a change to that shared
# definition. The members are the indicators linked by the last build (``PART_OF_CAMPAIGN``, a sample
# of up to 100 per campaign; each was counted by the build that linked it; a partner's links are not the
# build's), and only the edges no write has touched since that build count (``r.updated_at`` at or before
# the member link and the campaign's ``last_updated``), so a sync after the build cannot fail the check. The node's
# ``last_updated`` (the date of an indicator no edge dates) changes with every write and is not read.
# A missing or incomparable stored date (a String: Neo4j compares a String and a DateTime as null) fails
# too, since a build always stores both dates of a campaign with members: first_seen whenever the
# campaign has a member (every member has a first import), last_seen while an edge gives one of its
# members a last date. ``edge_dated_members`` counts the members an edge dates: a member none of whose
# edges is left dates only by its first import, which a build that stored the import time also covers,
# so the check passes only when some member is dated by an edge; ``campaigns_without_edge_dated_member``
# counts (and names up to five of) the campaigns the import-time comparison therefore did not reach.
# 2026-12-24: a campaign takes no date of a record above its level (``campaign_evidence.level_of``), so an edge that
# holds one is not judged (``campaign_evidence.edge_within``, which reads no date); ``edges_above_level`` counts these edges, and
# check 18d judges the dates of such members by their records. A record entry holds its dates to the second, an edge
# with the source's fraction of one, so the last date is compared to the second. A value of a partner's that is no date
# with a time zone dates no member, as in the build (``campaign_evidence.is_date``).
CAMPAIGN_SEEN_DATES_CHECK_QUERY = (
    "MATCH (c:Campaign) WHERE c.edgeguard_managed = true "
    "MATCH (i:Indicator)-[m:PART_OF_CAMPAIGN]->(c) WHERE m.edgeguard_managed = true "
    "WITH c, i, m, " + level_of("c") + " AS level "
    "OPTIONAL MATCH (i)-[r:SOURCED_FROM]->(:Source) "
    "WHERE r.updated_at <= m.updated_at AND r.updated_at <= c.last_updated "
    "WITH c, i, r, r IS NOT NULL AND NOT coalesce(" + edge_within("r", "level") + ", false) AS above "
    "WITH c, i, CASE WHEN above THEN null ELSE r END AS r, above "
    "WITH c, i, above, coalesce(r.source_reported_first_at, r.last_reported_at) AS edge_first, "
    "coalesce(r.source_reported_last_at, "
    "CASE WHEN r.last_reported_at < r.last_recorded_at THEN r.last_reported_at END, "
    "r.source_reported_first_at, r.last_reported_at) AS edge_last "
    "WITH c, i, sum(CASE WHEN above THEN 1 ELSE 0 END) AS above, "
    "collect(CASE WHEN " + is_date("edge_first") + " THEN edge_first END) AS edge_firsts, "
    "max(CASE WHEN " + is_date("edge_last") + " THEN edge_last END) AS member_last "
    "WITH c, i, above, member_last, size(edge_firsts) > 0 OR member_last IS NOT NULL AS edge_dated, "
    "[d IN edge_firsts + [i.first_imported_at] WHERE " + is_date("d") + "] AS firsts "
    "WITH c, i, above, member_last, edge_dated, "
    "reduce(e = head(firsts), d IN tail(firsts) | CASE WHEN d < e THEN d ELSE e END) AS member_first "
    "WITH c, count(i) AS members, sum(above) AS above, sum(CASE WHEN edge_dated THEN 1 ELSE 0 END) AS edge_dated_members, "
    "min(member_first) AS earliest, max(member_last) AS latest "
    "WITH c, members, above, edge_dated_members, earliest, latest, "
    "earliest IS NOT NULL AND NOT coalesce(c.first_seen <= earliest, false) AS first_late, "
    "latest IS NOT NULL AND NOT coalesce(c.last_seen >= datetime.truncate('second', latest), false) AS last_early "
    "ORDER BY c.name "
    "RETURN count(c) AS campaigns, sum(members) AS members, sum(edge_dated_members) AS edge_dated_members, "
    "sum(above) AS edges_above_level, "
    "sum(CASE WHEN edge_dated_members = 0 THEN 1 ELSE 0 END) AS campaigns_without_edge_dated_member, "
    "[x IN collect(CASE WHEN edge_dated_members = 0 THEN c.name END) WHERE x IS NOT NULL][0..5] "
    "AS campaigns_without_edge_dated_member_names, "
    "sum(CASE WHEN first_late THEN 1 ELSE 0 END) AS first_seen_after_members, "
    "sum(CASE WHEN last_early THEN 1 ELSE 0 END) AS last_seen_before_members, "
    "[x IN collect(CASE WHEN first_late OR last_early THEN {campaign: c.name, "
    "first_seen: toString(c.first_seen), earliest_member: toString(earliest), "
    "last_seen: toString(c.last_seen), latest_member: toString(latest)} END) WHERE x IS NOT NULL][0..5] "
    "AS examples"
)
# Per-source presence (2026-10): the canonical ``Source.source_id`` of every collector, by how a
# default deployment runs it (``src/source_registry.py``, the collector flags in ``src/config.py``,
# the keys in ``src/source_key_check.py``; pinned by a test). Collected by default, without a key
# or a flag set (NVD also answers without a key, at a lower rate; CISA ICS is on unless
# EDGEGUARD_ENABLE_CISA_ICS=false, and --require-cisa-ics makes its presence mandatory):
DEFAULT_SOURCES = ("cisa_kev", "cisa_ics", "mitre_attck", "nvd", "feodo_tracker", "ssl_blacklist")
# Skipped by design without an API key; this script cannot see which keys the deployment holds.
# URLhaus reads its export with the abuse.ch Auth-Key (``THREATFOX_API_KEY``).
KEYED_SOURCES = ("alienvault_otx", "virustotal", "threatfox", "urlhaus", "abuseipdb")
# Off unless EDGEGUARD_ENABLE_MALWAREBAZAAR is set; judged by --require-malwarebazaar.
FLAG_GUARDED_SOURCES = ("malwarebazaar",)


def _fed_by(node: str, feed: str) -> str:
    """Cypher boolean: whether *feed* has a record of the node, at any level (``link_records.cypher_fed_by``). The node's
    own ``source`` names only the feeds of its open records."""
    return link_records.cypher_fed_by(node, f"'{feed}'")


def _closed_from(node: str, feed: str) -> str:
    """Cypher boolean: whether *feed* has records of the node and none is open (``link_records.cypher_closed_from``)."""
    return link_records.cypher_closed_from(node, f"'{feed}'")


def _open_from(node: str, feed: str) -> str:
    """Cypher boolean: whether *feed* has a record of the node that is not closed. The node holds the values of open
    records only, so a fact is expected on these nodes alone (2026-12-26)."""
    return f"({_fed_by(node, feed)} AND NOT {_closed_from(node, feed)})"


# How long one read may take (``--query-timeout``); ``main`` sets it on every call.
_query_timeout = neo4j_http_endpoint.QUERY_TIMEOUT_SECONDS


def _post(
    statement: str, params: Optional[Dict[str, Any]] = None, timeout: Optional[int] = None
) -> List[Dict[str, Any]]:
    """One read-only statement over the HTTP Query API. ``timeout`` in seconds; without it, ``--query-timeout``."""
    body = json.dumps({"statement": statement, "parameters": params or {}, "accessMode": "Read"}).encode()
    # Address, credentials and User-Agent from the shared helper: NEO4J_HTTP_URL, then NEO4J_HTTP,
    # else the local Compose Neo4j; never a built-in remote host.
    req = neo4j_http_endpoint.query_request(body)
    with urllib.request.urlopen(req, timeout=_query_timeout if timeout is None else timeout) as resp:
        payload = json.loads(resp.read().decode())
    if payload.get("errors"):
        raise RuntimeError(payload["errors"])
    data = payload["data"]
    return [dict(zip(data["fields"], row, strict=True)) for row in data["values"]]


class Report:
    def __init__(self) -> None:
        self.checks: List[Dict[str, Any]] = []

    def add(self, name: str, ok: Optional[bool], detail: Any, mandatory: bool = True) -> None:
        """``ok=None`` means informational (no pass/fail); ``ok=False`` on a check that is not
        mandatory is a warning: reported, the exit code unchanged."""
        self.checks.append({"check": name, "ok": ok, "mandatory": mandatory, "detail": detail})

    @property
    def failed(self) -> List[Dict[str, Any]]:
        return [c for c in self.checks if c["mandatory"] and c["ok"] is False]

    @property
    def warnings(self) -> List[Dict[str, Any]]:
        return [c for c in self.checks if not c["mandatory"] and c["ok"] is False]


def _one(statement: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    rows = _post(statement, params)
    return rows[0] if rows else {}


# What ``actor_name_hygiene.split_composite_actor_name`` splits a list of names on (check 6).
_ACTOR_NAME_SEPARATORS = (",", ";", "\uff0c", "\uff1b", "\u3001", " / ", " and ", " & ", " && ")


def _actor_names_verdict(row: Mapping[str, Any]) -> Tuple[bool, Dict[str, Any]]:
    """Check 6: of the actor names that hold a separator, those the sync would not have written as they are
    (``split_composite_actor_name`` makes other names of them). Without the names in the answer the check fails."""
    names = row.get("with_separator")
    detail: Dict[str, Any] = {"judged_nodes": row.get("judged_nodes")}
    if not isinstance(names, list):
        return False, {**detail, "error": "the answer holds no names"}
    composite = [
        n for n in names if [p.casefold() for p in split_composite_actor_name(n)] != [" ".join(n.split()).casefold()]
    ]
    return not composite, {
        **detail,
        "c": len(composite),
        "examples": composite[:10],
        "one_name_with_a_separator": len(names) - len(composite),
    }


def _marked_records() -> Dict[str, Any]:
    """Check 13b's several-actor marks (2026-12-19, S2c review): ``INDICATOR_MARKED_RECORDS_QUERY``, the read the link
    compiler's K5 makes, over the entries of the entry form only (``link_records.has_entry_form``). The check judges by
    the marks (``pulses``); the pulses of an edge that holds an entry of another form are the read's ``doubtful``, not
    marks: the compiler keeps the ref of one, red, on an attribution another pulse states (2026-12-21)."""
    return _one(INDICATOR_MARKED_RECORDS_QUERY, dict(link_records.ENTRY_PARAMS))


def _shared_malware_rule(setting: Optional[str]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Checks 13c, 13d and 13f (2026-11-06): the parameters and the report detail of the shared-malware
    rule. Each campaign is judged with the list of shared malware its build recorded on it
    (``c.shared_malware``, ``campaign_evidence.recorded_shared_malware``), so a link written after the
    build cannot fail a campaign built correctly; ``$shared_malware`` is the list computed now, with
    ``setting`` (``EDGEGUARD_CAMPAIGN_SHARED_MALWARE_ACTORS`` in this script's environment), for a
    campaign without one. The detail gives that setting and list, the recorded lists with their
    campaigns, and the names the graph now shares or no longer shares at the main recorded setting."""
    min_actors = shared_malware_actors(setting)
    current = shared_malware_names(_one(SHARED_MALWARE_QUERY, {"min_actors": min_actors}).get("malware"))
    rows = _post(RECORDED_SHARED_MALWARE_QUERY)
    recorded = [r for r in rows if r.get("min_actors") is not None]
    detail: Dict[str, Any] = {
        "shared_malware_actors": min_actors,
        "shared_malware": len(current),
        "recorded": [
            {
                "shared_malware_actors": r["min_actors"],
                "shared_malware": len(r.get("names") or []),
                "campaigns": r.get("campaigns"),
            }
            for r in recorded
        ],
        "campaigns_without_recorded_list": sum(
            int(r.get("campaigns") or 0) for r in rows if r.get("min_actors") is None
        ),
    }
    if recorded:
        main = recorded[0]
        now = current
        if main["min_actors"] != min_actors:
            now = shared_malware_names(_one(SHARED_MALWARE_QUERY, {"min_actors": main["min_actors"]}).get("malware"))
        built = set(main.get("names") or [])
        if built != set(now):
            detail["shared_since_build"] = {
                "added": sorted(set(now) - built)[:10],
                "removed": sorted(built - set(now))[:10],
            }
    return campaign_params(current), detail


def campaign_aggregates_verdict(row: Mapping[str, Any]) -> Optional[bool]:
    """18d ``campaigns_state_what_they_rest_on`` (2026-12-24): ``CAMPAIGN_AGGREGATES_CHECK_QUERY``'s row. A differing
    campaign fails, and so does a missing count; None while no campaign is judged."""
    campaigns, changed, differing = (_count(row, k) for k in ("campaigns", "changed_since", "differing"))
    if campaigns is None or changed is None or differing is None:
        return False
    return _judged(differing, campaigns - changed)


def _judged(defects: Any, judged: Any) -> Optional[bool]:
    """The verdict of a check that looks for defects in a set that may be empty on a correct graph (2026-11-02):
    fails on a defect whatever the set's size, is informational (None) on an empty set without one, and else
    passes when the defect count is 0 (a missing count fails)."""
    if defects:
        return False
    if not judged:
        return None
    return defects == 0


def _malware_twin_verdict(
    twins: List[Dict[str, Any]],
    attack_ids: Dict[str, Optional[str]],
    software_successors: Mapping[str, str],
    base_nodes: Optional[Mapping[str, Any]] = None,
) -> Tuple[Optional[bool], Dict[str, Any]]:
    """Check 10a5: ``(ok, detail)`` from the twin candidates, the MITRE Malware nodes' ATT&CK ids and
    the non-MITRE nodes named by a twin's base name.

    Fails when a twin the enrichment job folds (into a MITRE node, or into the node of its base name),
    or one it cannot decide (ambiguous), is still a node; informational (``None``) when no node carries
    an ATT&CK software id in its name.
    """
    plan = plan_twin_folds(twins, attack_ids, software_successors, base_nodes)
    foldable = sorted(plan.pairs + plan.base_pairs)
    detail: Dict[str, Any] = {
        "nodes_named_with_attack_id": plan.candidates,
        "foldable_remaining": len(foldable),
        "foldable_into_base_name": len(plan.base_pairs),
        "ambiguous": len(plan.ambiguous),
        "without_target": len(plan.no_target),
        "examples_foldable": [f"{twin} -> {target}" for target, twin in foldable[:10]],
        "examples_ambiguous": [f"{twin} -> {targets}" for twin, targets in plan.ambiguous[:10]],
        "examples_without_target": plan.no_target[:10],
        "hint": "run the enrichment jobs (merge_malware_attack_twins); see its [MALWARE-TWIN-MERGE] log lines",
    }
    if not plan.candidates:
        return None, detail
    return not foldable and not plan.ambiguous, detail


# Labels whose description names its source (2026-10-16, ``description_ranking``): read from the ranking,
# not listed here, so a label the ranking gains is checked too.
_RANKED_DESCRIPTION_LABELS = tuple(label for label in EDGEGUARD_LABELS if ranking_for_label(label) is not None)
# Labels that link to a Sector.
_SECTOR_LINKED_LABELS = ("Indicator", "CVE", "Vulnerability", "ThreatActor", "Malware")
_SECTOR_LINKED_WHERE = "(" + " OR ".join(f"n:{label}" for label in _SECTOR_LINKED_LABELS) + ")"
# A zone stored as a single string reads as a one-entry list (APOC ``combine`` stores equal values so).
_N_ZONES = _as_list("n.zone")
# 2026-10-18: the feeds whose TARGETS statement is ``otx_industries`` (the table: ``alienvault_otx``).
_OTX_INDUSTRIES_FEEDS = sorted(f for f, label in STATEMENT_LABELS["TARGETS"].items() if label == OTX_INDUSTRIES)
_TARGETS_START = "(n:Indicator OR n:ThreatActor OR n:Malware)"
# Checks 10f and 10m (2026-12-23): whether the label of the sector link ``r`` rests on the statement of the edge ``sf``
# for the sector ``z``. An open link's label follows its open records, and the stating one may be a restricted one among
# them (2026-12-24: a link open at green carries a ``tlp`` too).
_RESTS_ON_STATEMENT = (
    "[_st IN [[_x IN " + _as_list("sf.stated_refs") + " WHERE _x STARTS WITH z + $sep "
    f"| substring(_x, size(z) + size($sep))]] | NOT coalesce(r.tlp, 'white') IN {sorted(link_tlp.PUBLIC_TLP)} "
    "OR (size(_st) = 0 AND endNode(sf).source_id IN "
    + _as_list("r.sources")
    + ") OR any(_x IN _st WHERE _x IN "
    + _as_list("r.source_refs")
    + ")][0]"
)


# Check 10a6 (``indicator_cve_links_are_same_report``): the Indicator -> CVE links, their label and the OTX report each
# cites. 2026-12-19 (S2c, build spec S2-11): a report that is not open is cited as the key of a ``restricted_refs``
# entry, so the report a link cites is read from both lists (``link_tlp.cited_refs``). A module constant, so a live
# test runs the same statement.
INDICATOR_CVE_LINKS_QUERY = (
    "MATCH (i:Indicator)-[r:INDICATES]->(c:CVE) "
    "WITH r, c, i, " + link_tlp.cited_refs("r") + " AS refs "
    "RETURN count(r) AS indicator_cve_links, count(DISTINCT c) AS cves, count(DISTINCT i) AS indicators, "
    "sum(CASE WHEN r.match_type = 'otx_pulse' THEN 0 ELSE 1 END) AS not_otx_pulse, "
    "sum(CASE WHEN any(x IN refs WHERE toString(x) STARTS WITH 'alienvault_otx:') THEN 0 ELSE 1 END) "
    "AS without_otx_report"
)


def _sector_evidence_checks(
    rep: Report, require_cisa_ics: bool, require_otx_industries: bool = False, *, managed_sector_links: int
) -> None:
    """Checks 10d-10m (2026-10-16): each link to a Sector names only the feeds that gave its sector and
    cites only the records that gave it, its label and confidence follow the table (``sector_evidence``),
    CISA's ICS statements are linked as ``advisory_sector`` on AFFECTS only and (2026-10-18) an OTX
    report's industries as ``otx_industries`` on TARGETS only. The per-source zones are on the
    ``SOURCED_FROM`` edges (``zones``, ``stated_zones``, ``stated_refs``); a graph written before them has
    none, and a graph may have no EdgeGuard link to a Sector (``managed_sector_links``), so the judged checks
    report instead of passing vacuously."""
    # 10d. A link to a Sector names only the feeds whose SOURCED_FROM zones give the sector (2026-12-23: a finding's
    #      are its CVE's). A feed whose edge holds a sector tag's fact is not judged: the tag states the sector. An edge
    #      without ``zones`` (written before 2026-10-16, or by a path that records none) is not judged, and
    #      (2026-11-02) a graph without a sector link is not judged either.
    zoned = _one(
        "MATCH ()-[sf:SOURCED_FROM]->(src) RETURN count(sf) AS edges, "
        "sum(CASE WHEN sf.zones IS NOT NULL THEN 1 ELSE 0 END) AS with_zones, "
        "sum(CASE WHEN sf.stated_zones IS NOT NULL THEN 1 ELSE 0 END) AS with_stated_zones, "
        "sum(CASE WHEN sf.stated_refs IS NOT NULL THEN 1 ELSE 0 END) AS with_stated_refs, "
        "sum(CASE WHEN sf.stated_refs IS NOT NULL AND src.source_id IN $stating_feeds THEN 1 ELSE 0 END) "
        "AS stating_feed_edges_with_stated_refs",
        {"stating_feeds": sorted(STATING_FEEDS)},
    )
    wrong = _post(
        "MATCH (n)-[r:AFFECTS|TARGETS]->(s:Sector) WHERE r.edgeguard_managed = true "
        + sector_owner("n", "r, s")
        + "UNWIND "
        + _as_list("r.sources")
        + " AS f "
        "MATCH (o)-[sf:SOURCED_FROM]->(:Source {source_id: f}) "
        "WHERE sf.zones IS NOT NULL AND NOT s.name IN " + _as_list("sf.zones") + " "
        'AND none(_x IN coalesce(sf.link_facts, []) WHERE toString(_x) CONTAINS \'"to":"Sector"\') '
        "RETURN type(r) AS type, labels(n)[0] AS label, f AS source, count(*) AS c ORDER BY c DESC"
    )
    rep.add(
        "sector_links_name_only_feeds_that_gave_the_sector",
        _judged(len(wrong), zoned.get("with_zones") and managed_sector_links),
        {
            "naming_a_feed_that_did_not_give_the_sector": wrong,
            "sourced_from": zoned,
            "judged_edges": managed_sector_links,
        },
    )

    # 10e. ``advisory_sector`` only on AFFECTS from a CVE / Vulnerability to a Sector that CISA's ICS
    #      advisory stated (the cisa_ics SOURCED_FROM ``stated_zones``): never on TARGETS, never on a
    #      sector CISA did not name. A finding has the statements of its CVE. Informational while no link carries
    #      the label.
    r = _one(
        "MATCH (n)-[r]->(s) WHERE r.match_type = $advisory "
        + sector_owner("n", "r, s")
        + "WITH n, r, s, type(r) = 'AFFECTS' AND s:Sector AND (n:CVE OR n:Vulnerability) "
        "AND EXISTS { MATCH (o)-[sf:SOURCED_FROM]->(:Source {source_id: 'cisa_ics'}) "
        "WHERE s.name IN " + _as_list("sf.stated_zones") + " } AS stated "
        "RETURN count(r) AS advisory_links, sum(CASE WHEN stated THEN 0 ELSE 1 END) AS misplaced, "
        "collect(CASE WHEN NOT stated THEN type(r) + ' ' + labels(n)[0] + ' -> ' + coalesce(s.name, '?') END)[..10] "
        "AS examples",
        {"advisory": ADVISORY_SECTOR},
    )
    rep.add(
        "advisory_sector_only_where_cisa_stated", None if not r.get("advisory_links") else r.get("misplaced") == 0, r
    )

    # The CISA ICS records and how many carry per-source zones (also reported by 10i). A record written
    # before 2026-10-16 has none and so can state no sector: 10f does not judge such a graph. The records of the
    # CVE and Vulnerability items only (2026-11-28): an advisory node's own SOURCED_FROM carries no zones.
    records = _one(
        "MATCH (c)-[sf:SOURCED_FROM]->(:Source {source_id: 'cisa_ics'}) WHERE c:CVE OR c:Vulnerability "
        "RETURN count(sf) AS cisa_records, sum(CASE WHEN sf.zones = ['global'] THEN 1 ELSE 0 END) AS cisa_global, "
        "sum(CASE WHEN sf.zones IS NULL THEN 1 ELSE 0 END) AS without_zones"
    )
    cisa_with_zones = (records.get("cisa_records") or 0) - (records.get("without_zones") or 0)

    # 10f. Every sector CISA's ICS advisory stated is linked as ``advisory_sector``. With
    #      ``--require-cisa-ics`` at least one must be stated once the CISA ICS records carry their zones;
    #      without the flag, or on a graph whose CISA ICS records carry none (built before 2026-10-16, or
    #      kept and not re-read since), no stated sector is informational. An open link rests on its open records
    #      only, so its label is not judged when none of the records it cites openly is a stating one, and an edge with
    #      an entry the compiler skips is not judged (``ALL_ENTRIES_READ``).
    r = _one(
        "MATCH (c)-[sf:SOURCED_FROM]->(:Source {source_id: 'cisa_ics'}) WHERE (c:CVE OR c:Vulnerability) AND "
        + ALL_ENTRIES_READ
        + " UNWIND "
        + _as_list("sf.stated_zones")
        + " AS z "
        "OPTIONAL MATCH (c)-[r:AFFECTS]->(:Sector {name: z}) "
        "WITH c, z, r IS NULL OR (r.match_type <> $advisory AND " + _RESTS_ON_STATEMENT + ") AS missing "
        "RETURN count(*) AS stated, sum(CASE WHEN missing THEN 1 ELSE 0 END) AS not_labelled, "
        "collect(CASE WHEN missing THEN c.cve_id + ' ' + z END)[..10] AS examples",
        {"advisory": ADVISORY_SECTOR, "sep": STATED_REF_SEPARATOR, **link_records.ENTRY_PARAMS},
    )
    stated_ok: Optional[bool]
    if r.get("stated"):
        stated_ok = r.get("not_labelled") == 0
    elif require_cisa_ics and cisa_with_zones > 0:
        stated_ok = False
    else:
        stated_ok = None
    rep.add(
        "cisa_stated_sectors_linked_as_advisory_sector", stated_ok, {**r, "cisa_records_with_zones": cisa_with_zones}
    )

    # 10k. A sector link cites, of a feed whose records state every zone they give and record which of
    #      them stated which sector (the SOURCED_FROM ``stated_refs``, ``"<zone>|<ref>"``: the CISA ICS
    #      advisories, ``sector_evidence.STATING_FEEDS``), only the records of its sector: a CISA ICS link to
    #      healthcare cites no advisory whose note does not name Healthcare. A feed whose edge records
    #      nothing for the sector is not judged, and neither is OTX (2026-10-18): an OTX record also gives
    #      zones by keyword, for which it records no reference, so a link may rightly cite a pulse its
    #      ``stated_refs`` record for another sector only (10l judges OTX's statements).
    other_refs = _post(
        "MATCH (n)-[r:AFFECTS|TARGETS]->(s:Sector) WHERE r.edgeguard_managed = true "
        + sector_owner("n", "r, s")
        + "MATCH (o)-[sf:SOURCED_FROM]->(src:Source) WHERE sf.stated_refs IS NOT NULL "
        "AND src.source_id IN $stating_feeds "
        "WITH r, s, src, [_x IN " + _as_list("sf.stated_refs") + " WHERE _x STARTS WITH s.name + $sep "
        "| substring(_x, size(s.name) + size($sep))] AS cited "
        "WHERE size(cited) > 0 "
        "UNWIND [_x IN " + link_tlp.cited_refs("r") + " WHERE _x STARTS WITH src.source_id + $ref_sep "
        "AND NOT _x IN cited] AS other "
        "RETURN type(r) AS type, src.source_id AS source, count(*) AS c, "
        "collect(s.name + ' ' + other)[..10] AS examples ORDER BY c DESC",
        {"sep": STATED_REF_SEPARATOR, "ref_sep": SOURCE_REF_SEPARATOR, "stating_feeds": sorted(STATING_FEEDS)},
    )
    rep.add(
        "sector_links_cite_only_records_that_gave_the_sector",
        _judged(len(other_refs), zoned.get("stating_feed_edges_with_stated_refs") and managed_sector_links),
        {
            "citing_a_record_of_another_sector": other_refs,
            "judged_edges": managed_sector_links,
            "sourced_from_with_stated_refs": zoned.get("with_stated_refs"),
            "judged_sourced_from_with_stated_refs": zoned.get("stating_feed_edges_with_stated_refs"),
            "judged_feeds": sorted(STATING_FEEDS),
        },
    )

    # 10l. ``otx_industries`` (2026-10-18) only on TARGETS from an Indicator, ThreatActor or Malware to a
    #      Sector that an OTX record stated (the alienvault_otx SOURCED_FROM ``stated_zones``): never on
    #      AFFECTS, never on a sector the report's industries did not name. Where that edge records which
    #      pulse stated the sector (``stated_refs``), the link cites one of them, openly or as a restricted
    #      report (2026-12-23). Informational while no
    #      link carries the label.
    otx = _one(
        "MATCH (n)-[r]->(s) WHERE r.match_type = $label "
        "WITH n, r, s, type(r) = 'TARGETS' AND s:Sector AND " + _TARGETS_START + " AS on_targets, "
        "[(n)-[sf:SOURCED_FROM]->(src:Source) WHERE src.source_id IN $feeds "
        "AND s.name IN " + _as_list("sf.stated_zones") + " | sf] AS stating "
        "WITH n, r, s, on_targets AND size(stating) > 0 AS stated, "
        "reduce(_a = [], _sf IN stating | _a + [_x IN " + _as_list("_sf.stated_refs") + " "
        "WHERE _x STARTS WITH s.name + $sep | substring(_x, size(s.name) + size($sep))]) AS stating_refs "
        "RETURN count(r) AS otx_links, sum(CASE WHEN type(r) = 'AFFECTS' THEN 1 ELSE 0 END) AS on_affects, "
        "sum(CASE WHEN stated THEN 0 ELSE 1 END) AS misplaced, "
        "sum(CASE WHEN stated AND size(stating_refs) > 0 AND NONE(_x IN stating_refs WHERE _x IN "
        + link_tlp.cited_refs("r")
        + ") THEN 1 ELSE 0 END) AS citing_no_stating_report, "
        "collect(CASE WHEN NOT stated THEN type(r) + ' ' + labels(n)[0] + ' -> ' + coalesce(s.name, '?') END)[..10] "
        "AS examples, "
        "collect(CASE WHEN stated AND size(stating_refs) > 0 AND NONE(_x IN stating_refs WHERE _x IN "
        + link_tlp.cited_refs("r")
        + ") THEN labels(n)[0] + ' ' + coalesce(n.name, n.value, '?') + ' -> ' + s.name END)[..10] "
        "AS citing_examples",
        {"label": OTX_INDUSTRIES, "feeds": _OTX_INDUSTRIES_FEEDS, "sep": STATED_REF_SEPARATOR},
    )
    rep.add(
        "otx_industries_only_where_otx_stated",
        None
        if not otx.get("otx_links")
        else otx.get("misplaced") == 0 and otx.get("on_affects") == 0 and otx.get("citing_no_stating_report") == 0,
        otx,
    )

    # The OTX records of the nodes that link to a Sector by TARGETS: how many give a sector and how many
    # state one. Read by 10m under ``--require-otx-industries``.
    otx_records = _one(
        "MATCH (n)-[sf:SOURCED_FROM]->(src:Source) WHERE " + _TARGETS_START + " AND src.source_id IN $feeds "
        "RETURN count(sf) AS otx_records, "
        "sum(CASE WHEN any(_z IN " + _as_list("sf.zones") + " WHERE _z <> 'global') THEN 1 ELSE 0 END) "
        "AS otx_records_with_a_sector, "
        "sum(CASE WHEN size(" + _as_list("sf.stated_zones") + ") > 0 THEN 1 ELSE 0 END) AS otx_records_stating",
        {"feeds": _OTX_INDUSTRIES_FEEDS},
    )
    otx_with_a_sector = otx_records.get("otx_records_with_a_sector") or 0

    # 10m. Every sector an OTX record stated is linked as ``otx_industries`` from the node (TARGETS). A link
    #      whose label is outside the table (a partner's link, which the compiler leaves alone) is not judged, and
    #      neither is an open link that cites no stating record openly or an edge with a skipped entry (as 10f). With ``--require-otx-industries`` at least
    #      one sector must be stated once the OTX records give a sector (a run that lost the pulses'
    #      industries on the way to the sync looks like a graph without statements); without the flag, or
    #      while no OTX record gives a sector, no stated sector is informational (a graph synced before
    #      2026-10-18).
    r = _one(
        "MATCH (n)-[sf:SOURCED_FROM]->(src:Source) WHERE "
        + _TARGETS_START
        + " AND src.source_id IN $feeds AND "
        + ALL_ENTRIES_READ
        + " UNWIND "
        + _as_list("sf.stated_zones")
        + " AS z "
        "OPTIONAL MATCH (n)-[r:TARGETS]->(:Sector {name: z}) "
        "WITH n, z, r IS NULL OR (r.match_type IN $labels AND r.match_type <> $label AND "
        + _RESTS_ON_STATEMENT
        + ") AS missing "
        "RETURN count(*) AS stated, sum(CASE WHEN missing THEN 1 ELSE 0 END) AS otx_not_labelled, "
        "collect(CASE WHEN missing THEN labels(n)[0] + ' ' + coalesce(n.name, n.value, '?') + ' ' + z END)[..10] "
        "AS examples",
        {
            "label": OTX_INDUSTRIES,
            "feeds": _OTX_INDUSTRIES_FEEDS,
            "labels": sorted(LABEL_CONFIDENCE),
            "sep": STATED_REF_SEPARATOR,
            **link_records.ENTRY_PARAMS,
        },
    )
    otx_stated_ok: Optional[bool]
    if r.get("stated"):
        otx_stated_ok = r.get("otx_not_labelled") == 0
    elif require_otx_industries and otx_with_a_sector > 0:
        otx_stated_ok = False
    else:
        otx_stated_ok = None
    rep.add("otx_stated_sectors_linked_as_otx_industries", otx_stated_ok, {**r, **otx_records})

    # 10g. The confidence of a sector link is the table's value of its label; a label outside the table (a curated or partner label) is not judged.
    rows = _post(
        "MATCH ()-[r:AFFECTS|TARGETS]->(:Sector) WHERE r.edgeguard_managed = true AND r.match_type IN $labels "
        "WITH r.match_type AS label, coalesce(r.confidence_score, -1.0) = $conf[r.match_type] AS ok "
        "RETURN label, count(*) AS links, sum(CASE WHEN ok THEN 0 ELSE 1 END) AS other_confidence ORDER BY label",
        {"labels": sorted(LABEL_CONFIDENCE), "conf": dict(LABEL_CONFIDENCE)},
    )
    off = [x for x in rows if x.get("other_confidence")]
    rep.add(
        "sector_confidence_follows_label",
        None if not sum(x.get("links") or 0 for x in rows) else not off,
        {"by_label": rows, "table": dict(LABEL_CONFIDENCE)},
    )

    # 10h. Links by relationship type and evidence label (informational), then broken down by start label
    #      and sector.
    by_label = _post(
        "MATCH ()-[r:AFFECTS|TARGETS]->(:Sector) "
        "RETURN type(r) AS type, r.match_type AS match_type, count(*) AS links ORDER BY type, match_type"
    )
    rep.add("sector_links_by_evidence_label", None, by_label)
    breakdown = _post(
        "MATCH (n)-[r:AFFECTS|TARGETS]->(s:Sector) "
        "RETURN type(r) AS type, labels(n)[0] AS label, s.name AS sector, r.match_type AS match_type, count(*) AS c "
        "ORDER BY type, label, sector, match_type"
    )
    rep.add("sector_evidence_breakdown", None, breakdown)

    # 10i. What CISA ICS adds, per sector (informational): the sectors it stated, those only CISA gave
    #      (``r.sources = ['cisa_ics']``) and those another feed also inferred; and its records whose
    #      advisory named no tracked sector (``zones = ['global']``).
    per_sector = _post(
        "MATCH (:CVE)-[r:AFFECTS]->(s:Sector) WHERE r.match_type = $advisory "
        "RETURN s.name AS sector, count(*) AS stated, "
        "sum(CASE WHEN " + _as_list("r.sources") + " = ['cisa_ics'] THEN 1 ELSE 0 END) AS cisa_alone, "
        "sum(CASE WHEN size(" + _as_list("r.sources") + ") > 1 THEN 1 ELSE 0 END) AS cisa_and_inferred "
        "ORDER BY sector",
        {"advisory": ADVISORY_SECTOR},
    )
    rep.add("cisa_ics_contribution", None, {"by_sector": per_sector, **records})

    # 10j. Node sectors no source record gave (informational): a sector in the node's ``zone`` that the ``zones`` of
    #      none of its SOURCED_FROM edges list (a finding's: its CVE's). The link compiler links none of them: the
    #      sector of an indicator known only from a partner's alert, for one, stays on the node only. And the nodes
    #      that hold ``global`` next to a sector, which the zone rule of the writers drops.
    without = _post(
        f"MATCH (n) WHERE {_SECTOR_LINKED_WHERE} AND n.zone IS NOT NULL "
        + sector_owner("n")
        + f"UNWIND [_z IN {_N_ZONES} WHERE _z IS NOT NULL AND NOT _z IN ['', 'global']] AS zone_name "
        "WITH n, zone_name WHERE NOT EXISTS { MATCH (o)-[sf:SOURCED_FROM]->(:Source) "
        "WHERE zone_name IN " + _as_list("sf.zones") + " } "
        "RETURN labels(n)[0] AS label, zone_name AS sector, count(*) AS c ORDER BY label, sector"
    )
    global_next = _post(
        f"MATCH (n) WHERE n.zone IS NOT NULL WITH n, {_N_ZONES} AS z "
        "WHERE 'global' IN z AND size([x IN z WHERE x <> 'global']) > 0 "
        "RETURN labels(n)[0] AS label, count(*) AS c ORDER BY label"
    )
    rep.add(
        "node_sectors_without_a_feed",
        None,
        {"sectors_no_feed_gave": without, "nodes_with_global_next_to_a_sector": global_next},
    )


# 2026-11-28, group 17w: the CVE and ATT&CK source facts the sync lifts (docs/BASELINE_LAUNCH_CHECKLIST.md). The
# shares the warnings judge, measured on the test MISP on 2026-11-28 among NVD records published more than
# ``_NVD_ANALYSIS_LAG_DAYS`` ago (139,990): ``nvd_vuln_status`` on all, a CNA vendor or product on 91 %, an Exploit
# URL on 13 %, a scorer on every CVSS payload; ATT&CK platforms on 97 % of the techniques (801 of 824 once
# ``platform:None`` is dropped), domains on every group and software.
_CVE_NVD_FACT_SHARES = {"nvd_vuln_status": 0.95, "cna_names": 0.8, "exploit_urls": 0.05}
_CVSS_SCORER_SHARE = 0.95
_ATTACK_PROPERTY_SHARE = 0.95
# The bounds of the lifted values (an independent copy of the writers' bounds, pinned against them by a test):
# property -> (most items of a list, most characters of a value or item); None for a scalar's item count.
_SOURCE_FACT_BOUNDS: Dict[str, Dict[str, Tuple[Optional[int], int]]] = {
    "CVE": {
        "nvd_vuln_status": (None, 32),
        "exploit_urls": (5, 500),
        "patch_urls": (5, 500),
        "advisory_urls": (5, 500),
        "reference_urls": (10, 500),
        "cna_vendors": (20, 256),
        "cna_products": (20, 256),
        "cwe_names": (50, 300),
        "cisa_short_description": (None, 500),
        "cisa_notes": (None, 1200),
        "cisa_cwes": (50, 16),
        "cisa_forensic_triage": (None, 16),
        "cisa_vendor_project": (None, 255),
        "cisa_product": (None, 255),
        "cvss_scored_by": (None, 128),
    },
    "ATTACK": {
        "platforms": (32, 64),
        "attack_domains": (3, 16),
        "attack_url": (None, 120),
        "revoked_ids": (16, 16),
    },
    "CVSS": {"scored_by": (None, 128), "score_type": (None, 32)},
}
# A Tool's ``aliases`` (only ``merge_tool`` writes them): ``merge_node_with_source``'s bounds per write (50 items of
# at most 200 characters). Judged on Tools only: the actor and twin alias merges may grow a ThreatActor's or a
# Malware's list past 50.
_TOOL_ALIASES_BOUND = (50, 200)
# A ``<list>_truncated`` flag and its list, which a true flag holds at its cap.
_TRUNCATED_LISTS = {
    "exploit_urls_truncated": "exploit_urls",
    "patch_urls_truncated": "patch_urls",
    "advisory_urls_truncated": "advisory_urls",
    "reference_urls_truncated": "reference_urls",
}
_KEV_ONLY_PROPS = (
    "cisa_short_description",
    "cisa_short_description_truncated",
    "cisa_notes",
    "cisa_notes_truncated",
    "cisa_cwes",
    "cisa_forensic_triage",
    "cisa_vendor_project",
    "cisa_product",
)
_ATTACK_LABELS = ("Technique", "Tactic", "ThreatActor", "Malware", "Tool")
_REVOKED_IDS_SECTIONS = {"Technique": "techniques", "ThreatActor": "groups", "Malware": "software", "Tool": "software"}
# The form of ``attack_url`` (ATT&CK's own: no trailing slash, a sub-technique's dot as a slash).
_ATTACK_URL_FORM = r"^https://attack\.mitre\.org/(techniques|tactics|groups|software)/[A-Z]{1,2}\d{4}(/\d{3})?$"
_CVSS_RELS = "HAS_CVSS_v40|HAS_CVSS_v31|HAS_CVSS_v30|HAS_CVSS_v2"


def _bound_violation_items(var: str, bounds: Mapping[str, Tuple[Optional[int], int]]) -> List[str]:
    """``RETURN`` items counting the nodes ``var`` whose property exceeds its bound (``_SOURCE_FACT_BOUNDS``): a list
    with more items, or a value or item with more characters; property names and counts only."""
    items = []
    for prop, (max_items, max_chars) in bounds.items():
        if max_items is None:
            over = f"{var}.{prop} IS NOT NULL AND size(toString({var}.{prop})) > {max_chars}"
        else:
            over = (
                f"{var}.{prop} IS NOT NULL AND (size({var}.{prop}) > {max_items} OR "
                f"any(_x IN {var}.{prop} WHERE size(toString(_x)) > {max_chars}))"
            )
        items.append(f"sum(CASE WHEN {over} THEN 1 ELSE 0 END) AS over_{prop}")
    return items


def _cve_attack_source_fact_checks(rep: Report, require_cve_source_facts: bool, graph_nodes: Any) -> None:
    """Group 17w (2026-11-28): the CVE and ATT&CK source facts. ``require_cve_source_facts``
    (``--require-cve-source-facts``, after a fresh baseline or a Neo4j rebuild from a MISP written with the source
    facts) turns the two clauses that hold only on a freshly built graph (17w4's KEV facts on every KEV CVE, 17w5's
    no scorer on a sub-node NVD has left) from warnings into failures. ``graph_nodes``: the inventory's node count,
    the set 17w6's first clause judges (every node)."""
    labels = list(_RANKED_DESCRIPTION_LABELS)
    # 17w1: every ranked description carries both flags, and they agree with the text (Neo4j's ``size`` counts code
    # points, as Python's ``len``). Not vacuous: NVD's and MITRE's texts include cut ones on a real graph.
    r = _one(
        "MATCH (n) WHERE n.edgeguard_managed = true AND any(l IN labels(n) WHERE l IN $labels) "
        "AND n.description IS NOT NULL AND n.description <> '' "
        "WITH n, (n.description_truncated IS NULL OR n.description_length IS NULL) AS no_flags, "
        "(n.description_truncated = true AND NOT n.description_length > size(n.description)) "
        "OR (n.description_truncated = false AND n.description_length <> size(n.description)) AS disagree "
        "RETURN count(n) AS judged_nodes, sum(CASE WHEN no_flags THEN 1 ELSE 0 END) AS without_flags, "
        "sum(CASE WHEN disagree THEN 1 ELSE 0 END) AS flags_disagree, "
        "sum(CASE WHEN n:CVE AND n.description_source = 'nvd' THEN 1 ELSE 0 END) AS nvd_cves, "
        "sum(CASE WHEN n:CVE AND n.description_source = 'nvd' AND n.description_truncated = true THEN 1 ELSE 0 END) "
        "AS nvd_cves_truncated, "
        "sum(CASE WHEN n.description_source = 'mitre_attck' THEN 1 ELSE 0 END) AS mitre_nodes, "
        "sum(CASE WHEN n.description_source = 'mitre_attck' AND n.description_truncated = true THEN 1 ELSE 0 END) "
        "AS mitre_nodes_truncated, "
        "collect(CASE WHEN no_flags OR disagree THEN labels(n)[0] END)[..10] AS example_labels",
        {"labels": labels},
    )
    vacuous = [
        kind
        for kind, total, cut in (
            ("nvd_cves", r.get("nvd_cves") or 0, r.get("nvd_cves_truncated") or 0),
            ("mitre_nodes", r.get("mitre_nodes") or 0, r.get("mitre_nodes_truncated") or 0),
        )
        if total >= _MIN_ANALYSED_CVES and cut == 0
    ]
    if vacuous:
        r["vacuous"] = vacuous
    judged = bool(r.get("judged_nodes"))
    ok = r.get("without_flags") == 0 and r.get("flags_disagree") == 0 and not vacuous
    rep.add("description_flags_consistent", ok if judged else None, r)

    # 17w2: a CVE's ``cwe_names`` are the names of its ``cwe`` ids (the pinned MITRE list, recomputed here); a ``cwe``
    # of ids without a name has none. Distinct pairs with their counts, not one row per CVE.
    rows = _post(
        "MATCH (c:CVE) WHERE c.cwe IS NOT NULL OR c.cwe_names IS NOT NULL "
        "RETURN c.cwe AS cwe, c.cwe_names AS cwe_names, count(*) AS cves"
    )
    named = mismatched = 0
    examples: List[Any] = []
    for row in rows:
        cwe_value = row.get("cwe")
        ids: List[Any] = cwe_value if isinstance(cwe_value, list) else []
        expected_names = cwe_names.cwe_names(ids) or None
        if expected_names:
            named += int(row.get("cves") or 0)
        if (row.get("cwe_names") or None) != expected_names:
            mismatched += int(row.get("cves") or 0)
            if len(examples) < 10:
                examples.append({"cwe": ids[:5], "cves": row.get("cves")})
    detail = {
        "cve_with_named_cwe": named,
        "mismatched_cves": mismatched,
        "distinct_pairs": len(rows),
        "cwe_list_version": cwe_names.list_version(),
        "examples": examples,
    }
    if not detail["cwe_list_version"]:
        # The pinned list cannot be read: nothing to judge the names by (as a revoked-id map that cannot be read).
        detail["problem"] = f"the pinned CWE list {cwe_names.LIST_PATH} cannot be read"
        rep.add("cve_cwe_names_follow_cwe", False, detail)
    else:
        rep.add("cve_cwe_names_follow_cwe", (mismatched == 0) if (named or mismatched) else None, detail)

    # 17w3 (warning): NVD's facts on the CVEs NVD has had time to analyse.
    r = _one(
        f"MATCH (c:CVE) WHERE {_open_from('c', 'nvd')} AND c.published IS NOT NULL "
        "AND datetime(c.published) < datetime() - duration({days: $lag}) RETURN count(c) AS n, "
        "sum(CASE WHEN c.nvd_vuln_status IS NOT NULL THEN 1 ELSE 0 END) AS with_nvd_vuln_status, "
        "sum(CASE WHEN c.cna_vendors IS NOT NULL OR c.cna_products IS NOT NULL THEN 1 ELSE 0 END) AS with_cna_names, "
        "sum(CASE WHEN c.exploit_urls IS NOT NULL THEN 1 ELSE 0 END) AS with_exploit_urls",
        {"lag": _NVD_ANALYSIS_LAG_DAYS},
    )
    n = r.get("n") or 0
    r["scope"] = f"NVD CVEs published > {_NVD_ANALYSIS_LAG_DAYS} days ago"
    r["minimum_shares"] = dict(_CVE_NVD_FACT_SHARES)
    if n < _MIN_ANALYSED_CVES:
        r["note"] = f"only {n} analysed CVEs (< {_MIN_ANALYSED_CVES}) — informational"
        rep.add("cve_nvd_source_facts", None, r, mandatory=False)
    else:
        shares = {
            "nvd_vuln_status": (r.get("with_nvd_vuln_status") or 0) / n,
            "cna_names": (r.get("with_cna_names") or 0) / n,
            "exploit_urls": (r.get("with_exploit_urls") or 0) / n,
        }
        r["shares"] = {k: round(v, 4) for k, v in shares.items()}
        ok = all(shares[k] >= floor for k, floor in _CVE_NVD_FACT_SHARES.items())
        rep.add("cve_nvd_source_facts", ok, r, mandatory=False)

    # 17w4: KEV's facts on every CVE with an open KEV record (fresh graphs; KEV edits are capped per run on a kept
    # MISP), and on none without a KEV record.
    kev_props = ", ".join(f"c.{p}" for p in _KEV_ONLY_PROPS)
    r = _one(
        f"MATCH (c:CVE) WITH c, {_fed_by('c', 'cisa_kev')} AS kev, {_open_from('c', 'cisa_kev')} AS kev_open, "
        f"size([v IN [{kev_props}] WHERE v IS NOT NULL]) > 0 AS has_kev_fact "
        "RETURN sum(CASE WHEN kev THEN 1 ELSE 0 END) AS kev_cves, sum(CASE WHEN kev THEN 0 ELSE 1 END) AS other_cves, "
        "sum(CASE WHEN kev_open THEN 1 ELSE 0 END) AS open_kev_cves, "
        "sum(CASE WHEN kev_open AND (c.cisa_forensic_triage IS NULL OR c.cisa_vendor_project IS NULL) THEN 1 ELSE 0 END) "
        "AS kev_cves_without_facts, "
        "sum(CASE WHEN NOT kev AND has_kev_fact THEN 1 ELSE 0 END) AS kev_facts_without_kev, "
        "collect(CASE WHEN NOT kev AND has_kev_fact THEN c.cve_id END)[..10] AS examples_without_kev"
    )
    rep.add(
        "cve_kev_source_facts",
        (r.get("kev_cves_without_facts") == 0) if r.get("open_kev_cves") else None,
        {**r, "required": require_cve_source_facts},
        mandatory=require_cve_source_facts,
    )
    rep.add(
        "cve_kev_source_facts_only_on_kev",
        (r.get("kev_facts_without_kev") == 0) if (r.get("other_cves") or r.get("kev_facts_without_kev")) else None,
        r,
    )

    # 17w5: the scorer of a CVSS sub-node is NVD's only while NVD asserts it (fresh graphs: a kept graph holds NVD's
    # payload and scorer on a sub-node NVD left until the other feed's next write); the share of NVD's with one.
    r = _one(
        f"MATCH (c:CVE)-[r:{_CVSS_RELS}]->(s) "
        "WITH s, 'nvd' IN coalesce(r.sources, [s.tag]) AS nvd "
        "RETURN count(s) AS sub_nodes, sum(CASE WHEN nvd THEN 1 ELSE 0 END) AS nvd_asserted, "
        "sum(CASE WHEN nvd AND s.scored_by IS NOT NULL THEN 1 ELSE 0 END) AS nvd_with_scorer, "
        "sum(CASE WHEN NOT nvd AND s.scored_by IS NOT NULL THEN 1 ELSE 0 END) AS scorer_without_nvd"
    )
    rep.add(
        "cvss_scorer_attribution",
        (r.get("scorer_without_nvd") == 0)
        if ((r.get("sub_nodes") or 0) - (r.get("nvd_asserted") or 0) or r.get("scorer_without_nvd"))
        else None,
        {**r, "required": require_cve_source_facts},
        mandatory=require_cve_source_facts,
    )
    nvd_asserted = r.get("nvd_asserted") or 0
    share = (r.get("nvd_with_scorer") or 0) / nvd_asserted if nvd_asserted else None
    rep.add(
        "cvss_scorer_coverage",
        (share >= _CVSS_SCORER_SHARE) if share is not None else None,
        {**r, "share": round(share, 4) if share is not None else None, "minimum_share": _CVSS_SCORER_SHARE},
        mandatory=False,
    )

    # 17w6: ATT&CK's facts only on MITRE's nodes; an ``attack_url`` of ATT&CK's form on every node with an id and an
    # open record of MITRE's; the shares of techniques with platforms and of groups and software with domains
    # (warnings); a tool alias.
    # The first clause judges every node of the graph (the inventory's count): INFO on an empty graph, a missing
    # count fails.
    r = _one(
        "MATCH (n) WHERE (n.platforms IS NOT NULL OR n.attack_domains IS NOT NULL OR n.attack_url IS NOT NULL) "
        f"AND NOT {_fed_by('n', 'mitre_attck')} "
        "RETURN count(n) AS attack_facts_without_mitre, collect(labels(n)[0])[..10] AS example_labels"
    )
    rep.add(
        "attack_node_properties",
        _judged(r.get("attack_facts_without_mitre"), graph_nodes),
        {**r, "judged_nodes": graph_nodes},
    )
    r = _one(
        f"MATCH (n) WHERE any(l IN labels(n) WHERE l IN $labels) AND {_open_from('n', 'mitre_attck')} "
        "AND n.mitre_id IS NOT NULL "
        "RETURN count(n) AS judged_nodes, sum(CASE WHEN n.attack_url IS NULL THEN 1 ELSE 0 END) AS without_attack_url, "
        "sum(CASE WHEN n.attack_url IS NOT NULL AND NOT n.attack_url =~ $form THEN 1 ELSE 0 END) AS attack_url_bad_form, "
        "sum(CASE WHEN n:Technique THEN 1 ELSE 0 END) AS techniques, "
        "sum(CASE WHEN n:Technique AND n.platforms IS NOT NULL THEN 1 ELSE 0 END) AS techniques_with_platforms, "
        "sum(CASE WHEN n:ThreatActor OR n:Malware OR n:Tool THEN 1 ELSE 0 END) AS groups_and_software, "
        "sum(CASE WHEN (n:ThreatActor OR n:Malware OR n:Tool) AND n.attack_domains IS NOT NULL THEN 1 ELSE 0 END) "
        "AS groups_and_software_with_domains, "
        "sum(CASE WHEN n:Tool THEN 1 ELSE 0 END) AS tools, "
        "sum(CASE WHEN n:Tool AND n.aliases IS NOT NULL AND size(n.aliases) > 0 THEN 1 ELSE 0 END) AS tools_with_aliases, "
        "collect(CASE WHEN n.attack_url IS NULL OR NOT n.attack_url =~ $form THEN n.mitre_id END)[..10] AS examples",
        {"labels": list(_ATTACK_LABELS), "form": _ATTACK_URL_FORM},
    )
    mitre_nodes = int(r.get("judged_nodes") or 0)
    rep.add(
        "attack_url_on_mitre_nodes",
        (r.get("without_attack_url") == 0 and r.get("attack_url_bad_form") == 0) if mitre_nodes else None,
        r,
    )
    shares = {}
    for key, total, part in (
        ("techniques_with_platforms", r.get("techniques") or 0, r.get("techniques_with_platforms") or 0),
        (
            "groups_and_software_with_domains",
            r.get("groups_and_software") or 0,
            r.get("groups_and_software_with_domains") or 0,
        ),
    ):
        if total:
            shares[key] = round(part / total, 4)
    rep.add(
        "attack_platforms_and_domains_present",
        all(v >= _ATTACK_PROPERTY_SHARE for v in shares.values()) if shares else None,
        {"shares": shares, "minimum_share": _ATTACK_PROPERTY_SHARE, "judged_nodes": mitre_nodes},
        mandatory=False,
    )
    rep.add(
        "attack_tool_aliases_present",
        (bool(r.get("tools_with_aliases"))) if (r.get("tools") or 0) else None,
        {"tools": r.get("tools"), "tools_with_aliases": r.get("tools_with_aliases")},
        mandatory=False,
    )

    # 17w7: ``revoked_ids`` equal the pinned map's predecessors on the nodes ``build_relationships`` writes, both
    # ways, and no other node carries one.
    revoked = load_revoked_ids()
    if not revoked.loaded:
        rep.add("attack_revoked_ids_match_map", False, {"map": revoked.path, "problem": revoked.problem})
    else:
        predecessors: Dict[str, Dict[str, List[str]]] = {
            label: revoked.predecessors(section) for label, section in _REVOKED_IDS_SECTIONS.items()
        }
        successors = sorted({s for by_label in predecessors.values() for s in by_label})
        rows = _post(
            "MATCH (n) WHERE any(l IN labels(n) WHERE l IN $labels) AND n.edgeguard_managed = true "
            f"AND {_fed_by('n', 'mitre_attck')} AND (n.revoked_ids IS NOT NULL OR n.mitre_id IN $successors) "
            "RETURN [l IN labels(n) WHERE l IN $labels][0] AS label, n.mitre_id AS mitre_id, "
            "n.revoked_ids AS node_revoked_ids",
            {"labels": sorted(_REVOKED_IDS_SECTIONS), "successors": successors},
        )
        differ: List[str] = []
        for row in rows:
            want = predecessors.get(str(row.get("label")), {}).get(str(row.get("mitre_id")))
            got = row.get("node_revoked_ids")
            if (sorted(got) if isinstance(got, list) else got) != want:
                differ.append(f"{row.get('label')}:{row.get('mitre_id')}")
        other = _one(
            "MATCH (n) WHERE n.revoked_ids IS NOT NULL AND NOT (any(l IN labels(n) WHERE l IN $labels) "
            f"AND n.edgeguard_managed = true AND {_fed_by('n', 'mitre_attck')}) "
            "RETURN count(n) AS stray_revoked_ids",
            {"labels": sorted(_REVOKED_IDS_SECTIONS)},
        )
        detail = {
            "map_version": revoked.version,
            "judged_nodes": len(rows),
            "differ": len(differ),
            "examples": differ[:10],
            **other,
        }
        rep.add(
            "attack_revoked_ids_match_map",
            (not differ and other.get("stray_revoked_ids") == 0) if (rows or other.get("stray_revoked_ids")) else None,
            detail,
        )

    # 17w8: every lifted value within its bound, and a true ``<list>_truncated`` with its list at the cap.
    flags = [
        f"sum(CASE WHEN c.{flag} = true AND size(coalesce(c.{lst}, [])) <> {_SOURCE_FACT_BOUNDS['CVE'][lst][0]} "
        f"THEN 1 ELSE 0 END) AS flag_{flag}"
        for flag, lst in _TRUNCATED_LISTS.items()
    ]
    cve = _one(
        "MATCH (c:CVE) RETURN count(c) AS judged_nodes, "
        + ", ".join(_bound_violation_items("c", _SOURCE_FACT_BOUNDS["CVE"]) + flags)
    )
    tool_items, tool_chars = _TOOL_ALIASES_BOUND
    tool_aliases = (
        f"sum(CASE WHEN n:Tool AND n.aliases IS NOT NULL AND (size(n.aliases) > {tool_items} OR "
        f"any(_x IN n.aliases WHERE size(toString(_x)) > {tool_chars})) THEN 1 ELSE 0 END) AS over_tool_aliases"
    )
    attack = _one(
        "MATCH (n) WHERE any(l IN labels(n) WHERE l IN $labels) RETURN count(n) AS judged_nodes, "
        + ", ".join(_bound_violation_items("n", _SOURCE_FACT_BOUNDS["ATTACK"]) + [tool_aliases]),
        {"labels": list(_ATTACK_LABELS)},
    )
    cvss = _one(
        "MATCH (s) WHERE s:CVSSv40 OR s:CVSSv31 OR s:CVSSv30 OR s:CVSSv2 RETURN count(s) AS judged_nodes, "
        + ", ".join(_bound_violation_items("s", _SOURCE_FACT_BOUNDS["CVSS"]))
    )
    violations = {
        f"{kind}.{k[len('over_') :] if k.startswith('over_') else k}": v
        for kind, row in (("CVE", cve), ("ATTACK", attack), ("CVSS", cvss))
        for k, v in row.items()
        if (k.startswith("over_") or k.startswith("flag_")) and v
    }
    # A count the answer lacks is a failure, never a pass (every bound and flag of each statement).
    missing = [
        kind
        for kind, row, names in (
            ("CVE", cve, [f"over_{p}" for p in _SOURCE_FACT_BOUNDS["CVE"]] + [f"flag_{f}" for f in _TRUNCATED_LISTS]),
            ("ATTACK", attack, [f"over_{p}" for p in _SOURCE_FACT_BOUNDS["ATTACK"]] + ["over_tool_aliases"]),
            ("CVSS", cvss, [f"over_{p}" for p in _SOURCE_FACT_BOUNDS["CVSS"]]),
        )
        if any(row.get(name) is None for name in names)
    ]
    judged = any(row.get("judged_nodes") for row in (cve, attack, cvss))
    detail = {
        "judged_nodes": {
            "CVE": cve.get("judged_nodes"),
            "ATTACK": attack.get("judged_nodes"),
            "CVSS": cvss.get("judged_nodes"),
        },
        "violations": violations,
    }
    if missing:
        detail["missing_counts"] = missing
    rep.add(
        "cve_attack_values_within_caps",
        (not violations and not missing) if (judged or violations or missing) else None,
        detail,
    )


def _ranked_description_and_aging_checks(rep: Report) -> None:
    """Checks 16a / 16b (2026-10-16): every ranked description names its source and every Indicator has
    an aging basis and a source confidence. Informational on a graph without such nodes. 2026-12-24: 16b judges the
    open indicators; one only restricted records report holds neither (``node_view``)."""
    r = _one(
        "MATCH (n) WHERE n.edgeguard_managed = true AND any(l IN labels(n) WHERE l IN $labels) "
        "AND n.description IS NOT NULL AND n.description <> '' "
        "RETURN count(n) AS described, sum(CASE WHEN n.description_source IS NULL THEN 1 ELSE 0 END) AS without_source, "
        "collect(CASE WHEN n.description_source IS NULL THEN labels(n)[0] END)[..10] AS example_labels",
        {"labels": list(_RANKED_DESCRIPTION_LABELS)},
    )
    r["labels"] = list(_RANKED_DESCRIPTION_LABELS)
    judged = bool(r.get("described"))
    rep.add("descriptions_name_their_source", r.get("without_source") == 0 if judged else None, r)
    r = _one(
        f"MATCH (i:Indicator) WHERE i.edgeguard_managed = true AND {open_tlp('i')} "
        "RETURN count(i) AS indicators, "
        "sum(CASE WHEN i.aging_basis IS NULL THEN 1 ELSE 0 END) AS without_aging_basis, "
        "sum(CASE WHEN i.source_confidence IS NULL THEN 1 ELSE 0 END) AS without_source_confidence"
    )
    judged = bool(r.get("indicators"))
    ok = r.get("without_aging_basis") == 0 and r.get("without_source_confidence") == 0
    rep.add("indicators_have_aging_basis", ok if judged else None, r)


# Checks 17v, 17x and 17y (2026-11-28): the list-source facts on the SOURCED_FROM edges and the Indicator
# nodes (``src/feed_facts.py``). The statements run per source to stay within the time budget of a statement.
# Each fact every item of a source carries (measured on the test instance's MISP on 2026-11-28: every attribute
# of each source holds it), judged by 17v at the share below; ``node`` facts sit on the Indicator.
LIST_SOURCE_ALWAYS_GIVEN: Dict[str, Tuple[Tuple[str, str], ...]] = {
    "threatfox": (("edge", "threat_type"),),
    "ssl_blacklist": (("edge", "listing_reason"), ("edge", "reference")),
    "feodo_tracker": (("edge", "ports"), ("edge", "values_as_of")),
    "urlhaus": (("edge", "url_status"), ("edge", "values_as_of")),
    "abuseipdb": (("edge", "abuse_confidence_score"), ("edge", "values_as_of")),
    "malwarebazaar": (("edge", "reference"), ("node", "file_sha1")),
    # ``values_as_of`` is absent when VirusTotal's verdict counts are incomplete (none on 2026-11-28).
    "virustotal": (("edge", "values_as_of"), ("node", "file_sha1")),
}
LIST_SOURCE_MIN_SHARE = 0.99
_PRE_313_HINT = (
    "a graph synced from MISP attributes written before 2026-11-07 lacks these facts by design (MISP never "
    "re-comments a stored attribute); judge a fresh baseline or a Neo4j rebuild of a MISP written since"
)
# 17y(f): a stored ``[]`` stays through a full sync (the batch no longer writes ``[]``, and removes none).
_EMPTY_RULE_LISTS_HINT = (
    f"an Indicator written before 2026-11-28 holds [] lists, and a full sync keeps them; {rgc.KEPT_GRAPH_REMEDY}"
)
# What Cypher's ``valueType`` gives each kind (17x). Not ``apoc.meta.cypher.type``: APOC keeps the element type of a
# list in a field all queries share, so a query running beside the check can make it name a list of integers
# ``LIST OF STRING``. Its answer for a scalar, and that a value is a ``LIST``, are not affected.
_KIND_CYPHER_TYPE = {
    feed_facts.KIND_STR: "STRING NOT NULL",
    feed_facts.KIND_URL: "STRING NOT NULL",
    feed_facts.KIND_INT: "INTEGER NOT NULL",
    feed_facts.KIND_STR_LIST: "LIST<STRING NOT NULL> NOT NULL",
    feed_facts.KIND_INT_LIST: "LIST<INTEGER NOT NULL> NOT NULL",
    feed_facts.KIND_DATETIME: "ZONED DATETIME NOT NULL",
}


def _fact_defect_expr(ref: str, fact: "feed_facts.FeedFact") -> str:
    """A Cypher CASE that is 1 when ``ref`` (``r.<prop>`` / ``n.<prop>``) holds a value its fact never has: an
    empty string or list, another Cypher type, a value outside the range, a string that misses the pattern or
    is longer than the cap, a URL without http(s). Nested CASE: Cypher's AND / OR do not short-circuit."""
    expected = _KIND_CYPHER_TYPE[fact.kind]
    whens = [f"WHEN {ref} IS NULL THEN 0", f"WHEN valueType({ref}) <> '{expected}' THEN 1"]
    if fact.kind in feed_facts.LIST_KINDS:
        # No item cap: the union of several copies may hold more than one copy's cap.
        whens.append(f"WHEN size({ref}) = 0 THEN 1")
        if fact.kind == feed_facts.KIND_INT_LIST:
            if fact.int_min is not None:
                whens.append(f"WHEN any(x IN {ref} WHERE x < {fact.int_min}) THEN 1")
            if fact.int_max is not None:
                whens.append(f"WHEN any(x IN {ref} WHERE x > {fact.int_max}) THEN 1")
        else:
            whens.append(f"WHEN any(x IN {ref} WHERE trim(x) = '') THEN 1")
            if fact.max_chars is not None:
                whens.append(f"WHEN any(x IN {ref} WHERE size(x) > {fact.max_chars}) THEN 1")
    elif fact.kind == feed_facts.KIND_INT:
        if fact.int_min is not None:
            whens.append(f"WHEN {ref} < {fact.int_min} THEN 1")
        if fact.int_max is not None:
            whens.append(f"WHEN {ref} > {fact.int_max} THEN 1")
    elif fact.kind in (feed_facts.KIND_STR, feed_facts.KIND_URL):
        whens.append(f"WHEN trim({ref}) = '' THEN 1")
        if fact.max_chars is not None:
            whens.append(f"WHEN size({ref}) > {fact.max_chars} THEN 1")
        if fact.pattern:
            whens.append(f"WHEN NOT {ref} =~ '{fact.pattern}' THEN 1")
        if fact.kind == feed_facts.KIND_URL:
            whens.append(f"WHEN NOT ({ref} STARTS WITH 'http://' OR {ref} STARTS WITH 'https://') THEN 1")
    return "CASE " + " ".join(whens) + " ELSE 0 END"


def list_source_facts_statement(source: str) -> str:
    """Checks 17v and 17x for one source: over its Indicator ``SOURCED_FROM`` edges, the edges and nodes
    carrying each fact of the source, the largest list, the ``values_as_of`` range, the ThreatFox edges citing
    several records, and the values of a wrong shape per fact (``bad_<prop>``). Counts only, never values. A closed
    edge (``closed_edges``) gives its node no value, so a node's fact is counted on the others only (2026-12-26)."""
    closed = link_records.cypher_edge_closed("r")
    cols = ["count(r) AS list_source_edges", f"sum(CASE WHEN {closed} THEN 1 ELSE 0 END) AS closed_edges"]
    for fact in feed_facts.facts_for(source):
        ref = f"{'r' if fact.place == feed_facts.PLACE_EDGE else 'n'}.{fact.prop}"
        given = ref if fact.place == feed_facts.PLACE_EDGE else f"CASE WHEN NOT {closed} THEN {ref} END"
        cols.append(f"count({given}) AS with_{fact.prop}")
        cols.append(f"sum({_fact_defect_expr(ref, fact)}) AS bad_{fact.prop}")
        if fact.kind in feed_facts.LIST_KINDS:
            cols.append(
                f"max(CASE WHEN apoc.meta.cypher.type({ref}) STARTS WITH 'LIST' THEN size({ref}) END) "
                f"AS largest_{fact.prop}"
            )
    if "detection_malicious" in {f.prop for f in feed_facts.facts_for(source)}:
        cols.append(
            "sum(CASE WHEN r.detection_malicious IS NULL OR r.detection_total IS NULL THEN 0 "
            "WHEN apoc.meta.cypher.type(r.detection_malicious) <> 'INTEGER' THEN 0 "
            "WHEN apoc.meta.cypher.type(r.detection_total) <> 'INTEGER' THEN 0 "
            "WHEN r.detection_malicious > r.detection_total THEN 1 ELSE 0 END) AS bad_detection_counts"
        )
    if feed_facts.VALUES_AS_OF in {f.prop for f in feed_facts.facts_for(source)}:
        cols.append(
            "toString(min(CASE WHEN apoc.meta.cypher.type(r.values_as_of) = 'DATE_TIME' THEN r.values_as_of END)) "
            "AS values_as_of_min"
        )
        cols.append(
            "toString(max(CASE WHEN apoc.meta.cypher.type(r.values_as_of) = 'DATE_TIME' THEN r.values_as_of END)) "
            "AS values_as_of_max"
        )
    if source == "threatfox":
        cols.append(
            "sum(CASE WHEN size([x IN coalesce(r.source_refs, []) WHERE x STARTS WITH 'threatfox:']) >= 2 "
            "THEN 1 ELSE 0 END) AS edges_citing_several_records"
        )
    return "MATCH (n:Indicator)-[r:SOURCED_FROM]->(:Source {source_id: $source}) RETURN " + ", ".join(cols)


# 17y (a) and (b), per source: the registry properties on a SOURCED_FROM edge of a source outside the
# property's sources, and on one whose start node is not an Indicator (a slip into the builder the CVE batch
# shares). Property names only.
LIST_SOURCE_PRECISION_STATEMENT = (
    "MATCH (n)-[r:SOURCED_FROM]->(:Source {source_id: $source}) "
    "WITH n, [k IN keys(r) WHERE k IN $edge_props] AS facts "
    "WITH n, facts, [k IN facts WHERE NOT k IN $allowed] AS foreign "
    "RETURN count(*) AS scanned_edges, "
    "sum(CASE WHEN size(facts) > 0 THEN 1 ELSE 0 END) AS edges_with_facts, "
    "sum(CASE WHEN size(foreign) > 0 THEN 1 ELSE 0 END) AS foreign_fact_edges, "
    "sum(CASE WHEN size(facts) > 0 AND NOT n:Indicator THEN 1 ELSE 0 END) AS non_indicator_fact_edges, "
    "apoc.coll.toSet(apoc.coll.flatten(collect(foreign))) AS foreign_facts, "
    "apoc.coll.toSet([l IN collect(CASE WHEN size(facts) > 0 AND NOT n:Indicator THEN labels(n)[0] END) "
    "WHERE l IS NOT NULL]) AS non_indicator_labels"
)
# 17y (c)-(f): node properties.
LIST_SOURCE_NODE_PRECISION_STATEMENT = (
    "MATCH (n) WHERE n.ip_country_code IS NOT NULL OR n.file_md5 IS NOT NULL OR n.file_sha1 IS NOT NULL "
    "OR n.file_size IS NOT NULL "
    "RETURN sum(CASE WHEN n.ip_country_code IS NULL THEN 0 ELSE 1 END) AS nodes_with_ip_country_code, "
    "sum(CASE WHEN n.file_md5 IS NULL AND n.file_sha1 IS NULL AND n.file_size IS NULL THEN 0 ELSE 1 END) "
    "AS nodes_with_file_facts, "
    "sum(CASE WHEN n.file_md5 IS NULL AND n.file_sha1 IS NULL AND n.file_size IS NULL THEN 0 "
    "WHEN NOT n:Indicator THEN 1 WHEN n.indicator_type = 'hash' THEN 0 ELSE 1 END) AS file_facts_off_hash"
)
LIST_SOURCE_ABUSEIPDB_ONLY_STATEMENT = (
    "MATCH (n:Indicator)-[:SOURCED_FROM]->(:Source {source_id: 'abuseipdb'}) "
    "WITH n, COUNT { (n)-[:SOURCED_FROM]->() } AS feeds "
    "RETURN count(n) AS abuseipdb_indicators, "
    "sum(CASE WHEN feeds = 1 AND n.targeted_countries IS NOT NULL THEN 1 ELSE 0 END) "
    "AS abuseipdb_only_with_targeted_countries"
)
LIST_SOURCE_URL_STATUS_STATEMENT = (
    "MATCH (n:Indicator)-[r:SOURCED_FROM]->(:Source {source_id: 'urlhaus'}) "
    "RETURN count(r) AS urlhaus_edges, "
    # The edge also holds a restricted record's value, which the node never takes.
    f"sum(CASE WHEN NOT {link_records.cypher_edge_open('r')} THEN 0 "
    "WHEN n.url_status IS NULL THEN CASE WHEN r.url_status IS NULL THEN 0 ELSE 1 END "
    "WHEN r.url_status IS NULL THEN 1 WHEN n.url_status = r.url_status THEN 0 ELSE 1 END) AS url_status_differs"
)
LIST_SOURCE_EMPTY_LISTS_STATEMENT = (
    "MATCH (n:Indicator) RETURN count(n) AS indicators, "
    "sum(CASE WHEN n.yara_rules = [] OR n.sigma_rules = [] OR n.abuse_categories = [] THEN 1 ELSE 0 END) "
    "AS indicators_with_empty_rule_lists"
)


def list_source_edge_facts_verdict(rows: Mapping[str, Mapping[str, Any]]) -> Tuple[Optional[bool], Dict[str, Any]]:
    """Check 17v: ``(ok, detail)`` from the 17v/17x row of each list source. Fails when a source with Indicator
    edges carries one of its always-given facts on less than ``LIST_SOURCE_MIN_SHARE`` of them (a missing
    count fails; the share is compared unrounded and reported to four places); informational when no list
    source has an Indicator edge."""
    detail: Dict[str, Any] = {"min_share": LIST_SOURCE_MIN_SHARE, "by_source": {}, "short": []}
    judged = 0
    for source, row in rows.items():
        edges = row.get("list_source_edges") or 0
        entry: Dict[str, Any] = {"edges": edges}
        if not edges:
            entry["exercised"] = False
            detail["by_source"][source] = entry
            continue
        if row.get("closed_edges"):
            entry["closed_edges"] = row["closed_edges"]
        judged += edges
        shares = {}
        for place, prop in LIST_SOURCE_ALWAYS_GIVEN.get(source, ()):
            count = row.get(f"with_{prop}")
            given = edges - (row.get("closed_edges") or 0) if place == "node" else edges
            if not given:
                continue  # every record of the source is closed: its nodes hold none of its values
            ratio = count / given if isinstance(count, int) else None
            shares[f"{place}.{prop}"] = round(ratio, 4) if ratio is not None else None
            if ratio is None or ratio < LIST_SOURCE_MIN_SHARE:
                detail["short"].append(f"{source}.{prop}")
        entry["always_given_shares"] = shares
        entry["with"] = {k[len("with_") :]: v for k, v in row.items() if k.startswith("with_")}
        entry["largest_list"] = {k[len("largest_") :]: v for k, v in row.items() if k.startswith("largest_")}
        for key in ("values_as_of_min", "values_as_of_max", "edges_citing_several_records"):
            if key in row:
                entry[key] = row[key]
        detail["by_source"][source] = entry
    detail["judged_edges"] = judged
    if detail["short"]:
        detail["hint"] = _PRE_313_HINT
        return False, detail
    return (None if not judged else True), detail


def feed_fact_shapes_verdict(
    rows: Mapping[str, Mapping[str, Any]],
) -> Tuple[Optional[bool], Dict[str, Any]]:
    """Check 17x: fails on any fact value of a wrong shape (``bad_<prop>``, ``bad_detection_counts``) on the
    edges and nodes of a list source; a missing count fails; informational when no list source has an
    Indicator edge."""
    bad: Dict[str, int] = {}
    missing: List[str] = []
    judged = 0
    for source, row in rows.items():
        edges = row.get("list_source_edges") or 0
        judged += edges
        if not edges:
            continue
        names = [f"bad_{f.prop}" for f in feed_facts.facts_for(source)]
        if "detection_malicious" in {f.prop for f in feed_facts.facts_for(source)}:
            names.append("bad_detection_counts")
        for name in names:
            value = row.get(name)
            if not isinstance(value, int):
                missing.append(f"{source}.{name}")
            elif value:
                bad[f"{source}.{name[len('bad_') :]}"] = value
    detail: Dict[str, Any] = {"judged_edges": judged, "defects": bad}
    if missing:
        detail["missing_counts"] = missing
    if bad or missing:
        return False, detail
    return (None if not judged else True), detail


def feed_fact_precision_verdict(
    edge_rows: Mapping[str, Mapping[str, Any]],
    node_row: Mapping[str, Any],
    abuseipdb_row: Mapping[str, Any],
    url_status_row: Mapping[str, Any],
    empty_lists_row: Mapping[str, Any],
) -> Tuple[Optional[bool], Dict[str, Any]]:
    """Check 17y: ``(ok, detail)``. Fails on (a) a registry property on the edge of a source outside its
    sources, (b) one on a SOURCED_FROM edge whose start node is not an Indicator, (c) a node property
    ``ip_country_code`` or an AbuseIPDB-only Indicator with ``targeted_countries``, (d) a file fact on a node
    that is not a hash Indicator, (e) a URLhaus Indicator whose ``url_status`` differs from its edge's (a
    null on one side counts), (f) an Indicator with ``yara_rules``, ``sigma_rules`` or ``abuse_categories``
    equal to ``[]``. A missing count fails; informational when nothing was judged."""
    foreign = {s: r.get("foreign_facts") for s, r in edge_rows.items() if r.get("foreign_fact_edges")}
    defects = {
        "a_foreign_fact_edges": sum(int(r.get("foreign_fact_edges") or 0) for r in edge_rows.values()),
        "b_non_indicator_fact_edges": sum(int(r.get("non_indicator_fact_edges") or 0) for r in edge_rows.values()),
        "c_nodes_with_ip_country_code": node_row.get("nodes_with_ip_country_code"),
        "c_abuseipdb_only_with_targeted_countries": abuseipdb_row.get("abuseipdb_only_with_targeted_countries"),
        "d_file_facts_off_hash": node_row.get("file_facts_off_hash"),
        "e_url_status_differs": url_status_row.get("url_status_differs"),
        "f_indicators_with_empty_rule_lists": empty_lists_row.get("indicators_with_empty_rule_lists"),
    }
    missing = [k for k, v in defects.items() if not isinstance(v, int)]
    for key, defect in (
        ("foreign_fact_edges", "a_foreign_fact_edges"),
        ("non_indicator_fact_edges", "b_non_indicator_fact_edges"),
    ):
        if any(not isinstance(r.get(key), int) for r in edge_rows.values()):
            missing.append(defect)
    judged = {
        "edges_with_facts": sum(int(r.get("edges_with_facts") or 0) for r in edge_rows.values()),
        "nodes_with_file_facts": node_row.get("nodes_with_file_facts") or 0,
        "abuseipdb_indicators": abuseipdb_row.get("abuseipdb_indicators") or 0,
        "urlhaus_edges": url_status_row.get("urlhaus_edges") or 0,
        "indicators": empty_lists_row.get("indicators") or 0,
    }
    detail: Dict[str, Any] = {"defects": defects, "judged": judged}
    if foreign:
        detail["foreign_facts_by_source"] = foreign
    labels = {s: r.get("non_indicator_labels") for s, r in edge_rows.items() if r.get("non_indicator_fact_edges")}
    if labels:
        detail["non_indicator_labels_by_source"] = labels
    if defects["f_indicators_with_empty_rule_lists"]:
        detail["hint"] = _EMPTY_RULE_LISTS_HINT
    if missing:
        detail["missing_counts"] = sorted(set(missing))
        return False, detail
    if any(defects.values()):
        return False, detail
    return (None if not any(judged.values()) else True), detail


def _list_source_fact_checks(rep: "Report", source_rows: List[Dict[str, Any]]) -> None:
    """Checks 17v ``list_source_edge_facts``, 17x ``feed_fact_shapes`` and 17y ``feed_fact_precision``
    (2026-11-28), all mandatory. One statement per source; the precision statement runs over every source
    with SOURCED_FROM edges."""
    fact_rows = {
        source: _one(list_source_facts_statement(source), {"source": source}) for source in feed_facts.LIST_SOURCES
    }
    ok, detail = list_source_edge_facts_verdict(fact_rows)
    rep.add("list_source_edge_facts", ok, detail)
    ok, detail = feed_fact_shapes_verdict(fact_rows)
    rep.add("feed_fact_shapes", ok, detail)
    edge_props = list(feed_facts.edge_props())
    edge_rows = {}
    for row in source_rows:
        source = row.get("source_id")
        if not source or not row.get("sourced_from"):
            continue
        allowed = [f.prop for f in feed_facts.facts_for(source, feed_facts.PLACE_EDGE)]
        edge_rows[source] = _one(
            LIST_SOURCE_PRECISION_STATEMENT, {"source": source, "edge_props": edge_props, "allowed": allowed}
        )
    ok, detail = feed_fact_precision_verdict(
        edge_rows,
        _one(LIST_SOURCE_NODE_PRECISION_STATEMENT),
        _one(LIST_SOURCE_ABUSEIPDB_ONLY_STATEMENT),
        _one(LIST_SOURCE_URL_STATUS_STATEMENT),
        _one(LIST_SOURCE_EMPTY_LISTS_STATEMENT),
    )
    rep.add("feed_fact_precision", ok, detail)


def _report_node_checks(
    rep: Report,
    source_rows: List[Dict[str, Any]],
    *,
    require_otx_reports: bool,
    require_cisa_ics: bool,
    report_state: Optional[Dict[str, Dict[str, Any]]],
    sync_cutoff: Optional[str],
    misp: Any = None,
) -> None:
    """Checks 17a-17u (2026-11-28): the report nodes the sync writes from the report records in MISP and their
    links (``report_graph_checks``, whose statements the baseline postcheck runs for INV-7). Every check over a set is
    informational on an empty set ("not exercised"), fails on any defect, and a missing count fails.
    ``report_state`` is the collectors' record lists read from ``--report-state`` (``report_state_refs``), None
    without the flag; ``sync_cutoff`` the ``last_sync`` of ``--sync-state`` (the time up to which MISP's report
    records are in the graph), None without it; ``misp`` the report records read from MISP with ``--misp``
    (``misp_report_reader.read_report_records``), None without it (17o and 17p are then "not run")."""
    labels = rgc.REPORT_NODE_LABELS

    # 17a. The constraints and indexes of the report labels (the record_ref keys, uuid and published indexes,
    #      the full-text indexes report_text and entity_text) exist and are ONLINE. Always judged.
    ok, detail = rgc.schema_verdict(
        _post(rgc.SCHEMA_INDEXES_QUERY, rgc.schema_params("indexes")),
        _post(rgc.SCHEMA_CONSTRAINTS_QUERY, rgc.schema_params("constraints")),
    )
    rep.add("report_schema_present", ok, detail)

    # 17b. Inventory (informational): nodes per label and TLP, report links per type and evidence label, and the
    #      link counters the link writer keeps on the nodes.
    rep.add(
        "report_nodes_inventory",
        None,
        {
            "nodes": _post(rgc.INVENTORY_NODES_QUERY),
            "links": _post(rgc.INVENTORY_LINKS_QUERY, rgc.inventory_params()),
            "counters": {label: _one(rgc.INVENTORY_COUNTERS_QUERIES[label]) for label in labels},
            "sync_cutoff": sync_cutoff or "not given (--sync-state)",
        },
    )

    # 17c. Every report node holds what its writer always sets (per label, open or restricted TLP), its dates as
    #      DATE_TIME, record_ref = <source>:record_id, the label of its source and exactly one SOURCED_FROM to it
    #      naming the record alone without raw_data, and no aging property. Fails when a report source's items
    #      reached the graph and its label has no node (with --require-otx-reports / --require-cisa-ics: whenever
    #      the label has none).
    item_edges = {
        str(x["source_id"]): x.get("item_sourced_from") for x in source_rows if x.get("source_id") in rgc.REPORT_LABELS
    }
    required = [rgc.THREAT_REPORT] * require_otx_reports + [rgc.VULNERABILITY_ADVISORY] * require_cisa_ics
    ok, detail = rgc.nodes_complete_verdict(
        {label: _one(rgc.NODES_COMPLETE_QUERIES[label], rgc.node_params(label)) for label in labels},
        item_edges,
        required,
    )
    rep.add("report_nodes_complete", ok, detail)

    # 17d. The uuid of each node is the one its record_ref gives (recomputed here, ``report_records.report_uuid``:
    #      the MISP Event Report uuid), and no two nodes of a label share one.
    ok, detail = rgc.uuids_verdict({label: _post(rgc.NODE_UUIDS_QUERIES[label]) for label in labels}, report_uuid)
    rep.add("report_uuids_follow_record_ref", ok, detail)

    # 17e. No string on a report node or an edge incident to one exceeds the cap, no list item its cap, and no raw
    #      text (a description, content, raw_data). The node part is exercised when a description was cut, the edge
    #      part when an ADVISES_ON_CVE summary was.
    text_nodes = {label: _one(rgc.TEXT_NODES_QUERIES[label], rgc.node_params(label)) for label in labels}
    text_edges = {label: _one(rgc.TEXT_EDGES_QUERIES[label], rgc.node_params(label)) for label in labels}
    rep.add("report_text_within_cap", *rgc.text_within_cap_verdict(text_nodes, text_edges))

    # 17f. A restricted report (amber, red, a missing or unknown tlp) keeps ids, dates, counts and link state only,
    #      no sector label and no edge with stated text. Live data has none: "not exercised".
    rep.add(
        "restricted_reports_carry_no_text",
        *rgc.restricted_verdict(
            {label: _one(rgc.RESTRICTED_QUERIES[label], rgc.node_params(label)) for label in labels}
        ),
    )

    # 17g. An OTX indicator's SOURCED_FROM copy of a pulse that is not public carries none of the pulse's text
    #      (the copy is written with the edge: the first pulse of each edge is judged).
    rep.add(
        "restricted_pulse_copies_withheld",
        *rgc.pulse_copies_verdict(_one(rgc.PULSE_COPIES_QUERY, rgc.pulse_copies_params())),
    )

    # 17h. Every alienvault_otx: / cisa_ics: record an item's SOURCED_FROM cites has its report node; with
    #      --report-state the records on report_pending and report_not_in_misp are excluded and listed.
    excluded = rgc.excluded_refs(report_state) if report_state is not None else []
    ok, detail = rgc.refs_resolve_verdict(
        _post(rgc.REFS_RESOLVE_QUERY, rgc.refs_resolve_params(excluded)),
        state_given=report_state is not None,
        state=report_state,
    )
    rep.add("report_refs_resolve", ok, detail)

    # 17i. The report links follow the counters the link writer keeps on their node (REPORTS_MALWARE and REPORTS_ACTOR
    #      from 1 up to the counter: the enrichment merges may collapse two links), the cited ids of the techniques
    #      their revoked ids, and no report's links are pending.
    rep.add(
        "report_links_follow_counters",
        *rgc.links_follow_counters_verdict(
            {
                label: _one(rgc.LINKS_FOLLOW_COUNTERS_QUERIES[label], rgc.links_follow_counters_params())
                for label in labels
            }
        ),
    )

    # 17j. Every EdgeGuard report link joins its report label to its target label, names its record alone, carries
    #      its report's TLP, a link version and its type's evidence label and confidence (otx_pulse_attribute only from
    #      a capped report), and no dropped key.
    rep.add(
        "report_links_state_their_evidence",
        *rgc.link_evidence_verdict(
            {t: _one(rgc.LINK_EVIDENCE_QUERIES[t], rgc.link_evidence_params(t)) for t in rgc.REPORT_REL_TYPES}
        ),
    )

    # 17k. A public report's stated sectors and its STATES_TARGETED_SECTOR links, both ways, and the sectors its OTX
    #      items record it as stating (stated_refs) among them; a public advisory's deployment zones and its
    #      STATES_DEPLOYMENT_SECTOR links, both ways, and the zones its CVE items record it as stating (stated_refs)
    #      equal to them; a revised report's or advisory's items are a warning.
    ok, detail, revised_ok = rgc.stated_sectors_verdict(
        _one(rgc.STATED_SECTORS_QUERY, rgc.stated_sectors_params()),
        _one(rgc.OTX_STATED_REFS_QUERY, rgc.stated_sectors_params()),
    )
    adv_ok, adv_detail, adv_revised_ok = rgc.deployment_sectors_verdict(
        _one(rgc.DEPLOYMENT_SECTORS_QUERY, rgc.deployment_sectors_params()),
        _one(rgc.ICS_STATED_REFS_QUERY, rgc.deployment_sectors_params()),
    )
    rep.add(
        "report_stated_sectors_follow_zones",
        rgc.combined_verdict((ok, adv_ok)),
        dict(detail, advisories=adv_detail),
    )
    rep.add(
        "report_stated_sectors_of_revised_reports",
        rgc.combined_verdict((revised_ok, adv_revised_ok)),
        {
            **{k: detail["item_statements"].get(k) for k in ("not_stated_revised", "examples")},
            "advisories": {k: adv_detail["item_statements"].get(k) for k in ("zones_differ_revised", "examples")},
        },
        mandatory=False,
    )

    # 17l. An advisory states where a product is deployed, never a target: no advisory holds a zone or a sector label.
    rep.add(
        "advisories_carry_no_sector_label",
        *rgc.advisory_sector_labels_verdict(
            _one(rgc.ADVISORY_SECTOR_LABELS_QUERY, rgc.advisory_sector_labels_params())
        ),
    )

    # 17m. The members resolve: the reports' CVE pairs (mandatory) and indicator pairs (a warning; with
    #      --report-state the pulses on the OTX item retry list left out) at a share of at least 0.9.
    retry = [ref for lists in (report_state or {}).values() for ref in lists.get("retry") or []]
    (cve_ok, cve_detail), (ind_ok, ind_detail) = rgc.members_resolve_verdict(
        _one(rgc.MEMBERS_RESOLVE_QUERY, rgc.members_resolve_params(retry)), state_given=report_state is not None
    )
    rep.add("report_members_resolve", cve_ok, cve_detail)
    rep.add("report_indicator_members_resolve", ind_ok, ind_detail, mandatory=False)

    # 17n. The malware, actors and techniques the reports name that no node stands for (a warning; counts and record
    #      refs only).
    rep.add("report_names_unresolved", *rgc.names_unresolved_verdict(_one(rgc.NAMES_UNRESOLVED_QUERY)), mandatory=False)

    # 17q. Every advisory whose links are written links or counts unresolved each CVE of its record; with
    #      --require-cisa-ics an unresolved CVE fails (none expected: the CVEs are items of the same collector),
    #      without it the unresolved CVEs are a warning.
    ok, detail, unresolved_ok = rgc.advisory_cve_links_verdict(
        _one(rgc.ADVISORY_CVE_LINKS_QUERY), require_cisa_ics=require_cisa_ics
    )
    rep.add("advisory_cve_links_complete", ok, detail)
    rep.add(
        "advisory_cves_resolved",
        unresolved_ok,
        {k: detail.get(k) for k in ("unresolved_cves", "advisories_with_unresolved", "examples")}
        if not require_cisa_ics
        else {"note": "judged by advisory_cve_links_complete (--require-cisa-ics)"},
        mandatory=False,
    )

    # 17r. Every advisory a CVE item's cisa_ics SOURCED_FROM cites exists and links that CVE (one direction; with
    #      --report-state the advisories on report_pending and report_not_in_misp are excluded); a revised advisory
    #      that no longer links the CVE is a warning; the links no CVE item cites (the CVE-side lag) are counted.
    ok, detail, revised_ok = rgc.cve_side_refs_verdict(
        _one(rgc.CVE_SIDE_ADVISORY_REFS_QUERY, rgc.cve_side_refs_params(excluded)),
        _one(rgc.ADVISORY_LINKS_NOT_CITED_QUERY),
        state_given=report_state is not None,
    )
    rep.add("cve_side_advisory_refs_linked", ok, detail)
    rep.add(
        "cve_side_advisory_refs_of_revised_advisories",
        revised_ok,
        {k: detail["cve_side"].get(k) for k in ("link_missing_revised", "examples")},
        mandatory=False,
    )

    # 17s. An advisory's deployment sectors are CISA's names or Multiple: a value outside them holding a tracked
    #      sector's word fails, another value is a warning.
    ok, detail, other_ok = rgc.ics_sectors_canonical_verdict(
        _one(rgc.ICS_SECTORS_CANONICAL_QUERY, rgc.ics_sectors_canonical_params())
    )
    rep.add("ics_deployment_sectors_canonical", ok, detail)
    rep.add(
        "ics_deployment_sectors_other_values",
        other_ok,
        {k: detail.get(k) for k in ("outside_other", "examples")},
        mandatory=False,
    )

    # 17t (O9). A CVE EdgeGuard created or enriched holds NVD's CPE strings only in affected_products.
    rep.add("cve_affected_products_are_cpe", *rgc.cve_affected_products_verdict(_one(rgc.CVE_AFFECTED_PRODUCTS_QUERY)))

    # 17o, 17p. MISP's report records against the nodes and a sample of their links (with --misp).
    _report_misp_checks(rep, misp, sync_cutoff=sync_cutoff)

    # 17u. Closed schema: an EdgeGuard report node holds no key outside its label's schema.
    rep.add(
        "report_closed_schema",
        *rgc.closed_schema_verdict(
            {label: _one(rgc.CLOSED_SCHEMA_QUERIES[label], rgc.node_params(label)) for label in labels}
        ),
    )


# Check 12, ``relationships_name_their_source``: an EdgeGuard link of a provenance type with no source. A link whose
# assertions are all restricted keeps them in ``restricted_refs`` (2026-11-29, ``link_tlp``): ``sources`` is then [].
UNSOURCED_RELATIONSHIPS_QUERY = (
    "MATCH ()-[r]->() WHERE type(r) IN $types AND r.edgeguard_managed = true "
    "AND size(coalesce(r.sources, [])) = 0 AND r.restricted_refs IS NULL "
    "RETURN type(r) AS type, count(*) AS c ORDER BY c DESC"
)

# Checks 17z1, 17z2, 18a and 18b (2026-11-29, ``link_tlp``; build spec L1-10): the links built from records keep
# their open and restricted assertions apart. The statements are ``link_tlp``'s (``CHECK_LINK_LEVELS_QUERY``): one scan
# of every EdgeGuard link but a node's ``SOURCED_FROM`` edge (it cites every record of its node; the node carries the
# level) and a report's own links (each names its record alone and carries its TLP: 17j), limited to the links that
# carry a restricted list, ``claim_tlps``, a curated source or the ref of a record that is not open.
LINK_LEVEL_SKIPPED_TYPES: Tuple[str, ...] = ("SOURCED_FROM",) + tuple(rgc.REPORT_REL_TYPES)
LINK_LEVEL_CHECKS: Tuple[str, ...] = (
    "feed_links_rest_on_an_open_record",
    "source_refs_name_open_records_only",
    "restricted_lists_well_formed",
    "curated_claim_levels",
)


def _column_sum(rows: List[Dict[str, Any]], column: str) -> Optional[int]:
    """The sum of *column* over *rows*, or None when a row lacks it as a whole number."""
    total = 0
    for row in rows:
        value = row.get(column)
        if not isinstance(value, int) or isinstance(value, bool):
            return None
        total += value
    return total


def _column_examples(rows: List[Dict[str, Any]], column: str) -> List[Any]:
    """At most 5 examples (link ids) of *column* over *rows*."""
    out: List[Any] = []
    for row in rows:
        out.extend(row.get(column) or [])
    return out[:5]


def link_level_verdicts(
    levels: "link_tlp.LinkLevels", rows: List[Dict[str, Any]]
) -> Dict[str, Tuple[Optional[bool], Dict[str, Any]]]:
    """Checks 17z1, 17z2, 18a and 18b from the levels map *levels* and the ``CHECK_LINK_LEVELS_QUERY`` *rows* (one
    per link type). Each check fails on a defect or a missing count, is informational when it judges nothing, else
    passes.

    17z1 ``feed_links_rest_on_an_open_record``: an open feed or campaign link (``tlp`` null, white, clear or green)
    that carries ``restricted_refs`` or cites a record that is not open must have an open assertion: a defect is a
    link with no ``sources``, or a feed link whose every cited report record is not open while it has no
    ``attribute_tlp`` and no open claim (a campaign link has neither: its ``sources`` are those of the open evidence it
    rests on).
    17z2 ``source_refs_name_open_records_only``: no ``source_refs`` entry names a record that is not open (a missing
    ref counts as amber), a claim that is not open, or a key that is also in ``restricted_refs``.
    18a ``restricted_lists_well_formed``: every entry parses and is at amber, amber+strict or red; an R entry of a feed
    with report nodes is not more open than its node's level (2026-12-19, S2c, owner decision: an equal or stricter
    entry passes, as the compiler raises a report join to the level of the record that carries it; 18e judges the
    exact levels of the compiled kinds); one entry per key; no key in both lists; no empty list stored;
    ``restricted_event_ids`` only with ``restricted_refs`` and at most 200; ``claim_tlps`` entries parse, at a known
    level, one per key.
    18b ``curated_claim_levels`` (feed links; a campaign link carries its evidence's curated sources, not claims):
    every curated claim has one ``claim_tlps`` entry; an open claim is in ``source_refs``
    (a claim without a ref: its source in ``sources``), a claim that is not open in ``restricted_refs``; a curated
    source is in ``sources`` exactly when it has an open claim. The levels themselves are judged by 18c."""
    rows = [dict(r) for r in rows or []]
    by_type = {str(r.get("type")): r for r in rows}
    restricted = sorted(ref for ref, level in levels.as_param().items() if level not in link_tlp.PUBLIC_TLP)
    common: Dict[str, Any] = {
        "records_not_open": len(restricted),
        "missing_refs": {feed: len(refs) for feed, refs in sorted(levels.missing.items())},
        "feeds_without_report_nodes": list(levels.feeds_without_nodes),
        "scanned_edges": _column_sum(rows, "scanned"),
        "skipped_types": list(LINK_LEVEL_SKIPPED_TYPES),
    }

    def check(prefix: str, extra: Tuple[str, ...]) -> Tuple[Optional[bool], Dict[str, Any]]:
        judged = _column_sum(rows, f"{prefix}_judged")
        defects = _column_sum(rows, f"{prefix}_defects")
        detail: Dict[str, Any] = {
            **common,
            "judged_edges": judged,
            "defects": defects,
            **{key: _column_sum(rows, f"{prefix}_{key}") for key in extra},
            "examples": _column_examples(rows, f"{prefix}_examples"),
            "by_type": {
                t: {
                    k[len(prefix) + 1 :]: v
                    for k, v in r.items()
                    if k.startswith(prefix + "_") and not k.endswith("_examples")
                }
                for t, r in sorted(by_type.items())
            },
        }
        if judged == 0:
            detail["note"] = "not exercised: no link of this kind"
        return rgc.set_verdict(defects, judged), detail

    return {
        "feed_links_rest_on_an_open_record": check("z1", ()),
        "source_refs_name_open_records_only": check("z2", ("restricted_refs_named", "refs_in_both_lists")),
        "restricted_lists_well_formed": check(
            "a",
            (
                "bad_entries",
                "level_mismatch",
                "duplicate_keys",
                "empty_lists",
                "events_without_refs",
                "too_many_events",
                "bad_claims",
                "duplicate_claims",
            ),
        ),
        "curated_claim_levels": check("b", ("unclaimed", "misplaced_claims", "curated_sources_disagree")),
    }


# Checks 19a, 19b and 18c for the two kinds (2026-11-30, build spec L2): the OTX technique links follow the
# report links. The statements are ``link_tlp``'s, one per start label (``OTX_TECHNIQUE_KINDS``).
OTX_TECHNIQUE_LABELS: Tuple[str, ...] = tuple(link_tlp.OTX_TECHNIQUE_KINDS)


def _count(row: Optional[Mapping[str, Any]], key: str) -> Optional[int]:
    """A whole-number count of *row*, None when the row or the count is missing."""
    value = (row or {}).get(key)
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _label_sum(rows: Mapping[str, Mapping[str, Any]], key: str) -> Optional[int]:
    """The sum of *key* over the rows of every label of ``OTX_TECHNIQUE_LABELS``; None when one is missing."""
    values = [_count(rows.get(label), key) for label in OTX_TECHNIQUE_LABELS]
    return None if any(v is None for v in values) else sum(v for v in values if v is not None)


def _label_examples(rows: Mapping[str, Mapping[str, Any]], key: str) -> List[Any]:
    out: List[Any] = []
    for label in OTX_TECHNIQUE_LABELS:
        out.extend((rows.get(label) or {}).get(key) or [])
    return out[:5]


def otx_technique_complete_verdict(rows: Mapping[str, Mapping[str, Any]]) -> Tuple[Optional[bool], Dict[str, Any]]:
    """19a ``otx_technique_links_complete`` (reports -> links): per stated pair of an OTX report, the link exists
    (``pairs_without_link``) and names every stating record in its open or restricted list
    (``links_missing_a_stating_record``). *rows*: ``link_tlp.otx_technique_complete_query``'s row per start label.
    A pair a partner's link joins is left to the partner (``pairs_with_partner_link``, shown, no defect).
    Informational when no report states a pair; a defect or a missing count fails."""
    detail: Dict[str, Any] = {
        "pairs": _label_sum(rows, "pairs"),
        "report_nodes": _count(rows.get(OTX_TECHNIQUE_LABELS[0]), "report_nodes"),
        "pairs_without_link": _label_sum(rows, "pairs_without_link"),
        "pairs_with_partner_link": _label_sum(rows, "pairs_with_partner_link"),
        "links_missing_a_stating_record": _label_sum(rows, "links_missing_a_stating_record"),
        "examples": _label_examples(rows, "examples"),
        "by_type": {
            link_tlp.OTX_TECHNIQUE_KINDS[label][0]: {
                k: v for k, v in (rows.get(label) or {}).items() if k != "report_nodes" and not k.endswith("examples")
            }
            for label in OTX_TECHNIQUE_LABELS
        },
    }
    without, missing = detail["pairs_without_link"], detail["links_missing_a_stating_record"]
    defects = None if without is None or missing is None else without + missing
    detail["defects"] = defects
    if detail["pairs"] == 0:
        detail["note"] = "not exercised: no OTX report states a technique pair"
    return rgc.set_verdict(defects, detail["pairs"]), detail


def otx_technique_supported_verdict(rows: Mapping[str, Mapping[str, Any]]) -> Tuple[Optional[bool], Dict[str, Any]]:
    """19b ``otx_technique_links_supported`` (links -> reports and facts). *rows*:
    ``link_tlp.otx_technique_supported_query``'s row per start label. It judges every link with an OTX part or the
    ``otx_pulse`` label and fails on ``unsupported``, ``cites_a_non_stating_record`` or ``sources_disagree``
    (informational when it judges nothing; a missing count fails)."""
    keys = ("unsupported", "cites_a_non_stating_record", "sources_disagree")
    judged, defects = _label_sum(rows, "judged"), _label_sum(rows, "defects")
    detail: Dict[str, Any] = {
        "judged_links": judged,
        "defects": defects,
        **{k: _label_sum(rows, k) for k in keys},
        "examples": _label_examples(rows, "examples"),
        "by_type": {
            link_tlp.OTX_TECHNIQUE_KINDS[label][0]: {
                k: v for k, v in (rows.get(label) or {}).items() if not k.endswith("examples")
            }
            for label in OTX_TECHNIQUE_LABELS
        },
    }
    if judged == 0:
        detail["note"] = "not exercised: no technique link with an OTX part"
    return rgc.set_verdict(defects, judged), detail


def _stored_link_level(value: Any) -> Optional[str]:
    """A stored ``tlp`` as the model writes it: lower case, null for white, clear or none; an unknown value kept as
    written (it never equals an expected level)."""
    if value is None:
        return None
    text = str(value).strip().lower()
    if text in ("", "white", "clear"):
        return None
    return text


def feed_link_levels_verdict(
    levels: "link_tlp.LinkLevels", rows: Mapping[str, Sequence[Mapping[str, Any]]]
) -> Tuple[Optional[bool], Dict[str, Any]]:
    """18c ``feed_link_levels_follow_records`` for the two technique kinds the OTX reports state.
    *rows*: ``link_tlp.feed_link_level_rows_query``'s rows per start label (missing label: a missing count). A judged
    link's stored ``tlp`` must be ``link_tlp.expected_level`` of its lists (the join of the stating reports for a link
    with a cited report level above white, ``link_tlp.r_join_applies``, the derive's condition since 2026-12-11; with
    no stating report it fails closed to the most restrictive cited level, counted as ``unjoined``). A link outside the
    judged set must carry no ``tlp`` (``tlp_without_cause``). A link at green whose open reports are white is no defect
    here (``raised_to_green``, 2026-12-26): a green record that cites the report raises it, and the link's lists do not say
    so; 18e compares the link with the records themselves. Levels and link ids only."""
    param = levels.as_param()
    detail: Dict[str, Any] = {"by_type": {}}
    judged_total = mismatched_total = without_total = unjoined_total = raised_total = 0
    missing = False
    examples: List[Any] = []
    for label in OTX_TECHNIQUE_LABELS:
        label_rows = rows.get(label)
        if label_rows is None:
            missing = True
            continue
        judged = mismatched = without = unjoined = 0
        pairs: Dict[str, int] = {}
        for row in label_rows:
            stored = _stored_link_level(row.get("tlp"))
            by_record = stored == "green" and any(link_tlp.is_report_ref(ref) for ref in row.get("source_refs") or [])
            if row.get("judged") is not True:
                if by_record:
                    raised_total += 1
                    continue
                # the statement returns a link outside the judged set only when it carries a tlp
                without += 1
                examples.append(row.get("ex"))
                continue
            judged += 1
            joined = list(row.get("joined") or [])
            if link_tlp.r_join_applies(row, param) and not joined:
                unjoined += 1
            expected = link_tlp.expected_level(row, param, joined=joined)
            if expected is None and by_record:
                raised_total += 1
            elif stored != expected:
                mismatched += 1
                key = f"stored {stored or 'none'}, expected {expected or 'none'}"
                pairs[key] = pairs.get(key, 0) + 1
                examples.append(row.get("ex"))
        detail["by_type"][link_tlp.OTX_TECHNIQUE_KINDS[label][0]] = {
            "judged_links": judged,
            "mismatched": mismatched,
            "tlp_without_cause": without,
            "unjoined": unjoined,
            "mismatches_by_level": dict(sorted(pairs.items())),
        }
        judged_total += judged + without
        mismatched_total += mismatched
        without_total += without
        unjoined_total += unjoined
    defects: Optional[int] = None if missing else mismatched_total + without_total
    detail.update(
        {
            "judged_links": None if missing else judged_total,
            "defects": defects,
            "mismatched": mismatched_total,
            "tlp_without_cause": without_total,
            "unjoined": unjoined_total,
            "raised_to_green": raised_total,
            "examples": [x for x in examples if x is not None][:5],
            "kinds": [list(link_tlp.OTX_TECHNIQUE_KINDS[label]) for label in OTX_TECHNIQUE_LABELS],
        }
    )
    if judged_total == 0 and not missing:
        detail["note"] = (
            "not exercised: no technique link of the two kinds cites a record above white or carries a level"
        )
    return rgc.set_verdict(defects, None if missing else judged_total), detail


def _otx_technique_checks(rep: Report, levels: "link_tlp.LinkLevels") -> None:
    """Checks 19a, 19b and 18c for the two kinds (2026-11-30, build spec L2), with the levels map *levels* read once for
    the link-level checks."""
    params = link_tlp.otx_technique_check_params(levels)
    complete = {label: _one(link_tlp.otx_technique_complete_query(label), params) for label in OTX_TECHNIQUE_LABELS}
    supported = {label: _one(link_tlp.otx_technique_supported_query(label), params) for label in OTX_TECHNIQUE_LABELS}
    level_rows = {label: _post(link_tlp.feed_link_level_rows_query(label), params) for label in OTX_TECHNIQUE_LABELS}
    rep.add("otx_technique_links_complete", *otx_technique_complete_verdict(complete))
    rep.add("otx_technique_links_supported", *otx_technique_supported_verdict(supported))
    rep.add("feed_link_levels_follow_records", *feed_link_levels_verdict(levels, level_rows))


# Check 19c (2026-11-30, build spec L4): a Malware's or ThreatActor's ``pulse_ids`` and ``reported_techniques`` are
# build step 1c's recompute from the report links. The statement is step 1c's own count (``link_tlp.otx_node_lists_query``),
# one per label (``link_tlp.OTX_NODE_LIST_LABELS``), so the check and the writer cannot judge different lists.
OTX_NODE_LIST_LABELS: Tuple[str, ...] = tuple(link_tlp.OTX_NODE_LIST_LABELS)


def otx_node_lists_verdicts(
    rows: Mapping[str, Mapping[str, Any]],
) -> Tuple[Tuple[Optional[bool], Dict[str, Any]], Tuple[Optional[bool], Dict[str, Any]]]:
    """19c ``otx_node_report_lists`` and its warning ``otx_node_lists_kept``. *rows*:
    ``link_tlp.otx_node_lists_query``'s row per label. 19c judges every node step 1c judges and writes: each one's
    ``pulse_ids`` and ``reported_techniques`` name the ids of step 1c's recompute (open ``alienvault_otx`` reports with
    an EdgeGuard ``REPORTS_MALWARE`` or ``REPORTS_ACTOR`` to the node; their stated technique ids, no tactic id). It fails on a node whose stored list names another id (``pulse_ids_differ``,
    ``reported_techniques_differ``) or on a missing count, and is informational when it judges no node. A list that
    names the same ids in another form (``order_only``: another order, repeats, ``[]`` for none; an alias merge's union
    until the next build sorts it) is shown, no defect. While the OTX feed has no report node step 1c keeps every
    node's lists (``kept``, build spec O-7), so 19c judges none of them. The warning check counts the kept nodes
    (``lists_kept``): a warning when a node's lists are kept or the count is missing, informational otherwise. Node uuids
    only."""

    def total(key: str) -> Optional[int]:
        values = [_count(rows.get(label), key) for label in OTX_NODE_LIST_LABELS]
        return None if any(v is None for v in values) else sum(v for v in values if v is not None)

    def examples(key: str) -> List[Any]:
        out: List[Any] = []
        for label in OTX_NODE_LIST_LABELS:
            out.extend(x for x in (rows.get(label) or {}).get(key) or [] if x is not None)
        return out[:5]

    nodes, kept, defects, stale = total("nodes"), total("kept"), total("differ"), total("stale")
    judged = None if nodes is None or kept is None else max(nodes - kept, 0)
    main: Dict[str, Any] = {
        "judged_nodes": judged,
        "defects": defects,
        "pulse_ids_differ": total("pulse_ids_differ"),
        "reported_techniques_differ": total("reported_techniques_differ"),
        "order_only": None if stale is None or defects is None else max(stale - defects, 0),
        "examples": examples("examples"),
        "by_label": {
            label: {k: v for k, v in (rows.get(label) or {}).items() if not k.endswith("examples")}
            for label in OTX_NODE_LIST_LABELS
        },
    }
    if judged == 0:
        main["note"] = (
            "not exercised: the OTX feed has no report node, so step 1c keeps every node's lists"
            if kept
            else "not exercised: no Malware or ThreatActor node with OTX reports or lists"
        )
    kept_detail: Dict[str, Any] = {"lists_kept": kept, "examples": examples("kept_examples")}
    if kept == 0:
        kept_detail["note"] = "not exercised: the OTX feed has report nodes, no node's lists are kept"
    return (rgc.set_verdict(defects, judged), main), (None if kept == 0 else False, kept_detail)


def _otx_node_list_checks(rep: Report, levels: "link_tlp.LinkLevels") -> None:
    """Check 19c with its warning (2026-11-30, build spec L4), with the levels map *levels* read once for the
    link-level checks: step 1c's count statement per label."""
    params = link_tlp.otx_technique_check_params(levels)
    rows = {label: _one(link_tlp.otx_node_lists_query(label), params) for label in OTX_NODE_LIST_LABELS}
    (ok, detail), (kept_ok, kept_detail) = otx_node_lists_verdicts(rows)
    rep.add("otx_node_report_lists", ok, detail)
    rep.add("otx_node_lists_kept", kept_ok, kept_detail, mandatory=False)


# Check 18f (2026-12-11, build spec S1-10): the record inputs of the links, ``SOURCED_FROM.record_tlps`` and
# ``SOURCED_FROM.link_facts``, are well formed. The statements are ``link_tlp``'s; each entry is judged by
# ``link_records``' rules, the parser and encoder the writers use.
LINK_INPUT_DEFECTS: Tuple[str, ...] = (
    "not_a_list",
    "empty_list",
    "unsorted",
    "duplicate_entries",
    "oversized",
    "unparsable",
    "first_key_not_a",
    "bad_record_key",
    "missing_keys",
    "not_canonical",
    "bad_x",
    # 2026-12-19 (S1b, the owner's default D2): the keys and value types of an entry
    "unknown_keys",
    "wrong_type",
    "unsorted_inner_list",
    "duplicate_inner_list",
    "empty_optional_list",
    "duplicate_records",
    "duplicate_facts",
    "record_on_two_item_edges",
    "entries_on_report_edge",
    "records_on_curated_edge",
    # 2026-12-19 (S2c): an entry not of the entry form of its list, which every reader of the link compiler skips
    "not_entry_form",
)


def link_inputs_verdict(
    count: Optional[Mapping[str, Any]],
    rows: Sequence[Mapping[str, Any]],
    entries_by_event: Optional[Dict[str, int]] = None,
) -> Tuple[Optional[bool], Dict[str, Any]]:
    """18f ``link_inputs_well_formed``. *count*: ``link_tlp.LINK_INPUTS_COUNT_QUERY``'s row; *rows*: the rows of every
    page of ``link_tlp.LINK_INPUTS_PAGE_QUERY`` (one per node, its edges that carry ``record_tlps`` or ``link_facts``).

    A defect (``LINK_INPUT_DEFECTS``): a list that is not a list of strings, ``[]`` stored (it must be null), a list
    not sorted or with a repeated entry, ``oversized`` (above 4,096 entries or 1 MiB of text, or an entry above
    16 KiB); an entry that is not a JSON object, whose first key is not ``a``, whose ``a`` is neither a canonical
    lower-case uuid nor ``"<event>/<id>"``, that lacks a required key, that does not re-encode to the same text,
    whose ``x`` is not ``true``, that holds a key its format does not name, a value of the wrong type, an inner list
    not sorted or with a repeat, or an optional list stored as ``[]`` (2026-12-19, S1b), that is not of the entry form
    of its list (``not_entry_form``, 2026-12-19, S2c: the entry the link compiler skips as corrupt);
    two entries of one record on an edge, two facts with one identity; one record in the ``record_tlps`` of two item
    edges of a node; any entry on a report node's edge, ``record_tlps`` on a curated claim edge. Counted, not defects:
    an unknown level (it reads as amber), a closed entry (an ``x`` present and not ``false``,
    ``link_records.is_closed_entry``; 2026-12-20), a list above 512 entries (``link_inputs_large``).
    Fails on a defect, a missing count or pages that do not hold the counted edges; informational ("not exercised")
    when no edge carries either list. Counts and node uuids only. The entries per MISP event are added to
    *entries_by_event* when it is given (``entries_of_gone_events_verdict``; 2026-12-24)."""
    edges = _count(count, "edges")
    per_defect: Dict[str, int] = {name: 0 for name in LINK_INPUT_DEFECTS}
    examples: List[Any] = []
    edges_read = large = unknown_levels = closed_entries = 0
    for row in rows or []:
        found: Dict[str, int] = {}
        item_record_keys: List[List[str]] = []
        for edge in row.get("edges") or []:
            edges_read += 1
            place = edge.get("place")
            for name in link_records.LIST_NAMES:
                value = edge.get(name)
                if value is None:
                    continue
                if place == "report":
                    found["entries_on_report_edge"] = found.get("entries_on_report_edge", 0) + 1
                if place == "curated" and name == link_records.RECORD_TLPS:
                    found["records_on_curated_edge"] = found.get("records_on_curated_edge", 0) + 1
                result = link_records.list_defects(value, name)
                for defect, n in result["defects"].items():
                    found[defect] = found.get(defect, 0) + n
                large += 1 if result["large"] else 0
                unknown_levels += result["unknown_levels"]
                closed_entries += result["closed_entries"]
                if entries_by_event is not None:
                    for event, n in result["events"].items():
                        entries_by_event[event] = entries_by_event.get(event, 0) + n
                if name == link_records.RECORD_TLPS and place == "item":
                    item_record_keys.append(list(result["record_keys"]))
        several = link_records.records_on_several_edges(item_record_keys)
        if several:
            found["record_on_two_item_edges"] = several
        for defect, n in found.items():
            per_defect[defect] = per_defect.get(defect, 0) + n
        if found and len(examples) < 5:
            examples.append(row.get("ex"))
    defects: Optional[int] = sum(per_defect.values())
    detail: Dict[str, Any] = {
        "judged_edges": edges,
        "nodes": _count(count, "nodes"),
        "edges_with_record_tlps": _count(count, "edges_with_record_tlps"),
        "edges_with_link_facts": _count(count, "edges_with_link_facts"),
        "edges_read": edges_read,
        "defects": defects,
        **per_defect,
        "link_inputs_large": large,
        "unknown_levels": unknown_levels,
        "closed_entries": closed_entries,
        "examples": examples,
    }
    if edges is not None and edges_read != edges:
        defects = None
        detail["defects"] = None
        detail["note"] = (
            f"the pages read {edges_read} edge(s) of {edges} counted: the graph changed, or a page was lost"
        )
    elif edges == 0:
        detail["note"] = "not exercised: no SOURCED_FROM edge carries record_tlps or link_facts"
    return rgc.set_verdict(defects, edges), detail


def _link_input_rows() -> List[Dict[str, Any]]:
    """Every page of ``link_tlp.LINK_INPUTS_PAGE_QUERY``, in node id order. A page that does not move on ends the
    read; the verdict then sees fewer edges than counted and fails."""
    rows: List[Dict[str, Any]] = []
    after = ""
    while True:
        page = _post(link_tlp.LINK_INPUTS_PAGE_QUERY, link_tlp.link_inputs_params(after))
        rows.extend(page)
        if len(page) < link_tlp.LINK_INPUTS_PAGE_SIZE:
            return rows
        last = str(page[-1].get("node") or "")
        if last <= after:
            return rows
        after = last


def entries_of_gone_events_verdict(
    entries_by_event: Mapping[str, int], misp_events: Optional[Collection[str]]
) -> Tuple[Optional[bool], Dict[str, Any]]:
    """Check 18f's warning on events (2026-12-24, build spec S4): no record or fact entry names a MISP event that MISP no
    longer lists. *misp_events*: the ids of MISP's complete event listing (``--misp``; None without it: informational).
    Entries of a deleted event stay until the next full sync, so a hit asks for one and fails nothing."""
    if misp_events is None:
        return None, {"note": "not run: pass --misp (MISP_URL, MISP_API_KEY) to compare the entries' events with MISP"}
    gone = {event: n for event, n in entries_by_event.items() if event not in misp_events}
    detail: Dict[str, Any] = {
        "judged_entries": sum(entries_by_event.values()),
        "events_named": len(entries_by_event),
        "events_in_misp": len(misp_events),
        "gone_events": len(gone),
        "entries_of_gone_events": sum(gone.values()),
        "examples": sorted(gone)[:5],
    }
    if not entries_by_event:
        detail["note"] = "not exercised: no SOURCED_FROM entry names an event"
        return None, detail
    if gone:
        detail["note"] = "a full sync (NEO4J_FULL_SYNC=true) removes them once MISP confirms the events are gone"
    return not gone, detail


def _link_input_checks(rep: Report) -> Dict[str, int]:
    """Check 18f (2026-12-11, build spec S1-10): the count, then every page of nodes. Gives the entries per MISP event
    (2026-12-24, ``entries_of_gone_events_verdict``)."""
    count = _one(link_tlp.LINK_INPUTS_COUNT_QUERY)
    rows = _link_input_rows() if _count(count, "edges") else []
    by_event: Dict[str, int] = {}
    rep.add("link_inputs_well_formed", *link_inputs_verdict(count, rows, by_event))
    return by_event


# Check 18e (2026-12-19, build spec S2-10, slice S2b): the links of the compiled kinds equal what their records state.
# Read only: per kind, the link compiler's debug entry (its generators and the derive) over every start node with a
# generator input or an own link, compared with the stored links in the same statement
# (``link_compiler.check_statement``; it is built from the kind's generators, so it lives with the debug entry, not in
# ``link_tlp``). The kinds are ``link_tlp.COMPILED_KINDS`` (``link_kinds``).
# 18e's runtime budget, all kinds together (S2-10): above it the time is reported, not failed.
LINKS_MATCH_BUDGET_SECONDS = 600
# The time one statement of 18e may take; past it the read raises and its kind fails (2026-12-22: a value of its own,
# since the budget is for all kinds together and a statement reads one kind: a batch of it, its start nodes, its count
# of own links or its per-run read). A higher ``--query-timeout`` raises it.
LINKS_MATCH_STATEMENT_TIMEOUT_SECONDS = 600


# 2026-12-24: a finding of ResilMesh's scanner carries no time EdgeGuard could read, so 18e cannot tell one written or
# changed after the last build from a link the compiler left out: it fails, and says what to do.
_FINDING_KINDS = frozenset(link_tlp.kind_label(k) for k in link_tlp.COMPILED_KINDS if "Vulnerability" in k[1:])
FINDINGS_WAIT_NOTE = (
    "a finding the scanner wrote or changed after the last build waits for the next one: run build_relationships, then "
    "check again"
)


def links_match_records_verdict(
    kinds: Mapping[str, Optional[Mapping[str, Any]]],
) -> Tuple[Optional[bool], Dict[str, Any]]:
    """18e ``links_match_their_records``. *kinds*: per compiled kind (its label), ``link_compiler.check_kind``'s
    row, or None when its read failed.

    A defect (``link_tlp.LINK_CHECK_DEFECTS``): ``differs`` (an own link's derived fields are not the derive of its
    assertions, nulls and value types included; times left out), ``missing`` (a stated pair with no own link and no
    partner link), ``stale`` (an own link no generator states, a closed one included), ``beside_partner`` (an own
    link on a pair a partner link holds: it should have yielded). Every class fails; there is no warn-only class. A
    kind whose read failed, a missing count, or batches that saw another number of own links than the kind's count
    fail (fail closed). A kind with no generator input and no own link is "not exercised" (informational).
    Examples ``<start uuid> -> <end uuid>``, at most 5 per class and kind; the fields that differ by name only."""
    verdicts: List[Optional[bool]] = []
    per_kind: Dict[str, Any] = {}
    totals: Dict[str, Optional[int]] = {d: 0 for d in link_tlp.LINK_CHECK_DEFECTS}
    seconds = 0.0
    for label, row in kinds.items():
        if row is None:
            verdicts.append(False)
            per_kind[label] = {"defects": None, "note": "the read failed"}
            for d in link_tlp.LINK_CHECK_DEFECTS:
                totals[d] = None
            continue
        nodes, own, seen = _count(row, "nodes"), _count(row, "own"), _count(row, "own_links")
        counts = {d: _count(row, d) for d in link_tlp.LINK_CHECK_DEFECTS}
        missing_count = nodes is None or own is None or seen is None or any(v is None for v in counts.values())
        defects: Optional[int] = None if missing_count else sum(v for v in counts.values() if v is not None)
        detail: Dict[str, Any] = {
            "judged_start_nodes": nodes,
            "pairs": _count(row, "pairs"),
            "own_links": own,
            "defects": defects,
            **counts,
            "examples": {d: list(row.get(f"{d}_examples") or [])[:5] for d in link_tlp.LINK_CHECK_DEFECTS if counts[d]},
            "differs_fields": dict(row.get("differs_fields") or {}),
            "seconds": row.get("seconds"),
        }
        if not missing_count and own != seen:
            defects = None
            detail["defects"] = None
            detail["note"] = (
                f"the batches saw {seen} own link(s) of {own} counted: the graph changed, or a batch was lost"
            )
        elif missing_count:
            detail["note"] = "a count is missing"
        elif nodes == 0 and own == 0:
            detail["note"] = "not exercised: no generator input and no own link"
        elif label in _FINDING_KINDS and (counts["missing"] or counts["stale"]):
            detail["note"] = FINDINGS_WAIT_NOTE
        verdict = rgc.set_verdict(defects, nodes)
        verdicts.append(verdict)
        per_kind[label] = detail
        for d in link_tlp.LINK_CHECK_DEFECTS:
            total = totals[d]
            totals[d] = None if total is None or counts[d] is None or defects is None else total + int(counts[d] or 0)
        if isinstance(row.get("seconds"), (int, float)) and not isinstance(row.get("seconds"), bool):
            seconds += float(row["seconds"])
    out: Dict[str, Any] = {**totals, "kinds": per_kind, "seconds": round(seconds, 1)}
    if not kinds:
        verdicts.append(False)
        out["note"] = "no compiled kind was judged"
    if seconds > LINKS_MATCH_BUDGET_SECONDS:
        out["runtime_note"] = f"above the runtime budget of {LINKS_MATCH_BUDGET_SECONDS} s (reported, not failed)"
    return rgc.combined_verdict(verdicts), out


class _HttpLinkClient:
    """The link compiler's client over the HTTP read endpoint (``run_strict``: one read statement, raising on an
    error), for check 18e."""

    def run_strict(self, query: str, params: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        return _post(query, params or {}, timeout=max(LINKS_MATCH_STATEMENT_TIMEOUT_SECONDS, _query_timeout))


def _links_match_records_check(rep: Report, levels: Any) -> None:
    """Check 18e (2026-12-19, build spec S2-10): per compiled kind, ``link_compiler.check_kind`` with the levels map
    the other link checks read. The link compiler is loaded here only; its check reads no setting of the services, so
    the base run needs no ``MISP_API_KEY`` (the compiler imports ``config`` only to compile). A kind whose read raises
    (one statement past ``LINKS_MATCH_STATEMENT_TIMEOUT_SECONDS``, an unreadable canonical threat-actor reference) is
    judged as failed (its exception type is named, never its text)."""
    try:
        import link_compiler
    except Exception as exc:  # noqa: BLE001 - named by its type; the check fails closed
        rep.add(
            "links_match_their_records",
            False,
            {"note": f"the link compiler could not be loaded ({type(exc).__name__})"},
        )
        return
    client = _HttpLinkClient()
    rows: Dict[str, Optional[Mapping[str, Any]]] = {}
    errors: Dict[str, str] = {}
    for spec in link_compiler.registered_kinds():
        try:
            rows[spec.label] = link_compiler.check_kind(client, spec, {"link_levels": levels})
        except Exception as exc:  # noqa: BLE001 - named by its type; the kind fails closed
            rows[spec.label] = None
            errors[spec.label] = type(exc).__name__
    ok, detail = links_match_records_verdict(rows)
    if errors:
        detail["read_errors"] = errors
    rep.add("links_match_their_records", ok, detail)


def node_uuids_verdict(rows: Mapping[str, Mapping[str, Any]]) -> Tuple[Optional[bool], Dict[str, Any]]:
    """8c ``node_uuids_are_unique`` from ``NODE_UUID_COUNTS``'s row per label: fails on a node without a uuid, on two
    nodes of a label with one uuid and on a missing count; informational without a node."""
    detail: Dict[str, Any] = {"judged_nodes": 0, "without_uuid": {}, "sharing_a_uuid": {}, "count_missing": []}
    for label, row in rows.items():
        nodes, with_uuid, distinct = (_count(row, k) for k in ("nodes", "with_uuid", "distinct_uuids"))
        if nodes is None or with_uuid is None or distinct is None:
            detail["count_missing"].append(label)
            continue
        detail["judged_nodes"] += nodes
        if nodes > with_uuid:
            detail["without_uuid"][label] = nodes - with_uuid
        if with_uuid > distinct:
            detail["sharing_a_uuid"][label] = with_uuid - distinct
    defects = len(detail["without_uuid"]) + len(detail["sharing_a_uuid"]) + len(detail["count_missing"])
    return rgc.set_verdict(defects, detail["judged_nodes"]), detail


def node_view_verdict(
    labels: Mapping[str, Optional[Mapping[str, Any]]],
) -> Tuple[Optional[bool], Dict[str, Any]]:
    """18g ``nodes_show_open_records_only`` (2026-12-24, build spec NV-8). *labels*: per node label,
    ``node_view.check_statement``'s row with ``open_links`` (``node_view.open_links_statement``), or None when a read
    failed.

    A defect: a node whose public fields (source, events, attribute uuids, zone, tags, TLP and an indicator's OTX
    lists) are not those of its open records, one that names a feed or a record none of its open records is
    (``last_reported_source`` and the like), one whose values the sync has still to rebuild (``values_stale``), and a
    restricted-only node whose stored TLP is open. A failed read or a
    missing count fails (fail closed). A label without a node that has records is "not exercised". The open links that
    end in a restricted-only node are counted, not judged: every reader leaves them out. Counts, property names and
    uuids only, at most 5 per label."""
    verdicts: List[Optional[bool]] = []
    per_label: Dict[str, Any] = {}
    for label, row in labels.items():
        if row is None:
            verdicts.append(False)
            per_label[label] = {"defects": None, "note": "the read failed"}
            continue
        nodes, wrong, shown = _count(row, "nodes"), _count(row, "defects"), _count(row, "restricted_open")
        restricted, links = _count(row, "restricted"), _count(row, "open_links")
        missing = None in (nodes, wrong, shown, restricted, links)
        verdicts.append(rgc.set_verdict(None if missing else (wrong or 0) + (shown or 0), nodes))
        per_label[label] = {
            "judged_nodes": nodes,
            "restricted_only": restricted,
            "defects": wrong,
            "restricted_with_an_open_tlp": shown,
            "fields": dict(row.get("fields") or {}),
            "examples": list(row.get("examples") or [])[:5],
            "open_links_to_restricted_nodes": links,
        }
        if missing:
            per_label[label]["note"] = "a count is missing"
        elif nodes == 0:
            per_label[label]["note"] = "not exercised: no node has a record"
    if not labels:
        verdicts.append(False)
    return rgc.combined_verdict(verdicts), {"labels": per_label}


def _node_view_check(rep: Report, levels: Any) -> None:
    """Check 18g (2026-12-24, build spec NV-8): per node label, the stored public fields against the ones the node
    compile gives (``node_view``), with the levels map the link checks read. A read that raises fails the label (its
    exception type is named, never its text)."""
    import node_view

    client = _HttpLinkClient()
    rows: Dict[str, Optional[Mapping[str, Any]]] = {}
    errors: Dict[str, str] = {}
    t0 = time.monotonic()
    for label in node_view.NODE_LABELS:
        try:
            (row,) = client.run_strict(node_view.check_statement(label), node_view.view_params(label, levels))
            (links,) = client.run_strict(node_view.open_links_statement(label))
            rows[label] = {**row, "open_links": links.get("links")}
        except Exception as exc:  # noqa: BLE001 - named by its type; the label fails closed
            rows[label] = None
            errors[label] = type(exc).__name__
    ok, detail = node_view_verdict(rows)
    detail["seconds"] = round(time.monotonic() - t0, 1)
    if errors:
        detail["read_errors"] = errors
    rep.add("nodes_show_open_records_only", ok, detail)


def _link_level_checks(rep: Report, misp_events: Optional[Collection[str]] = None) -> None:
    """Checks 17z1, 17z2, 18a and 18b (2026-11-29): the levels map is read as the sync reads it
    (``link_tlp.load_link_levels``), then one scan judges the links (``link_tlp.CHECK_LINK_LEVELS_QUERY``). Then
    (2026-11-30) checks 19a, 19b and 18c for the two OTX technique kinds with the same map (``_otx_technique_checks``),
    check 19c of the OTX node lists (``_otx_node_list_checks``), (2026-12-11) check 18f of the record inputs
    (``_link_input_checks``) with (2026-12-24) the warning on their events (*misp_events*: the event ids MISP lists) and
    (2026-12-19) check 18e of the compiled kinds (``_links_match_records_check``) and (2026-12-24) check 18g of the
    nodes' public fields (``_node_view_check``)."""
    levels = link_tlp.load_link_levels(lambda statement, params: _post(statement, params))
    rows = _post(link_tlp.CHECK_LINK_LEVELS_QUERY, link_tlp.check_link_levels_params(levels, LINK_LEVEL_SKIPPED_TYPES))
    for name, (ok, detail) in link_level_verdicts(levels, rows).items():
        rep.add(name, ok, detail)
    _otx_technique_checks(rep, levels)
    _otx_node_list_checks(rep, levels)
    by_event = _link_input_checks(rep)
    rep.add("link_input_events_in_misp", *entries_of_gone_events_verdict(by_event, misp_events), mandatory=False)
    _links_match_records_check(rep, levels)
    _node_view_check(rep, levels)


def _cutoff_seconds(sync_cutoff: Optional[str]) -> Optional[int]:
    """The ``--sync-state`` cutoff (ISO 8601 with a zone) as epoch seconds, the unit of a report timestamp."""
    return int(datetime.fromisoformat(sync_cutoff).timestamp()) if sync_cutoff else None


def _report_misp_checks(rep: Report, misp: Any, *, sync_cutoff: Optional[str]) -> None:
    """Checks 17o and 17p (2026-11-28): *misp* is what ``misp_report_reader.read_report_records`` read with
    ``--misp`` (None without it: both are informational, "not run")."""
    if misp is None:
        note = {"note": "not run: pass --misp (MISP_URL, MISP_API_KEY) to compare the graph with MISP's report records"}
        rep.add("report_records_match_misp", None, note)
        rep.add("report_links_match_misp_sample", None, note)
        return
    cutoff = _cutoff_seconds(sync_cutoff)
    nodes = _post(rgc.MISP_MATCH_NODES_QUERY)
    unbound = {
        source: [{"uuid": u.get("uuid"), "kind": u.get("kind"), "reason": u.get("reason")} for u in rows]
        for source, rows in misp.unbound.items()
    }
    ok, detail = rgc.misp_records_verdict(misp.by_source(), unbound, nodes, cutoff=cutoff)
    detail["events_read"] = {source: len(ids) for source, ids in misp.events.items()}
    detail["rows"] = misp.rows
    # Items of MISP's report answers that are no report rows: no row (as the sync counts them, [REPORT-SYNC-ITEM]);
    # a node whose record one hides counts as extra (its record is not among MISP's).
    detail["items_unreadable"] = dict(getattr(misp, "items_unreadable", None) or {})
    # 2026-11-30 (build spec L2-12): no Event Report newer than its event, or an incremental sync misses the edit.
    stamp_ok, stamp_detail = rgc.report_event_timestamps_verdict(
        dict(getattr(misp, "rows_timed", None) or {}),
        dict(getattr(misp, "rows_newer_than_event", None) or {}),
        dict(getattr(misp, "rows_untimed", None) or {}),
    )
    detail["report_event_timestamps"] = {"ok": stamp_ok, **stamp_detail}
    rep.add("report_records_match_misp", rgc.combined_verdict([ok, stamp_ok]), detail)
    _report_links_sample_check(rep, misp, nodes, cutoff=cutoff)


def _report_links_sample_check(rep: Report, misp: Any, nodes: List[Dict[str, Any]], *, cutoff: Optional[int]) -> None:
    """17p: per report label (``ThreatReport``, ``VulnerabilityAdvisory``), every capped, every restricted and up to 50
    other records planned again against their links, and the oracle: every uncapped report's REPORTS_INDICATOR /
    REPORTS_CVE against its items' citations."""
    # The sync's link rules, with the settings module the sector rule reads (``config``: loaded here only).
    import report_link_audit as audit
    import report_links

    node_by_ref = {
        str(n["record_ref"]): n
        for n in nodes
        if n.get("label") in rgc.LABEL_SOURCES and n.get("managed") is True and isinstance(n.get("record_ref"), str)
    }
    judged = {
        ref: rec
        for ref, rec in misp.records.items()
        if ref in node_by_ref
        and rec.source == rgc.LABEL_SOURCES[node_by_ref[ref]["label"]]
        and node_by_ref[ref].get("links_pending") is False
        and (cutoff is None or (rec.timestamp if isinstance(rec.timestamp, int) else -1) <= cutoff)
    }
    sample = audit.select_label_samples(judged, node_by_ref)
    sampled = [ref for refs in sample.values() for ref in refs]
    diffs: Dict[str, Dict[str, Any]] = {}
    not_planned = 0
    if sampled:
        try:
            reference = load_canonical_reference()
        except ReferenceUnavailable:
            reference = None
        malware_rows = _post(CYPHER_FOLDED_FAMILIES_READ, {"mitre_source": report_links.MITRE_SOURCE})
        actor_rows = _post(report_links.CYPHER_LINK_ACTORS_READ)
        ctx = report_links.build_link_context(
            reference=reference, revoked=load_revoked_ids(), malware_rows=malware_rows, actor_rows=actor_rows
        )
        plans = []
        for ref in sampled:
            try:
                plans.append(audit.plan_record(judged[ref].record, node_by_ref[ref], ctx))
            except Exception:  # noqa: BLE001 — a record the rules cannot plan is counted, never its text
                not_planned += 1
        links: Dict[str, Dict[str, Any]] = {}
        cited: Dict[str, Dict[str, Any]] = {}
        for chunk in _chunks([p.record_ref for p in plans], 200):
            by_ref: Dict[str, List[Dict[str, Any]]] = {}
            for row in _post(rgc.RECORD_LINKS_QUERY, rgc.record_links_params(chunk)):
                by_ref.setdefault(str(row.get("record_ref")), []).append(row)
            links.update({ref: audit.links_by_type(rows) for ref, rows in by_ref.items()})
            cited.update({ref: audit.cited_names_by_type(rows) for ref, rows in by_ref.items()})
        existing: Dict[str, set] = {}
        for rel_type, keys in audit.unlinked_planned(plans, links).items():
            found: set = set()
            for chunk in _chunks(sorted(keys, key=repr), 5000):
                rows = _post(rgc.TARGETS_EXIST_QUERIES[rel_type], {"keys": [list(k) for k in chunk]})
                found.update(tuple(r["key"]) for r in rows if isinstance(r.get("key"), list))
            existing[rel_type] = found
        # a planned target a partner's edge joins to the report is left to the partner by the link writer: counted
        # apart from missing (``partner_edge``), not judged (2026-11-28)
        partner_rows: Dict[str, List[Dict[str, Any]]] = {}
        for rel_type, pairs in audit.unlinked_node_pairs(plans, links, existing).items():
            for chunk in _chunks(pairs, 5000):
                partner_rows.setdefault(rel_type, []).extend(
                    _post(rgc.PARTNER_EDGE_QUERIES[rel_type], {"pairs": chunk})
                )
        partner = audit.partner_edges_by_ref(partner_rows)
        diffs = {
            p.record_ref: audit.compare_plan(
                p,
                links.get(p.record_ref) or {},
                existing,
                cited.get(p.record_ref) or {},
                partner.get(p.record_ref) or {},
            )
            for p in plans
        }
    ok, detail = audit.sample_verdict(diffs, sample, not_planned=not_planned)
    oracle_judged = (_one(rgc.ORACLE_REPORTS_QUERY, rgc.oracle_params()).get("refs") or []) if judged else []
    oracle_ok, oracle_detail = audit.oracle_verdict(
        [ref for ref in oracle_judged if ref in judged],
        {ref: rec.record for ref, rec in judged.items()},
        _post(rgc.ORACLE_LINKED_QUERY, rgc.oracle_params()) if oracle_judged else [],
        _post(rgc.ORACLE_CITED_QUERY, rgc.oracle_params()) if oracle_judged else [],
    )
    sample_detail: Dict[str, Any] = {"plan": detail, "citations": oracle_detail}
    if ok is False:
        sample_detail["hint"] = _report_link_sample_hint(diffs)
    rep.add("report_links_match_misp_sample", rgc.combined_verdict((ok, oracle_ok)), sample_detail)


# 17p's hint when a sampled ThreatReport's links differ from its plan (2026-11-28): the plan resolves actor and family
# names against the graph as it is now, the links against the graph of their last rebuild; the merges set the names of
# the links they move (``enrichment_jobs._report_link_citations``).
_REPORT_LINK_SAMPLE_HINT = (
    "run 17p after a DAG run's enrichment task has finished: an actor or family name whose node a source re-created "
    "resolves to that node in the plan while its link points at the node the alias or twin merge folded it into, "
    "until the merge folds it again; a link citing other names than the plan (cited_names) was moved by a merge that "
    "did not set them (a graph merged before the merges did) and is rewritten with its record's next rebuild"
)
# 17p's hint when a sampled VulnerabilityAdvisory's links differ from its plan (review fix 2026-11-28): an advisory
# links CVE and Sector nodes only, which no enrichment merge folds, so none of the ThreatReport causes above applies.
_ADVISORY_LINK_SAMPLE_HINT = (
    "an advisory's links (ADVISES_ON_CVE, STATES_DEPLOYMENT_SECTOR) point at CVE and Sector nodes, which no "
    "enrichment merge folds, so the merges do not explain a difference there: a missing link to a CVE or sector whose "
    "node appeared after the advisory's last link write is written when its unresolved members are tried again "
    "(links_retry_after) or at a full sync; a difference on links of another link_version (stale_versions) is a rule "
    "change that the record's next rebuild applies (the re-link pass, or a full sync); a record MISP changed after "
    "the last sync differs until the next sync (17o's digest_mismatch; --sync-state leaves it out); any other "
    "difference is a defect of the link write"
)
_REPORT_LINK_SAMPLE_LISTING = "scripts/verify_report_links.py --record <ref> lists the differing members"


def _report_link_sample_hint(diffs: Mapping[str, Mapping[str, Any]]) -> str:
    """17p's hint for the labels whose links differ (review fix 2026-11-28): the ThreatReport causes when a ThreatReport
    link type differs, the advisory causes when an advisory link type does, then the per-record listing (alone when
    no type differs: a record the rules could not plan)."""
    labels = {
        rgc.REPORT_REL_SPEC[rel_type].start
        for per_type in diffs.values()
        for rel_type, d in per_type.items()
        if rel_type in rgc.REPORT_REL_SPEC and (d.missing or d.extra or d.cited_names)
    }
    causes = (
        (rgc.THREAT_REPORT, _REPORT_LINK_SAMPLE_HINT),
        (rgc.VULNERABILITY_ADVISORY, _ADVISORY_LINK_SAMPLE_HINT),
    )
    return "; ".join([hint for label, hint in causes if label in labels] + [_REPORT_LINK_SAMPLE_LISTING])


def _chunks(items: List[Any], size: int) -> List[List[Any]]:
    return [items[i : i + size] for i in range(0, len(items), size)]


def run_checks(
    require_ics: bool,
    require_cisa_ics: bool,
    require_malwarebazaar: bool = False,
    require_otx_industries: bool = False,
    require_cve_source_facts: bool = False,
    *,
    require_otx_reports: bool = False,
    report_state: Optional[Dict[str, Dict[str, Any]]] = None,
    sync_cutoff: Optional[str] = None,
    misp: Any = None,
    sync_event_reads: Optional[Mapping[str, Any]] = None,
) -> Report:
    rep = Report()

    # 0. Inventory for the record.
    stats = _one(
        "CALL apoc.meta.stats() YIELD nodeCount, relCount, labels, relTypesCount RETURN nodeCount, relCount, labels, relTypesCount"
    )
    rep.add("inventory", None, stats)
    # The size of the whole graph: the set the checks for what must never exist judge (2026-11-02).
    all_nodes = {"judged_nodes": stats.get("nodeCount")}
    all_edges = {"judged_edges": stats.get("relCount")}
    # One pass over the relationships, one row per type (checks 12b and 12c), read once; its edge counts
    # of the EdgeGuard types are the set checks 8 and 12c judge (2026-11-02).
    rel_rows = _post(_REL_PROVENANCE_SCAN)
    edgeguard_edges = {
        "judged_edges": sum(x.get("edges") or 0 for x in rel_rows if x.get("type") in EDGEGUARD_REL_TYPES)
    }

    # 1. No whole-event co-occurrence edges.
    r = _one(
        "MATCH ()-[r]->() WHERE r.source_id = 'misp_cooccurrence' OR r.match_type = 'misp_cooccurrence' "
        "OR any(s IN coalesce(r.source_ids, []) WHERE s = 'misp_cooccurrence') RETURN count(r) AS c"
    )
    rep.add("no_cooccurrence_edges", r.get("c") == 0, {**r, **all_edges})

    # 2. ``mitre_explicit`` only from MITRE-sourced nodes. 2026-11-02: informational without a
    #    ``mitre_explicit`` link (``judged_edges``); whether the links exist is judged by 10a7 / 10a8.
    r = _one(
        "MATCH (n)-[r {match_type: 'mitre_explicit'}]->(:Technique) "
        "RETURN count(r) AS judged_edges, "
        f"sum(CASE WHEN NOT {_fed_by('n', 'mitre_attck')} THEN 1 ELSE 0 END) AS c"
    )
    rep.add("mitre_explicit_only_from_mitre_nodes", _judged(r.get("c"), r.get("judged_edges")), r)

    # 3. Attribution edges state their evidence; fan-out is plausible. 2026-11-02: informational without an
    #    ATTRIBUTED_TO link (``judged_edges``) / without an attributed malware (``malware_with_attribution``).
    r = _one(
        "MATCH (:Malware)-[r:ATTRIBUTED_TO]->(:ThreatActor) "
        "RETURN count(r) AS judged_edges, sum(CASE WHEN r.match_type IS NULL THEN 1 ELSE 0 END) AS c"
    )
    rep.add("attributed_to_has_match_type", _judged(r.get("c"), r.get("judged_edges")), r)
    r = _one(
        "MATCH (m:Malware) WITH m, COUNT { (m)-[:ATTRIBUTED_TO]->() } AS d WHERE d > 0 "
        "RETURN count(*) AS malware_with_attribution, percentileCont(d, 0.5) AS median_actors, max(d) AS max_actors"
    )
    median = r.get("median_actors")
    implausible = 1 if median is not None and median > 10 else 0
    rep.add("attributed_to_fanout_plausible", _judged(implausible, r.get("malware_with_attribution")), r)
    breakdown = _post(
        "MATCH ()-[r:ATTRIBUTED_TO|INDICATES|EMPLOYS_TECHNIQUE|IMPLEMENTS_TECHNIQUE|EXPLOITS]->() "
        "RETURN type(r) AS rel, r.match_type AS match_type, count(*) AS c ORDER BY rel, c DESC"
    )
    rep.add("evidence_labels_breakdown", None, breakdown)

    # 4. ResilMesh CVE list properties on the node (NVD-sourced CVEs only).
    #
    # Scope: CVEs published at least _NVD_ANALYSIS_LAG_DAYS ago. NVD analysts assign the
    # reference tags (``ref_tags``) and the CPE configurations (``cpe_type``) during
    # analysis, which lags publication by weeks; day-old CVEs carry neither. Measured on
    # the hosted graph on 2026-10-10: the 730-day baseline event had ref_tags/cpe_type on
    # 57 % of its NVD CVEs, every daily event of the last two weeks had them on 0 %. Without
    # the scope a short smoke baseline (7–30 days) fails this check with nothing wrong.
    # Below _MIN_ANALYSED_CVES analysed CVEs the check is informational.
    r = _one(
        f"MATCH (c:CVE) WHERE {_open_from('c', 'nvd')} AND c.published IS NOT NULL "
        "AND datetime(c.published) < datetime() - duration({days: $lag}) RETURN count(c) AS n, "
        "sum(CASE WHEN c.cwe IS NOT NULL THEN 1 ELSE 0 END) AS cwe, "
        "sum(CASE WHEN c.ref_tags IS NOT NULL THEN 1 ELSE 0 END) AS ref_tags, "
        "sum(CASE WHEN c.cpe_type IS NOT NULL THEN 1 ELSE 0 END) AS cpe_type, "
        "sum(CASE WHEN c.result_impacts IS NOT NULL THEN 1 ELSE 0 END) AS result_impacts",
        {"lag": _NVD_ANALYSIS_LAG_DAYS},
    )
    n = r.get("n") or 0
    r["scope"] = f"NVD CVEs published > {_NVD_ANALYSIS_LAG_DAYS} days ago"
    if n < _MIN_ANALYSED_CVES:
        r["note"] = f"only {n} analysed CVEs (< {_MIN_ANALYSED_CVES}) — informational; rerun on a longer baseline"
        rep.add("cve_resilmesh_properties_present", None, r)
    else:
        ok = (
            (r["cwe"] / n) >= 0.5
            and (r["result_impacts"] / n) >= 0.5
            and (r["ref_tags"] / n) >= 0.2
            and (r["cpe_type"] / n) >= 0.2
        )
        rep.add("cve_resilmesh_properties_present", ok, r)

    # 5. Previously mangled ATT&CK entries are present.
    rows = _post(
        "UNWIND $ids AS id OPTIONAL MATCH (t:Technique {mitre_id: id}) RETURN id, t IS NOT NULL AS present",
        {"ids": list(_MANGLED_TECHNIQUES)},
    )
    tools = _post(
        "UNWIND $ids AS id OPTIONAL MATCH (t:Tool {mitre_id: id}) RETURN id, t IS NOT NULL AS present",
        {"ids": list(_MANGLED_TOOLS)},
    )
    present = all(x["present"] for x in rows + tools)
    rep.add(
        "mangled_attack_entries_present",
        present,
        {"entries": rows + tools, **({} if present else {"hint": _MANGLED_TOOLS_HINT})},
    )

    # 6. Actor names are clean. 2026-12-25: judged by the rule the sync names actors with: a company name with its
    #    legal form ("..., Inc.") and one name with "and" in it hold a separator and are one actor.
    r = _one(
        "MATCH (a:ThreatActor) "
        "RETURN count(a) AS judged_nodes, "
        "collect(CASE WHEN any(s IN $separators WHERE a.name CONTAINS s) THEN a.name END) AS with_separator",
        {"separators": list(_ACTOR_NAME_SEPARATORS)},
    )
    rep.add("no_composite_actor_names", *_actor_names_verdict(r))

    # 7. TLP on every node parsed from a MISP attribute. Since 2026-10 the sync gives a MISP
    #    attribute without a ``tlp:`` tag the level ``EDGEGUARD_DEFAULT_TLP`` and logs
    #    ``[TLP] MISP attribute <uuid> has no tlp: tag``, so a lost tag no longer fails this check:
    #    it shows in the sync log. The check still fails for a node of these labels that a writer
    #    left without ``tlp``.
    r = _one(
        "MATCH (n) WHERE n.edgeguard_managed = true AND any(l IN labels(n) WHERE l IN $labels) "
        "RETURN count(n) AS total, sum(CASE WHEN n.tlp IS NULL THEN 1 ELSE 0 END) AS missing",
        {"labels": list(_TLP_LABELS)},
    )
    r["note"] = (
        "a MISP attribute without a tlp: tag syncs with EDGEGUARD_DEFAULT_TLP; lost tags show in the sync log "
        "as '[TLP] MISP attribute <uuid> has no tlp: tag'"
    )
    rep.add("tlp_on_every_node", (r.get("total") or 0) > 0 and r.get("missing") == 0, r)

    # 8. Ownership marker on every EdgeGuard node and edge. 2026-10: ``edgeguard_managed`` is
    #    stamped only on nodes EdgeGuard created; a node a partner created first that EdgeGuard
    #    wrote to carries ``edgeguard_enriched`` instead, so neither marker on an EdgeGuard label
    #    means EdgeGuard never wrote to it (or a writer omitted the marker).
    #    2026-12-24: a Campaign without a marker is a partner's, which EdgeGuard leaves as it is: shown and not judged,
    #    unless it carries the count every one the builder wrote has (``malware_count``).
    nodes = _post(
        "MATCH (n) WHERE n.edgeguard_managed IS NULL AND n.edgeguard_enriched IS NULL "
        "WITH n, n:Campaign AND n.malware_count IS NULL AS partner "
        "UNWIND labels(n) AS l RETURN l AS label, count(*) AS c, "
        "sum(CASE WHEN partner THEN 1 ELSE 0 END) AS partner ORDER BY c DESC"
    )
    eg_nodes_missing = [x for x in nodes if x["label"] in EDGEGUARD_LABELS and x["c"] > (x.get("partner") or 0)]
    partner_campaigns = sum(x.get("partner") or 0 for x in nodes if x["label"] == "Campaign")
    # 2026-11-02: every node is scanned, EdgeGuard's labels are judged (a node may carry several labels).
    rep.add(
        "ownership_marker_on_nodes",
        not eg_nodes_missing,
        {"missing_by_label": nodes, "partner_campaigns": partner_campaigns, "examined_nodes": stats.get("nodeCount")},
    )
    # 2026-12-24 (build spec P-T4): a link of an EdgeGuard type without the marker is a partner's, shown and not judged,
    # unless it carries what every EdgeGuard writer sets (the uuids of its ends, ``source_refs``): then a writer omitted
    # the marker.
    edges = _post(
        "MATCH ()-[r]->() WHERE r.edgeguard_managed IS NULL RETURN type(r) AS type, count(*) AS c, "
        "count(coalesce(r.src_uuid, r.trg_uuid, r.source_refs)) AS own ORDER BY c DESC"
    )
    eg_edges_missing = [x for x in edges if x["type"] in EDGEGUARD_REL_TYPES and x.get("own", x["c"])]
    partner_edges = {x["type"]: x["c"] - x.get("own", x["c"]) for x in edges if x["c"] > x.get("own", x["c"])}
    rep.add(
        "ownership_marker_on_edges",
        not eg_edges_missing,
        {"missing_by_type": eg_edges_missing, "partner_edges": partner_edges, **edgeguard_edges},
    )

    # 8b. The Vulnerability label (2026-11-28, ``constraint_shapes``): ResilMesh's scanner finding, of which several
    #     share one cve_id. EdgeGuard's old key on it (``vulnerability_key``) is gone, a RANGE index on
    #     ``Vulnerability(cve_id)`` is ONLINE under any name, and no Vulnerability node is EdgeGuard's
    #     (``edgeguard_managed``): a build of 2026-03-28 to 2026-04-01 wrote CVEs under the label, which checks 7
    #     and 8 no longer judge. Always judged.
    ok, detail = vulnerability_schema_verdict(
        _post(VULNERABILITY_INDEXES_QUERY, vulnerability_params()),
        _post(VULNERABILITY_CONSTRAINTS_QUERY, vulnerability_params()),
        _one(VULNERABILITY_NODES_QUERY),
    )
    rep.add("vulnerability_schema", ok, detail)

    # 8c. One uuid per node (2026-12-26): every node EdgeGuard created carries a uuid, and no two nodes of a label share
    #     one: consumers and STIX ids name a node by it. Two URLs whose paths differ only in case had one before.
    rep.add("node_uuids_are_unique", *node_uuids_verdict({label: _one(q) for label, q in NODE_UUID_COUNTS.items()}))

    # 9. ATT&CK for ICS: domain-consistent tactic links (always); presence (opt-in). 2026-11-02: informational
    #    without an IN_TACTIC link (``judged_edges``); whether the links exist is judged by 9c.
    r = _one(
        "MATCH (t:Technique)-[:IN_TACTIC]->(tc:Tactic) RETURN count(*) AS judged_edges, "
        "sum(CASE WHEN coalesce(t.attack_domain, 'enterprise') <> coalesce(tc.attack_domain, 'enterprise') "
        "THEN 1 ELSE 0 END) AS c"
    )
    rep.add("in_tactic_same_domain", _judged(r.get("c"), r.get("judged_edges")), r)
    # A closed technique shows no domain (2026-12-26). Only ATT&CK for ICS numbers techniques ``T08xx`` (it has others),
    # so a graph without the domain passes when such techniques are closed and none is open: an open one lost it.
    r = _one(
        "MATCH (t:Technique) WITH t, t.mitre_id STARTS WITH 'T08' AS numbered "
        "RETURN sum(CASE WHEN t.attack_domain = 'ics' THEN 1 ELSE 0 END) AS c, "
        f"sum(CASE WHEN numbered AND {_closed_from('t', 'mitre_attck')} THEN 1 ELSE 0 END) AS closed, "
        f"sum(CASE WHEN numbered AND coalesce(t.attack_domain, '') <> 'ics' AND {_open_from('t', 'mitre_attck')} "
        "THEN 1 ELSE 0 END) AS open_without_domain"
    )
    present = (r.get("c") or 0) > 0 or ((r.get("closed") or 0) > 0 and r.get("open_without_domain") == 0)
    rep.add("ics_techniques_present", present if require_ics else None, r, mandatory=require_ics)

    # 9c. IN_TACTIC complete (2026-11-02, the link compiler): every kill-chain phase of a technique
    #     whose Tactic exists in the technique's ATT&CK domain has its IN_TACTIC, and a technique with phases
    #     reaches a Tactic (``graph_shape_checks``). Informational without a Technique.
    r = _one(IN_TACTIC_COMPLETE_QUERY)
    rep.add("in_tactic_complete", in_tactic_verdict(r), r)

    # 9b. Revoked ATT&CK objects (2026-10). The MITRE collector skips objects ATT&CK revoked, and a
    #     revoked technique id a feed names is translated to its successor, so no Technique node
    #     carries an id the revoked-id map lists, and no ThreatActor node from MITRE is a revoked
    #     group (judged by name: ATT&CK actors are keyed by name). A node another source named after
    #     a revoked group (an OTX pulse naming UNC2452) is a warning: the actor alias merge
    #     (enrichment) folds it into the successor, whose aliases carry the revoked group's name.
    #     The same holds for software: no Malware or Tool node from MITRE carries a revoked
    #     software's name. Informational when the graph has no Technique / no MITRE actor / no MITRE
    #     software; a map that cannot be read fails the checks (nothing to judge by).
    revoked = load_revoked_ids()
    if not revoked.loaded:
        detail = {"map": revoked.path, "problem": revoked.problem}
        rep.add("no_revoked_attack_techniques", False, detail)
        rep.add("no_revoked_attack_groups", False, detail)
        rep.add("no_revoked_attack_software", False, detail)
    else:
        r = _one(
            "MATCH (t:Technique) WITH t, t.mitre_id IN $ids AS is_revoked "
            "RETURN count(t) AS techniques, sum(CASE WHEN is_revoked THEN 1 ELSE 0 END) AS revoked_ids, "
            "collect(CASE WHEN is_revoked THEN t.mitre_id END)[..10] AS examples",
            {"ids": sorted(revoked.techniques)},
        )
        r["map_version"] = revoked.version
        rep.add(
            "no_revoked_attack_techniques",
            None if not r.get("techniques") else r.get("revoked_ids") == 0,
            r,
        )
        r = _one(
            f"MATCH (a:ThreatActor) WITH a, {_fed_by('a', 'mitre_attck')} AS from_mitre, "
            "toLower(trim(a.name)) IN $names AS is_revoked "
            "RETURN sum(CASE WHEN from_mitre THEN 1 ELSE 0 END) AS mitre_actors, "
            "sum(CASE WHEN is_revoked AND from_mitre THEN 1 ELSE 0 END) AS revoked_groups_from_mitre, "
            "sum(CASE WHEN is_revoked AND NOT from_mitre THEN 1 ELSE 0 END) AS revoked_names_other_sources, "
            "collect(CASE WHEN is_revoked AND from_mitre THEN a.name END)[..10] AS examples_from_mitre, "
            "collect(CASE WHEN is_revoked AND NOT from_mitre THEN a.name END)[..10] AS examples_other_sources",
            {"names": sorted({n.strip().lower() for n in revoked.group_names()})},
        )
        r["map_version"] = revoked.version
        mitre_actors = r.get("mitre_actors") or 0
        rep.add("no_revoked_attack_groups", None if not mitre_actors else r.get("revoked_groups_from_mitre") == 0, r)
        rep.add(
            "revoked_group_names_folded",
            None if not mitre_actors else r.get("revoked_names_other_sources") == 0,
            {
                **r,
                "hint": "an actor another source named after a revoked ATT&CK group is folded into the "
                "successor by the actor alias merge (enrichment); see its [ACTOR-ALIAS-MERGE] log lines",
            },
            mandatory=False,
        )
        r = _one(
            f"MATCH (n) WHERE (n:Malware OR n:Tool) AND {_fed_by('n', 'mitre_attck')} "
            "WITH n, toLower(trim(n.name)) IN $names AS is_revoked "
            "RETURN count(n) AS mitre_software, sum(CASE WHEN is_revoked THEN 1 ELSE 0 END) AS revoked_software, "
            "collect(CASE WHEN is_revoked THEN n.name END)[..10] AS examples",
            {"names": sorted({n.strip().lower() for n in revoked.software_names()})},
        )
        r["map_version"] = revoked.version
        rep.add(
            "no_revoked_attack_software",
            None if not r.get("mitre_software") else r.get("revoked_software") == 0,
            r,
        )
    # Explainability (2026-10; 2026-12-23: judged by the OTX reports, which state the link): a link a revoked id led to
    # names the id the report gave (``r.cited_ids``). The indicators' links are most of these; 18e judges every kind.
    r = _one(TRANSLATED_INDICATOR_LINKS_QUERY)
    rep.add(
        "translated_links_record_cited_ids",
        None if not r.get("linked") else r.get("recorded") == r.get("linked"),
        r,
    )
    # Actors the alias merge folded others into (``merged_from``, and the internal list): reported, not judged.
    r = _one(
        f"MATCH (a:ThreatActor) WITH size({link_records.cypher_folded_names('a')}) AS folded WHERE folded > 0 "
        "RETURN count(*) AS actors, sum(folded) AS names_folded"
    )
    rep.add("actor_merges_recorded", None, r, mandatory=False)

    # 10. CISA ICS advisories: mandatory with --require-cisa-ics; otherwise the source is judged with
    #     the other default sources (15., a warning when it delivered nothing). 2026-11-28: the edges of the
    #     source's CVE and Vulnerability items only; the advisory nodes' own edges (one per record) would pass a
    #     graph whose CVE items were all lost.
    r = _one(
        "OPTIONAL MATCH (s:Source {source_id: 'cisa_ics'}) RETURN s IS NOT NULL AS present, "
        "COUNT { (s)<-[:SOURCED_FROM]-(c) WHERE c:CVE OR c:Vulnerability } AS edges"
    )
    rep.add(
        "cisa_ics_source_present",
        (bool(r.get("present")) and (r.get("edges") or 0) > 0) if require_cisa_ics else None,
        r,
        mandatory=require_cisa_ics,
    )

    # 10c. MalwareBazaar (opt-in, 2026-10): the Source node exists and at least one sha256 hash
    #      indicator is sourced from it. The sync stores every file hash as ``indicator_type = 'hash'``
    #      (``run_misp_to_neo4j.TYPE_MAPPING``), so a sha256 is recognised by its 64 hex characters.
    r = _one(
        "OPTIONAL MATCH (s:Source {source_id: 'malwarebazaar'}) "
        "RETURN s IS NOT NULL AS present, COUNT { (s)<-[:SOURCED_FROM]-(:Indicator) } AS indicators, "
        "COUNT { (s)<-[:SOURCED_FROM]-(i:Indicator) WHERE i.indicator_type = 'hash' "
        "AND toLower(i.value) =~ '[0-9a-f]{64}' } AS sha256_indicators"
    )
    rep.add(
        "malwarebazaar_source_present",
        (bool(r.get("present")) and (r.get("sha256_indicators") or 0) > 0) if require_malwarebazaar else None,
        r,
        mandatory=require_malwarebazaar,
    )

    # 10a. Sub-technique hierarchy complete (2026-10 R6): every dotted-id technique ATT&CK delivered whose
    #      parent exists links to it with SUBTECHNIQUE_OF, and there is one to judge.
    r = _one(SUBTECHNIQUE_OF_COMPLETE_QUERY)
    rep.add("subtechnique_of_complete", subtechnique_of_verdict(r), r)

    # 10a2. Group → software (2026-10 R6): every MITRE ``uses_malware`` / ``uses_tools`` claim whose
    #       target node exists has its USES_MALWARE / USES_TOOL edge. Informational until the
    #       MITRE collector of this build has run (no claims on the node yet).
    r = _one(
        "MATCH (a:ThreatActor) WHERE size(coalesce(a.uses_malware, [])) > 0 UNWIND a.uses_malware AS mn "
        "OPTIONAL MATCH (m:Malware {name: toLower(trim(mn))}) "
        "WITH a, mn, collect(m) AS ms "
        "RETURN count(*) AS claims, sum(CASE WHEN size(ms) = 0 THEN 1 ELSE 0 END) AS target_missing, "
        "sum(CASE WHEN size(ms) > 0 AND none(m IN ms WHERE EXISTS { (a)-[:USES_MALWARE]->(m) }) THEN 1 ELSE 0 END) AS edge_missing"
    )
    # 2026-10 audit: once a MITRE actor exists the claims MUST exist too — zero claims then means the
    # `m` / `s` lists were lost between collector and node, exactly what this check is for.
    # A closed actor holds no claim (2026-12-26).
    mitre_actors = (
        _one(f"MATCH (a:ThreatActor) WHERE {_open_from('a', 'mitre_attck')} RETURN count(a) AS c").get("c") or 0
    )

    def _uses_ok(row: Dict[str, Any]) -> Optional[bool]:
        if mitre_actors == 0:
            return None
        return (row.get("claims") or 0) > 0 and row.get("edge_missing") == 0

    r["mitre_actors"] = mitre_actors
    rep.add("uses_malware_complete", _uses_ok(r), r)
    r = _one(
        "MATCH (a:ThreatActor) WHERE size(coalesce(a.uses_tools, [])) > 0 UNWIND a.uses_tools AS tid "
        "OPTIONAL MATCH (t:Tool {mitre_id: tid}) "
        "WITH a, tid, collect(t) AS ts "
        "RETURN count(*) AS claims, sum(CASE WHEN size(ts) = 0 THEN 1 ELSE 0 END) AS target_missing, "
        "sum(CASE WHEN size(ts) > 0 AND none(t IN ts WHERE EXISTS { (a)-[:USES_TOOL]->(t) }) THEN 1 ELSE 0 END) AS edge_missing"
    )
    r["mitre_actors"] = mitre_actors
    rep.add("uses_tool_complete", _uses_ok(r), r)

    # 10a7-10a9. Group / software / indicator → technique (2026-11-02; the link compiler):
    #       every technique a node claims (``uses_techniques`` of an actor, a malware or a tool; ``attack_ids``
    #       of an indicator: the ids its open reports state), translated through the revoked-id map as the writer translates it, has its link
    #       to the Technique once the Technique exists: EMPLOYS_TECHNIQUE / IMPLEMENTS_TECHNIQUE labelled
    #       ``mitre_explicit``, USES_TECHNIQUE (built from the OTX reports, so an indicator's claim is judged when a
    #       report its own OTX record cites states it: ``not_stated_by_a_report`` counts the others, and claims none
    #       of which a report states fail). A claim without its Technique (a limited collection, an id the
    #       map does not translate) is counted, not failed. MITRE nodes of a label without a single claim fail
    #       (the claims were lost on the way to the node); informational without MITRE nodes and claims of the
    #       label, USES_TECHNIQUE without an indicator claim, and claims none of which reaches an existing
    #       Technique (``claims_with_target`` 0: no link judged). Malware and Tool are read by two statements
    #       (one over both labels took 54 s on the 730-day graph). A map that cannot be read leaves revoked ids
    #       untranslated (its maps are empty): they count as claims without a Technique, never as missing links.
    technique_map = technique_params(revoked.techniques)
    map_version = revoked.version if revoked.loaded else f"unavailable ({revoked.problem})"
    r = _one(EMPLOYS_TECHNIQUE_COMPLETE_QUERY, technique_map)
    rep.add("employs_technique_complete", technique_claims_verdict(r), {**r, "revoked_map": map_version})
    by_label = {label: _one(st, technique_map) for label, st in IMPLEMENTS_TECHNIQUE_COMPLETE_QUERIES.items()}
    rep.add(
        "implements_technique_complete",
        combined_verdict(tuple(technique_claims_verdict(x) for x in by_label.values())),
        {**by_label, "revoked_map": map_version},
    )
    r = _one(USES_TECHNIQUE_COMPLETE_QUERY, technique_map)
    rep.add("uses_technique_complete", technique_claims_verdict(r), {**r, "revoked_map": map_version})

    # 10a4. Pulse-scoped INDICATES (2026-10, regular-update linking): every family a pulse named on an indicator, whose
    #       Malware node exists, has its INDICATES edge (``graph_shape_checks.PULSE_INDICATES_COMPLETE_QUERY``: which
    #       claims without one are judged). Informational only while no indicator carries pulse families with a node.
    folded_families = folded_family_names(_post(CYPHER_FOLDED_FAMILIES_READ, {"mitre_source": "mitre_attck"}))
    r = _one(
        PULSE_INDICATES_COMPLETE_QUERY,
        pulse_params(CYPHER_SOFTWARE_ID_SUFFIX, folded_families),
    )
    rep.add("pulse_indicates_complete", pulse_indicates_verdict(r), r)

    # 10a10. Feed-family INDICATES (2026-11-02, build_relationships step 9): every indicator whose family label
    #        (``malware_family``: ThreatFox, MalwareBazaar, Feodo Tracker) names Malware nodes has its INDICATES
    #        labelled ``malware_family`` to each of them. The labels are resolved as step 9 resolves them, by the
    #        same function (``family_resolution.resolve_feed_families``: the name or an alias, else the one node
    #        whose name without separators is the label's, or of several such nodes the one ATT&CK node when
    #        every other is OTX-only, listed under ``attack_preferred``). The labels that name no node, the
    #        ambiguous ones and the placeholder ones are reported with their indicators, not judged.
    #        Informational while no label names a node.
    family_counts = {
        row["family"]: row.get("indicators")
        for row in _post(CYPHER_FEED_FAMILIES_READ)
        if isinstance(row.get("family"), str)
    }
    malware_names = _post(CYPHER_MALWARE_NAMES_READ)
    resolution = resolve_feed_families(list(family_counts), malware_names)
    r = _one(FAMILY_INDICATES_COMPLETE_QUERY, {"family_targets": resolution.targets})
    rep.add("family_indicates_complete", family_indicates_verdict(r), {**resolution.summary(family_counts), **r})

    # 10a11. Malware nodes named after an ATT&CK Tool (2026-11-02, informational): the non-MITRE Malware nodes
    #        whose name without separators is the name of an ATT&CK Tool (``asyncrat``, ``quasar rat``: OTX pulses
    #        name tools as malware families), with the indicators that INDICATE each. Those indicators reach the
    #        Malware node only; no writer links an indicator to a Tool.
    named_after_tools = tool_named_malware(malware_names, _post(TOOL_NAMES_READ))
    tool_named = sorted({p["malware"] for p in named_after_tools})
    indicates = {
        row["name"]: row.get("indicates") or 0
        for row in (_post(MALWARE_INDICATES_COUNTS_QUERY, {"names": tool_named}) if tool_named else [])
    }
    exact_named = sorted({p["malware"] for p in named_after_tools if p["exact_name"]})
    rep.add(
        "attack_tool_named_malware",
        None,
        {
            "nodes": len(tool_named),
            "indicates": sum(indicates.get(n, 0) for n in tool_named),
            "exact_name_nodes": len(exact_named),
            "exact_name_indicates": sum(indicates.get(n, 0) for n in exact_named),
            "malware": sorted(
                ({**p, "indicates": indicates.get(p["malware"], 0)} for p in named_after_tools),
                key=lambda p: (-p["indicates"], p["malware"]),
            ),
        },
    )

    # 10a6. Indicators and CVEs named in the same OTX report (2026-10-18): the link compiler links them as
    #       ``(Indicator)-[:INDICATES]->(CVE)`` with ``match_type`` ``otx_pulse`` and the report as
    #       ``alienvault_otx:<pulse id>`` in ``source_refs``, or (2026-12-19, S2c, build spec S2-11) as the
    #       key of a ``restricted_refs`` entry when the report is not open (``INDICATOR_CVE_LINKS_QUERY``).
    #       Informational: how many links, CVEs and indicators, and how many INDICATES links from an indicator
    #       reach a node that is neither a Malware nor a CVE (no writer creates one). Mandatory: no such CVE
    #       link is unlabelled, labelled otherwise or without an OTX report (the link says "named in the same
    #       report", nothing else); not judged while there is none.
    r = _one(INDICATOR_CVE_LINKS_QUERY)
    r.update(
        _one(
            "MATCH (:Indicator)-[r:INDICATES]->(x) WHERE NOT x:Malware AND NOT x:CVE "
            "RETURN count(r) AS indicates_other_targets"
        )
    )
    rep.add("indicator_cve_report_links", None, dict(r))
    links = r.get("indicator_cve_links") or 0
    rep.add(
        "indicator_cve_links_are_same_report",
        None if links == 0 else (r.get("not_otx_pulse") or 0) == 0 and (r.get("without_otx_report") or 0) == 0,
        {k: r.get(k) for k in ("indicator_cve_links", "not_otx_pulse", "without_otx_report")},
    )

    # 10a5. Malware twins folded (2026-10): no Malware node from another source is named after an
    #       ATT&CK software id ("cobalt strike - s0154", the MISP galaxy naming OTX uses), or carries
    #       such an alias of its own name, when a MITRE Malware node of that id (its mitre_id, else read
    #       from the record MITRE delivered) or of that base name exists, or, for software without one (an ATT&CK
    #       tool), when a node of its base name exists: the enrichment job ``merge_malware_attack_twins``
    #       folds it into that node. The decision is the job's own (``attack_software_names.
    #       plan_twin_folds``, over the nodes EdgeGuard created), so a twin the job leaves (no such node) is reported, not failed; an
    #       ambiguous one fails (a decision is needed).
    twins = _post(
        "MATCH (d:Malware) WHERE d.edgeguard_managed = true AND d.name IS NOT NULL "
        f"AND NOT {_fed_by('d', 'mitre_attck')} "
        "WITH d, CASE WHEN d.aliases IS NULL THEN [] "
        "WHEN apoc.meta.cypher.type(d.aliases) STARTS WITH 'LIST' THEN d.aliases ELSE [d.aliases] END AS aliases "
        "WHERE d.name =~ $suffixed OR any(x IN aliases WHERE toString(x) =~ $suffixed) "
        "RETURN d.name AS name, aliases",
        {"suffixed": CYPHER_SUFFIXED_NAME},
    )
    attack_ids: Dict[str, Optional[str]] = {}
    if twins:
        for row in _post(
            f"MATCH (c:Malware) WHERE c.edgeguard_managed = true AND {_fed_by('c', 'mitre_attck')} "
            "OPTIONAL MATCH (c)-[sf:SOURCED_FROM]->(:Source {source_id: 'mitre_attck'}) "
            "WITH c, head(collect(sf.raw_data)) AS attack_raw RETURN c.name AS name, c.mitre_id AS attack_id, attack_raw"
        ):
            if row.get("name"):
                attack_ids[row["name"]] = attack_software_id(row.get("attack_raw"), row["name"], row.get("attack_id"))
    bases = twin_base_names(twins)
    base_nodes: Dict[str, Any] = {}
    if bases:
        for row in _post(CYPHER_BASE_NODES_READ, {"bases": bases, "mitre_source": "mitre_attck"}):
            if row.get("name"):
                base_nodes[row["name"]] = row.get("aliases")
    rep.add("malware_attack_twins_folded", *_malware_twin_verdict(twins, attack_ids, revoked.software, base_nodes))

    # The links to a Sector (2026-11-02): the set 10a3 judges, and of them EdgeGuard's, the set 10d / 10k judge.
    sector_links = _one(
        "MATCH ()-[r:AFFECTS|TARGETS]->(:Sector) RETURN count(r) AS sector_links, "
        "sum(CASE WHEN r.edgeguard_managed = true THEN 1 ELSE 0 END) AS managed_sector_links"
    )

    # 10a3. `global` is the "no sector" marker: no TARGETS / AFFECTS edge may point at it (2026-10 audit:
    #       the old graph carried ~270k such edges at confidence 1.0).
    #       2026-11-28: the report links that state a sector (STATES_TARGETED_SECTOR, STATES_DEPLOYMENT_SECTOR) are
    #       counted apart (``stated_links_to_global``); ``judged_edges`` stays the TARGETS / AFFECTS links.
    r = _one("MATCH ()-[r:TARGETS|AFFECTS]->(g:Sector {name: 'global'}) RETURN count(r) AS c")
    stated_global = _one(rgc.STATED_GLOBAL_SECTOR_QUERY).get("stated_links_to_global")
    rep.add(
        "no_global_sector_edges",
        r.get("c") == 0 and stated_global == 0,
        {**r, "stated_links_to_global": stated_global, "judged_edges": sector_links.get("sector_links")},
    )

    # 10b. Sector coverage (informational; the "measure" input for demo day): how many nodes of
    #      each EdgeGuard label are linked to each Sector.
    cov = _post(
        "MATCH (n)-[r:TARGETS|AFFECTS]->(s:Sector) WHERE s.name <> 'global' "
        "RETURN s.name AS sector, labels(n)[0] AS label, count(DISTINCT n) AS nodes ORDER BY sector, label"
    )
    rep.add("sector_coverage", None, cov)
    _sector_evidence_checks(
        rep,
        require_cisa_ics,
        require_otx_industries,
        managed_sector_links=sector_links.get("managed_sector_links") or 0,
    )

    # 10n. Sector labels follow the zones (2026-11-02): every EdgeGuard node of the kinds the sync labels
    #      carries the label of each sector zone it has (``:Finance`` for ``finance``) and no sector label
    #      its zones do not give (``sector_labels``). The sync labels at its end; campaigns, built after it,
    #      are labelled by ``build_campaign_nodes`` (before 2026-11-02 they had none after a fresh baseline).
    #      Informational on a graph without zoned or sector-labelled EdgeGuard nodes.
    r = _one(SECTOR_LABELS_CHECK_QUERY, sector_labels_check_params())
    rep.add("sector_labels_follow_zones", sector_labels_verdict(r), r)

    # 10o. Sector links complete (2026-11-02, the link compiler): every sector a source's records gave a node
    #      that one of its feeds gave (the writers' rule; 10j reports the others) has its TARGETS (Indicator,
    #      ThreatActor, Malware) or AFFECTS (CVE, Vulnerability) link to the Sector. Informational without such
    #      a node sector.
    r = _one(SECTOR_LINKS_COMPLETE_QUERY, sector_params())
    rep.add("sector_links_complete", sector_links_verdict(r), r)

    # 11. ResilMesh-facing schema unchanged. The EdgeGuard types the graph does not hold are listed (2026-11-02,
    #     informational: some come only with a source or a flow a baseline may not have).
    types = [x["t"] for x in _post("CALL db.relationshipTypes() YIELD relationshipType AS t RETURN t")]
    unexpected = sorted(t for t in types if t not in EDGEGUARD_REL_TYPES)
    rep.add(
        "relationship_types",
        None,
        {
            "present": sorted(types),
            "not_written_by_edgeguard": unexpected,
            "edgeguard_types_absent": sorted(t for t in EDGEGUARD_REL_TYPES if t not in types),
        },
    )
    # Every CVSS sub-node, CVSSv2 included (2026-11-02), has one edge from and one edge to a CVE.
    # Informational while the graph holds no CVSS sub-node of any version (a version may be absent).
    cvss = _post(
        "UNWIND $labels AS label "
        "CALL { WITH label MATCH (s) WHERE label IN labels(s) "
        "  WITH s, label, COUNT { (s)<-[]-(:CVE) } AS inc, COUNT { (s)-[]->(:CVE) } AS out "
        "  RETURN count(s) AS total, sum(CASE WHEN inc = 1 AND out = 1 THEN 1 ELSE 0 END) AS bidirectional } "
        "RETURN label, total, bidirectional",
        {"labels": sorted(label for _rel, label, _version in _CVSS_SELECTION_ORDER)},
    )
    cvss_nodes = sum(x.get("total") or 0 for x in cvss)
    one_way = sum(1 for x in cvss if x.get("total") != x.get("bidirectional"))
    rep.add("cvss_bidirectional", _judged(one_way, cvss_nodes), {"by_label": cvss, "judged_nodes": cvss_nodes})

    # 12. Relationship provenance (2026-10): every relationship built from the sources names
    #     them, and the provenance lists are lists. A list stored as a plain string (APOC's
    #     ``combine`` does that for equal values in the actor alias merge) breaks ``IN`` and
    #     ``size()`` for every consumer. The per-type scan of 12b / 12c (read before check 8) also gives
    #     the size of the judged set (2026-11-02).
    #     2026-11-29 (``link_tlp``): a link whose assertions are all restricted keeps them in ``restricted_refs``
    #     (``sources`` is then []); it names its source there.
    unsourced = _post(UNSOURCED_RELATIONSHIPS_QUERY, {"types": list(PROVENANCE_REL_TYPES)})
    rep.add(
        "relationships_name_their_source",
        not unsourced,
        {
            "without_sources_by_type": unsourced,
            "judged_edges": sum(x.get("managed") or 0 for x in rel_rows if x.get("type") in PROVENANCE_REL_TYPES),
        },
    )
    scalar_edges = _one(
        "MATCH ()-[r]->() WHERE "
        "(r.sources IS NOT NULL AND NOT apoc.meta.cypher.type(r.sources) STARTS WITH 'LIST') "
        "OR (r.source_refs IS NOT NULL AND NOT apoc.meta.cypher.type(r.source_refs) STARTS WITH 'LIST') "
        "OR (r.misp_event_ids IS NOT NULL AND NOT apoc.meta.cypher.type(r.misp_event_ids) STARTS WITH 'LIST') "
        # 2026-10-16: the per-source zones of a SOURCED_FROM edge (step 7 reads them with ``IN``)
        "OR (r.zones IS NOT NULL AND NOT apoc.meta.cypher.type(r.zones) STARTS WITH 'LIST') "
        "OR (r.stated_zones IS NOT NULL AND NOT apoc.meta.cypher.type(r.stated_zones) STARTS WITH 'LIST') "
        "OR (r.stated_refs IS NOT NULL AND NOT apoc.meta.cypher.type(r.stated_refs) STARTS WITH 'LIST') "
        # 2026-11-29: the restricted lists and the claim levels of a link (``link_tlp``)
        "OR (r.restricted_refs IS NOT NULL AND NOT apoc.meta.cypher.type(r.restricted_refs) STARTS WITH 'LIST') "
        "OR (r.restricted_event_ids IS NOT NULL AND NOT apoc.meta.cypher.type(r.restricted_event_ids) STARTS WITH 'LIST') "
        "OR (r.claim_tlps IS NOT NULL AND NOT apoc.meta.cypher.type(r.claim_tlps) STARTS WITH 'LIST') "
        "RETURN count(r) AS edges"
    )
    scalar_nodes = _one(
        "MATCH (n) WHERE "
        "(n.zone IS NOT NULL AND NOT apoc.meta.cypher.type(n.zone) STARTS WITH 'LIST') "
        "OR (n.source IS NOT NULL AND NOT apoc.meta.cypher.type(n.source) STARTS WITH 'LIST') "
        "RETURN count(n) AS nodes"
    )
    scalars = {"edges": scalar_edges.get("edges"), "nodes": scalar_nodes.get("nodes")}
    rep.add(
        "provenance_lists_are_lists",
        scalars["edges"] == 0 and scalars["nodes"] == 0,
        {**scalars, **all_edges, **all_nodes},
    )
    by_source = _post(
        "MATCH ()-[r]->() WHERE r.sources IS NOT NULL AND type(r) <> 'SOURCED_FROM' "
        "UNWIND r.sources AS s RETURN type(r) AS type, s AS source, count(*) AS c ORDER BY type, c DESC"
    )
    # 2026-11-29: the restricted entries per link type, feed and level (``link_tlp``; counts only).
    by_restricted = _post(link_tlp.CHECK_RESTRICTED_BREAKDOWN_QUERY)
    rep.add("relationship_sources_breakdown", None, {"sources": by_source, "restricted_entries": by_restricted})

    # 12b. Provenance per relationship type (2026-10): every EdgeGuard edge carries what
    #      ``REL_PROVENANCE_CONTRACT`` says the writers of its type guarantee. One pass over the
    #      relationships, one row per relationship type; a type outside the contract (ResilMesh's,
    #      INVOLVES, PART_OF) is not judged. Presence is judged, not content: an empty
    #      ``misp_event_ids`` list is legitimate (a same-pulse ATTRIBUTED_TO whose malware and actor
    #      records share no MISP event, a campaign link built on such links) and only counted.
    missing = [
        {"type": x["type"], "property": p, "edges": (x.get("managed") or 0) - (x.get(f"with_{p}") or 0)}
        for x in rel_rows
        for p in REL_PROVENANCE_CONTRACT.get(x["type"], ())
        if (x.get(f"with_{p}") or 0) < (x.get("managed") or 0)
    ]
    checked = sum(x.get("managed") or 0 for x in rel_rows if x["type"] in REL_PROVENANCE_CONTRACT)
    rep.add(
        "relationship_provenance_complete",
        None if checked == 0 else not missing,
        {
            "missing_by_type": missing,
            "edges_checked": checked,
            "empty_misp_event_ids_by_type": [
                {"type": x["type"], "edges": x["empty_misp_event_ids"]}
                for x in rel_rows
                if x.get("empty_misp_event_ids")
            ],
        },
    )

    # 12c. The relationship keys dropped in 2026-10 stay dropped: no ``source_id`` (last writer
    #      wins), ``source_ids`` (evidence names) or ``report_ids`` (OTX only) on a relationship of
    #      an EdgeGuard type; other types are reported, never failed on. ``Source`` nodes keep
    #      ``source_id``: it is their key, and every ``SOURCED_FROM`` write matches on it.
    source_rows = _post(SOURCE_SOURCED_FROM_QUERY)
    legacy = [{"type": x["type"], "edges": x["legacy_keys"]} for x in rel_rows if x.get("legacy_keys")]
    keyless = sum(1 for x in source_rows if x.get("source_id") is None)
    rep.add(
        "no_legacy_relationship_properties",
        not [x for x in legacy if x["type"] in EDGEGUARD_REL_TYPES] and keyless == 0,
        {
            "legacy_keys_by_type": legacy,
            "source_nodes_without_source_id": keyless,
            "source_nodes": len(source_rows),
            **edgeguard_edges,
        },
    )

    # 12d. One ``Source`` node per registered source, keyed by its canonical id (2026-10-25). An alias
    #      of a registered source (``otx``, ``cisa``, ``vt``, ...) is a lookup key, never a node: every
    #      ``SOURCED_FROM`` writer resolves it to the canonical id. A ``Source`` node whose id the
    #      registry does not know is not one ``ensure_sources`` creates; it is reported, never failed on.
    #      The canonical ids and their variants are read from ``src/source_registry.py`` at run time
    #      and listed in the report (``variants``), so a source added there is judged without a change
    #      here.
    canonical_ids = {s.canonical_id for s in all_sources()}
    alias_nodes: List[Dict[str, Any]] = []
    unregistered: List[Dict[str, Any]] = []
    for x in source_rows:
        sid = x.get("source_id")
        if sid is None or sid in canonical_ids:
            continue
        src = get_source(sid)
        row = {"source_id": sid, "sourced_from": x.get("sourced_from") or 0}
        if src is not None:
            alias_nodes.append({**row, "canonical_id": src.canonical_id})
        else:
            unregistered.append(row)
    rep.add(
        "source_nodes_canonical",
        not alias_nodes,
        {
            "alias_source_nodes": alias_nodes,
            "unregistered_source_nodes": unregistered,
            "canonical_source_nodes": sum(1 for x in source_rows if x.get("source_id") in canonical_ids),
            "judged_nodes": len(source_rows),
            "variants": {s.canonical_id: list(s.aliases) for s in all_sources()},
        },
    )

    # 13. Campaign membership (2026-10): Malware / Indicator -[:PART_OF_CAMPAIGN]-> Campaign.
    #     ``PART_OF`` is ResilMesh's (IP → Subnet, the OrganizationUnit hierarchy); EdgeGuard used
    #     it for campaign membership until 2026-10, so none of its links may end at a Campaign. 2026-12-24: only
    #     links EdgeGuard wrote are judged; what another system links to a campaign is its own.
    r = _one(
        "RETURN COUNT { ()-[p:PART_OF]->(:Campaign) WHERE p.edgeguard_managed = true } AS part_of_to_campaign, "
        "COUNT { (n)-[p:PART_OF_CAMPAIGN]->(c) WHERE p.edgeguard_managed = true "
        "AND (NOT c:Campaign OR NOT (n:Malware OR n:Indicator)) } AS part_of_campaign_misplaced, "
        "COUNT { ()-[:PART_OF_CAMPAIGN]->() } AS part_of_campaign, COUNT { ()-[:PART_OF]->() } AS part_of"
    )
    rep.add(
        "campaign_membership_is_part_of_campaign",
        r.get("part_of_to_campaign") == 0 and r.get("part_of_campaign_misplaced") == 0,
        r,
    )

    # 13b. Attribution from a source report (2026-10): an OTX pulse that names several actors (the
    #      aliases of one actor count as one, canonical reference) attributes no malware, so no
    #      same-pulse attribution rests only on such pulses, unless another feed asserts it too, and
    #      none names one in its provenance (the link compiler, at step 2d and the settle, leaves such pulses out of K5).
    #      2026-12-19 (S2c, build spec S2-11): every EdgeGuard ATTRIBUTED_TO link is judged, with the
    #      pulses of both lists (``ATTRIBUTION_CHECK_QUERY``), and a missing count fails the check.
    #      The pulses naming several actors are the compiler's (K5, 0.5.5): those whose actor nodes are several
    #      actors (2026-11-30, build spec L4-3: the actors a report links at any level, and the pulses on the
    #      actors' OTX ``SOURCED_FROM`` edges; ``REPORT_ACTORS_QUERY``) and those the OTX collector marked on
    #      indicators (``several_actor_reports``), read from the ``sa`` of the Indicator OTX record entries
    #      (``INDICATOR_MARKED_RECORDS_QUERY``, 2026-12-19, S2c review, build spec S2-3.1): the node list
    #      ``several_actor_pulses`` only grows, so a mark a later record withdrew would fail a correct link.
    #      Informational without the reference (the aliases of one actor cannot be told apart), without
    #      a same-pulse attribution, and when neither an actor records a pulse nor an indicator a mark:
    #      a pass there would be vacuous.
    try:
        actor_reference = load_canonical_reference()
    except ReferenceUnavailable as exc:
        actor_reference = None
        reference_error = str(exc)
    report_actors = _one(REPORT_ACTORS_QUERY)
    marked = _marked_records()
    several = several_actor_reports(
        counted_actors(report_actors, actor_reference), marked.get("pulses") or [], actor_reference
    )
    r = _one(
        ATTRIBUTION_CHECK_QUERY,
        {"several": several, "otx_ref_prefix": OTX_REPORT_REF_PREFIX, "feeds": list(REPORT_ATTRIBUTION_FEEDS)},
    )
    r["reports_naming_several_actors"] = len(several)
    r["pulses_recorded_on_actors"] = report_actors.get("pulses") or 0
    r["pulses_marked_on_indicators"] = len(marked.get("pulses") or [])
    if actor_reference is None:
        r["reference"] = f"unavailable ({reference_error})"
        attribution_ok = None
    elif not r.get("links"):
        # No same-pulse attribution: nothing to judge (2026-10; it passed as mandatory before).
        r["reference"] = actor_reference.version
        attribution_ok = None
    elif not r["pulses_recorded_on_actors"] and not r["pulses_marked_on_indicators"]:
        # No actor records a pulse and no indicator a mark: there is nothing to judge.
        r["reference"] = actor_reference.version
        attribution_ok = None
    else:
        r["reference"] = actor_reference.version
        # 2026-12-19 (S2c, GC-C1): a count the query did not return fails the check (``== 0``, not falsy).
        attribution_ok = r.get("resting_on_several_actor_reports") == 0 and r.get("naming_several_actor_reports") == 0
    rep.add("attribution_from_single_actor_reports", attribution_ok, r)

    # 13c-13f (2026-11-06): the shared malware (``campaign_evidence``): an indicator of a malware that
    #      many actors share is evidence only through a link a record reporting it cites. Checks 13c, 13d
    #      and 13f judge each campaign with the list its build recorded, else with the list computed now
    #      (``EDGEGUARD_CAMPAIGN_SHARED_MALWARE_ACTORS`` in this script's environment, default 7; 0 = off),
    #      and report both (``_shared_malware_rule``).
    shared_params, shared_detail = _shared_malware_rule(os.environ.get(SHARED_MALWARE_ACTORS_SETTING))

    # 13c. Campaign membership follows the evidence (2026-10): a malware is part of a campaign only
    #      while it is attributed to the campaign's actor or (2026-10-16) used by it
    #      (``campaign_evidence``; build_campaign_nodes step 0c prunes the rest); a shared malware
    #      (2026-11-06) only while a record a link cites reported one of its indicators. Named
    #      ``campaign_malware_attributed`` until 2026-10-16, when it read ATTRIBUTED_TO only.
    r = dict(_one(MALWARE_MEMBERSHIP_CHECK_QUERY, shared_params), **shared_detail)
    rep.add("campaign_malware_has_evidence", None if not r.get("malware_links") else r.get("without_evidence") == 0, r)

    # 13d. No campaign without evidence (2026-10-16): every campaign EdgeGuard built has an actor with
    #      an ATTRIBUTED_TO or USES_MALWARE link that is campaign evidence (build_campaign_nodes step 0
    #      deletes the others) and that actor's RUNS, and no RUNS comes from an actor that is not the
    #      campaign's or has no campaign evidence (step 0b removes it). Informational while there is no campaign EdgeGuard built
    #      and no RUNS without evidence: a RUNS without evidence into any campaign (a partner's or one
    #      written before) fails even on a graph without EdgeGuard campaigns.
    r = dict(_one(CAMPAIGN_EVIDENCE_CHECK_QUERY, shared_params), **shared_detail)
    defects = ("without_evidence", "without_runs", "runs_without_evidence")
    judged = r.get("campaigns") or r.get("runs_without_evidence")
    rep.add("campaigns_have_evidence", all(r.get(k) == 0 for k in defects) if judged else None, r)

    # 13e. Campaign seen dates (2026-10-25): no campaign EdgeGuard built is first seen later than an
    #      indicator member's first date or last seen earlier than a member's latest dated report
    #      (``CAMPAIGN_SEEN_DATES_CHECK_QUERY``). A build that dates an indicator without a first-seen
    #      claim (every OTX indicator) by EdgeGuard's import time fails here, and so does a campaign
    #      with members and no comparable stored first_seen, or no comparable last_seen while an edge
    #      gives one of its members a last date. Informational without a defect while no member is dated
    #      by an edge: no member at all, every member edge written after the build, or no member edge
    #      with a report date and an update time (after a baseline, a writer defect). Without a member
    #      the verdict does not read the defect counts at all.
    r = _one(CAMPAIGN_SEEN_DATES_CHECK_QUERY, dict(link_records.ENTRY_PARAMS))
    seen_dates_ok: Optional[bool] = None
    if r.get("members"):
        if r.get("first_seen_after_members") != 0 or r.get("last_seen_before_members") != 0:
            seen_dates_ok = False
        elif r.get("edge_dated_members"):
            seen_dates_ok = True
    rep.add("campaign_seen_dates_cover_members", seen_dates_ok, r)

    # 13f. Indicator membership follows the evidence (2026-11-06): every indicator member of a campaign
    #      has a path to the campaign's actor through a member malware whose link counts for it
    #      (``campaign_evidence.indicator_paths``: an indicator of a shared malware only through a link
    #      a record reporting it cites; build_campaign_nodes step 3a links only such indicators and
    #      step 0c removes the rest). 2026-12-24: and none is above the campaign's level (``above_level``: by its own
    #      TLP, or with no ``INDICATES`` link within the level). Informational without indicator members.
    r = dict(_one(INDICATOR_MEMBERSHIP_CHECK_QUERY, shared_params), **shared_detail)
    rep.add(
        "campaign_indicators_have_evidence",
        None if not r.get("indicator_links") else r.get("without_evidence") == 0 and r.get("above_level") == 0,
        r,
    )

    # 18d. A campaign states what it rests on (2026-12-24): its TLP is the level of its evidence, its counts and zones are
    #      those of the malware and the active indicators that count for it, its tags and aliases its actor's, its dates are
    #      ones that an indicator of it gives, active or expired since it was built, from records within its level, and its
    #      RUNS and malware links name only what the links they rest on name (``CAMPAIGN_AGGREGATES_CHECK_QUERY``). A
    #      campaign with an indicator written after the build (a later sync) is counted, not judged; informational while
    #      none is judged. Run it after the enrichment: a link, a name or tag of the actor, or an indicator that a later
    #      sync changed or removed reads as a difference until the next enrichment.
    r = _one(CAMPAIGN_AGGREGATES_CHECK_QUERY, shared_params)
    rep.add("campaigns_state_what_they_rest_on", campaign_aggregates_verdict(r), r)

    # 14. CVE scores (2026-10): a CVE takes ``cvss_score`` / ``cvss_version`` / ``severity`` from
    #     its CVSS sub-nodes (``_CVSS_SELECTION_ORDER``): with a valid sub-node, the score and
    #     version are that sub-node's and the severity a CVSS rating; without one, score and
    #     version are null and the severity is UNKNOWN (before 2026-10 an unscored CVE read 3.0 /
    #     LOW, and the record merged last set the score). EdgeGuard-created CVEs only, and open ones
    #     (2026-12-24): a CVE only restricted records report holds no score (``node_view``);
    #     informational while there is no CVE (the per-source check below names the silent source).
    r = _one(
        f"MATCH (c:CVE) WHERE c.edgeguard_managed = true AND {open_tlp('c')} WITH c, {_CVE_BEST_CVSS} "
        "RETURN count(c) AS cves, sum(CASE WHEN best IS NULL THEN 0 ELSE 1 END) AS with_cvss, "
        "sum(CASE WHEN best IS NOT NULL AND (c.cvss_score IS NULL OR c.cvss_version IS NULL) "
        "THEN 1 ELSE 0 END) AS scored_without_score, "
        "sum(CASE WHEN best IS NOT NULL AND c.cvss_score IS NOT NULL AND c.cvss_version IS NOT NULL "
        "AND (c.cvss_score <> best[0].base_score OR c.cvss_version <> best[1] "
        "OR NOT coalesce(c.severity, '') IN $ratings) THEN 1 ELSE 0 END) AS score_not_from_cvss, "
        "sum(CASE WHEN best IS NULL AND (c.cvss_score IS NOT NULL OR c.cvss_version IS NOT NULL "
        "OR coalesce(c.severity, '') <> 'UNKNOWN') THEN 1 ELSE 0 END) AS unscored_with_score",
        {"ratings": list(_CVSS_RATINGS)},
    )
    defects = ("scored_without_score", "score_not_from_cvss", "unscored_with_score")
    rep.add("cve_score_from_cvss", None if not r.get("cves") else all(r.get(k) == 0 for k in defects), r)

    # 14c. CVE score coverage (2026-11-02): check 14 judges the score of each CVE against its CVSS sub-nodes
    #      and passes a graph where no CVE has one. Of the EdgeGuard CVEs NVD delivered that are not REJECTED,
    #      at least half have a CVSS sub-node (``graph_shape_checks``; 0.969 on the 730-day graph of
    #      2026-11-01, 0.60 in its newest day). Informational under 100 such CVEs.
    r = _one(CVE_CVSS_COVERAGE_QUERY)
    judged = r.get("nvd_cves_not_rejected") or 0
    r["share_with_cvss"] = round((r.get("nvd_cves_with_cvss") or 0) / judged, 3) if judged else None
    rep.add("cve_cvss_coverage", cvss_coverage_verdict(r), r)

    # 14b. FIRST EPSS and CISA's SSVC on CVE nodes (2026-10). EPSS comes from the enrichment job, which
    #      skips an unavailable feed without failing the run: CVE nodes without any EPSS are a warning.
    #      One score date is expected; more mean a run stopped before clearing, or a short feed that was
    #      not used to clear. SSVC comes with NVD's records, for the CVEs CISA has decided on; reported.
    r = _one(
        "MATCH (c:CVE) RETURN count(c) AS cves, count(c.epss_score) AS with_epss, "
        "count(DISTINCT c.epss_score_date) AS epss_score_dates, max(c.epss_score_date) AS latest_epss_score_date, "
        "sum(CASE WHEN c.ssvc_exploitation IS NOT NULL OR c.ssvc_automatable IS NOT NULL "
        "OR c.ssvc_technical_impact IS NOT NULL THEN 1 ELSE 0 END) AS with_ssvc, "
        "sum(CASE WHEN c.ssvc_exploitation = 'active' THEN 1 ELSE 0 END) AS ssvc_exploitation_active"
    )
    epss_ok = None if not r.get("cves") else (r.get("with_epss") or 0) > 0
    if epss_ok is False:
        r["hint"] = (
            "no CVE node has EPSS: EDGEGUARD_ENABLE_EPSS is false or the feed was unavailable; "
            "the enrichment task log has an [EPSS] line"
        )
    rep.add("cve_epss_and_ssvc", epss_ok, r, mandatory=False)

    # 15. Per-source presence (2026-10): the ``SOURCED_FROM`` count of every ``Source`` node (the
    #     rows of 12c; an alias node, which fails 12d, is listed too). A source collected by
    #     default that delivered nothing is a warning, not a failure: an upstream outage skips its
    #     collector without failing the run, and the collector's task log says why. A keyed source
    #     is skipped by design without its API key, a flag-guarded one without its flag (judged by
    #     ``--require-malwarebazaar``); both are only listed. CISA ICS is a default source (on unless
    #     ``EDGEGUARD_ENABLE_CISA_ICS=false``); ``--require-cisa-ics`` also makes its presence mandatory.
    #     2026-11-28: a source delivered when its items' edges reached the graph (``item_sourced_from``); the edges
    #     of its report nodes do not count.
    delivered = {x.get("source_id"): x.get("item_sourced_from") or 0 for x in source_rows}
    silent = [s for s in DEFAULT_SOURCES if not delivered.get(s)]
    rep.add(
        "default_sources_delivered",
        not silent,
        {
            "default_sources_without_data": silent,
            "keyed_sources_without_data": [s for s in KEYED_SOURCES if not delivered.get(s)],
            "flag_guarded_sources_without_data": [s for s in FLAG_GUARDED_SOURCES if not delivered.get(s)],
            "sourced_from_by_source": source_rows,
        },
        mandatory=False,
    )

    # 16. Ranked descriptions and indicator aging (2026-10-16).
    _ranked_description_and_aging_checks(rep)
    # 17. The report nodes (2026-11-28; checks 17a-17h, 17u).
    _report_node_checks(
        rep,
        source_rows,
        require_otx_reports=require_otx_reports,
        require_cisa_ics=require_cisa_ics,
        report_state=report_state,
        sync_cutoff=sync_cutoff,
        misp=misp,
    )

    # 17z1, 17z2, 18a, 18b. The levels of the links built from records (2026-11-29, ``link_tlp``). 19a, 19b and 18c for
    # the two OTX technique kinds (2026-11-30). 19c: the OTX node lists (2026-11-30, build spec L4).
    _link_level_checks(rep, getattr(misp, "event_ids", None))

    # 20. How completely the last sync read MISP's events (2026-12-24, build spec S4).
    rep.add("sync_read_events_completely", *event_reads_verdict(sync_event_reads), mandatory=False)

    # 17w. The CVE and ATT&CK source facts (2026-11-28).
    _cve_attack_source_fact_checks(rep, require_cve_source_facts, all_nodes["judged_nodes"])

    # 17v, 17x, 17y. The list-source facts on the SOURCED_FROM edges and the Indicator nodes (2026-11-28).
    _list_source_fact_checks(rep, source_rows)
    return rep


class StateFileError(ValueError):
    """A ``--report-state`` or ``--sync-state`` file that cannot be read as such."""


def load_report_state(path: str) -> Dict[str, Dict[str, Any]]:
    """The collectors' record lists of a checkpoint file (``--report-state``, ``checkpoints/baseline_checkpoint.json``):
    ``report_graph_checks.report_state_refs`` of its JSON. Raises StateFileError when it cannot be read or is not a
    JSON object (the error names the file and the error type only)."""
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError) as exc:
        raise StateFileError(f"{path}: {type(exc).__name__}") from None
    if not isinstance(data, dict):
        raise StateFileError(f"{path}: not a JSON object")
    return rgc.report_state_refs(data)


def load_sync_cutoff(path: str) -> str:
    """The ``last_sync`` of a sync state file (``--sync-state``; the file the sync stamps after a successful run) as
    an ISO 8601 time with a zone. Raises StateFileError when it cannot be read or holds none."""
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError) as exc:
        raise StateFileError(f"{path}: {type(exc).__name__}") from None
    value = data.get("last_sync") if isinstance(data, dict) else None
    try:
        stamp = datetime.fromisoformat(str(value))
    except ValueError:
        raise StateFileError(f"{path}: no last_sync time") from None
    if stamp.tzinfo is None:
        raise StateFileError(f"{path}: last_sync has no time zone")
    return stamp.isoformat()


# The share of events a sync may read incompletely before the acceptance output warns (build spec S4; the alert
# EdgeGuardSyncEventsIncomplete has the same limit).
EVENTS_INCOMPLETE_MAX_SHARE = 0.01


def load_sync_event_reads(path: str) -> Optional[Dict[str, Any]]:
    """The ``event_reads`` of a sync state file (``--sync-state``; 2026-12-24): how many events the stamping sync read and
    how many of them incompletely. None when the file has none (``load_sync_cutoff`` reports an unreadable one)."""
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return None
    reads = data.get("event_reads") if isinstance(data, dict) else None
    return dict(reads) if isinstance(reads, dict) else None


def event_reads_verdict(reads: Optional[Mapping[str, Any]]) -> Tuple[Optional[bool], Dict[str, Any]]:
    """Check 20 (2026-12-24), a warning: at most 1% of the events of the last sync brought fewer attributes than MISP's
    index counts. What such an event no longer lists is restricted, not removed."""
    if reads is None:
        return None, {"note": "not run: --sync-state not given, or its file has no event_reads"}
    read, incomplete = _count(reads, "read"), _count(reads, "incomplete")
    detail: Dict[str, Any] = {"judged_events": read, "incomplete": incomplete}
    if read is None or incomplete is None:
        return False, {**detail, "note": "event_reads holds no whole numbers"}
    if not read:
        return None, {**detail, "note": "not exercised: the last sync read no event"}
    detail["incomplete_share"] = round(incomplete / read, 4)
    return incomplete <= EVENTS_INCOMPLETE_MAX_SHARE * read, detail


def read_misp_reports() -> Any:
    """``--misp`` (2026-11-28): every report record MISP holds, read and bound as the sync binds it
    (``misp_report_reader``, standard library; ``MISP_URL``, ``MISP_API_KEY``, ``MISP_HTTP_USER_AGENT``,
    ``EDGEGUARD_MISP_HTTP_HOST``, ``EDGEGUARD_SSL_VERIFY``). Raises ``MispReadError`` (a RuntimeError) on a request
    that does not answer HTTP 200 with JSON: the script exits 2."""
    import misp_report_reader

    reader = misp_report_reader.MispReportReader(misp_report_reader.settings_from_env())
    return misp_report_reader.read_report_records(reader)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--json", action="store_true", help="print the full report as JSON")
    ap.add_argument("--require-ics", action="store_true", help="fail if no ATT&CK for ICS techniques are present")
    ap.add_argument(
        "--require-cisa-ics",
        action="store_true",
        help="fail if the cisa_ics source has no data or the graph holds no VulnerabilityAdvisory node (17c), and on "
        "an advisory CVE without a CVE node (17q; without the flag a warning)",
    )
    ap.add_argument(
        "--require-malwarebazaar",
        action="store_true",
        help="fail if the malwarebazaar source has no sha256 indicator",
    )
    ap.add_argument(
        "--require-otx-industries",
        action="store_true",
        help="fail if OTX records give sectors but none states one (the pulses' industries did not reach the sync)",
    )
    ap.add_argument(
        "--require-cve-source-facts",
        action="store_true",
        help="after a fresh baseline or a Neo4j rebuild from a MISP written with the CVE source facts: fail (not warn) "
        "when a KEV CVE lacks KEV's facts or a CVSS sub-node NVD no longer asserts carries a scorer",
    )
    ap.add_argument(
        "--require-otx-reports",
        action="store_true",
        help="fail if the graph holds no ThreatReport node (the OTX pulses' report records did not reach the graph)",
    )
    ap.add_argument(
        "--report-state",
        metavar="PATH",
        help="the checkpoint JSON (checkpoints/baseline_checkpoint.json): check 17h excludes and lists the records "
        "on the collectors' report_pending and report_not_in_misp lists, 17r excludes the advisories among them, and "
        "17m's indicator share leaves out the pulses on the OTX item retry list",
    )
    ap.add_argument(
        "--sync-state",
        metavar="PATH",
        help="the sync state file: its last_sync is the time up to which MISP's records are synced (17b; 17o and "
        "17p judge only the records MISP holds up to it), its event_reads how completely that sync read MISP (20)",
    )
    ap.add_argument(
        "--misp",
        action="store_true",
        help="read MISP's report records and event list (MISP_URL, MISP_API_KEY; read-only) and compare them with the "
        "report nodes (17o), a sample of their links (17p) and the events the link inputs name (18f); without it they "
        "are informational",
    )
    neo4j_http_endpoint.add_query_timeout_argument(ap)
    args = ap.parse_args()
    global _query_timeout
    _query_timeout = args.query_timeout

    try:
        url = neo4j_http_endpoint.query_api_url()
    except neo4j_http_endpoint.Neo4jHttpEndpointError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    try:
        report_state = load_report_state(args.report_state) if args.report_state else None
        sync_cutoff = load_sync_cutoff(args.sync_state) if args.sync_state else None
        sync_event_reads = load_sync_event_reads(args.sync_state) if args.sync_state else None
    except StateFileError as exc:
        print(f"ERROR: cannot read {exc}", file=sys.stderr)
        return 2
    misp = None
    if args.misp:
        try:
            misp = read_misp_reports()
        except RuntimeError as exc:  # misp_report_reader.MispReadError: the request and its status, never a body
            print(f"ERROR: cannot read MISP's report records: {exc}", file=sys.stderr)
            return 2
    try:
        rep = run_checks(
            args.require_ics,
            args.require_cisa_ics,
            args.require_malwarebazaar,
            args.require_otx_industries,
            args.require_cve_source_facts,
            require_otx_reports=args.require_otx_reports,
            report_state=report_state,
            sync_cutoff=sync_cutoff,
            misp=misp,
            sync_event_reads=sync_event_reads,
        )
    except (urllib.error.URLError, OSError, RuntimeError) as exc:
        reason = neo4j_http_endpoint.timeout_note(_query_timeout) if neo4j_http_endpoint.is_timeout(exc) else exc
        print(f"ERROR: cannot query {url}: {reason}", file=sys.stderr)
        return 2

    result = {
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "url": url,
        "passed": not rep.failed,
        "checks": rep.checks,
    }
    if args.json:
        print(json.dumps(result, indent=2, default=str))
    else:
        for c in rep.checks:
            if c["ok"] is None:
                mark = "INFO"
            elif c["ok"]:
                mark = "PASS"
            else:
                mark = "FAIL" if c["mandatory"] else "WARN"
            detail = json.dumps(c["detail"], default=str)
            print(f"[{mark}] {c['check']}: {detail[:300]}")
        verdict = "PASS" if result["passed"] else f"FAIL ({len(rep.failed)} mandatory check(s) failed)"
        if rep.warnings:
            verdict += f"; {len(rep.warnings)} warning(s): " + ", ".join(c["check"] for c in rep.warnings)
        print("\nRESULT:", verdict)
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
