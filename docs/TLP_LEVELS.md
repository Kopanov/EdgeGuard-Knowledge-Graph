# TLP levels: how EdgeGuard classifies records

Every record in EdgeGuard has a **TLP level** (Traffic Light Protocol): white, clear, green, amber, amber+strict or red. The level decides who may see what the record says. This page explains who sets the level, how it carries over to the graph, what changes it and what it affects.

## In short

1. **The source sets the level.** EdgeGuard takes the level the source, an analyst or a package states. A record that states none gets the default, which is open (`white`). A report that states none counts as amber.
2. **White, clear and green are open. Amber, amber+strict and red are restricted.** Open records can be passed on. Restricted records stay inside.
3. **The level belongs to the record, not to the thing it is about.** One IP address can have an open record from one feed and an amber record from another. EdgeGuard keeps both, and shows only what the open one says.
4. **When a level cannot be read, closed.** An unknown level, an unreadable entry or a cited report that is missing counts as restricted.
5. **The level follows MISP.** Change the tag in MISP, and the next sync that reads it changes the graph.

## The levels

| Level | Group | What EdgeGuard does with it |
|---|---|---|
| `white`, `clear` | open | Served everywhere. The two names mean the same (TLP 1.0 and TLP 2.0) |
| `green` | open | Served everywhere; the APIs and the STIX export show the level |
| `amber` | restricted | Kept in MISP and in the graph's internal lists; not served |
| `amber+strict` | restricted | As amber; ranks above it |
| `red` | restricted | As amber; ranks highest |

From least to most restrictive: white = clear < green < amber < amber+strict < red.

"Not served" means that the REST and GraphQL APIs, the STIX export, the Wazuh lists and the alert enrichment do not return it. A request for something only restricted records mention gets the same answer as a request for something EdgeGuard has never seen. The exceptions are reports, and what the STIX export carries with a restricted marking ([below](#what-the-level-affects)).

## Where a record's level comes from

A **record** is one MISP attribute: one source's statement about one indicator, CVE, malware, actor or technique. When a collector writes it, it gets one `tlp:<level>` tag.

| Source | Level of its records |
|---|---|
| AlienVault OTX | The level of the pulse. When pulses of one run list the same value, the strictest of them |
| CISA ICS advisories | The level in the advisory; amber when it states none |
| NVD, CISA KEV, MITRE ATT&CK, ThreatFox, URLhaus, MalwareBazaar, Feodo Tracker, SSL Blacklist, AbuseIPDB | These are open feeds and state no level: `EDGEGUARD_DEFAULT_TLP` (default `white`) |
| VirusTotal | The level of the open record that named the hash |
| Curated packages | The level of the package; a package without one is refused |
| Records other organisations or analysts add in MISP | Their own `tlp:` tags |

When the sync reads a record from MISP, it takes the **strictest** of:

- the `tlp:` tags on the attribute;
- the `tlp:` tags on its MISP event.

A `tlp:` tag that names no known level counts as amber. An attribute without a tag of its own gets `EDGEGUARD_DEFAULT_TLP`, and the sync logs it; the event's tag can then only make it stricter. An OTX record also carries the level of its pulse in the attribute's comment (`pulse_tlp`), which counts as one more tag.

**Reports have their own level.** Each OTX pulse and CISA ICS advisory is also stored whole, as a report record. Its level is the strictest of the level the source states (amber when it states none), the tags of the MISP Event Report and those of its event. A record that cites a report is open only when **both** are open: the record itself and every report it cites. A cited report that is missing in the graph counts as amber.

## From records to the graph

```mermaid
flowchart LR
  S["Source states a level"] --> A["MISP attribute<br/>tlp: tag"]
  E["MISP event<br/>tlp: tag"] --> R
  A --> R["Record's level<br/>strictest of the tags"]
  P["Cited report's level"] --> O
  R --> O{"Record and its reports<br/>all open?"}
  O -->|yes| V["Shown: values, sources,<br/>report ids, links"]
  O -->|no| I["Kept inside: counted nowhere,<br/>named only in internal lists"]
```

| In the graph | Its level (`tlp`) | Why |
|---|---|---|
| **Node** (indicator, CVE, malware, actor, tool, technique) | With an open record: the *least* restrictive of its open records. With restricted records only: the *strictest* of them | One open record is enough to publish that the thing exists. The node then shows what its open records say, and nothing of the others |
| **Link** between two nodes | The *least* restrictive of the records that state it. White and clear are stored as no `tlp` | If one open record states the link, it is public knowledge |
| **Report** (`ThreatReport`, `VulnerabilityAdvisory`) | The report's own level | It is one document |
| **Campaign** and its links | With an open link between its actor and a malware: open, and built from its open links only. Without one: the least restricted level its links have, and built from those. A link to a restricted node counts as restricted. White and clear are stored as no `tlp` | EdgeGuard builds the campaign itself, so it must not reveal any part it was built from. A malware, link or indicator above its level is left out and not counted, as if it were not there. On a white link of another system, the campaign says `white` |
| **`SOURCED_FROM`** (node to source) | The *strictest* of that source's records, without the level of the reports they cite | Internal: it keeps every record, the restricted ones too. Not a filter for open data |
| **Sector** | None | A word of EdgeGuard's own vocabulary |

A link names its open records in `sources`, `source_refs` and `misp_event_ids`, and the restricted ones only in EdgeGuard's internal lists (`restricted_refs`, `restricted_event_ids`, `claim_tlps`). The internal lists are never served; leave them out of any copy you pass on ([RESILMESH_INTEROPERABILITY.md](RESILMESH_INTEROPERABILITY.md) names them all).

### Examples

An indicator, and its link to the malware family that all the records name. A test runs this table against Neo4j.

<!-- examples: tests/test_tlp_levels_doc_neo4j.py -->

| Records | Node | Link | A reader gets |
|---|---|---|---|
| ThreatFox white | white | open | ThreatFox |
| ThreatFox white, URLhaus amber | white | open | ThreatFox |
| ThreatFox green, URLhaus amber | green | green | ThreatFox |
| ThreatFox green, URLhaus white | white | open | ThreatFox, URLhaus |
| URLhaus amber | amber | amber | nothing |
| URLhaus amber, MalwareBazaar red | red | amber | nothing |
| OTX white, its pulse white | white | open | OTX |
| OTX white, its pulse amber | amber | amber | nothing |
| OTX amber, its pulse white | amber | amber | nothing |
| OTX white, its pulse amber, ThreatFox white | white | open | ThreatFox |

## What changes a level

| What happens | Effect | When |
|---|---|---|
| A new open record of a restricted value arrives | The node opens and shows the values of that record | The sync that writes it |
| A new restricted record of an open value arrives | The node and its open links stay as they are, and so does an open campaign: a restricted link between its actor and a malware adds nothing to it | The sync that writes it |
| A restricted campaign gets an open link | The campaign is deleted and built again from its open links, so nothing of the restricted ones stays on it. Without an active indicator of the open part there is no campaign | The enrichment after that sync |
| An analyst changes the `tlp:` tag of an attribute, or of a whole event | The record's level changes, and with it its node and links. An OTX record is never more open than the `pulse_tlp` in its comment | The next sync that reads it. An incremental sync reads what MISP marks as changed, and all records of a changed event whose own tags differ; a full sync reads everything |
| The source makes a pulse or advisory stricter | Its report closes, and every record that cites it closes with it | The next collection that reads it again, then the next sync |
| The source makes a pulse or advisory more open | The report opens. A record that was written as amber stays amber: EdgeGuard does not rewrite its tag or its comment in MISP | As above |
| A record or event is deleted in MISP | It no longer counts. If it was the last open record, the node closes; links only it stated are removed | The next sync that reads the event; a full sync for a deleted event. When more than `EDGEGUARD_RECORD_RETRACTION_MAX` records (default 1000) would go at once, the sync closes them instead, fails and says so ([RUNBOOK.md](RUNBOOK.md#what-misp-no-longer-holds)) |
| An analyst changes the `tlp:` tag of a report record (Event Report) | The report's level changes, and with it every record that cites it, never more open than the level the source states. A later collection leaves the analyst's tag alone. MISP refuses a second `tlp:` tag: remove the old one first | The next sync that reads the event (MISP marks the event as changed) |
| A report record (Event Report) is deleted in MISP | Every record that cites it closes, because the report is missing | The next sync that reads the event |
| `EDGEGUARD_DEFAULT_TLP` is changed | New records without a stated level get the new default. Records already tagged in MISP keep their tag | The next collection |

All of this happens in the same step of the sync: it reads the current levels, recomputes the nodes it touched, then their links. When a node stays open by another record, the values of the record that closed or was deleted (a description, a score, the last report) go too: the sync takes the node's values off and writes those of its open records again, read from MISP. The enrichment that follows rebuilds the campaigns. No manual repair is needed, and a graph updated over time ends up like one built from scratch, apart from the [limits](#limits) below.

## What the level affects

| Where | Open records | Restricted records |
|---|---|---|
| MISP | Shared as the event is | EdgeGuard writes attribute and report with distribution 0, "Your organisation only" |
| Node | Values, sources, sectors, event ids | None of these. Without any open record the lists are empty. The values are removed too, except when only the cited report is restricted: then they stay in the database, unserved, until the report opens |
| Link | Listed by source and report id | Only in `restricted_refs` / `restricted_event_ids` |
| REST, GraphQL, Wazuh lists, alert enrichment | Nodes, links and campaigns are served and counted | Neither served nor counted |
| STIX export | Exported with the matching TLP marking | Nodes are not exported. Exported with their marking: campaigns, and links between two open nodes that only restricted records state, without naming a source or report |
| Reports | Title, a summary of at most 500 characters and the names the report states | Only ids, source URL, dates and counts. In the graph the node also keeps the ids of the techniques it names, and its links to what it names, marked with its level. The STIX report has its marking, no text, and the open objects it names. `POST /search/indicator` lists a restricted report beside an open indicator it names, with these fields only |
| Which malware counts as shared by many actors (campaigns) | Counted | Not counted |
| VirusTotal lookups | Hashes are looked up | Not sent: neither a hash with a restricted tag, nor one whose OTX pulse is restricted now |

**Direct database access is internal.** Whoever can log in to Neo4j, or use the raw query endpoint `/admin/query` where it is enabled, sees the internal lists too and passes no gate. Give that access only to people who may see restricted records, or filter as shown in [RESILMESH_INTEROPERABILITY.md](RESILMESH_INTEROPERABILITY.md), "Reading open data with Cypher".

**Nodes of other systems.** A node another system created in the same database keeps the values its creator gave it. Its level is the stricter of the creator's and EdgeGuard's. A creator that gave it none counts as having given `EDGEGUARD_DEFAULT_TLP`. Once EdgeGuard has written a record of it, EdgeGuard serves it only while a sync has found one of its records open (`edgeguard_enriched` is then `true`, otherwise `false`); an open level its creator sets does not change that, and a `SOURCED_FROM` link its creator draws is no record. A campaign another system created is left as it is, and EdgeGuard does not serve it.

## What the logs name

A log is read by people who may not see restricted records, so a line at INFO or above says which record it is about without saying what the record states:

- **A record** is named by its id: the uuid of its MISP attribute, its event id, the id of its report, or the uuid of its graph node. A name, a value, a CVE or a MISP title is printed only when every record of it in the line is open. Names that only restricted pulses state are given as a number with the pulse ids.
- **An error of Neo4j or MISP** is given by its class and code, because the server's text can quote the data it refused. Neo4j's text is printed for the errors that cannot hold any: a syntax error, a missing procedure, a deadlock, a memory limit, a refused login. The same goes for Neo4j's errors in tracebacks, in the error Airflow shows for a failed task and in its Slack alert.
- **An error of EdgeGuard's own code**, in a line about one record, is given by its class and place (`TypeError at neo4j_client.py:6931`). A traceback, Airflow and the Slack alert print the text Python gives it, which can hold the value a conversion failed on.
- **`EDGEGUARD_LOG_FULL_ERRORS=true`** prints the full texts, for the time you look for a fault. Set it only where every reader of the log may see restricted records, and take it out afterwards. The same holds for log level DEBUG.

To find the record, open `/attributes/view/<uuid>` in MISP, or ask the graph: `MATCH (n:Malware {uuid: '<uuid>'}) RETURN n`.

**The output of commands is internal.** The acceptance check, the package import, the MISP clean-up and the other scripts run with access to the database or to MISP, and print examples by name. Treat their output like the database itself.

## In practice

**Restrict one record.** In MISP, replace the attribute's `tlp:` tag with `tlp:amber`. Use a normal tag, not a local one: a local tag does not mark the attribute as changed, so an incremental sync misses it. Set the attribute's distribution to "Your organisation only" as well; EdgeGuard sets it only on what it writes itself. To open the record again, put the old tag and distribution back.

**Restrict everything in an event.** Replace the event's `tlp:` tag, or add one: a normal tag here too, since a local one does not mark the event as changed. Set the event's distribution to "Your organisation only" as well: every organisation on the MISP instance can read EdgeGuard's events, and the tag does not change that.

**Add restricted data of your own.** Tag it before the sync reads it: an untagged record gets the default, which is open. The sync reads an event only when its title contains `EdgeGuard` or its organisation is named so, and, when an allowlist of organisations is set, only when its creator is on it ([CONFIGURATION.md](CONFIGURATION.md)).

**Apply a change at once.** Otherwise it waits for the daily sync (03:00 UTC). Start one by hand:

```bash
docker compose exec airflow airflow dags trigger edgeguard_neo4j_sync --conf '{"force_sync": true}'
```

Without `force_sync` the run is skipped when a sync has already started since 02:00 UTC. The run is incremental, which is enough for a changed tag. After deleting a whole event, set the Airflow variable `NEO4J_FULL_SYNC` to `true` first: the run then rereads everything, and clears the variable when it succeeds ([RUNBOOK.md](RUNBOOK.md#requesting-a-full-misp--neo4j-sync-neo4j_full_sync)).

**See why a node is restricted.** This lists its sources, the level of each and the reports they cite:

```cypher
MATCH (n:Indicator {value: '192.0.2.1'})-[r:SOURCED_FROM]->(s:Source)
UNWIND CASE WHEN size(coalesce(r.source_refs, [])) = 0 THEN [null] ELSE r.source_refs END AS ref
OPTIONAL MATCH (p:ThreatReport|VulnerabilityAdvisory) WHERE p.record_ref = ref
RETURN n.tlp AS node, s.source_id AS source, r.tlp AS strictest_record,
       collect(CASE WHEN ref STARTS WITH 'alienvault_otx:' OR ref STARTS WITH 'cisa_ics:'
                    THEN ref + ' ' + coalesce(p.tlp, 'no report or no level: counts as amber') END) AS reports;
```

**Count the levels in the graph:**

```cypher
MATCH (n) WHERE n.edgeguard_managed = true AND (n.tlp IS NOT NULL OR n:Campaign)
RETURN labels(n)[0] AS type, coalesce(n.tlp, 'white') AS level, count(*) AS nodes ORDER BY type, level;
```

**Check the rules.** `scripts/verify_fresh_baseline.py` recomputes the levels of nodes and links from their records and fails when one differs, or when an open list names a restricted record. With `--misp` it also compares the reports with MISP ([BASELINE_LAUNCH_CHECKLIST.md](BASELINE_LAUNCH_CHECKLIST.md)).

## Limits

- **While a sync runs, a value can be ahead of its report.** The sync writes what a record says by the record's own level, and applies the level of the report it cites at the end of the same run. When a new record is open, its report is restricted and another record keeps the node open, the values of the new record can be read until then. Later runs know the report's level and hold the values back. After a run that ended early, this holds from the end of the next run that succeeds.
- **On a node another system created, a value can outlive its record.** EdgeGuard adds its values beside the creator's and cannot tell the two apart later. A description or score that a record gave stays on such a node after the record is made stricter or deleted, while another open record keeps the node served, until a source writes that value again. So does one from a record that is open while the report it cites is restricted. The sources, sectors, ids and links follow at once. When none of its records is open, or none is left, no API or export serves the node, also when its creator gave it an open level.
- **On such a node, a level its creator sets can be taken for EdgeGuard's.** That is so when it is the level the node already shows, `amber` on a node EdgeGuard's records made amber: when those records open, the node opens. A different level (`red`), or one given when the node is created, holds.
- **On such a node, a source's link can lose its dates.** When one of a source's records of the node is deleted, the first and last date on the link to that source go. They come back when a sync writes the source's other record again (a full sync, or a change of that record).
- **Public ATT&CK names and ids stay.** An actor or malware keeps its ATT&CK id and the canonical name of the public reference, also when only a restricted record led to them. They say nothing about the record.
- **A node outlives its last record.** When the last record of a value is deleted in MISP, its node stays in the database, closed: at least amber, without the values its records gave, and no API or export serves it. A graph built from scratch does not have it.
- **One record per source and value.** A later pulse or advisory of the same source that names a value MISP already holds from it writes no new record: the value keeps the level and the report of its first record. Only pulses read in one run are compared ([COLLECTORS.md](COLLECTORS.md#re-reported-indicators)).
- **The date a value came in is EdgeGuard's own.** `first_imported_at` says when EdgeGuard first had the value, from any record. When that record was restricted and an open one came later, the date stays, and the `first_seen` of an open campaign with that indicator can be as early as it. No answer says which record it was.
- **A campaign keeps the dates of an indicator that has expired since it was built.** A graph built from scratch reads the active indicators only, so its `first_seen` and `last_seen` can be narrower.
- **An open campaign says nothing of its restricted part.** Its actor can have more malware and indicators in restricted records. The campaign does not hold them and does not say that they exist; an actor with only restricted links has a restricted campaign.
- **VirusTotal and a pulse that turned amber.** A hash looked up while its pulse was open has a VirusTotal record of its own, which cites no pulse. It keeps the hash open when the pulse becomes restricted, until that attribute is restricted in MISP too.
- **Very large events.** MISP returns no tags of the reports in an event read page by page (above 20,000 attributes). A `tlp:` tag an analyst adds to such a report is not seen; the level in the report itself and the event's tags are.
- **MISP's own log keeps the text.** MISP logs every report edit in full, whatever its distribution. Its site administrators can read it.
- **`amber+strict` in STIX** is exported as TLP:RED, because STIX 2.1 has no marking for it.

## Exact rules

| Topic | Reference | Code |
|---|---|---|
| Record levels, default | [MISP_SOURCES.md](MISP_SOURCES.md), [CONFIGURATION.md](CONFIGURATION.md) | `report_records.py` (`TLP_RANK`, `PUBLIC_TLP`), `run_misp_to_neo4j.py` |
| Nodes | [KNOWLEDGE_GRAPH.md](KNOWLEDGE_GRAPH.md), "The open view of a node" | `node_view.py` |
| Links | [KNOWLEDGE_GRAPH.md](KNOWLEDGE_GRAPH.md), "Levels of a link" | `link_tlp.py`, `link_compiler.py` |
| Campaigns | [KNOWLEDGE_GRAPH.md](KNOWLEDGE_GRAPH.md), `Campaign` | `campaign_evidence.py` |
| What MISP no longer holds | [RUNBOOK.md](RUNBOOK.md#what-misp-no-longer-holds) | `record_retraction.py` |
| Logs | [RUNBOOK.md](RUNBOOK.md) | `neo4j_error_text.py`; `_loggable_sample`, `_loggable_answer` in `collectors/misp_writer.py` |
| STIX markings | [RESILMESH_QUICKSTART_STIX.md](RESILMESH_QUICKSTART_STIX.md) | `stix_exporter.py` |

---

_Last updated: 2026-12-27_

## History

- 2026-12-27 — "Nodes of other systems": a node without a level, and when such a node is not served. Limits: a level its creator sets that the node already shows.
- 2026-12-27 — New section "What the logs name".
- 2026-12-27 — "What changes a level": an analyst's tag on a report record. "What the level affects": where a restricted report is still listed.
- 2026-12-26 — When a record beside an open one is made stricter or deleted, its values and its merged name leave the node at the same sync, and come back when its report opens; the limits "A value can outlive its record" and "A merged name can come back late" are gone.
- 2026-12-25 — Limits: a node outlives its last record.
- 2026-12-24 — First version.
