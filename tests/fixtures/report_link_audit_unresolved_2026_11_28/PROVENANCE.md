# Report link audit fixtures (2026-11-28)

`report_link_audit_unresolved_2026_11_28.json` holds what `tests/test_report_link_audit_unresolved.py` needs to show
that the audit of `scripts/verify_report_links.py` and acceptance check 17p counts unresolved members as the sync counts
a report node's `unresolved_<kind>`. Read-only captures; every record is TLP:WHITE.

| Key | What | Kept whole? |
|---|---|---|
| `records` | 5 OTX report records of the 2026-11-27 pull of the test MISP (MISP 2.5.50, `GET /eventReports/index/context:all`, writer at commit `13ec0ee`) and 1 CISA ICS record of it, each with its MISP event id, report id and uuid and why it was picked: `68af2b56…` (families `Banking Trojan` and the placeholder `Spyware`: the sync counts 1 unresolved family), `67a03edf…` (`ransomware`, `spyware`, `trojans`: 2 placeholders, 2 unresolved), `677f8f51…` (`Cobalt Strike - S0154`, a family named with its ATT&CK software id: two planned names, one linked, 0 unresolved), `6ac52c88…` (T1441, a revoked id the revoked map translates to the ATT&CK Mobile id T1475, which has no node: 1 unresolved technique), `6ae9ac6e…` (two CVEs, two targeted sectors, 18 techniques, all linked) and `cisa_ics:ICSA-26-281-02` (six CVEs and one deployment sector, all linked). Per record also its report node as the graph below holds it: `node` (`tlp`, `misp_event_ids`, `links_pending`), `stored_counters` (the `<kind>_linked` and `unresolved_<kind>` counters the sync wrote) and `links` (its EdgeGuard `source_report` links: type, target key, `cited_names`, `link_version`) | OTX records **derived**: the description replaced with a neutral text through `report_records.build_record` (new digest); every other field as MISP stored it. The node's `record_digest` equals the digest of the record before that change. The CISA ICS record is not copied: `record_fixture` names its file in `report_records_live_2026_11_27`, where it is kept whole (its digest equals the node's) |
| `graph` | a throwaway Neo4j that the sync of commit `643fd6c` rebuilt from that MISP on 2026-11-28 (full sync, `build_relationships`, the enrichment jobs), read-only over the HTTP Query API: the rows of the link context reads (`CYPHER_FOLDED_FAMILIES_READ`, `CYPHER_LINK_ACTORS_READ`) that the records' names reach (the plans made with them equal the plans made with every row), and per link type the planned targets that are nodes (`TARGETS_EXIST_QUERIES`) | selected: only the rows and keys the plans of these records name, with the canonical threat-actor reference and the revoked ATT&CK id map of the commit that added this folder |

How the parts were read:

- The first three records' links and target nodes come from the graph itself (`RECORD_LINKS_QUERY`,
  `TARGETS_EXIST_QUERIES`).
- Every link's `link_version` comes from a read-only snapshot of the same graph at 2026-11-28 20:50 UTC
  (`trial2_combined/incremental/snapshot_post_cli.json.gz`): per record and link type, the edge count and the
  `link_version` values of the edges. Each type of each record has one value. For the first three records the
  snapshot's counters and edge counts equal those read from the graph.
- The last three records' node, counters and link versions come from that snapshot too. Their links were not read
  edge by edge. They are the planned targets that the node's counters show linked: every planned indicator, CVE and
  sector (the node counts none of them unresolved, and the edge count equals the number planned), and the techniques
  whose id is a `Technique` node. The `Technique` ids are those of the read of 2026-11-27 (`neo4j_entities.json`, 824 ids, as many
  as the snapshot's `Technique` nodes). For every one of the snapshot's 3,147 OTX records whose digest matches, the
  planned technique ids without such a node are exactly its stored `unresolved_techniques`, and the others are its
  `techniques_linked` and its edge count. Each derived link set equals the snapshot's edge count per type.

The originals are in the verification notes of 2026-11-27 (`results/2026-11-27_phase_b_live/reports_all.jsonl`,
`results/2026-11-27_phase_b_live/neo4j_entities.json`) and of the 2026-11-28 rebuild
(`results/2026-11-27_phase_b_live/trial2_combined/`).
