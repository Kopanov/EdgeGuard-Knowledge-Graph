# Report link audit fixtures (2026-11-28)

`report_link_audit_unresolved_2026_11_28.json` holds what `tests/test_report_link_audit_unresolved.py` needs to show
that the audit of `scripts/verify_report_links.py` and acceptance check 17p counts unresolved members as the sync counts
a report node's `unresolved_<kind>`. Read-only captures; every record is TLP:WHITE.

| Key | What | Kept whole? |
|---|---|---|
| `records` | 3 OTX report records of the 2026-11-27 pull of the test MISP (MISP 2.5.50, `GET /eventReports/index/context:all`, writer at commit `13ec0ee`), each with its MISP event id, report id and uuid and why it was picked: `68af2b56…` (families `Banking Trojan` and the placeholder `Spyware`: the sync counts 1 unresolved family), `67a03edf…` (`ransomware`, `spyware`, `trojans`: 2 placeholders, 2 unresolved) and `677f8f51…` (`Cobalt Strike - S0154`, a family named with its ATT&CK software id: two planned names, one linked, 0 unresolved). Per record also its report node as the graph below holds it: `node` (`tlp`, `misp_event_ids`, `links_pending`), `stored_counters` (the `<kind>_linked` and `unresolved_<kind>` counters the sync wrote) and `links` (its EdgeGuard `source_report` links: type, target key, `cited_names`) | **derived**: the description replaced with a neutral text through `report_records.build_record` (new digest); every other field as MISP stored it. The node's `record_digest` equals the digest of the record before that change |
| `graph` | a throwaway Neo4j that the sync of commit `643fd6c` rebuilt from that MISP on 2026-11-28 (full sync, `build_relationships`, the enrichment jobs), read-only over the HTTP Query API: the rows of the link context reads (`CYPHER_FOLDED_FAMILIES_READ`, `CYPHER_LINK_ACTORS_READ`) that the records' names reach (the plans made with them equal the plans made with every row), and per link type the planned targets that are nodes (`TARGETS_EXIST_QUERIES`) | selected: only the rows and keys the plans of these records name, with the canonical threat-actor reference and the revoked ATT&CK id map of the commit that added this folder |

The originals are in the verification notes of 2026-11-27 (`results/2026-11-27_phase_b_live/reports_all.jsonl`) and
of the 2026-11-28 rebuild (`results/2026-11-27_phase_b_live/trial2_combined/`).
