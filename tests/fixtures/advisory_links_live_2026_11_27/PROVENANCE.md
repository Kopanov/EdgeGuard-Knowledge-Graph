# Advisory link fixtures (2026-11-27)

`advisory_link_rows.json` holds the CISA ICS records the advisory link tests (`tests/test_advisory_links.py`,
`tests/test_advisory_links_neo4j.py`) need beyond those of `tests/fixtures/report_records_live_2026_11_27/`
(`node_row_rows.json` and `records/cisa_ics_*.json`). Read-only captures; every record is TLP:WHITE.

| Key | What | Kept whole? |
|---|---|---|
| `cisa_ics` | 7 Event Report rows of event 152 of the test MISP (MISP 2.5.50, `GET /eventReports/index/context:all` of 2026-11-27 ~23:10 UTC, writer at commit `13ec0ee`), each with its event (`id`, `info`, `Orgc` of `/events/index`) and why it was picked: ICSA-25-077-03 (an affected product name of 219 characters), ICSA-24-347-10 (an entry with no product and no remediation), ICSA-25-133-01 (16 entries with empty summaries), ICSA-26-020-01 (a CVE summary ending in a markdown link), ICSA-25-070-01 (a description full of markdown links), ICSA-24-347-04 and ICSA-25-100-03 (both list CVE-2024-54091, each with its own products) | yes: CISA ICS advisories are public domain; the probe's own keys (`content_bytes`, `parse_ok`, `tlp`) are left out |

The originals are in the verification notes of 2026-11-27 (`results/2026-11-27_phase_b_live/reports_all.jsonl`).
