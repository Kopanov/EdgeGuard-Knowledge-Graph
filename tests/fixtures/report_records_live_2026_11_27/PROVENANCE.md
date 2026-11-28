# Report records from a live MISP (2026-11-27)

Read-only captures of the test MISP (MISP 2.5.50) on 2026-11-27 around 23:10 UTC. The report records in it were
written by the collectors at commit `13ec0ee`. Every record here is TLP:WHITE or TLP:GREEN (the instance held
4,177 white and 4 green records, no amber or red). Each JSON file names its source in `_provenance`.

| File | What | Kept whole? |
|---|---|---|
| `records/cisa_ics_*.json` | 7 CISA ICS records: the instance-wide index row (`/eventReports/index/context:all`) and the event (`/events/index` row: info, Orgc, tags) | yes: CISA ICS advisories are public domain |
| `records/alienvault_otx_*.json` | 10 OTX records, same shape | `otx_actor_malware_energy` keeps its description (a test needs a real description over 500 characters); `otx_tlp_green` states none. The other 8 are **derived**: `_provenance.derived` is true and the description was replaced with a neutral text through `report_records.build_record`, which gives a new digest, self-digest and content. Every other block field, the row's id, uuid, name and timestamp, and the event are as MISP answered them |
| `misp_event_view_302_alienvault_otx_excludeGalaxy.json` | `GET /events/view/302/excludeGalaxy:1` of an OTX day event: 34 attributes (TLP:WHITE, empty OTX_META descriptions), 2 reports with their `Tag` lists | **derived**: both report descriptions replaced with a neutral text through `report_records.build_record` (`_provenance.derived_records`); the rows, the event and its attributes as MISP answered them |
| `misp_event_meta_2026_11_27.json` | the `/events/restSearch` metadata rows of events 201 and 302 (`info`, `Orgc` with its uuid, `Tag`, `attribute_count`) and the `Organisation` of `GET /users/view/me` | yes; the `User` part of the users answer is reduced to `id` and `org_id` |
| `misp_event_view_201_cisa_ics_excludeGalaxy.json` | `GET /events/view/201/excludeGalaxy:1` of a CISA ICS day event: 3 attributes, 5 reports with their `Tag` lists | yes (the event creator's e-mail was redacted at capture) |
| `node_row_rows.json` | Event Report rows of 12 CISA ICS records for the node-row tests, and the OTX record `67cee3481de685393015d1b3` (the most capped record: 29,932 indicators, 2,000 listed), each with its event | ICS rows whole; the OTX row is derived (neutral description, as above) |
| `ics_icsa_26_295_11_row.json.gz` | the largest record of the instance, ICSA-26-295-11 (revision 4, 493 CVEs, 1,028,764 bytes), gzip | yes |
| `ics_record_sectors.json` | `[record_ref, deployment_sectors]` of all 1,030 CISA ICS records | yes |
| `ics_sector_strings.json` | the 20 distinct `deployment_sectors` values, with the number of records | yes |
| `ics_country_strings.json` | the 23 distinct `deployment_countries` values and 49 `vendor_headquarters` texts, with counts | yes |
| `otx_targeted_countries_distinct.json` | the 158 distinct OTX `targeted_countries` values, with counts | yes (country names only) |

The originals are in the verification notes of 2026-11-27 (`results/2026-11-27_phase_b_live/`); the copies were
made with the repository's `report_records` module at the commit that added this folder.
