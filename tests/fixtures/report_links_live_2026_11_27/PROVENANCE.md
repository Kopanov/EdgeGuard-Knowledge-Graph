# Report link fixtures (2026-11-27)

`report_links_live_2026_11_27.json` holds what the report link tests (`tests/test_report_links.py`) need beyond the
records of `tests/fixtures/report_records_live_2026_11_27/`. Read-only captures; every record is TLP:WHITE.

| Key | What | Kept whole? |
|---|---|---|
| `records` | 8 OTX report records of the 2026-11-27 pull of the test MISP (MISP 2.5.50, `GET /eventReports/index/context:all`, writer at commit `13ec0ee`), each with its MISP event id, report id and uuid and why it was picked: 15 listed pairs and no item edge citing the pulse (`6afd5a8a…`, event 245); the composite adversaries `UAC-0099, Sandworm` and `INC Ransom, The Gentlemen`; the description `Multiple Russian state-backed groups`; `ClickFix` (listed as no actor by the canonical threat-actor reference); the families `QBot` beside `QakBot - S0650`, `Spyware` and `FinFisher - S0182` | **derived**: the description replaced with a neutral text through `report_records.build_record` (new digest); every other field as MISP stored it |
| `graph` | the `Malware`, `ThreatActor`, `Technique` and `Sector` nodes the plans of these records and of the OTX records of `report_records_live_2026_11_27/records` name, as the iMac graph held them on 2026-11-26 23:55Z (synced through event 330; read-only): names only; `Malware.mitre` is whether `mitre_attck` sourced the node, `merged_from` as stored (no Malware node had one); `qakbot` keeps its `aliases` to show the link rule never reads them | selected: only the names the plans name, with the canonical threat-actor reference and the revoked ATT&CK id map of the commit that added this folder |

The originals are in the verification notes of 2026-11-27 (`results/2026-11-27_phase_b_live/reports_all.jsonl` and
`neo4j_entities.json`).
