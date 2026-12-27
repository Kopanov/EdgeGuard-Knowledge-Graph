# EdgeGuard Data Sources - Complete Reference

**Total Sources:** 15 (11 active + 2 placeholders + 1 flag-guarded, off by default + 1 post-sync enrichment feed, on by default) — canonical inventory; cross-check `src/collectors/`.

**Counts in the overview table** (`~8,000`, `TBD`, etc.) are **illustrative** snapshots, not continuously validated — use your MISP/Neo4j deployment for real numbers.

---

## Source Overview

| # | Source | Items | Sector Classification | Purpose | Status |
|---|--------|-------|---------------------|---------|--------|
| 1 | AlienVault OTX | ~8,000 | ✅ Auto-tagged | Primary IOC source | ✅ Active |
| 2 | NVD | ~500 | ✅ Auto-tagged | CVE database; carries CISA's SSVC decision points | ✅ Active |
| 3 | CISA KEV | ~500 | ✅ Auto-tagged | Known exploits | ✅ Active |
| 4 | MITRE ATT&CK | the whole ATT&CK bundle whenever it changed (ETag) | N/A | TTPs & relationships | ✅ Active |
| 5 | VirusTotal | grows by ≤ 400 lookups/day (free-tier budget) | ✅ Auto-tagged | Enrichment of open-TLP (white, clear, green) hashes already in MISP (lookups, not a feed) | ✅ Active |
| 6 | ThreatFox | the IOCs of the last 7 days (14,586 on 2026-12-27, up to 18,544 since November; about 2,000 new per day), ≤ 30,000 per run | ✅ Auto-tagged | Malware IOCs | ✅ Active |
| 7 | AbuseIPDB | the blacklist: at most one request per run of at most 10,000 addresses (the free plan's maximum per request; 10,000 on the 730-day baseline); 5 blacklist requests per UTC day on the free plan: an answer is reused for the rest of its UTC day, and a 429 fails the task ([COLLECTORS.md § 5](COLLECTORS.md#5-abuseipdb-collector)) | ✅ Auto-tagged | IP reputation | ✅ Active |
| 8 | URLhaus | the `recent.csv` export, the URLs added in the past 30 days (280,166 on 2026-12-27, about 9,000 a day on average), the newest 100,000 per run; abuse.ch Auth-Key required | ✅ Auto-tagged | Malware URLs | ✅ Active |
| 9 | Feodo Tracker | 7,607 servers on a baseline (complete history; abuse.ch last updated the feed on 2026-03-04), ≤ 15,000 per run | ✅ Auto-tagged (keyword detector; Global in practice) | Botnet C&C IPs with malware family | ✅ Active |
| 10 | SSL Blacklist | ~11,000 (10,964 on 2026-10-12), the whole list per run, ≤ 20,000 | ✅ Auto-tagged (keyword detector; Global in practice) | Malware SSL certs | ✅ Active |
| 11 | Energy Sector | - | - | Placeholder | ❌ Placeholder |
| 12 | Healthcare Sector | - | - | Placeholder | ❌ Placeholder |
| 13 | CISA ICS Advisories | ~900 advisories / 730 days (1–7 CVEs each) | ✅ **Source-asserted** (CISA sector note → Energy / Healthcare / Finance) | ICS-CERT advisories, CVE ↔ critical-infrastructure sector | ✅ Active (`EDGEGUARD_ENABLE_CISA_ICS`, default on; `false` turns it off) |
| 14 | MalwareBazaar | ~830–1,000 samples per export (last 48 h; 1,027 on 2026-10-12, 762 with a family label; about 830 on 2026-10-24), ≤ 500 pushed per run; abuse.ch Auth-Key required | ✅ Auto-tagged (`detect_zones_from_text()` on the family label) | Malware sample hashes (sha256) with the family label → `INDICATES` edges to `Malware` nodes | 🚩 Flag-guarded (`EDGEGUARD_ENABLE_MALWAREBAZAAR`, default off) |
| 15 | FIRST EPSS | ~385,000 scores / day (only existing CVEs updated) | N/A | Exploit-prediction score and percentile per CVE; the one source written to Neo4j without MISP (§ 8b) | 🚩 Post-sync enrichment (`EDGEGUARD_ENABLE_EPSS`, default on) |

**Note:** Energy and Healthcare collectors are placeholders. Member-only ISAC feeds (EE-ISAC, Health-ISAC) are not planned and no membership is budgeted, and HC3, a public source of the US Department of Health and Human Services, is not collected. No DAG task calls the two placeholder modules. CISA ICS Advisories (row 13) is a real collector, on by default, that covers the ICS-CERT part of the energy/healthcare picture without any membership.

**Measured on the hosted instance after the first 730-day baseline (13–14 October 2026), MISP attributes per source:** AlienVault OTX 149,270; NVD 139,862; URLhaus 34,003; SSL Blacklist 10,967; AbuseIPDB 10,000; Feodo Tracker 7,607; ThreatFox 7,398 (the API serves at most 7 days); MITRE ATT&CK 1,892; CISA KEV 547; 361,546 in total. VirusTotal, MalwareBazaar and CISA ICS were not part of that run. The Items column above gives per-run estimates.

---

## Source Details

### 1. AlienVault OTX
**Items:** 6,953 | **Zone (Sector) Distribution:** Healthcare 62%, Energy 30%, Global 6%, Finance 2%

| Attribute | Value |
|-----------|-------|
| URL | https://otx.alienvault.com/api/v1/pulses/subscribed |
| Format | JSON API |
| Auth | API Key required |
| Update | Every 30 minutes (`edgeguard_pipeline` → `collect_otx`): pulses modified since the stored cursor (`otx_last_pulse_modified` minus `EDGEGUARD_OTX_INCREMENTAL_OVERLAP_SEC`, 300 s; without a cursor the last `EDGEGUARD_OTX_INCREMENTAL_LOOKBACK_DAYS`, 3), in pages of 100 up to `EDGEGUARD_OTX_INCREMENTAL_MAX_PAGES` (25). OTX returns them newest-modified first; `EDGEGUARD_INCREMENTAL_LIMIT` (200) counts the distinct pulses modified after the cursor, oldest first, the rest wait for the next run, and the pulses re-read inside the overlap are processed without counting ([COLLECTORS.md](COLLECTORS.md#scheduled-runs-limit-and-cursor)). A baseline reads pages of 50 pulses (the baseline limit when one is set) up to `EDGEGUARD_OTX_BASELINE_MAX_PAGES` (200). Both keep one copy of a pulse that comes back on a later page and log the distinct pulses beside the rows read ([COLLECTORS.md](COLLECTORS.md#pages-and-pulse-counts)) |
| Classification | ✅ Keyword-based on the whole pulse (name, tags, description, indicators), plus OTX's own `industries` |

**What we get:**
- IPs, domains, URLs, hashes, as MISP stores them: a defanged value (`…/SENT_Kill[.]zip`) is refanged before the push by MISP's own rules, and a URL a pulse lists again with another case of its scheme or host is pushed once, in the first spelling ([COLLECTORS.md](COLLECTORS.md#what-it-does))
- Malware family names
- CVE references
- Adversary names (no pulse descriptions on items: a pulse's description, which describes the report, is stored on no item, and the families and adversaries it names carry none; it is used for sector classification and kept in the pulse's report record)
- One report record per pulse, as one MISP Event Report in the OTX day event, or in its `-reports` companion event once the day event holds more than `EDGEGUARD_MISP_EVENT_SPLIT_ABOVE` attributes (always on a baseline day): title, URL, full description, author, TLP, dates, revision, industries, targeted countries, tags, references, adversary, malware families, ATT&CK ids, CVE ids and the indicators (exactly the type and value pairs pushed to MISP for the pulse; at most `EDGEGUARD_REPORT_MAX_INDICATORS`, 2,000, with the exact count); a record whose push fails waits on `report_pending` ([COLLECTORS.md § Report records](COLLECTORS.md#report-records)); the MISP → Neo4j sync writes each record bound to EdgeGuard as one `ThreatReport` node ([KNOWLEDGE_GRAPH.md § Report nodes](KNOWLEDGE_GRAPH.md#report-nodes))
- An amber, amber+strict or red pulse, or one without a known TLP, puts no copy of its name, tags, references or targeted countries on its indicators: that text stays in its report record (MISP distribution 0, this organisation only)
- The pulse's lists (tags, references, ATT&CK ids, targeted countries, industries) reach its items as its report record holds them, without blank items (OTX answers some pulses' tags or references as `[""]`)

**How classified:**
- The whole pulse — name, tags, description, indicators — searched for keywords (hospital, scada, bank, etc.); the sectors found apply to every item of the pulse
- OTX's own `industries` classification added to them (the whole name, case ignored: Energy, Utilities, Oil, Gas, Petroleum → `energy`; Finance, Financial, Financial Services, Banking, Insurance, Investment, Investments → `finance`; Healthcare, Health, Medical, Pharmaceutical, Pharmaceuticals, Pharmacy → `healthcare`; `config.OTX_INDUSTRY_ZONE_ALIASES`; Government, Transportation and the other industries map to no sector). These are the report's statement of the sectors its campaign targets: an indicator's, actor's or malware's `TARGETS` link to such a sector carries `otx_industries` (0.6), a sector only the keywords found `zone_classification` (0.5)
- Word boundary matching prevents false positives

---

### 2. SSL Blacklist (abuse.ch)
**Items:** the whole blacklist (10,964 rows on 2026-10-12), at most `EDGEGUARD_SSLBL_MAX_PER_RUN` (20,000) per run | **Zone Distribution:** Global (all 10,964 rows on 2026-10-12, see Method 2 below)

| Attribute | Value |
|-----------|-------|
| URL | https://sslbl.abuse.ch/blacklist/sslblacklist.csv |
| Format | CSV |
| Auth | None (public) |
| Update | Daily |
| Classification | Keyword detector on the listing reason (Global in practice; no malware family is mapped to a sector) |

**What we get:**
- SSL certificate SHA1 fingerprints, stored as MISP `x509-fingerprint-sha1` attributes and `x509-fingerprint-sha1` Indicators
- Listing reason (for example `Dridex C&C`), written to MISP verbatim with its role (`threat_type`: `botnet_cc` for "C&C", `payload_delivery` for "malware distribution") and its family part (`listing_family`, the list's own label, which may name an actor or a product; none for a category word such as "Malware C&C" or "Ransomware C&C" and for a word the list uses for a kind of server such as "Spambot C&C") kept apart, and the certificate's page as `reference`; all four are properties of the certificate's SSL Blacklist `SOURCED_FROM` edge. No `malware_family` is emitted and no graph link is made from the listing family ([COLLECTORS.md § 7](COLLECTORS.md#ssl-blacklist-what-reaches-the-graph))

**How classified:**
- Keyword detector on the listing reason; no malware family is mapped to a sector by name (Method 2 below), so the rows are tagged Global

**Per-run cap:** each run, daily or baseline, reads the whole blacklist, because the stored copy of a certificate a run leaves out is not refreshed and ages while the list still names it. The cap `EDGEGUARD_SSLBL_MAX_PER_RUN` (default 20,000, about twice the list) covers the whole list; a run whose list is longer keeps the newest by `Listingdate` and logs a warning ([COLLECTORS.md § 7](COLLECTORS.md#7-finance-feed-collector)).

---

### 3. URLhaus
**Items:** the URLs of the `recent.csv` export, those added in the past 30 days (280,166 on 2026-12-27, about 9,000 a day on average), at most `EDGEGUARD_URLHAUS_MAX_PER_RUN` (100,000) per run | **Zone Distribution:** Global 100%

| Attribute | Value |
|-----------|-------|
| URL | `https://urlhaus-api.abuse.ch/v2/files/exports/<AUTH-KEY>/recent.csv` |
| Format | CSV |
| Auth | The abuse.ch Auth-Key (`THREATFOX_API_KEY`, https://auth.abuse.ch/) in the URL path; without it the task is skipped (`missing_abusech_key`), HTTP 401/403 → skipped (`urlhaus_auth_denied`). The key is redacted in every log line and error, the HTTP library's DEBUG records included |
| Update | Daily |
| Classification | ✅ `detect_zones_from_text()` on threat names and tags |

**Per-run cap:** the daily run reads the whole export and keeps the newest `EDGEGUARD_URLHAUS_MAX_PER_RUN` URLs by `dateadded` (default 100,000, about the last five days on 2026-12-27), so that no day's URLs are missed. A first run, or one after a longer gap, leaves out the older ones and logs a warning with their number; `0` collects them all. ThreatFox (the IOCs of the last 7 days, the most `get_iocs` serves; 7,398 on the 730-day baseline of 2026-10-13) has the same rule with `EDGEGUARD_THREATFOX_MAX_PER_RUN` (default 10,000), newest by `first_seen` ([COLLECTORS.md § 8](COLLECTORS.md#8-global-feed-collector)).

**What we get:**
- Malware distribution URLs
- Threat type (`malware_download`, `c2`), the feed's tags (the CSV's comma string, split: `feed_tags`), the reporter and the URLhaus entry page (`reference`) on the URL's URLhaus `SOURCED_FROM` edge; the entry id as `source_refs` (`urlhaus:<id>`)
- The URL status (`online` / `offline`) as of the first report (`url_status` with `values_as_of` on the edge; the Indicator's `url_status` follows the edge) and the last-online date (`Indicator.last_online`)

**How classified:**
- `detect_zones_from_text()` is called on threat names and tags to determine zone

---

### 4. CISA KEV (Known Exploited Vulnerabilities)
**Items:** 500 | **Zone Distribution:** Global 46%, Healthcare 29%, Energy 16%, Finance 10%

| Attribute | Value |
|-----------|-------|
| URL | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` (`CISACollector.base_url` in `src/collectors/cisa_collector.py`) |
| Format | JSON |
| Auth | None (public) |
| Update | Every 4 hours (`edgeguard_medium_freq` → `collect_cisa`) and baseline |
| Classification | Keyword detector on vendor, product and short description |

**What we get:**
- CVE IDs
- Vendor/product names
- Description (CISA's short description, whole in MISP)
- Date added to KEV
- Known ransomware campaign use (`known_ransomware_use` on the `CVE` node; no CVSS score is derived from it — the catalogue carries none, and the node's score comes from its CVSS sub-nodes)
- CISA's notes (vendor advisory and patch URLs), CWE ids and the forensic-triage flag of BOD 26-04 (`Yes` on 97 of 1,769 entries on 2026-11-06), in MISP (`NVD_META`: `cisa_notes`, `cisa_cwes`, `cisa_forensic_triage`); on the `CVE` node, KEV's record sets `cisa_short_description` (at most 500 characters), `cisa_notes` (at most 1,200, cut after a `;`), each with a `_truncated` flag, `cisa_cwes`, `cisa_forensic_triage`, `cisa_vendor_project` and `cisa_product`, and removes what CISA withdrew ([KNOWLEDGE_GRAPH.md](KNOWLEDGE_GRAPH.md#cve-source-facts))

**How classified:**
- Vendor, product and short description searched for sector keywords

**Scope:** every run, the baseline and the run every 4 hours, takes the **whole catalogue** (1,748 entries on 2026-10-16), not only the entries added within a window: a KEV entry is a CVE known to be exploited, so its age is no reason to leave it out (Log4Shell, added to the catalogue in 2021-12, lies outside a 730-day window). `EDGEGUARD_KEV_BASELINE_WHOLE_CATALOGUE=false` applies the `dateAdded` window of the baseline length instead; an entry outside it is then neither added nor edited, so it follows no revision, and where NVD's record (the NVD KEV sweep) alone gives its KEV fields, that record only fills them on the `CVE` node. `EDGEGUARD_CISA_INCREMENTAL_DAYS` is not read.

**Revisions:** CISA revises entries in place (26 ransomware uses Unknown → Known, a moved due date and an extended description between 2026-05-22 and 2026-10-16, all on entries older than 30 days) and publishes no per-entry modification date. Every run therefore compares each catalogue entry with EdgeGuard's stored MISP copy: a CVE MISP lacks is added, a copy that differs is edited in place (its `NVD_META` and tags, `ransomware:known` included), so MISP holds CISA's latest statement and the sync carries it to the `CVE` node, whose four KEV fields the KEV record owns. At most `EDGEGUARD_KEV_MAX_EDITS_PER_RUN` (500) edits per run, the rest on the next run; `EDGEGUARD_KEV_UPDATE_EXISTING=false` adds new entries only. An entry removed from the catalogue is counted and logged, not removed. `notes`, `cwes` and `forensicTriage` are in MISP (`NVD_META`: `cisa_notes`, `cisa_cwes`, `cisa_forensic_triage`), so a change to them is an edit, and the sync sets them on the `CVE` node (`cisa_notes`, `cisa_cwes`, `cisa_forensic_triage`, [KNOWLEDGE_GRAPH.md](KNOWLEDGE_GRAPH.md#cve-source-facts)). Details: [COLLECTORS.md § 3](COLLECTORS.md#revisions-every-run-compares-the-catalogue-with-misp).

---

### 4b. CISA ICS Advisories (CSAF 2.0) — on by default
**Items:** one `vulnerability` per CVE (the advisories that name one CVE are merged into one item); ~900 advisories on a 730-day baseline | **Zone:** source-asserted by CISA, not keyword-detected

| Attribute | Value |
|-----------|-------|
| URL | `https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/OT/white/` (`index.txt`, `changes.csv`, `<year>/<advisory>.json`) — per `src/collectors/cisa_ics_collector.py` |
| Format | CSAF 2.0 JSON, one file per advisory (`ICSA-*`, `ICSMA-*`) |
| Auth | None (public GitHub raw); TLP:WHITE |
| Update | Daily (`edgeguard_daily` → `collect_cisa_ics`) and baseline tier 2; skipped when `EDGEGUARD_ENABLE_CISA_ICS=false` |
| Classification | ✅ Fixed table on the advisory's `"Critical infrastructure sectors"` note: `Energy → energy`, `Healthcare and Public Health → healthcare`, `Financial Services → finance`; other sectors contribute nothing; `global` only when no sector maps |

**What we get:**
- CVE IDs with CWE, CVSS v3.x score/vector (→ `CVSSv31`/`CVSSv30` sub-nodes), and a description made of the advisory id and title and the vulnerability's summary note (whole in MISP; the graph holds at most 1,000 characters). A CSAF score block has no impact or exploitability sub-score, so the sub-node gets none. On a CVE NVD also describes, NVD's values hold: a sub-node NVD has asserted and NVD's lists (CWE, references) are only filled by CISA's record where they lack a value, whatever the order of the sync; `CVE.affected_products` holds NVD's CPE strings only and never CISA's product names. When NVD's record drops a CVSS version CISA also gives, CISA's next record sets that sub-node's values again
- Advisory id, title, cisa.gov URL, vendor and affected products
- One report record per advisory, an advisory without a CVE included, as one MISP Event Report: the advisory summary, sectors, countries deployed, vendor headquarters, TLP, dates, revision, vendors and products, and per CVE the whole note, the remediations (`vendor_fix`, `mitigation`, `no_fix_planned`, ...), the affected products and the CWE ([COLLECTORS.md § 12](COLLECTORS.md#advisory-report-records)); the MISP → Neo4j sync writes it as one `VulnerabilityAdvisory` node, linked to each CVE it names (`ADVISES_ON_CVE`, with the CVE's summary, remediation categories and affected product names) and to the sectors its products are deployed in (`STATES_DEPLOYMENT_SECTOR`)
- `initial_release_date` / `current_release_date` as source-truthful `first_seen` / `last_seen`
- The ids of every advisory that names the CVE (`advisory_ids`), CISA's own sector names (`ics_sectors`, all of CISA's sectors, not only the three mapped to zones, e.g. `Water and Wastewater Systems`) and the zones of each advisory (`advisory_zones`). MISPWriter carries the three in the attribute's `NVD_META` comment (CISA ICS records only), and the sync keeps them in the `raw_data` of the CVE's `SOURCED_FROM` edge to `cisa_ics`; each advisory becomes a record reference `cisa_ics:<advisory id>` (`r.source_refs`), which the STIX export links to its cisa.gov page. A sector link cites only the advisories whose sector note names that sector (the edge's `stated_refs`), not every advisory that names the CVE

**How classified:**
- Sector names come from CISA's own note in the advisory; the keyword detector is not used
- The sector says where the affected product is **deployed**, not who is targeted. On the graph it is a statement of CISA: the CVE's `AFFECTS` link to the sector carries the evidence label `advisory_sector` at confidence 0.9 (never a `TARGETS` link), while a sector EdgeGuard infers from text stays `zone_classification` at 0.5 (`src/sector_evidence.py`). The field is often broad: in the 2026-10-16 graph, 946 of the 955 CVEs CISA placed in finance also named energy and healthcare
- A CVE named by several advisories carries the union of their sectors, ids and references; its text, CVSS and products come from the newest advisory, so the result does not depend on the order of the advisories

**Per-run cap:** a daily run reads the advisories changed since its cursor (minus 24 h), oldest first, up to `EDGEGUARD_CISA_ICS_MAX_ADVISORIES_PER_RUN` (1,200) advisory files. `EDGEGUARD_INCREMENTAL_LIMIT` does not apply: it counts (advisory, CVE) items, and one advisory can name hundreds of CVEs (352 to 493 on five of the 1,030 advisories of the 2026-11-27 collection), so a limit of 200 would leave the advisories changed after a large one to later runs. An item limit set by `EDGEGUARD_MAX_ENTRIES` or an explicit baseline limit is reached at the end of an advisory, which keeps all of its items, and does not count the advisories changed at or before the cursor: after a run it stopped inside a group of advisories that share one change time, the next run reads the rest of that group uncounted, on top of the limit ([COLLECTORS.md § 12](COLLECTORS.md#12-cisa-ics-advisories-collector)).

**Safety:** own circuit breaker + rate limiter, per-file failures counted and skipped, baseline sanity floor (`EDGEGUARD_CISA_ICS_MIN_EXPECTED_ADVISORIES`, default 50) raises a transient error → task skipped + alert rather than a thin dataset. See [COLLECTORS.md §12](COLLECTORS.md#12-cisa-ics-advisories-collector).

---

### 4c. MalwareBazaar (abuse.ch) — flag-guarded
**Items:** one `sha256` indicator per sample; the recent export holds the samples of the last 48 hours (1,027 rows on 2026-10-12: 458 Mirai, 265 without a label; about 830 on 2026-10-24) and at most `EDGEGUARD_MALWAREBAZAAR_MAX_PER_RUN` (500) are pushed per run | **Zone:** `detect_zones_from_text()` on the family label (`global` when the label is `n/a`)

| Attribute | Value |
|-----------|-------|
| URL | `https://mb-api.abuse.ch/v2/files/exports/<AUTH-KEY>/recent.csv` — per `src/collectors/global_feed_collector.py` (`MalwareBazaarCollector`). The full export (all hashes, a v2 export with the Auth-Key, regenerated hourly) is the complete history and is not used |
| Format | CSV with `#` comment lines; columns `first_seen_utc, sha256_hash, md5_hash, sha1_hash, reporter, file_name, file_type_guess, mime_type, signature, clamav, vtpercent, imphash, ssdeep, tlsh` |
| Auth | The abuse.ch Auth-Key (`THREATFOX_API_KEY`) in the URL path, required (without it the task is skipped, `missing_abusech_key`); redacted in every log line and error, the HTTP library's DEBUG records included |
| Update | Daily (`edgeguard_daily` → `collect_malwarebazaar`) and baseline tier 2, only when `EDGEGUARD_ENABLE_MALWAREBAZAAR=true`; both read the recent export, so the history builds up over the daily runs |
| Classification | ✅ `detect_zones_from_text()` on `signature` |
| Terms | Free of charge for commercial and non-commercial use (https://bazaar.abuse.ch/faq/#tos) |

**What we get:**
- sha256 (the indicator)
- The sample's md5, sha1, file name (as the export gives it) and file type guess, in MISP as the `TF_META` keys `file_md5`, `file_sha1`, `file_name` and `file_type`, each only when the export gives it. The md5 and sha1 are the hash Indicator's `file_md5` and `file_sha1`, the file type the MalwareBazaar edge's `file_type`; the file name (a lure name) stays in MISP. The file type is also the item's tag (`TF_META.tags`, kept in the `raw_data` of the `SOURCED_FROM` edge)
- Family label (`signature`, "n/a" when unknown) → `malware_family` → `Indicator → Malware` `INDICATES` edges (`match_type = malware_family`), the same path as the ThreatFox family
- Reporter and the sample page URL (`reporter`, `reference` in `TF_META`), which the sync writes as `Indicator` properties; the MIME type is not stored
- `first_seen_utc` as source-truthful `first_seen` (tz-aware UTC)

**Selection:** labelled samples are kept before unlabelled ones, then the list is cut at the per-run cap (and at the regular collection limit when that is lower).

**Safety:** own circuit breaker + rate limiter; flag off or no `THREATFOX_API_KEY` → skipped status without an HTTP request; 401/403 → skipped (`malwarebazaar_auth_denied`); 429 after the Retry-After retries, 5xx and timeouts → transient error → task skipped + alert. See [COLLECTORS.md §13](COLLECTORS.md#13-malwarebazaar-collector).

---

### 5. MITRE ATT&CK
**Items:** the whole ATT&CK bundle whenever it changed: every technique, tactic, group, malware and tool, one item per graph node | **Zone:** N/A

| Attribute | Value |
|-----------|-------|
| URL | `https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json` (per `src/collectors/mitre_collector.py`); with `EDGEGUARD_ENABLE_MITRE_ICS=true` (default off) also `ics-attack/ics-attack.json` — ATT&CK for ICS (20.1: 118 techniques T08xx, 14 of them deprecated, 12 tactics, 14 groups, 26 malware), items stamped `attack_domain: ics`, ICS fetch failure isolated from the Enterprise ingest. An object's ATT&CK id is its `mitre-attack` id, else its `mitre-ics-attack` one (the only id of 19 deprecated ICS objects) |
| Format | STIX 2.1 JSON |
| Auth | None (public) |
| Update | Daily (`edgeguard_daily` → `collect_mitre`), only when the bundle changed (ETag, `EDGEGUARD_MITRE_CONDITIONAL_GET`); a baseline always downloads it; `EDGEGUARD_INCREMENTAL_LIMIT` does not apply (`EDGEGUARD_MAX_ENTRIES` does when set) |
| Classification | ❌ N/A - provides relationships |
| Terms | ATT&CK's terms of use (https://attack.mitre.org/resources/legal-and-branding/terms-of-use/; `LICENSE.txt` of the ATT&CK STIX repositories): a non-exclusive, royalty-free licence for research, development and commercial use, provided every copy reproduces MITRE's copyright designation and the licence. EdgeGuard copies ATT&CK's text into MISP (attribute comments), the graph (node descriptions, at most 500 characters) and its APIs and STIX export. Notice: "© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation." The MISP galaxy clusters MISP attaches to the ATT&CK attributes are MISP's (https://github.com/MISP/misp-galaxy, CC0 1.0 or BSD 2-Clause) |

**What we get:**
- Techniques and tactics
- Groups (threat actors, with their G ids), malware and tools (with their S ids)
- Descriptions (whole in MISP, with ATT&CK's markup, up to 8,000 characters; the graph holds at most 500, markup stripped)
- In MISP, as tags ([COLLECTORS.md § MISP tags](COLLECTORS.md#misp-tags)): every platform of techniques, malware and tools; the ATT&CK domains of each item; the aliases of groups, malware and tools; ATT&CK's own galaxy cluster tag beside the community one (malware and tools: `mitre-software` when the MISP has that galaxy, else `mitre-malware` / `mitre-tool`). MISP matches tag names without regard to case and reuses a tag it already holds, and its tags outlive event wipes, so on a MISP that already held them in lower case (earlier writes lower-cased the platforms of techniques) the platform tags come back in lower case (`platform:windows`); their values equal ATT&CK's without regard to case, and the graph keeps ATT&CK's spelling. The graph keeps the domain of techniques and tactics (`attack_domain`), every domain of groups, malware and tools (`attack_domains`), the platforms of techniques, malware and tools (`platforms`; ATT&CK's `None` is no platform) and each object's attack.mitre.org page (`attack_url`, derived from its id), and only MITRE's records set these ([KNOWLEDGE_GRAPH.md](KNOWLEDGE_GRAPH.md)). The aliases of groups, malware and tools (`aliases`) collect the `alias:` tags of every source's records, as the alias lists in [KNOWLEDGE_GRAPH.md](KNOWLEDGE_GRAPH.md) say. It takes nothing from the galaxy tags
- **Relationships** — the `uses` relationships as `EMPLOYS_TECHNIQUE` (group → technique, attribution), `IMPLEMENTS_TECHNIQUE` (malware or tool → technique, capability), `USES_MALWARE` and `USES_TOOL` (group → software); the sub-technique hierarchy as `SUBTECHNIQUE_OF` and each technique's tactics as `IN_TACTIC`

**How classified:**
- N/A - these are TTP entities, not sector-specific

---

### 6. NVD (National Vulnerability Database)
**Items:** 100 | **Zone Distribution:** Global 76%, Finance 10%, Energy 7%, Healthcare 7%

| Attribute | Value |
|-----------|-------|
| URL | https://services.nvd.nist.gov/rest/json/cves/2.0 |
| Format | JSON API |
| Auth | API key optional (free; without it requests are paced 6.5 s apart) |
| Update | Every 8 hours (`edgeguard_low_freq` → `collect_nvd`) and baseline |
| Classification | Keyword detector on the description and the CPE vendor/product text (`detect_zones_from_item`) |

**API constraints (collector behavior):** NVD CVE 2.0 requires **`pubStartDate` and `pubEndDate` together** when filtering by published date. Each request is limited to **at most 120 consecutive days**. The collector anchors the window on **now (UTC)**. **Incremental** runs read every CVE modified since a stored cursor (**`lastModStartDate` / `lastModEndDate`**, read in time slices of at most 120 days, one answer of up to 2,000 records each; without a cursor the last `EDGEGUARD_NVD_INCREMENTAL_DAYS` days, default 14). They add the CVEs MISP does not hold yet when these lie in the baseline's scope (published within `EDGEGUARD_BASELINE_DAYS`, on KEV, or named in `EDGEGUARD_NVD_EXTRA_CVE_IDS`), and they edit the MISP attribute of a CVE MISP holds when NVD's data for it changed. NVD's later analysis (CVSS, CPE, CWE, description, KEV fields) and rejections reach the graph, including data NVD withdrew (list values on CVE nodes whose only source is NVD, and CVSS sub-nodes only NVD asserted). Each request reads one time slice, so records NVD changes during the read are not skipped. A run makes at most `EDGEGUARD_NVD_MAX_PER_RUN` (5,000) MISP writes ([COLLECTORS.md § 2](COLLECTORS.md)) (see [CVE API](https://nvd.nist.gov/developers/vulnerabilities), [workflows](https://nvd.nist.gov/developers/api-workflows)). **Baseline** mode **splits** `[now − baseline_days, now]` into multiple ≤120-day publication windows. No age filter is applied after the fetch. **Known-exploited CVEs outside the windows:** after the windows, a baseline also fetches the NVD record of every CVE on CISA's KEV list (`hasKev`, about 1,700 records in one page; `EDGEGUARD_NVD_BASELINE_KEV_SWEEP`, default on) and of the CVE ids listed in `EDGEGUARD_NVD_EXTRA_CVE_IDS` (one request each), whatever their publication date. A failed supplementary request is logged and skipped, never fails the baseline. **NIST attribution:** This product uses data from the NVD API but is not endorsed or certified by the NVD.

**What we get:**
- CVE IDs
- Descriptions (whole in MISP; the graph holds at most 1,000 characters)
- NVD's analysis state, every reference with its tags, the CNA's vendor / product pairs, and who scored each CVSS metric with NVD's Primary / Secondary label for it (`scored_by` names the scorer; the label is NVD's as given), in MISP (`NVD_META`, [MISP_SOURCES.md](MISP_SOURCES.md#nvd_meta-cve-records)); on the `CVE` node `nvd_vuln_status`, `exploit_urls`, `patch_urls`, `advisory_urls` (with `_truncated` flags), `reference_urls` ranked by tag, `cna_vendors`, `cna_products` and `cwe_names`, and on each CVSS sub-node `scored_by` and `score_type` ([KNOWLEDGE_GRAPH.md](KNOWLEDGE_GRAPH.md#cve-source-facts)); the version ranges stay in MISP
- CVSS scores (including v4 when present); a CVE's `cvss_score` / `severity` come from its first CVSS in the order v3.1 → v3.0 → v2 → v4.0 (`cvss_version` names it), and a CVE without any CVSS has no score and severity `UNKNOWN`
- Attack vectors
- NVD's record status (`status`, `["active"]` or `["rejected"]`)
- CISA's SSVC decision points, which NVD relays from the CISA-ADP container of the CVE record (`metrics.ssvcV203`; CISA's Vulnrichment program): `ssvc_exploitation` (`none` / `poc` / `active`), `ssvc_automatable` (`yes` / `no`), `ssvc_technical_impact` (`partial` / `total`), with `ssvc_version` and `ssvc_timestamp` (the time of CISA's decision). They travel through MISP in `NVD_META` like the rest of the record and are set on the `CVE` node from NVD's record only; a decision CISA withdraws is removed. Compared on 2026-10-15 with the values read from CISA's Vulnrichment repository for 24 CVEs (4 records of `tests/fixtures/nvd_incremental_2026_10_14.json` and a random sample of 20 CVEs of the hosted graph): NVD had a decision for every one, the decision points were the same on all 24, and the timestamp on 22 (on the other 2, NVD gives the day only)

---

### 7. MISP (the staging hub, not a source)
MISP is the staging hub every collector pushes into (361,546 attributes after the first 730-day baseline, see above), not a source. `MISPCollector` is an optional path that no DAG runs ([COLLECTORS.md § 11](COLLECTORS.md#11-misp-collector)).

---

### 8. Feodo Tracker
**Items:** complete history (baseline): 7,980 rows merged to 7,607 servers, last seen online mostly in 2021–2023; 30-day list: 5 rows. Both downloads were last updated by abuse.ch on 2026-03-04 (checked 2026-10-12), so daily runs add nothing at present | **Zone:** Global (keyword detector on the family name; no family is hard-coded to a sector)

| Attribute | Value |
|-----------|-------|
| URL | `ipblocklist.csv` (C2s active in the last 30 days — regular runs); `ipblocklist_aggressive.csv` (complete history — baseline runs) |
| Format | CSV |
| Auth | None (public) |
| Update | Daily |
| Classification | Keyword detector on the malware family name (Global in practice) |

**What we get:**
- C&C server IPs
- Malware family (QakBot, BumbleBee, TrickBot, Emotet, Dridex, Pikabot) — carried to MISP and Neo4j, where it links the indicator to the `Malware` node (`INDICATES`)
- Last-online date as `Indicator.last_online` and as the source-reported last-seen time; every port, every family and the status as the run that first wrote the address read them, on the address's Feodo Tracker `SOURCED_FROM` edge (`ports`, `malware_families`, `c2_status` with `values_as_of`). Servers not seen online in the last 30 days are published at low confidence with the MISP detection flag cleared (see docs/COLLECTORS.md § 7)

**Per-run cap:** a run reports every server of the list it reads (the 30-day list daily, the complete history on a baseline), up to `EDGEGUARD_FEODO_MAX_PER_RUN` (default 15,000 servers, about twice the history). A run whose list is longer keeps the servers seen online most recently and logs a warning.

---

### 8b. FIRST EPSS (Exploit Prediction Scoring System) — post-sync enrichment
**Items:** ~385,000 rows per daily file; only `CVE` nodes already in the graph are updated | **Zone:** n/a (CVE properties, not new nodes)

| Attribute | Value |
|-----------|-------|
| URL | `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz` (the address FIRST documents; it redirects to the day's file; override `EPSS_URL`) — per `src/cve_feed_enrichment.py` |
| Format | gzip CSV, first line `#model_version:...,score_date:...`, header `cve,epss,percentile` (~2.7 MB) |
| Auth | None (public) |
| Update | FIRST publishes a file every day. The enrichment job `enrich_cve_epss` reads the current file after every Neo4j sync (`edgeguard_neo4j_sync`, daily at 03:00 UTC) and after the baseline, when `EDGEGUARD_ENABLE_EPSS=true` (default). The download is bounded by `EPSS_MAX_BYTES` (64 MiB) and `EPSS_DOWNLOAD_DEADLINE_SEC` (300 s) |
| Classification | n/a |

**What we get:**
- `CVE.epss_score` (probability of exploitation in the next 30 days, 0-1) and `CVE.epss_percentile`
- `CVE.epss_score_date` and `CVE.epss_model_version` (from the file's first line; a file without a score date is not used), `CVE.epss_updated_at` (the time of the write)

**How written:** only on `CVE` nodes that exist (`MATCH`, never `MERGE`); a node a partner created gets the shared-database marker `edgeguard_enriched` ([RESILMESH_INTEROPERABILITY.md § 3.4](RESILMESH_INTEROPERABILITY.md)). Once the whole file is written, a CVE whose EPSS is from an earlier file has left the feed (NVD rejected it, for example) and loses its EPSS properties; a run that matched fewer CVE nodes than half of those already scored does not clear, so neither a short file nor ids that fail to match after a format change wipe the scores. A feed failure (HTTP error, timeout, deadline, size cap, bad payload) is logged at ERROR and the job returns `skipped`: it never fails the DAG task. A database failure raises, before anything is cleared; the next run writes the whole file again.

**Why not through MISP:** EPSS is the one source EdgeGuard writes straight to Neo4j. It is a new score for every published CVE every day (about 385,000 rows), a measurement of the CVE rather than threat intelligence about it, and MISP would only hold a copy of it. No node or relationship is created, so there is no relationship provenance to record; the score date and model version on every scored node say which file the value came from.

**How classified:** n/a — no sector logic; properties only.

**Terms:** FIRST publishes the scores daily, free of charge and without registration; its EPSS pages state no licence or attribution requirement (checked 2026-10-15). The scores are generated by Empirical Security for FIRST.

---

### 9. AbuseIPDB
**Items:** the addresses of the blacklist (`abuseConfidenceScore` ≥ 90 requested), at most `EDGEGUARD_ABUSEIPDB_MAX_PER_RUN` (10,000) per run; the 730-day baseline of 2026-10-13 received 10,000 | **Zone:** keyword detector on the fields the answer carries (country code; ISP, usage type and domain when present)

| Attribute | Value |
|-----------|-------|
| URL | `https://api.abuseipdb.com/api/v2/blacklist` (per `src/collectors/abuseipdb_collector.py`) |
| Format | JSON API |
| Auth | API key (`ABUSEIPDB_API_KEY`; optional source, skipped without it) |
| Update | Daily (`edgeguard_daily` → `collect_abuseipdb`) and baseline tier 2 |
| Classification | ✅ `detect_zones_from_text()` on country code, ISP, usage type and domain |

**What we get:**
- IP addresses with AbuseIPDB's confidence score (`confidence_score` = score / 100; the 0-100 score itself as `abuse_confidence_score`, as of `values_as_of`), the address's country (`ip_country_code`, never a targeted country), both on the address's AbuseIPDB `SOURCED_FROM` edge, and `lastReportedAt` (the source-reported last-seen time; the endpoint gives no first-seen date)

**Plan limits and the per-run cap:** the collector makes at most one blacklist request per run: the daily run at most one, a baseline at most one more, and none when a run reuses the answer fetched earlier on the same UTC day (the free plan allows 5 blacklist requests per UTC day; the daily and the baseline runs share one cache key, [COLLECTORS.md § 5](COLLECTORS.md#5-abuseipdb-collector), "Blacklist quota and cached answer"). The cap `EDGEGUARD_ABUSEIPDB_MAX_PER_RUN` (default 10,000), not `EDGEGUARD_INCREMENTAL_LIMIT`, is that request's `limit`, because the stored copy of an address a run leaves out is not refreshed and ages while the blacklist still lists it; the cap changes the size of the answer, not the number of requests. 10,000 is the most one request returns on the free plan (`AbuseIPDBCollector.BLACKLIST_MAX_PER_REQUEST`), so a larger value has no effect until that ceiling is raised for a plan that returns more. AbuseIPDB chooses which addresses fill the request; an answer longer than the request keeps the addresses reported most recently. The live source key check uses the `check` endpoint (1,000 a day on the free plan), not the blacklist ([COLLECTORS.md § 5](COLLECTORS.md#5-abuseipdb-collector)).

---

### 9b. MITRE CWE list (reference data)
Not a collected source: a pinned copy of MITRE's CWE list gives the names of the CWE ids that NVD and CISA KEV name (`src/reference/cwe_names.json`, read by `src/cwe_names.py`; [COLLECTORS.md](COLLECTORS.md#cwe-names)). NVD's records carry the names in MISP; a CISA ICS record, whose `NVD_META` holds ids only, gets its names from the same list at sync, so `CVE.cwe_names` always names the node's `cwe` ([KNOWLEDGE_GRAPH.md](KNOWLEDGE_GRAPH.md#cve-source-facts)).

| Attribute | Value |
|-----------|-------|
| URL | `https://cwe.mitre.org/data/xml/cwec_latest.xml.zip` (downloaded once per list version by `scripts/build_cwe_names.py`, never by a run) |
| Version | CWE 5.0 of 2026-10-28: 1,415 names (984 weaknesses, 431 groupings) |
| Update | Only before a fresh baseline ([RUNBOOK.md](RUNBOOK.md#rebuilding-the-cwe-name-list)) |

**Terms:** CWE is free to use for research, development and commercial purposes under the CWE Terms of Use (<https://cwe.mitre.org/about/termsofuse.html>): a copy must reproduce MITRE's copyright designation and the licence. The reference file carries both (`notices.cwe`): "Copyright © 2006–2026, The MITRE Corporation. CWE, CWSS, CWRAF, and the CWE logo are trademarks of The MITRE Corporation." CWE is a trademark of The MITRE Corporation.

---

## Classification Methods

### Method 1: Keyword Matching
Used for: OTX, MISP, CISA KEV, NVD

```python
# Example: "hospital" → healthcare
# Word boundary prevents "his" matching in "hospital"
"hospital patient data" → healthcare ✓
"hospital information system" → healthcare ✓
```

### Method 2: Malware family through graph relationships (not keywords)
Used for: ThreatFox, URLhaus, Feodo Tracker, MalwareBazaar

No malware family is mapped to a sector by name, and no source is hard-coded to a sector: the keyword list deliberately excludes family names. A family reaches a sector through the graph (`Indicator -INDICATES-> Malware`, and the sectors of the campaigns and actors that use that malware). Feodo Tracker and SSL Blacklist rows are therefore tagged Global at collection time (measured 2026-10-12: all 7,980 Feodo rows and all 10,964 SSL Blacklist rows).

---

_Last updated: 2026-12-27_

## History

- 2026-12-27 — ThreatFox's cap is 30,000 (was 10,000): its 7-day window has held 11,783 to 18,544 IOCs since November.
- 2026-12-27 — The URLhaus export listed 280,166 URLs of the past 30 days, more than the cap of 100,000.
- 2026-12-19 — CISA KEV: the sync sets `cisa_notes`, `cisa_cwes` and `cisa_forensic_triage` on the `CVE` node (the revisions text said it did not yet); the feed URL row names `CISACollector.base_url`, not a line number. VirusTotal (sources table): only open-TLP hashes are looked up.
- 2026-11-28 — CISA ICS (§ 4b), per-run cap: `EDGEGUARD_INCREMENTAL_LIMIT` does not apply because a limit of 200 (advisory, CVE) items would leave the advisories changed after a large one to later runs (the text said the cursor would stay at that advisory, which an item limit no longer does); how an item limit set by `EDGEGUARD_MAX_ENTRIES` counts; the large advisories from the 2026-11-27 collection.
- 2026-11-28 — FIRST EPSS (§ 8b): the enrichment job reads FIRST's daily file after every sync, which now runs daily at 03:00 UTC (was every 72 hours).
- 2026-11-28 — CISA KEV (§ 4), NVD (§ 6), MITRE ATT&CK (§ 5), CWE list (§ 9b): the source facts MISP holds are node properties: KEV's texts, ids and names, NVD's analysis state, tagged URLs, CNA names and CVSS scorers, ATT&CK's platforms, domains and page URL; a CISA ICS record's CWE names come from the pinned list at sync.
- 2026-11-28 — SSL Blacklist, URLhaus, MalwareBazaar, Feodo Tracker and AbuseIPDB: the source's own facts are on its `SOURCED_FROM` edge (time-variant values as of `values_as_of`), the md5 and sha1 of a sample on the hash Indicator; the lure file name stays in MISP (the text said the sync did not read these keys).
- 2026-11-28 — Report nodes: the MISP → Neo4j sync writes each OTX report record as a `ThreatReport` node and each CISA ICS record as a `VulnerabilityAdvisory` node.
- 2026-11-28 — CISA ICS: the advisory's node links its CVEs (`ADVISES_ON_CVE`) and deployment sectors (`STATES_DEPLOYMENT_SECTOR`); `CVE.affected_products` holds NVD's CPE strings only.
- 2026-11-08 — MITRE ATT&CK (§ 5): the software galaxy tag (`mitre-software` when the MISP has it); an object's ATT&CK id from its `mitre-ics-attack` reference when it has no `mitre-attack` one (19 deprecated ICS objects); ATT&CK for ICS 20.1 counts; the casing MISP gives platform tags.
- 2026-11-08 — OTX: a defanged indicator value is refanged before the push, as MISP stores it; the report record lists exactly the pairs pushed to MISP (a URL repeated with another case of its host was listed twice); the pulse's lists reach its items without blank items.
- 2026-11-08 — CISA ICS Advisories is active by default (`EDGEGUARD_ENABLE_CISA_ICS` defaults to `true`; `false` turns it off): 11 active sources, 1 flag-guarded. OTX: one report record per pulse in MISP; the text of an amber, amber+strict or red pulse, or of one without a known TLP, stays off its indicators. MITRE ATT&CK (§ 5): whole descriptions, platforms, domains, aliases and ATT&CK's galaxy tags in MISP, and what the graph keeps of them. MalwareBazaar (§ 4c): the MISP keys of the sample's file facts (`file_md5`, `file_sha1`, `file_name`, `file_type`, which the sync does not read) and of the reporter and sample page; the MIME type is not stored. CISA ICS (§ 4b): the CVE description (advisory id and title, then the vulnerability's summary note) is whole in MISP; the graph holds at most 1,000 characters.
- 2026-11-07 — NVD and CISA KEV: the whole description in MISP; NVD's analysis state, tagged references, CNA vendor / product pairs and CVSS scorers, KEV's notes, CWE ids and forensic-triage flag in `NVD_META` (the KEV source notes said they were not stored); CVSS scorers named by `scored_by`, NVD's Primary / Secondary label kept as given; § 9b, the pinned MITRE CWE list and its terms of use.
- 2026-11-07 — CISA ICS: one report record per advisory in MISP.
- 2026-11-07 — MITRE ATT&CK (§ 5): the terms of use and MITRE's notice for the ATT&CK text EdgeGuard copies.
- 2026-11-07 — SSL Blacklist: the listing reason reaches MISP (verbatim, with its role and family part apart, and the certificate page); AbuseIPDB's score and the address's country, and Feodo Tracker's ports, families and status, are structured keys in MISP.
- 2026-11-02 — OTX: the per-run limit counts the pulses modified after the cursor, oldest first, and the overlap's re-reads are processed without counting; OTX returns the pulses newest-modified first, and the limit took the newest, so the cursor passed the older pulses of a window larger than the limit.
- 2026-11-02 — MITRE ATT&CK (overview row 4, § 5): a run pushes the whole bundle whenever it changed, every technique, tactic, group, malware and tool, one item per graph node, with the G and S ids of groups and software; the daily DAG collects it with an ETag check, and `EDGEGUARD_INCREMENTAL_LIMIT` does not apply; the relationships are listed by type, `USES_MALWARE`, `USES_TOOL`, `SUBTECHNIQUE_OF` and `IN_TACTIC` included (the section gave a periodic update of 500 items, 300 techniques, 100 threat actors and 100 malware, with 1,459 technique edges, and the overview about 300).
- 2026-11-02 — OTX: the per-run limit counts distinct pulses; a pulse a later page returned again was processed twice and took a slot of the limit.
- 2026-10-25 — URLhaus: the `recent.csv` export lists the URLs added in the past 30 days, about 2,100 a day on average on 2026-10-24 (the page gave about 1,130 a day, the rate of the keyless 30-day file). MalwareBazaar: the full export is a v2 export with the Auth-Key (the keyless `/export/csv/full/` answers HTTP 410).
- 2026-10-25 — URLhaus per-run cap: the ThreatFox count names its baseline (2026-10-13); it pointed to the URLhaus count, which is now the export of 2026-10-24.
- 2026-10-25 — URLhaus and MalwareBazaar read the abuse.ch v2 `recent.csv` exports with the Auth-Key (`THREATFOX_API_KEY`) in the URL path, because the keyless downloads (`downloads/csv_recent/`, `csv_top10k/`, `/export/csv/recent/`) answer HTTP 410 since 2026-10; the URLhaus export listed about 63,000 URLs on 2026-10-24 (the keyless 30-day file 34,003 on 2026-10-13), and `EDGEGUARD_URLHAUS_MAX_PER_RUN` is 100,000 (was 50,000), so the cap covers it again.
- 2026-10-23 — HC3 named as a public source that is not collected, not as a member-only feed; no DAG task calls the placeholder modules.
- 2026-10-18 — OTX: the sectors the pulse's own industries name are its statement (`otx_industries` on `TARGETS`); Financial Services, Investment(s), Pharmaceuticals, Pharmacy and Petroleum map to a sector.
- 2026-10-18 — Removed the procedures for data written by earlier versions (the project re-baselines after larger changes).
- 2026-10-17 — CISA ICS daily runs bounded by `EDGEGUARD_CISA_ICS_MAX_ADVISORIES_PER_RUN` (1,200 advisory files) instead of `EDGEGUARD_INCREMENTAL_LIMIT`, whose 200 (advisory, CVE) items stopped a run inside a large advisory and held the cursor there.
- 2026-10-17 — Sections aligned with the code: OTX every 30 minutes from a stored cursor with its page limits (it said on demand, 50 pulses per run); SSL Blacklist classified by the listing reason, which does not reach MISP; CISA KEV every 4 hours, with `notes` and `cwes` not stored in MISP; NVD key optional, every 8 hours, CPE text searched; MISP described as the staging hub; main text limited to current behaviour, with the change history (the 2026-03 notes included) in this section and data written by earlier versions in the appendix.
- 2026-10-16 — CISA ICS: one item per CVE with the newest advisory's text (the first item pushed won); advisory ids, CISA's sector names and per-advisory zones carried to the graph (the documented `ics_sectors` had never left the collector); sector links as `advisory_sector` statements at 0.9; no impact or exploitability sub-score (the collector sent 0.0); NVD's CVSS sub-nodes and lists hold whatever the sync order (the record merged last won).
- 2026-10-16 — CISA KEV: every run takes the whole catalogue (1,748 entries) and edits revised entries in place; `EDGEGUARD_CISA_INCREMENTAL_DAYS` (a 30-day window for incremental runs) retired.
- 2026-10-16 — Per-run caps for SSL Blacklist (20,000), Feodo Tracker (15,000) and AbuseIPDB (10,000; one blacklist request per run, reused within its UTC day; a 429 fails the task); their daily runs had been cut at `EDGEGUARD_INCREMENTAL_LIMIT` (200), so the stored copies of unreported entries aged while the lists named them.
- 2026-10-15 — ThreatFox and URLhaus read their whole window per run (caps 10,000 and 50,000); the daily cut at 200 had left about 80% of each day's URLhaus URLs uncollected.
- 2026-10-15 — FIRST EPSS enrichment (row 15, § 8b) and CISA's SSVC decision points from the NVD records added; OTX pulse descriptions no longer given to the pulse's families and adversaries; SSL Blacklist fingerprints stored as `x509-fingerprint-sha1` (they were file `sha1` hashes); no CVSS score derived from KEV ransomware use; NVD score rule and record status; measured volumes of the first 730-day baseline.
- 2026-10-14 — CISA KEV whole catalogue in baseline mode, the NVD KEV sweep and `EDGEGUARD_NVD_EXTRA_CVE_IDS`; NVD incremental runs by lastModified cursor; the sector time-range check removed (it had not fired on NVD's zone-less timestamps since v2026.3.28).
- 2026-10-12 — MalwareBazaar added as a flag-guarded source; CyberCure removed (its feed API answered HTTP 520 on every endpoint, it offers no paid or authenticated tier, and the collector produced zero events on the production instance, skipping silently on every run); member-only ISAC feeds not planned.
- 2026-10-10 — CISA ICS Advisories and ATT&CK for ICS added, both flag-guarded and off by default.
- 2026-04-26 — CISA KEV and MITRE ATT&CK URLs corrected to the files the collectors fetch (both pointed at non-existent pages).
- 2026-04-15 — MITRE TTP edges typed `EMPLOYS_TECHNIQUE` and `IMPLEMENTS_TECHNIQUE`, replacing one generic `USES` edge.
- 2026-03-28 — State recorded at the time: finance coverage low (4%; a ThreatFox API key and FS-ISAC proposed), URLhaus classified by `detect_zones_from_text()`, MITRE data without zone, MISP as a source holding 4 items; open questions on MISP versus direct collectors, FS-ISAC membership, URLhaus tag parsing and IOC validation.
