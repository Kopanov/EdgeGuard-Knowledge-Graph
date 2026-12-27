# Adding a new node label to EdgeGuard

This document is the **authoritative checklist** for introducing a new Neo4j
node label (e.g. `Sensor`, `Endpoint`, `Identity`) into EdgeGuard so it
participates in the deterministic-uuid contract from day one.

The typical mistake is adding a label to one source-of-truth list and
forgetting another. Two safeguards cover it:

1. **Invariant tests** in `tests/test_round26_invariants.py` automatically
   catch most omissions (missing constraint, mismatched merge-key dict, etc.).
2. **This checklist** documents the FULL set of touchpoints so a contributor
   doesn't even have to wait for the test to fail.

---

## TL;DR — the touchpoints

To add a label `Foo` with natural key `(field_a, field_b)`:

```
Identity and write
[ ]  1. _NATURAL_KEYS                  src/node_identity.py
[ ]  2. NEO4J_TO_STIX_TYPE             src/node_identity.py  (only if STIX-exported)
[ ]  3. _ALLOWED_NODE_LABELS           src/neo4j_client.py   (before 8 and 7: they are validated against it)
[ ]  4. UNIQUE constraint              src/neo4j_client.py — Neo4jClient.create_constraints
[ ]  5. n.uuid index                   src/neo4j_client.py — Neo4jClient.create_indexes
[ ]  6. Merge function                 src/neo4j_client.py — merge_foo / create_foo_node
[ ]  7. SECTOR_LABELLED_NODE_LABELS    src/sector_labels.py  (only if the label carries a `zone` list)
Counts and reports
[ ]  8. _STATS_NODE_LABELS             src/neo4j_client.py   (get_stats; with Source: NODE_COUNT_LABELS, the node gauge)
[ ]  9. get_stats per source / zone    src/neo4j_client.py   (count the label there, or leave it out on purpose)
[ ] 10. STATS_LABEL_ORDER              src/edgeguard.py      (`edgeguard stats`)
[ ] 11. get_neo4j_node_counts          src/health_check.py
[ ] 12. _QUALITY_CHECK_LABELS          dags/edgeguard_pipeline.py — check_neo4j_quality
[ ] 13. never-aging list               src/indicator_aging.py module docstring (only Indicator ages)
Tests and acceptance
[ ] 14. _REQUIRED_NODE_LABELS          tests/test_neo4j_client_guards.py
[ ] 15. EDGEGUARD_LABELS               scripts/verify_fresh_baseline.py (acceptance: the label is EdgeGuard's)
[ ] 16. _TLP_LABELS                    scripts/verify_fresh_baseline.py (only if the label carries `tlp`)
```

The invariant tests in `tests/test_round26_invariants.py` catch most omissions of 1–6 and a 7 or 8 that names a label missing from 3 ([What's pinned by tests](#whats-pinned-by-tests-vs-whats-manual)); no test catches a missing 7 ([Labels that carry a `zone` list](#labels-that-carry-a-zone-list)). Two cases need more than a list entry: a label whose own write sets sector labels must also remove the stale ones ([Labels that set their own sector labels](#labels-that-set-their-own-sector-labels)), and a label whose `SOURCED_FROM` edges are not a source's items must stay out of the delivery counts ([Labels whose SOURCED_FROM edges are not items](#labels-whose-sourced_from-edges-are-not-items)).

> **No backfill step:** EdgeGuard is pre-release; no production graph carries
> Foo nodes without a uuid. The `merge_foo` write-time MERGE stamps `n.uuid` and
> every edge MERGE in `src/build_relationships.py` / `src/neo4j_client.py`
> stamps `r.src_uuid` / `r.trg_uuid` at write time, so a fresh baseline rerun
> fully populates a new label's nodes and edges; no uuid backfill script exists.

---

## Detailed steps

### 1. Add to `_NATURAL_KEYS`

`src/node_identity.py`:

```python
_NATURAL_KEYS: Dict[str, Tuple[str, ...]] = {
    # ... existing entries ...
    "Foo": ("field_a", "field_b"),  # new label
}
```

This is the **single source of truth** for "what counts as a uuidable node."
Every other site below derives its behavior from this one entry.

### 2. Add to `NEO4J_TO_STIX_TYPE` (only if STIX-exported)

`src/node_identity.py`:

```python
NEO4J_TO_STIX_TYPE: Dict[str, str] = {
    # ... existing ...
    "Foo": "indicator",  # or whatever STIX type Foo maps to
}
```

If the label is **internal-only** (e.g. `Source`, `Alert`, CVSS sub-nodes,
`User`), use a custom prefix: `"Foo": "x-edgeguard-foo"`. The `x-edgeguard-`
prefix is the EdgeGuard convention for non-standard STIX SDO types.

If you skip this step entirely, the canonicalization falls back to
`"foo:..."` (lowercased label name) — deterministic but no STIX parity.
Acceptable for labels that genuinely have no STIX counterpart.

### 3. Add to `_ALLOWED_NODE_LABELS`

`src/neo4j_client.py`:

```python
_ALLOWED_NODE_LABELS = frozenset({
    # ... existing ...
    "Foo",
})
```

This list is the security guardrail for `_validate_label()`. Without the
entry, any Cypher query that tries to MERGE on `Foo` will raise
`ValueError: Cypher injection guard: 'Foo' is not an allowed node label. Allowed: [...]`.

### 4. Add a UNIQUE constraint

`src/neo4j_client.py` → `Neo4jClient.create_constraints`:

```python
constraints = [
    # ... existing ...
    "CREATE CONSTRAINT foo_key IF NOT EXISTS FOR (n:Foo) REQUIRE (n.field_a, n.field_b) IS UNIQUE",
]
```

The constraint fields MUST exactly match `_NATURAL_KEYS["Foo"]`. Without
this, two concurrent MERGEs on the same `(field_a, field_b)` can create
duplicate nodes. `test_every_natural_key_label_has_a_unique_constraint`
catches this.

Exception (shared-database contract): a label of the ResilMesh /
CRUSOE data model whose key recurs legitimately in partner data gets no
constraint, because a UNIQUE constraint would make the partner's own writes
fail. Add it to `SHARED_LABELS_WITHOUT_UNIQUE_CONSTRAINT` in
`src/neo4j_client.py` (`Device`, `NetworkService`, `SoftwareVersion`,
`Application`, `Role`, `User`, `Vulnerability`) instead of writing a
`CREATE CONSTRAINT`. It keeps its `_NATURAL_KEYS` entry; `create_constraints`
drops a constraint an older build declared on it, so a database that holds one
converges without manual DDL, and the invariant test skips the label and fails
if a constraint is declared for it. The six partner names are dropped by name
(`DROP CONSTRAINT <name> IF EXISTS`); a constraint name another system may
reuse is dropped only in a shape EdgeGuard declared under it
(`src/constraint_shapes.py`, `OBSOLETE_CONSTRAINT_SHAPES`), as
`vulnerability_key` is. To change the key of a constraint, add its old shape
under its name there: the schema setup then drops the old one and creates the
new one, and never drops the live key (a drop by name would rebuild it at every
startup, with no uniqueness in between).

### 5. Add a uuid index

`src/neo4j_client.py` → `Neo4jClient.create_indexes`:

```python
indexes = [
    # ... existing ...
    "CREATE INDEX foo_uuid IF NOT EXISTS FOR (n:Foo) ON (n.uuid)",
]
```

Required for cloud-side `MATCH (n:Foo {uuid: $u})` to be O(1). Without it,
delta-sync MATCH-by-uuid is O(|Foo|) — fine on small graphs, painful at
scale.

### 6. Write the merge function

`src/neo4j_client.py`:

```python
def merge_foo(self, data: dict) -> bool:
    """MERGE a Foo node, stamping deterministic n.uuid."""
    a = data.get("field_a")
    b = data.get("field_b")
    if not a or not b:
        logger.error("merge_foo: missing natural-key fields")
        return False
    node_uuid = compute_node_uuid("Foo", {"field_a": a, "field_b": b})
    query = """
    MERGE (n:Foo {field_a: $field_a, field_b: $field_b})
    ON CREATE SET n.uuid = $node_uuid, n.edgeguard_managed = true
    ON MATCH SET n.edgeguard_enriched = CASE WHEN n.edgeguard_managed = true THEN n.edgeguard_enriched ELSE coalesce(n.edgeguard_enriched, true) END
    SET n.last_updated = datetime(),
        n.uuid = coalesce(n.uuid, $node_uuid)
    """
    try:
        with self.driver.session() as session:
            session.run(
                query,
                field_a=a,
                field_b=b,
                node_uuid=node_uuid,
                timeout=NEO4J_READ_TIMEOUT,
            ).consume()
        return True
    except Exception as e:
        logger.error(f"merge_foo failed: {e}")
        return False
```

**Critical contract checklist for the merge function** (each pinned by a
test):

- The dict passed to `compute_node_uuid` MUST contain exactly the fields
  in `_NATURAL_KEYS["Foo"]` — no more, no less. Caught by
  `test_merge_key_dict_matches_natural_keys_for_every_helper`.
- The Cypher MERGE WHERE clause MUST bind the same fields.
- `ON CREATE SET n.uuid = $node_uuid` — stamp on creation.
- `SET n.uuid = coalesce(n.uuid, $node_uuid)` — defensive idempotency.
- `ON CREATE SET n.edgeguard_managed = true` and, verbatim, the
  `_enriched_on_match_clause("n")` ON MATCH clause (shared-database
  contract): the marker says EdgeGuard created the node, the ON MATCH clause
  marks a node another system created first as `edgeguard_enriched`. A node
  without the marker is left out by `--edgeguard-only` cleanup and the REST
  and GraphQL readers. Caught by
  `tests/test_shared_db_ownership.py::TestMarkerOnCreatePathOnly::test_every_node_merge_stamps_managed_on_create_and_enriched_on_match`.
- `session.run(query, ..., timeout=NEO4J_READ_TIMEOUT)` — never omit the
  timeout. Caught by `test_every_session_run_has_explicit_timeout`.
- Read the result inside the `try` (`.consume()` or `.single()`) so an
  execution error reaches the `except`. Caught by
  `tests/test_neo4j_write_results.py::TestNoWriteResultIsDiscarded`.
- Refuse to MERGE on missing natural-key fields (return `False`, not
  silently fall through). The invariant: every node in the graph has a
  valid uuid.

### Counts, CLI, health check and the DAG's quality check (8–13)

`_STATS_NODE_LABELS` in `src/neo4j_client.py` lists the labels `get_stats` counts one by one; with `Source` it
is `NODE_COUNT_LABELS`, which `count_nodes_by_label` counts for the `edgeguard_neo4j_nodes` gauge. Both go
through `_validate_label`, so the label must already be in `_ALLOWED_NODE_LABELS` (step 3): otherwise
`count_nodes_by_label` raises (no node gauge for any label) and `apply_sector_labels` aborts its loop. A
module-level assert and `tests/test_round26_invariants.py` pin `NODE_COUNT_LABELS` and
`SECTOR_LABELLED_NODE_LABELS` inside `_ALLOWED_NODE_LABELS`.

`get_stats` also counts nodes per source and per zone over every label (`by_source`, `by_zone`,
`multi_zone_count`). Decide whether the label belongs there: the report labels are left out, because those
counts count items and a report node per pulse would double them.

`edgeguard stats` prints the labels of `STATS_LABEL_ORDER` (`src/edgeguard.py`), which
`tests/test_report_label_touchpoints.py` keeps equal to `_STATS_NODE_LABELS` plus `Sources`. The health check
(`health_check.get_neo4j_node_counts`) and the DAG's `check_neo4j_quality` (`_QUALITY_CHECK_LABELS`, pinned by
`tests/test_neo4j_quality_check_task.py`) name their labels explicitly. If the label never ages, add it to the
never-aging list of `src/indicator_aging.py` and write no lifecycle property (`active`, `retired_at`, `aging_*`)
on it.

### Tests and acceptance (14–16)

`tests/test_neo4j_client_guards.py` pins `_ALLOWED_NODE_LABELS` against `_REQUIRED_NODE_LABELS`; add the label
there. The acceptance script (`scripts/verify_fresh_baseline.py`) judges EdgeGuard's labels by
`EDGEGUARD_LABELS` and the TLP of every label in `_TLP_LABELS`; `tests/test_verify_fresh_baseline.py` pins both
lists. A label with its own invariants gets its own checks (the report labels: checks 17a–17h and 17u,
`src/report_graph_checks.py`).

---

## Validation: run the invariant tests

Before opening a PR with the new label, run:

```bash
.venv/bin/python -m pytest tests/test_round26_invariants.py tests/test_shared_db_ownership.py tests/test_neo4j_write_results.py -v
.venv/bin/python -m pytest tests -k test_every_session_run_has_explicit_timeout -v
```

If any test fails, the message tells you which touchpoint is missing.
Fix that, re-run, and repeat until every test passes.

For end-to-end uuid parity (Neo4j ↔ STIX), also run:

```bash
.venv/bin/python -m pytest tests/test_node_identity.py -v
```

If your label has STIX parity (step 2), add it to the
`test_neo4j_uuid_equals_stix_sdo_id_uuid_portion` parametrize list so
parity is pinned.

---

## Special cases

### Composite natural keys

Labels with multi-field keys (e.g. `Indicator: (indicator_type, value)`;
`User: (username, domain)` and `NetworkService: (port, protocol)` are
composite too but, as partner-owned labels, carry no constraint) work
identically — just list both fields in `_NATURAL_KEYS` and the constraint:

```python
"CREATE CONSTRAINT foo_key IF NOT EXISTS FOR (n:Foo) REQUIRE (n.field_a, n.field_b) IS UNIQUE",
```

Order doesn't matter for the constraint, but the dict order in
`_NATURAL_KEYS` MUST match the order used in `compute_node_uuid` calls
across the codebase. The canonicalization sorts keys alphabetically (see
`canonical_node_key`) so the resulting uuid is order-independent in
practice.

### Composite-key default-value normalization

If your composite key has a field that may be `None` / `""` / missing
(like `User.domain`), normalize to a single canonical form BEFORE calling
`compute_node_uuid`. Example:

```python
domain = data.get("domain") or "default"  # collapses None / "" / missing
node_uuid = compute_node_uuid("Foo", {"username": username, "domain": domain})
```

Otherwise three different callers (missing key, explicit None, explicit "")
each produce a DIFFERENT uuid for the same logical entity. `User` normalizes
its domain this way, pinned by
`test_merge_resilmesh_user_normalizes_domain_none_and_empty`.

### Labels with no STIX equivalent

Use a custom STIX prefix (`x-edgeguard-foo`) to keep the uuid deterministic
without claiming STIX standards compatibility. Examples in the codebase:
`Source`, `Alert`, `CVSSv2`, `CVSSv30`, `CVSSv31`, `CVSSv40`, `User`.

### Labels that auto-CREATE inside other queries

If your label is auto-CREATEd inside someone else's MERGE (e.g. `Sector`
nodes are auto-created by the link compiler,
`link_compiler._sector_merge`; the sync also creates them when it
connects, `Neo4jClient.ensure_sectors`), you need to either:

1. Pre-compute a Python dict of `{key: uuid}` and embed as a Cypher CASE
   expression literal (the `link_compiler._sector_uuids` pattern), OR
2. Pass the uuid as a Cypher parameter at every MERGE site.

Don't try to `compute_node_uuid` inside Cypher — UUIDv5 is not available
as a Cypher function.

### Labels that carry a `zone` list

A label whose nodes carry `zone` gets its sector labels (`:Finance`,
`:Healthcare`, `:Energy`) only when `SECTOR_LABELLED_NODE_LABELS` in
`src/sector_labels.py` lists it: `Neo4jClient.apply_sector_labels` labels
those kinds after every sync, and the acceptance check
`sector_labels_follow_zones` checks only those kinds. No test fails when the
entry is missing.

### Labels that set their own sector labels

`apply_sector_labels` only adds sector labels. A label whose zones can shrink and whose write sets the labels
itself must also remove a label its zones no longer give, on its own nodes only (`edgeguard_managed`):
`build_campaign_nodes` does it for `Campaign` (`CAMPAIGN_SECTOR_LABELS_CYPHER`), and
`Neo4jClient.merge_reports_batch` for `ThreatReport`, one `FOREACH` pair per sector label. Otherwise
`sector_labels_follow_zones` fails on the stale label. A cloud copy needs the same removal
([CLOUD_SYNC.md](CLOUD_SYNC.md)).

### Labels whose SOURCED_FROM edges are not items

The baseline postcheck's delivery check (INV-6) and the acceptance checks `cisa_ics_source_present` and
`default_sources_delivered` judge a source by the `SOURCED_FROM` edges of its items
(`graph_shape_checks.SOURCE_SOURCED_FROM_QUERY`, column `item_sourced_from`). A label with one edge per source
record rather than per item (the report labels: one edge per OTX pulse or CISA ICS advisory) must be left out
of that count, or its edges would hide lost items (one advisory edge per record hides the loss of several CVE
edges of that advisory). Add it to the `NOT n:...` filter there (and to `report_sourced_from` or its own column).

---

## What's pinned by tests vs. what's manual

| Touchpoint | Caught automatically by | Manual check needed? |
|---|---|---|
| 1. `_NATURAL_KEYS` | None directly — but downstream tests fail if missing | Yes |
| 2. `NEO4J_TO_STIX_TYPE` | `test_neo4j_to_stix_type_map_is_frozen_for_threat_intel_core` | Yes for STIX parity |
| 3. `_ALLOWED_NODE_LABELS` | None — but every MERGE call validates label | Yes |
| 4. UNIQUE constraint | `test_every_natural_key_label_has_a_unique_constraint` | No |
| 5. uuid index | None — but cloud-side O(n) MATCH at scale flags it | Yes |
| 6. Merge function | `test_merge_key_dict_matches_natural_keys_for_every_helper` (key match) + `test_every_session_run_has_explicit_timeout` (timeout) + `test_every_node_merge_stamps_managed_on_create_and_enriched_on_match` (ownership marker) + `TestNoWriteResultIsDiscarded` (result read) | Partial |
| 7. `SECTOR_LABELLED_NODE_LABELS` (labels with a `zone` list) | None (only its subset of `_ALLOWED_NODE_LABELS`: `tests/test_round26_invariants.py`) | Yes |
| 8. `_STATS_NODE_LABELS` | its subset of `_ALLOWED_NODE_LABELS` (`tests/test_round26_invariants.py`, module assert) | Yes |
| 9. `get_stats` per source / zone | None | Yes |
| 10. `STATS_LABEL_ORDER` | `tests/test_report_label_touchpoints.py` (equal to `_STATS_NODE_LABELS` + `Sources`) | No |
| 11. `get_neo4j_node_counts` | None | Yes |
| 12. `_QUALITY_CHECK_LABELS` | `tests/test_neo4j_quality_check_task.py` (the list the test expects) | Yes |
| 13. never-aging list | None | Yes |
| 14. `_REQUIRED_NODE_LABELS` | `tests/test_neo4j_client_guards.py` | Yes |
| 15–16. `EDGEGUARD_LABELS`, `_TLP_LABELS` | `tests/test_verify_fresh_baseline.py` (the lists the test expects) | Yes |

The "manual check needed" items are candidates for further invariant
tests.

---

### Unicode-safe natural keys

If your new label's natural key is a free-form **string** field (e.g.
`name`, `tag`, `label`), apply the same `_ZERO_WIDTH_AND_BIDI_TRANSLATE`
+ `unicodedata.normalize("NFKC", ...)` + `.strip().lower()` ordering
that `is_placeholder_name` in `src/node_identity.py` uses. Without
this, an attacker (or buggy upstream feed) can MERGE distinct nodes
that look identical to the operator (`"Conti"` vs `"Conti​"` with a
zero-width space). The 37-character `_ZERO_WIDTH_AND_BIDI_CHARS` filter
is the single source of truth — see `src/node_identity.py`
(`_ZERO_WIDTH_AND_BIDI_CHARS`, `is_placeholder_name`).

For natural keys that are NOT free-form strings (`mitre_id`, `cve_id`,
`source_id`, integer `port`, IP address) — no canonicalization needed,
the input shape already constrains the value space.

---

_Last updated: 2026-12-27_

## History

- 2026-12-27 — The ON MATCH clause leaves `edgeguard_enriched = false` as it is.
- 2026-12-23 — `Sector` nodes of sector links are auto-created by the link compiler only.
- 2026-11-28 — Changing a constraint's key: add the old shape to `OBSOLETE_CONSTRAINT_SHAPES`; never drop a live key by name.
- 2026-11-28 — Shared labels: `Vulnerability` joins them; an old constraint whose name another system may reuse is dropped by shape (`src/constraint_shapes.py`).
- 2026-11-28 — The checklist names 16 touchpoints (the report labels `ThreatReport` and `VulnerabilityAdvisory` showed nine more than the seven listed): the stats labels after `_ALLOWED_NODE_LABELS`, the per-source and per-zone counts, the CLI, health check and DAG quality-check lists, the never-aging list, the guard test and the acceptance lists; plus the removal of stale sector labels by a label that sets its own, and the delivery counts a label with one `SOURCED_FROM` edge per source record must stay out of.
- 2026-11-02 — A label with a `zone` list is added to `SECTOR_LABELLED_NODE_LABELS` (touchpoint 7, no test catches its omission), so that `apply_sector_labels` gives its nodes their sector labels and `sector_labels_follow_zones` checks them; the checklist named six touchpoints.
- 2026-10-17 — Main text restated as a guide to current behaviour; change history moved to this section.
- 2026-10-17 — The merge template and checklist follow the shared-database contract (`ON CREATE SET n.edgeguard_managed = true` and the `_enriched_on_match_clause` ON MATCH clause) and read the write result (`.consume()`), each with its test; step 4 names the partner-owned labels without a constraint; the validation step runs the ownership, write-result and timeout tests; the label-guard message, the 37-character filter and the `Sector` MERGE sites match the code.
- 2026-04-26 — The contract is six touchpoints (step 7, the edge backfill, was dropped with the backfill script); the "Unicode-safe natural keys" subsection was added for labels keyed on free-form strings.
- 2026-04-18 — `scripts/backfill_node_uuids.py` and its `EDGES_TO_BACKFILL` list were deleted, because every edge MERGE stamps `r.src_uuid` / `r.trg_uuid` at write time and a fresh baseline replaces migration.
- 2026-04-17 — First version of the checklist, written because the same omission (a label added to one source-of-truth list but not another) recurred during the per-node uuid work, which also found `User` nodes whose missing, null or empty domain gave different uuids.
