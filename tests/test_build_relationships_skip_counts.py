"""What ``build_relationships`` counts and logs (2026-11-02).

* The technique steps translate a revoked ATT&CK id before they match it. The six ``[SKIP]`` counts
  re-bound the UNWIND variable to the translated id (``UNWIND x AS tid WITH coalesce(..., tid) AS
  tid WHERE NOT EXISTS {...}``); on Neo4j 2026.03.1 a subquery in that ``WHERE`` reads the UNWIND
  binding, the untranslated id, so every revoked id whose successor exists counted as a skip. No
  statement re-binds a name to an expression of itself any more. (2026-12-23: the link compiler writes the
  links of every step; its statements run on Neo4j in its own tests.)
* A ``[SKIP]`` count that fails is logged at WARNING (it was DEBUG, and its line went missing).
* Step 2 (``Malware.attributed_to``, which no writer produces) keeps its slot and runs no query.
* The summary line reports the relationships the steps created and the outer rows apart; the outer
  rows were logged as ``total_edges``. The figures come from the 730-day log's ``[OK]`` lines.
"""

from __future__ import annotations

import logging
import re
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Dict, List, Optional, Tuple

SRC = Path(__file__).resolve().parent.parent / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

import build_relationships as br  # noqa: E402
import link_compiler  # noqa: E402
import link_tlp  # noqa: E402

# --------------------------------------------------------------------------- statements as they run


class _Client:
    """Answers every read with one row that satisfies the readers of the run's set-up (folded names,
    the pulses naming several actors) and the pre-counts."""

    def connect(self):
        return True

    def read_link_levels(self):
        # 2026-11-30: the build reads the levels map of feed links before step 1 (``link_tlp``).
        import link_tlp

        return link_tlp.EMPTY_LINK_LEVELS

    def close(self):
        pass

    def run(self, query, *args, **kwargs):
        # (2026-11-30: and the removal count of steps 5b and 6b, nothing to remove)
        return [
            {
                "count": 0,
                "c": 0,
                "reports": [],
                "pulses": [],
                "indicators": 0,
                **dict.fromkeys(br._NODE_LIST_COUNT_KEYS, 0),  # 2026-11-30: step 1c's counts
            }
        ]


def _sent_statements(monkeypatch, client=_Client) -> List[Tuple[str, str, str, Optional[str]]]:
    """Every (label, outer, inner, skip) the run hands to ``_safe_run_batched``, without a database."""
    sent: list = []

    def _batched(client, label, outer, inner, stats, key, batch_size=5000, skip_query=None, params=None):
        sent.append((label, outer, inner, skip_query))
        stats[key] = 0
        return True

    monkeypatch.setattr(br, "Neo4jClient", client)
    monkeypatch.setattr(br, "_safe_run_batched", _batched)
    monkeypatch.setattr(br, "query_pause", lambda: None)
    br.build_relationships()
    return sent


# --------------------------------------------------------------------------- re-binding detector

_TOKEN = re.compile(r"'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"|\$?[A-Za-z_][A-Za-z0-9_]*|\S")
# A projection item starts after a top-level comma or one of these keywords.
_ITEM_START = {"WITH", "RETURN", "UNWIND", "DISTINCT", "YIELD", "WHERE", "MATCH", "MERGE", "SET", "CALL", "AND"}


def _rebinds(statement: str) -> List[str]:
    """The names a statement binds with ``AS name`` to an expression that reads ``name`` itself
    (``coalesce($m[toString(tid)], tid) AS tid``). Map keys (``{mitre_id: tid}`` names ``mitre_id``),
    properties (``a.tid``), parameters (``$tid``) and string literals are not reads of the name."""
    tokens = _TOKEN.findall(statement)
    found = []
    for i, token in enumerate(tokens):
        if token.upper() != "AS" or i + 1 >= len(tokens):
            continue
        name = tokens[i + 1]
        depth = 0
        j = i - 1
        expression: List[Tuple[int, str]] = []
        while j >= 0:
            t = tokens[j]
            if t in ")]}":
                depth += 1
            elif t in "([{":
                if depth == 0:
                    break
                depth -= 1
            elif depth == 0 and (t == "," or t.upper() in _ITEM_START):
                break
            expression.append((j, t))
            j -= 1
        for k, t in expression:
            if t != name:
                continue
            before = tokens[k - 1] if k > 0 else ""
            after = tokens[k + 1] if k + 1 < len(tokens) else ""
            if before != "." and after != ":":
                found.append(name)
                break
    return found


class TestTheDetector:
    """The detector flags the statements as they were before 2026-11-02 and passes them as they are."""

    OLD_SKIP = (
        "MATCH (a:ThreatActor) WHERE size(coalesce(a.reported_techniques, [])) > 0 "
        "UNWIND a.reported_techniques AS tid "
        "WITH coalesce($revoked[toString(tid)], tid) AS tid WHERE NOT EXISTS { MATCH (t:Technique {mitre_id: tid}) } "
        "RETURN count(*) AS c"
    )
    OLD_LINK = (
        "UNWIND i.attack_ids AS tech_id WITH i, tech_id AS _cited, coalesce($revoked[toString(tech_id)], tech_id) "
        "AS tech_id, _prov_sources MATCH (t:Technique {mitre_id: tech_id}) RETURN t"
    )

    def test_it_flags_the_old_skip_and_link_statements(self):
        assert _rebinds(self.OLD_SKIP) == ["tid"]
        assert _rebinds(self.OLD_LINK) == ["tech_id"]

    def test_it_passes_the_renamed_forms_and_ordinary_projections(self):
        assert (
            _rebinds(
                self.OLD_SKIP.replace("AS tid ", "AS _cited ", 1).replace(
                    "toString(tid)], tid)", "toString(_cited)], _cited)"
                )
            )
            == []
        )
        assert _rebinds("WITH $a AS a MATCH (t:Technique {mitre_id: a.tid}) RETURN count(*) AS c") == []
        assert _rebinds("WITH r, 'r' AS r2 RETURN r.c AS c") == []


class _StaleListsClient(_Client):
    """Every Malware and ThreatActor node takes new lists, so step 1c sends its two writes."""

    def run(self, query, *args, **kwargs):
        (row,) = super().run(query)
        return [{**row, "nodes": 3, "stale": 3}]


def test_no_statement_rebinds_a_name_to_an_expression_of_itself(monkeypatch):
    sent = _sent_statements(monkeypatch, _StaleListsClient)
    assert [label for label, *_ in sent] == [br._NODE_LIST_STEP[x] for x in ("ThreatActor", "Malware")]
    statements = {(label, "outer"): outer for label, outer, _inner, _skip in sent}
    statements.update({(label, "inner"): inner for label, _outer, inner, _skip in sent})
    assert len(statements) == 4
    assert {where: names for where, statement in statements.items() if (names := _rebinds(statement))} == {}


def test_no_step_sends_a_link_statement(monkeypatch):
    """2026-12-23: the links of every step are the link compiler's; the build sends the node lists of step 1c only."""
    assert _sent_statements(monkeypatch) == []


# --------------------------------------------------------------------------- step 2


def test_step_2_keeps_its_slot_and_runs_no_query(monkeypatch, caplog):
    with caplog.at_level(logging.INFO, logger=br.logger.name):
        sent = _sent_statements(monkeypatch)
    assert sent == []
    for spec in map(link_compiler.get_kind, link_tlp.COMPILED_KINDS):
        assert not re.search(r"\bn\.attributed_to\b", link_compiler.compile_statement(spec)), spec.label
    banners = [r.getMessage() for r in caplog.records if r.getMessage().startswith("[LINK] 2/20 ")]
    assert banners == [
        "[LINK] 2/20 Malware → ThreatActor (exact name match): [SKIP] no writer produces Malware.attributed_to; "
        "no query runs"
    ]


# --------------------------------------------------------------------------- a failed [SKIP] count


class _ApocClient:
    """``client.run``: the skip count raises (or answers ``skip``), the pre-count answers ``rows``, and the
    ``apoc.periodic.iterate`` call answers ``apoc_row``."""

    def __init__(self, apoc_row: Dict, skip_error: Optional[Exception] = None, skip: int = 0):
        self.apoc_row = apoc_row
        self.skip_error = skip_error
        self.skip = skip

    def run(self, query, params=None):
        if "apoc.periodic.iterate" in query:
            return [self.apoc_row]
        if query.startswith("CALL {"):
            return [{"c": self.apoc_row["count"]}]
        if self.skip_error is not None:
            raise self.skip_error
        return [{"c": self.skip}]


def _apoc_row(rows: int, created: Optional[int], batches: int = 1, errors: Optional[Dict] = None) -> Dict:
    stats = {} if created is None else {"relationshipsCreated": created}
    return {
        "count": rows,
        "batches": batches,
        "errorMessages": errors or {},
        "failedBatches": 1 if errors else 0,
        "failedOperations": 0,
        "wasTerminated": False,
        "batch": {"failed": 1 if errors else 0, "errors": errors or {}},
        "operations": {"failed": 0, "errors": {}},
        "updateStatistics": stats,
    }


def test_a_failed_skip_count_is_a_warning(caplog):
    client = _ApocClient(_apoc_row(130419, 1565094, 27), skip_error=RuntimeError("Neo.ClientError.Statement"))
    stats = br._StepStats()
    with caplog.at_level(logging.DEBUG, logger=br.logger.name):
        assert br._safe_run_batched(client, "Indicator → Technique (attack_ids)", "o", "i", stats, "k", skip_query="s")
    (line,) = [r for r in caplog.records if "count of input rows without a target failed" in r.getMessage()]
    assert line.levelno == logging.WARNING
    assert "Indicator → Technique (attack_ids)" in line.getMessage() and "RuntimeError" in line.getMessage()


def test_a_skip_count_is_logged_with_its_reason(caplog):
    client = _ApocClient(_apoc_row(130419, 1565094, 27), skip=21207)
    with caplog.at_level(logging.INFO, logger=br.logger.name):
        br._safe_run_batched(
            client, "Indicator → Technique (attack_ids)", "o", "i", br._StepStats(), "k", skip_query="s"
        )
    assert "  [SKIP] Indicator → Technique (attack_ids): 21207 input rows had no matching target node" in [
        r.getMessage()[
            : len("  [SKIP] Indicator → Technique (attack_ids): 21207 input rows had no matching target node")
        ]
        for r in caplog.records
    ]


# --------------------------------------------------------------------------- the summary line

# Outer rows and links created of three kinds, by the figures the former steps 7a, 2b and 8 had on the 730-day baseline
# of 2026-11-01.
FIGURES = {
    ("TARGETS", "Indicator", "Sector"): (274865, 0),
    ("USES_MALWARE", "ThreatActor", "Malware"): (151, 692),
    ("USES_TECHNIQUE", "Indicator", "Technique"): (130419, 1565094),
}


def _run_with_figures(monkeypatch, partial: Tuple[str, ...] = ()):
    """The build with a step 2d that records :data:`FIGURES`; the kind *partial* fails."""

    def _compiled(_client, _levels, stats) -> int:
        for kind, (rows, created) in FIGURES.items():
            result = SimpleNamespace(stats={"nodes": rows, "created": created}, ok=kind != partial)
            link_compiler.record_step_stats(stats, link_compiler.get_kind(kind), result)
        return 1 if partial else 0

    gauge: Dict[str, int] = {}
    monkeypatch.setattr(br, "Neo4jClient", _Client)
    monkeypatch.setattr(br, "_compile_kinds_step", _compiled)
    monkeypatch.setattr(br, "query_pause", lambda: None)
    monkeypatch.setattr(br, "_METRICS_AVAILABLE", True)
    monkeypatch.setattr(br, "record_neo4j_relationships", lambda stats: gauge.update(stats), raising=False)
    return br.build_relationships(), gauge


def _summary(caplog) -> str:
    (line,) = [r.getMessage() for r in caplog.records if r.getMessage().startswith("[BUILD_RELATIONSHIPS SUMMARY]")]
    return line


def test_the_summary_names_created_relationships_and_outer_rows(monkeypatch, caplog):
    with caplog.at_level(logging.INFO, logger=br.logger.name):
        ok, gauge = _run_with_figures(monkeypatch)
    assert ok is True
    line = _summary(caplog)
    assert line.startswith(
        "[BUILD_RELATIONSHIPS SUMMARY] relationships_created=1565786 outer_rows=405435 failures=0/20 "
    )
    assert "total_edges" not in line and "[PARTIAL]" not in line
    keys = {kind: link_compiler.get_kind(kind).stat_key for kind in FIGURES}
    for kind, (rows, created) in FIGURES.items():
        assert f"{keys[kind]}={rows}/{created}" in line
    # The gauge keeps the outer rows per key.
    assert gauge == {keys[kind]: rows for kind, (rows, _created) in FIGURES.items()}


def test_a_partial_step_is_marked(monkeypatch, caplog):
    kind = ("TARGETS", "Indicator", "Sector")
    key = link_compiler.get_kind(kind).stat_key
    with caplog.at_level(logging.INFO, logger=br.logger.name):
        ok, _gauge = _run_with_figures(monkeypatch, partial=kind)
    assert ok is False
    line = _summary(caplog)
    assert "failures=1/20" in line
    assert f"{key}=274865/0[PARTIAL]" in line
    warnings = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert f"relationships_created includes rolled-back batches of the [PARTIAL] step(s): {key}" in warnings


def test_summary_counts_of_two_730_day_steps():
    """The former step 8 and step 7a as the 730-day log reported them: 130,419 rows and 1,565,094 links; 274,865
    rows and no link (the sync had written them)."""
    stats = br._StepStats()
    br._safe_run_batched(_ApocClient(_apoc_row(130419, 1565094, 27)), "8", "o", "i", stats, "indicator_uses_technique")
    br._safe_run_batched(_ApocClient(_apoc_row(274865, 0, 55)), "7a", "o", "i", stats, "indicator_targets_sector")
    assert br._summary_counts(stats) == (
        1565094,
        405284,
        "indicator_targets_sector=274865/0, indicator_uses_technique=130419/1565094",
    )
    assert dict(stats) == {"indicator_uses_technique": 130419, "indicator_targets_sector": 274865}


def test_a_created_count_apoc_did_not_report_is_shown_as_unknown():
    stats = br._StepStats()
    br._safe_run_batched(_ApocClient(_apoc_row(824, None)), "1", "o", "i", stats, "in_tactic")
    assert br._summary_counts(stats) == (0, 824, "in_tactic=824/-")


def test_a_plain_dict_records_rows_only():
    stats: Dict[str, int] = {}
    br._safe_run_batched(_ApocClient(_apoc_row(824, 1024)), "1", "o", "i", stats, "in_tactic")
    assert stats == {"in_tactic": 824}
