"""The completeness statements of the graph's shape (2026-11-02, ``src/graph_shape_checks.py``).

Each statement judges a family of links against the claims the writer reads, so it must read them as the
writer does: the same node labels and claims property, the same revoked-id translation, the same Tactic match,
the same zone rule. These tests derive that from the writers themselves: the ``build_relationships`` statements
(rendered without a database, as ``tests/test_verify_fresh_baseline.py`` renders them for the provenance contract) and,
for a kind of ``link_tlp.COMPILED_KINDS``, the link compiler's generators. The acceptance-level verdicts are tested in
``tests/test_verify_fresh_baseline.py``.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Dict, List, Tuple

import pytest

import graph_shape_checks as gsc
import link_compiler as lc
import link_kinds as lk
import link_tlp
from relationship_provenance import as_list, native_as_list, zone_prov_with

SRC = Path(__file__).resolve().parent.parent / "src"


def test_standard_library_only():
    """The acceptance script imports only standard-library modules and these shared ones."""
    tree = ast.parse((SRC / "graph_shape_checks.py").read_text())
    imported = {
        alias.name.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names
    } | {node.module.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.ImportFrom) and node.module}
    shared = {"attack_software_names", "link_records", "link_tlp", "relationship_provenance"}
    assert imported <= {"__future__", "typing", *shared}, imported


def test_the_sector_zones_are_the_valid_zones():
    import config

    assert set(gsc.SECTOR_ZONES) == set(config.VALID_ZONES) - {"global"}
    assert list(gsc.SECTOR_ZONES) == sorted(gsc.SECTOR_ZONES)


def test_the_cvss_types_are_the_writers():
    import cvss_selection

    assert sorted(gsc.CVSS_REL_TYPES) == sorted(v.rel_type for v in cvss_selection.CVSS_VERSIONS)
    for rel_type in gsc.CVSS_REL_TYPES:
        assert rel_type in gsc.CVE_CVSS_COVERAGE_QUERY


@pytest.fixture(scope="module")
def writer_steps() -> List[Tuple[str, str]]:
    """``(outer, inner)`` of every ``build_relationships`` step, rendered without a database."""
    import build_relationships

    steps: List[Tuple[str, str]] = []

    class _Client:
        def connect(self):
            return True

        def read_link_levels(self):
            # 2026-11-30: the build reads the levels map of feed links before step 1 (``link_tlp``).
            import link_tlp

            return link_tlp.EMPTY_LINK_LEVELS

        def close(self):
            pass

        def run(self, query, **kw):
            return [{"count": 0, "c": 0}]

    def _batched(client, label, outer, inner, stats, key, batch_size=5000, skip_query=None, params=None):
        steps.append((outer, inner))
        return True

    mp = pytest.MonkeyPatch()
    try:
        mp.setattr(build_relationships, "Neo4jClient", _Client)
        mp.setattr(build_relationships, "_safe_run_batched", _batched)
        mp.setattr(build_relationships, "query_pause", lambda: None)
        build_relationships.build_relationships()
    finally:
        mp.undo()
    # 4 batched steps: step 2 (Malware.attributed_to, which no writer produces) runs no query; steps 1, 1b, 2b, 2c, 2d,
    # 3a, 3b, 5, 5b, 6, 6b, 8, 9, 9b and 10 are the link compiler's (``_compile_kinds_step``), which this double, without strict reads,
    # does not run.
    assert len(steps) == 4
    return steps


def _step(steps: List[Tuple[str, str]], merge: str) -> Tuple[str, str]:
    found = [(o, i) for o, i in steps if merge in i]
    assert len(found) == 1, (merge, len(found))
    return found[0]


def _technique_kind(label: str, rel_type: str) -> link_tlp.Kind:
    return (rel_type, label, "Technique")


# The claims by the rule that judges them: ATT&CK's list, which a generator reads, or the OTX reports' links (an
# indicator's ``attack_ids``, which no generator reads). The link compiler writes all four.
LIST_CLAIMS = [x for x in gsc.TECHNIQUE_CLAIM_LINKS if x[3]]
REPORT_CLAIMS = [x for x in gsc.TECHNIQUE_CLAIM_LINKS if not x[3]]
PARTNER = "coalesce(r.edgeguard_managed, false) <> true"


def test_every_technique_claim_is_judged_against_its_writer():
    """No claim is left out of the two tests below, and neither of them runs without a case."""
    assert REPORT_CLAIMS == [("Indicator", "attack_ids", "USES_TECHNIQUE", None)]
    assert [x[0] for x in LIST_CLAIMS] == ["ThreatActor", "Malware", "Tool"]
    assert {_technique_kind(x[0], x[2]) for x in gsc.TECHNIQUE_CLAIM_LINKS} <= set(link_tlp.COMPILED_KINDS)


def _assert_statement_reads_the_claims(statement: str, label: str, claims: str) -> None:
    """The part every technique-claims statement has: the label's nodes by the claims property, each id translated
    through ``$revoked``, the Technique of that id."""
    assert statement.startswith(f"MATCH (n:{label}) WHERE size(coalesce(n.{claims}, [])) > 0 ")
    assert f"UNWIND {as_list('n.' + claims)} AS cited" in statement
    assert "coalesce($revoked[toString(cited)], cited) AS tid" in statement
    assert "OPTIONAL MATCH (t:Technique {mitre_id: tid})" in statement


def test_the_indicator_claims_statement_judges_by_the_reports_as_the_link_compiler():
    """K12: the kind reads the OTX reports' links, never ``attack_ids``. The list only grows, so a claim without a link is
    a defect only when a report the indicator's own OTX record cites links the technique: the reports, the two managed
    marks and the record's feed are the ones of the kind's generators (``cited_report`` reads the same record)."""
    statement = gsc.USES_TECHNIQUE_COMPLETE_QUERY
    _assert_statement_reads_the_claims(statement, "Indicator", "attack_ids")
    spec = lc.get_kind(lk.K12)
    assert [g.gid for g in spec.generators] == ["report_join", "cited_report"]
    for g in spec.generators:
        assert "attack_ids" not in (g.body + g.starts).replace('"otx_attack_ids"', "")
        assert ":REPORTS_TECHNIQUE]->(e:Technique)" in g.body and "ThreatReport" in g.body, g.gid
    assert "(n)-[sf:SOURCED_FROM]->(:Source {source_id: 'alienvault_otx'})" in statement
    assert "(rp:ThreatReport {record_ref: toString(ref)}) WHERE rp.edgeguard_managed = true" in statement
    assert "(rp)-[named:REPORTS_TECHNIQUE]->(t) WHERE named.edgeguard_managed = true" in statement
    assert "NOT EXISTS { (n)-[:USES_TECHNIQUE]->(t) } AS unlinked" in statement, "a partner's link is a link"
    assert "CASE WHEN unlinked THEN EXISTS {" in statement, "the reports are read for a claim without a link only"
    assert "claims - target_missing - not_stated_by_a_report AS claims_with_target, edge_missing" in statement
    assert "AS with_partner_link" in statement and "mitre_nodes" not in statement


def test_implements_reads_malware_and_tool_apart():
    """One statement over ``(m:Malware OR m:Tool)`` took 54 s on the 730-day graph; one per label 0.3 s."""
    assert set(gsc.IMPLEMENTS_TECHNIQUE_COMPLETE_QUERIES) == {"Malware", "Tool"}
    for label, statement in gsc.IMPLEMENTS_TECHNIQUE_COMPLETE_QUERIES.items():
        assert statement.startswith(f"MATCH (n:{label}) ") and " OR " not in statement.split("UNWIND")[0]


@pytest.mark.parametrize("label, claims, rel_type, match_type", LIST_CLAIMS)
def test_each_compiled_claims_statement_reads_the_claims_as_the_link_compiler(label, claims, rel_type, match_type):
    """K13 (ThreatActor), K15 (Malware) and K16 (Tool): the kind's one generator over the node's list reads the same
    property of the same nodes, as a list or a single value, translates each id the same way, links the Technique of
    that id and stamps the label the statement asks for; both read the nodes with an ATT&CK record only. A pair a
    partner's link holds has no link of the compiler's, so it counts as linked, and is counted apart."""
    generators = lc.get_kind(_technique_kind(label, rel_type)).generators
    (g,) = [g for g in generators if f"n.{claims}" in g.body]
    assert g.starts == f"MATCH (n:{label}) WHERE n.{claims} IS NOT NULL RETURN n"
    read = re.search(rf"UNWIND {re.escape(native_as_list('n.' + claims))} AS (\w+) ", g.body)
    assert read, "the generator reads the list as the statement does, a single value included"
    cited = read.group(1)
    translated = re.search(rf"coalesce\(\$revoked\[{cited}\], {cited}\) AS (\w+)", g.body)
    assert translated and translated.group(1) != cited
    assert f"MATCH (e:Technique {{mitre_id: {translated.group(1)}}})" in g.body
    assert match_type == "mitre_explicit" and f'label: "{match_type}"' in g.body
    assert re.findall(r'\.source_id = "(\w+)"', g.body) == ["mitre_attck"]
    # the two readings of a list differ in the type function only
    assert native_as_list("n.x") == as_list("n.x").replace("apoc.meta.cypher.type(", "valueType(")

    statement = gsc.TECHNIQUE_CLAIMS_QUERIES[(label, rel_type)]
    _assert_statement_reads_the_claims(statement, label, claims)
    assert "EXISTS { (n)-[:SOURCED_FROM]->(:Source {source_id: 'mitre_attck'}) } AS judged" in statement
    edge = f"(n)-[r:{rel_type}]->(t)"
    assert f"NOT EXISTS {{ {edge} WHERE r.match_type = '{match_type}' OR {PARTNER} }}" in statement
    assert "target_missing, claims - target_missing - without_attack_record AS claims_with_target" in statement
    assert "AS with_partner_link" in statement and "AS mitre_nodes" in statement


def test_only_a_list_of_attack_is_judged_by_the_attack_record():
    """Every statement counts a partner's link apart; only the claims ATT&CK's list states wait for its record."""
    for (label, _rel_type), statement in gsc.TECHNIQUE_CLAIMS_QUERIES.items():
        listed = label != "Indicator"
        assert PARTNER in statement, label
        assert ("judged" in statement, "without_attack_record" in statement) == (listed, listed), label


def test_in_tactic_statement_matches_tactics_as_the_link_compiler():
    (g,) = lc.get_kind(lk.K1).generators
    assert "e.shortname IS NOT NULL" in g.body and "n.tactic_phases" in g.body
    assert 'coalesce(e.attack_domain, "enterprise") = coalesce(n.attack_domain, "enterprise")' in g.body
    assert "toLower(toString(_k1_ph)) = toLower(e.shortname)" in g.body

    statement = gsc.IN_TACTIC_COMPLETE_QUERY
    assert f"[p IN {as_list('t.tactic_phases')} WHERE p IS NOT NULL | toLower(p)] AS stored" in statement
    assert "(t)-[:SOURCED_FROM]->(:Source {source_id: 'mitre_attck'})" in statement
    assert "CASE WHEN from_attack THEN stored ELSE [] END AS phases" in statement
    assert "tc.shortname IS NOT NULL AND toLower(tc.shortname) IN phases" in statement
    assert "coalesce(tc.attack_domain, 'enterprise') = coalesce(t.attack_domain, 'enterprise')" in statement
    assert "NOT EXISTS { (t)-[:IN_TACTIC]->(tc) }" in statement


def test_subtechnique_statement_judges_what_the_link_compiler_states():
    (g,) = lc.get_kind(lk.K2).generators
    assert 'MATCH (e:Technique {mitre_id: split(n.mitre_id, ".")[0]})' in g.body
    statement = gsc.SUBTECHNIQUE_OF_COMPLETE_QUERY
    assert "MATCH (p:Technique {mitre_id: split(s.mitre_id, '.')[0]})" in statement
    assert "(s)-[:SOURCED_FROM]->(:Source {source_id: 'mitre_attck'})" in statement
    assert "p IS NOT NULL AND from_attack AND NOT EXISTS { (s)-[:SUBTECHNIQUE_OF]->(p) }" in statement


def test_sector_statement_follows_steps_7a_to_7d():
    import build_relationships as br

    links: Dict[str, str] = {}
    for statements in (br._Q7A_STATEMENTS, br._Q7B_STATEMENTS, br._Q7C_STATEMENTS, br._Q7D_STATEMENTS):
        var = statements.outer.rsplit("RETURN ", 1)[1].strip()
        rel_type = re.search(rf"MERGE \({var}\)-\[r:(\w+)\]->\(sec\)", statements.inner).group(1)
        for label in re.findall(rf"\b{var}:(\w+)", statements.outer):
            links[label] = rel_type
        # the writer's zone rule, with the zones of config.VALID_ZONES
        assert zone_prov_with(var, br._SECTOR_IN_LIST) in statements.inner
    assert links == gsc.SECTOR_LINK_TYPES
    assert set(re.findall(r'"(\w+)"', br._SECTOR_IN_LIST)) - {"global"} == set(gsc.SECTOR_ZONES)

    statement = gsc.SECTOR_LINKS_COMPLETE_QUERY
    assert zone_prov_with("n", "$sector_zones") in statement
    assert gsc.sector_params() == {"sector_zones": list(gsc.SECTOR_ZONES)}
    for label, rel_type in gsc.SECTOR_LINK_TYPES.items():
        assert f"WHEN n:{label} THEN '{rel_type}'" in statement


def test_cve_coverage_reads_list_or_scalar_status_and_source():
    statement = gsc.CVE_CVSS_COVERAGE_QUERY
    assert f"'nvd' IN {as_list('c.source')}" in statement
    assert f"NOT 'rejected' IN [x IN {as_list('c.status')} | toLower(toString(x))]" in statement
    assert "c.edgeguard_managed = true" in statement


# Rows the statements returned on the iMac 730-day graph of 1 Nov 2026 (read-only, 2 Nov 2026).
_IN_TACTIC = {"techniques": 824, "with_phases": 824, "claims_with_target": 1024, "edge_missing": 0, "tactic_missing": 0}
_EMPLOYS = {
    "claims": 4854,
    "claiming_actors": 177,
    "target_missing": 0,
    "claims_with_target": 4854,
    "edge_missing": 0,
    "mitre_nodes": 189,
}
_USES = {
    "claims": 1587886,
    "claiming_indicators": 130419,
    "target_missing": 21207,
    "claims_with_target": 1566679,
    "edge_missing": 0,
}


@pytest.mark.parametrize(
    "row, verdict",
    [
        (_IN_TACTIC, True),
        (dict(_IN_TACTIC, edge_missing=1024), False),
        (dict(_IN_TACTIC, claims_with_target=0, tactic_missing=824), False),
        # the ICS tactics lost: the 106 ICS techniques reach no tactic, the 899 Enterprise phases are linked
        (dict(_IN_TACTIC, claims_with_target=899, tactic_missing=106), False),
        # a row without its defect counts fails
        ({"techniques": 824, "with_phases": 824, "claims_with_target": 1024}, False),
        # the CLI graph of 31 Oct 2026: techniques without their kill-chain phases
        ({"techniques": 718, "with_phases": 0, "claims_with_target": 0, "edge_missing": 0, "tactic_missing": 0}, False),
        ({"techniques": 0, "with_phases": 0, "claims_with_target": 0, "edge_missing": 0, "tactic_missing": 0}, None),
    ],
)
def test_in_tactic_verdict(row, verdict):
    assert gsc.in_tactic_verdict(row) is verdict


@pytest.mark.parametrize(
    "row, verdict",
    [
        (_EMPLOYS, True),
        (_USES, True),  # claims without their Technique are no defect
        (dict(_EMPLOYS, edge_missing=4854), False),
        (dict(_EMPLOYS, claims=0, claiming_actors=0, claims_with_target=0, mitre_nodes=187), False),  # the CLI graph
        (dict(_EMPLOYS, claims=0, claiming_actors=0, claims_with_target=0, mitre_nodes=0), None),
        (
            {"claims": 0, "claiming_indicators": 0, "target_missing": 0, "claims_with_target": 0, "edge_missing": 0},
            None,
        ),
        # claims none of which reaches a Technique (the Technique nodes gone): no link judged
        (dict(_EMPLOYS, target_missing=4854, claims_with_target=0), None),
        (dict(_USES, target_missing=1587886, claims_with_target=0), None),
        (dict(_USES, target_missing=1587885, claims_with_target=1), True),
        # a compiled kind's claims: those of nodes without an ATT&CK record are not judged
        (dict(_EMPLOYS, claims=9, without_attack_record=4, claims_with_target=5, edge_missing=0), True),
        (dict(_EMPLOYS, claims=9, without_attack_record=9, claims_with_target=0), False),  # all of them: lost
        (dict(_EMPLOYS, claims=9, without_attack_record=9, claims_with_target=0, mitre_nodes=0), None),
        ({"claims": 12}, False),  # a missing count of missing links fails
        ({"claims": 12, "target_missing": 0, "edge_missing": 0}, False),  # and a missing count of judged claims
    ],
)
def test_technique_claims_verdict(row, verdict):
    assert gsc.technique_claims_verdict(row) is verdict


@pytest.mark.parametrize(
    "row, verdict",
    [
        ({"subs": 506, "edge_missing": 0, "without_attack_record": 0}, True),
        ({"subs": 506, "edge_missing": 0, "without_attack_record": 505}, True),
        ({"subs": 506, "edge_missing": 0, "without_attack_record": 506}, False),  # nothing was judged
        ({"subs": 506, "edge_missing": 1, "without_attack_record": 0}, False),
        ({"subs": 506}, False),
        ({"subs": 0, "edge_missing": 0, "without_attack_record": 0}, False),
        ({}, False),
    ],
)
def test_subtechnique_of_verdict(row, verdict):
    assert gsc.subtechnique_of_verdict(row) is verdict


@pytest.mark.parametrize(
    "verdicts, combined",
    [((True, True), True), ((True, None), True), ((None, None), None), ((True, False), False), ((None, False), False)],
)
def test_combined_verdict(verdicts, combined):
    assert gsc.combined_verdict(verdicts) is combined


@pytest.mark.parametrize(
    "row, verdict",
    [
        ({"zoned_nodes": 61538, "node_sectors": 78262, "sector_link_missing": 0}, True),
        ({"zoned_nodes": 61538, "node_sectors": 78262, "sector_link_missing": 78262}, False),
        ({"zoned_nodes": 0, "node_sectors": 0, "sector_link_missing": 0}, None),
        ({"zoned_nodes": 5, "node_sectors": 5}, False),
    ],
)
def test_sector_links_verdict(row, verdict):
    assert gsc.sector_links_verdict(row) is verdict


@pytest.mark.parametrize(
    "judged, scored, verdict",
    [(146858, 142236, True), (5228, 4439, True), (100, 50, True), (100, 49, False), (152359, 0, False), (99, 0, None)],
)
def test_cvss_coverage_verdict(judged, scored, verdict):
    row = {"nvd_cves_not_rejected": judged, "nvd_cves_with_cvss": scored}
    assert gsc.cvss_coverage_verdict(row) is verdict
    assert gsc.CVE_CVSS_COVERAGE_MIN_CVES == 100 and gsc.CVE_CVSS_COVERAGE_MIN_SHARE == 0.5


def test_family_statement_judges_the_links_step_9_writes(writer_steps):
    """Step 9 (2026-12-19, S2c: K6's generator ``g9`` in the link compiler) links ``INDICATES`` to the nodes
    ``$family_targets`` names for the stored label and gives each assertion the label ``malware_family``; the statement
    looks the same label up in the same map and looks for that label on the link."""
    import link_compiler as lc
    import link_kinds

    assert not any("$family_targets" in inner for _outer, inner in writer_steps), "no build step of its own"
    (g9,) = [g.body for g in lc.get_kind(link_kinds.K6).generators if g.gid == "g9"]
    assert "UNWIND coalesce($family_targets[_k6g_rec.mf], []) AS _k6g_name MATCH (e:Malware {name: _k6g_name})" in g9
    assert 'label: "malware_family"' in g9

    statement = gsc.FAMILY_INDICATES_COMPLETE_QUERY
    assert statement.startswith("MATCH (i:Indicator) WHERE i.malware_family IN keys($family_targets) ")
    assert "UNWIND $family_targets[family] AS name MATCH (m:Malware {name: name})" in statement
    assert "EXISTS { (i)-[r:INDICATES]->(m) WHERE r.match_type = 'malware_family' } AS linked" in statement
    # grouped by label: one lookup of the nodes per label, not a scan of the Malware nodes per indicator
    assert statement.index("WITH i.malware_family AS family, collect(i) AS indicators") < statement.index(
        "MATCH (m:Malware"
    )


@pytest.mark.parametrize(
    "row, verdict",
    [
        ({"claims_with_target": 13900, "edge_missing": 0}, True),
        ({"claims_with_target": 13900, "edge_missing": 695}, False),
        ({"claims_with_target": 0, "edge_missing": 0}, None),
        ({"claims_with_target": 13900}, False),
        ({"claims_with_target": 0, "edge_missing": 3}, False),
    ],
)
def test_family_indicates_verdict(row, verdict):
    assert gsc.family_indicates_verdict(row) is verdict


@pytest.mark.parametrize(
    "row,verdict",
    [
        ({}, None),
        ({"claims": 14, "target_missing": 14, "edge_missing": 0, "not_stated_by_a_report": 0, "linked": 0}, None),
        ({"claims": 300, "edge_missing": 0, "not_stated_by_a_report": 0, "linked": 300}, True),
        ({"claims": 300, "edge_missing": 0, "not_stated_by_a_report": 9, "linked": 291}, True),
        ({"claims": 300, "edge_missing": 1, "not_stated_by_a_report": 0, "linked": 299}, False),
        ({"claims": 300, "edge_missing": 0, "not_stated_by_a_report": 300, "linked": 0}, False),
    ],
)
def test_pulse_indicates_verdict(row, verdict):
    """2026-12-23: a pulse family no cited report names is counted, not judged; with no link at all the reports lost
    their links to the malware."""
    assert gsc.pulse_indicates_verdict(row) is verdict


@pytest.mark.parametrize(
    "delivered, sourced_from, verdict",
    [
        # the 730-day baseline of 2026-11-01: ThreatFox (lowest share), OTX, NVD
        (10000, 9774, True),
        (150857, 150615, True),
        (151186, 151186, True),
        (10000, 9000, True),
        (10000, 8999, False),
        (150857, 0, False),
        (0, 0, None),
        (0, 150615, None),
    ],
)
def test_source_delivery_verdict(delivered, sourced_from, verdict):
    assert gsc.source_delivery_verdict(delivered, sourced_from) is verdict
    assert gsc.SOURCE_DELIVERY_MIN_SHARE == 0.9


def test_the_source_statement_counts_the_edges_into_each_source_by_its_key():
    # 2026-11-28: all of them, those of the items and those of the report nodes apart (INV-6 and check 15 judge the
    # items' edges: a report node's own edge must not stand for the items it describes).
    assert gsc.SOURCE_SOURCED_FROM_QUERY == (
        "MATCH (s:Source) RETURN s.source_id AS source_id, COUNT { (s)<-[:SOURCED_FROM]-() } AS sourced_from, "
        "COUNT { (s)<-[:SOURCED_FROM]-(n) WHERE NOT n:ThreatReport AND NOT n:VulnerabilityAdvisory } "
        "AS item_sourced_from, "
        "COUNT { (s)<-[:SOURCED_FROM]-(n) WHERE n:ThreatReport OR n:VulnerabilityAdvisory } AS report_sourced_from "
        "ORDER BY source_id"
    )
