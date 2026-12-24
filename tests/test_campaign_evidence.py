"""Campaign evidence (2026-10-16): the one definition of what a campaign rests on.

``src/campaign_evidence.py`` is read by ``build_campaign_nodes``, the baseline postcheck (INV-1) and
the acceptance checks. The fragments must read each link in the direction its claim is made, carry no
double quote (they run inside double-quoted ``apoc.periodic.iterate`` statements) and need nothing but the
standard library (the acceptance script imports the module without the driver or the configuration; the
modules it reads the levels, the record entries and the seen dates from import the standard library only when
they are loaded). Behaviour on a real graph:
``tests/test_explainability_neo4j.py``; the shared-malware rule (2026-11-06): ``tests/test_campaign_shared_malware.py``
and ``tests/test_campaign_shared_malware_neo4j.py``; levels (2026-12-24): ``tests/test_campaign_levels_neo4j.py``.
"""

from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parent.parent / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

import campaign_evidence as ce  # noqa: E402


def test_both_links_in_the_direction_of_their_claim():
    assert ce.CAMPAIGN_EVIDENCE_TYPES == ("ATTRIBUTED_TO", "USES_MALWARE")
    links = ce.campaign_links("a")
    assert (
        f"[(a)<-[_ev:ATTRIBUTED_TO]-(_em:Malware) WHERE {ce.link_counts('_ev', '_em')} | _ev] + "
        f"[(a)-[_ev:USES_MALWARE]->(_em:Malware) WHERE {ce.link_counts('_ev', '_em')} | _ev]"
    ) in links
    # 2026-12-24: of these, the ones of the least restrictive level.
    assert f"apoc.coll.min([_ll IN _al | {ce.link_level('_ll')}])" in links
    assert f"[_cl IN _al WHERE {ce.link_level('_cl')} = _lv]" in links
    assert ce.has_evidence("a") == (
        f"(EXISTS {{ MATCH (a)<-[_hv:ATTRIBUTED_TO]-(_hm:Malware) WHERE {ce.link_counts('_hv', '_hm')} }} OR "
        f"EXISTS {{ MATCH (a)-[_hv:USES_MALWARE]->(_hm:Malware) WHERE {ce.link_counts('_hv', '_hm')} }})"
    )
    paths = ce.indicator_paths("i", "a", "links")
    assert "(i)-[_xi:INDICATES]->(_xm:Malware)-[_xa:ATTRIBUTED_TO]->(a) WHERE " in paths
    assert "(i)-[_xi:INDICATES]->(_xm:Malware)<-[_xa:USES_MALWARE]-(a) WHERE " in paths
    assert paths.count(" | [_xi, _xa]]") == 2 == paths.count(" AND _xa IN links AND ")


def test_fragments_carry_no_double_quote():
    """2026-12-24: the levels are string literals, in single quotes (``single_quoted``); the names of the shared malware
    stay parameters."""
    for fragment in (
        ce.campaign_links("a"),
        ce.malware_of("links"),
        ce.links_of("links", "m"),
        ce.link_level("l"),
        ce.has_evidence("a"),
        ce.indicator_paths("i", "a", "links"),
        ce.indicator_joins("i", "m", "links"),
        ce.has_active_candidate("ms", "links", "_l"),
        ce.date_left("c", "first_seen", "i_first", "_active"),
        ce.date_left("c", "last_seen", "i_last"),
        ce.indicates_shared("i"),
        ce.counts_for("l", "i"),
        ce.evidence_types("links"),
        ce.recorded_shared_malware("c"),
        ce.links_level("links"),
        ce.level_of("c"),
        ce.restricted_level_name("_l"),
        ce.partner_holds("i", "PART_OF_CAMPAIGN", "c"),
        ce.own_campaign_of("a", "c"),
        ce.partner_campaign("a"),
        ce.indicator_within("i", "_ix", "_l"),
        ce.report_scoped("l", "i"),
        ce.candidates("ms", "links", "_l"),
        ce.dated("c", "_l", "c"),
        ce.edge_within("r", "_l"),
        ce.open_tlp("l"),
        ce.SHARED_MALWARE_QUERY,
        ce.SHARED_LINKS_QUERY,
        ce.QUALIFYING_ACTORS_QUERY,
        ce.RECORDED_SHARED_MALWARE_QUERY,
        ce.MALWARE_MEMBERSHIP_CHECK_QUERY,
        ce.INDICATOR_MEMBERSHIP_CHECK_QUERY,
        ce.CAMPAIGN_EVIDENCE_CHECK_QUERY,
        ce.CAMPAIGN_AGGREGATES_CHECK_QUERY,
    ):
        assert '"' not in fragment, fragment
        assert set(re.findall(r"\$(\w+)", fragment)) <= {*ce.params([]), "min_actors"}, "no parameter of ``params``"
    assert ce.single_quoted('a = "white"') == "a = 'white'"
    with pytest.raises(ValueError):
        ce.single_quoted("""a = "it's\"""")
    assert ce.malware_key("name") in ce.SHARED_MALWARE_QUERY


def test_the_checks_and_the_postcheck_read_the_same_definition():
    # 2026-11-06: the checks judge a campaign with the shared malware its build recorded.
    recorded = ce.recorded_shared_malware("c")
    assert ce.malware_of(ce.campaign_links("a", recorded)) + " END AS members" in ce.MALWARE_MEMBERSHIP_CHECK_QUERY
    for name in ("malware_links", "without_evidence"):
        assert f"AS {name}" in ce.MALWARE_MEMBERSHIP_CHECK_QUERY
    assert ce.CAMPAIGN_EVIDENCE_CHECK_QUERY.count(ce.has_evidence("a", shared=recorded)) == 1  # campaigns
    assert ce.CAMPAIGN_EVIDENCE_CHECK_QUERY.count(ce.has_evidence("a", shared=ce.recorded_shared_malware("rc"))) == 1
    for name in ("campaigns", "without_evidence", "without_runs", "runs_without_evidence"):
        assert f"AS {name}" in ce.CAMPAIGN_EVIDENCE_CHECK_QUERY
    # INV-1: the actors an active indicator counts for, by the links their campaign rests on (2026-12-24: read from the
    # builder's own definition), and none whose campaign a partner created.
    query = ce.QUALIFYING_ACTORS_QUERY
    assert query.startswith(f"MATCH (a:ThreatActor) WHERE NOT {ce.partner_campaign('a')} AND {ce.has_evidence('a')} ")
    assert ce.campaign_links("a") + " AS _links " in query
    assert ce.malware_of("_links") + " AS _members, " + ce.links_level("_links") + " AS _level " in query
    assert f"WHERE {ce.has_active_candidate('_members', '_links', '_level')} RETURN count(a)" in query
    counting = ce.indicator_joins("_ci", "_am", "_links", level="_level")
    assert ce.has_active_candidate("_members", "_links", "_level") == (
        "any(_am IN _members WHERE EXISTS { MATCH (_am)<-[_cx:INDICATES]-(_ci:Indicator) WHERE _ci.active = true AND "
        f"{ce.indicator_within('_ci', '_cx', '_level')} AND {counting} }})"
    )
    # 2026-11-06: the indicator membership check reads the builder's paths.
    assert ce.indicator_paths("i", "a", "_links", recorded, "_cl") in ce.INDICATOR_MEMBERSHIP_CHECK_QUERY
    for name in ("indicator_links", "without_evidence", "above_level"):
        assert f"AS {name}" in ce.INDICATOR_MEMBERSHIP_CHECK_QUERY
    # 2026-12-24: check 18d reads the builder's candidates and dates, with the campaign's recorded list.
    aggregates = ce.CAMPAIGN_AGGREGATES_CHECK_QUERY
    assert ce.campaign_links("a", recorded) + " AS _links " in aggregates
    assert ce.malware_of("_links") + " AS _members, " + ce.links_level("_links") + " AS _level " in aggregates
    assert "NOT coalesce(c.active = (n > 0), false) AS activity" in aggregates
    assert ce.candidates("_members", "_links", "_level", recorded) in aggregates
    assert ce.dated("c, _level, level, members, named, linked", "_level", "c") in aggregates
    for name in ("campaigns", "changed_since", "differing", "examples"):
        assert f"AS {name}" in aggregates


def test_the_levels():
    """2026-12-24: the level of a campaign is never below open (white, clear and green, one step) and a value that is
    no level counts as amber."""
    assert ce.OPEN_RANK == 2
    assert ce.level_of("c") == f"apoc.coll.max([2, {ce.rank('c.tlp')}])"
    bare = "replace(toLower(toString(coalesce(c.tlp, 'white'))), 'tlp:', '')"
    assert ce.rank("c.tlp").startswith(f"CASE toLower(trim(toString({bare}))) ")
    assert ce.rank("c.tlp").endswith(" ELSE 3 END")
    assert ce.restricted_level_name("_l") == "CASE WHEN _l > 2 THEN ['amber', 'amber+strict', 'red'][_l - 3] END"
    level = ce.links_level("links")
    for part in ("_ll", "startNode(_ll)", "endNode(_ll)"):
        assert ce.rank(f"{part}.tlp") in level, "a link is as restricted as its nodes"


def _module_imports(name: str, top_level_only: bool = False) -> set:
    tree = ast.parse((SRC / f"{name}.py").read_text())
    nodes = tree.body if top_level_only else list(ast.walk(tree))
    return {alias.name.split(".")[0] for node in nodes if isinstance(node, ast.Import) for alias in node.names} | {
        node.module.split(".")[0] for node in nodes if isinstance(node, ast.ImportFrom) and node.module
    }


def test_standard_library_only():
    # 2026-11-28: the open TLP levels come from ``report_records`` (one list) and the curated sources from
    # ``link_tlp`` (2026-11-29). 2026-12-24: the record entries, their levels and the seen dates come from the modules the
    # sync and the node view read, which import the standard library only when they are loaded.
    helpers = {"indicator_seen_dates", "link_records", "link_tlp", "relationship_provenance"}
    assert _module_imports("campaign_evidence") <= {"__future__", "typing", "report_records"} | helpers
    ours = {path.stem for path in SRC.glob("*.py")}
    loaded, todo = set(), {"campaign_evidence"}
    while todo:
        name = todo.pop()
        loaded.add(name)
        imported = _module_imports(name, top_level_only=True)
        assert imported <= set(sys.stdlib_module_names) | {"__future__"} | ours, name
        todo |= (imported & ours) - loaded
    assert not loaded & {"config", "neo4j_client", "metrics_server"}, loaded
    # 2026-12-19 (S2c): ``link_tlp`` reads the entry form from ``link_records`` (standard library and
    # ``report_records`` only) and logs malformed entries; the metric is imported inside the function that records
    # it, in a ``try`` (a metric never fails a read), so loading the module still needs no driver or configuration.
    assert _module_imports("link_tlp", top_level_only=True) <= {
        "__future__",
        "logging",
        "typing",
        "report_records",
        "source_registry",
        "link_records",
    }
    # 2026-12-24 (S5): so is the default TLP of a node without a level, when ``node_open`` builds its statement.
    assert _module_imports("link_tlp") - _module_imports("link_tlp", top_level_only=True) == {
        "metrics_server",
        "config",
    }
    assert _module_imports("link_records", top_level_only=True) <= set(sys.stdlib_module_names) | {
        "__future__",
        "report_records",
    }
    assert _module_imports("report_records", top_level_only=True) <= set(sys.stdlib_module_names) | {"__future__"}
    assert _module_imports("source_registry", top_level_only=True) <= set(sys.stdlib_module_names) | {"__future__"}
