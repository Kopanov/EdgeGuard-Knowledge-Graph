"""``SOURCED_FROM.link_facts`` and ``SOURCED_FROM.record_tlps`` never leave the graph (2026-12-11, build spec S1-8,
S1-T10, 0.2.5, GC-P-EXPORT; readers.md 4.4).

The two lists hold every record of a node, restricted ones included, so no EdgeGuard exit may read or return them:
REST, GraphQL, STIX, the alert enrichment and the demo never name them (item 1); an exit statement that reads
``SOURCED_FROM`` projects only its seen dates (item 2); STIX SROs and SDOs carry neither (item 3); ``/search/indicator``
returns no edge property (item 4); ``/admin/query`` is off by default (item 5); the alias and twin merges keep both
edges' entries (item 6, slice S1b); check 18f judges both lists (item 7); neither is a list-source fact (item 8); the
cloud copy recipes strip both (item 12, a doc check, slice S1b). Items 9-11 are outside the repo (the deploy mail).
"""

from __future__ import annotations

import ast
import json
import os
import re
import sys
from pathlib import Path
from typing import Dict, List, Set, Tuple

import pytest

ROOT = Path(__file__).resolve().parent.parent
for _p in (ROOT / "src", ROOT / "tests", ROOT / "scripts"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

os.environ.setdefault("NEO4J_PASSWORD", "test-pw-never-exported")
os.environ.setdefault("MISP_API_KEY", "test-key-never-exported")
os.environ.setdefault("EDGEGUARD_ENV", "dev")

import feed_facts  # noqa: E402
import indicator_seen_dates  # noqa: E402
import link_records  # noqa: E402
import link_tlp  # noqa: E402

NAMES = ("link_facts", "record_tlps")
EXIT_MODULES = [
    ROOT / "src" / name
    for name in (
        "query_api.py",
        "graphql_api.py",
        "graphql_schema.py",
        "stix_exporter.py",
        "alert_processor.py",
        "report_queries.py",
        "text_search.py",
        "report_nodes.py",
    )
] + sorted((ROOT / "demo").glob("*.py"))
MARKER = "zz-entry-marker-5c1d"


def test_item_1_exit_modules_never_name_either_list():
    assert len(EXIT_MODULES) >= 9 and all(p.is_file() for p in EXIT_MODULES)
    for path in EXIT_MODULES:
        text = path.read_text(encoding="utf-8")
        for name in NAMES:
            assert name not in text, f"{path.relative_to(ROOT)} names {name}"


# --------------------------------------------------------------------------- item 2
_REL = re.compile(r"-\[\s*(\w*)\s*:\s*SOURCED_FROM\b[^\]]*\]")
_PATH = re.compile(r"\b\w+\s*=\s*\([^()]*\)\s*<?-\[[^\]]*SOURCED_FROM")


def _rendered(node: ast.AST) -> str:
    """The text of a string literal or f-string; an ``indicator_seen_dates.<fn>("<var>")`` part is rendered by the
    module itself (it is the one helper exit statements use on a ``SOURCED_FROM`` variable), any other part is a
    placeholder."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    parts = []
    for value in getattr(node, "values", []):
        if isinstance(value, ast.Constant):
            parts.append(str(value.value))
            continue
        expr = value.value if isinstance(value, ast.FormattedValue) else value
        if (
            isinstance(expr, ast.Call)
            and isinstance(expr.func, ast.Attribute)
            and isinstance(expr.func.value, ast.Name)
            and expr.func.value.id == "indicator_seen_dates"
            and all(isinstance(a, ast.Constant) for a in expr.args)
        ):
            parts.append(getattr(indicator_seen_dates, expr.func.attr)(*[a.value for a in expr.args]))
        else:
            parts.append("<?>")
    return "".join(parts)


def _seen_date_fields() -> Set[str]:
    text = indicator_seen_dates.edge_first("_x") + indicator_seen_dates.edge_last("_x")
    return set(re.findall(r"\b_x\.(\w+)", text))


ALLOWED = {"source_reported_first_at", "source_reported_last_at"} | _seen_date_fields()


def statement_defects(text: str) -> List[str]:
    """What a statement that reads ``SOURCED_FROM`` does beyond its seen dates: a property other than ``ALLOWED`` of
    a ``SOURCED_FROM`` variable, the variable used bare (``RETURN r``, ``properties(r)``, ``r {.*}``), or a path over
    such an edge."""
    out = []
    if _PATH.search(text):
        out.append("a path over SOURCED_FROM")
    for var in {m.group(1) for m in _REL.finditer(text) if m.group(1)}:
        body = _REL.sub("", text)
        for m in re.finditer(rf"(?<![\w.$]){re.escape(var)}\b", body):
            prop = re.match(r"\.(\w+)", body[m.end() :])
            if prop is None:
                out.append(f"{var} used bare")
            elif prop.group(1) not in ALLOWED:
                out.append(f"{var}.{prop.group(1)}")
    return out


def _sourced_from_statements() -> List[Tuple[str, int, str]]:
    found = []
    for path in EXIT_MODULES:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        parents: Dict[ast.AST, ast.AST] = {c: p for p in ast.walk(tree) for c in ast.iter_child_nodes(p)}
        for node in ast.walk(tree):
            if isinstance(node, ast.JoinedStr) or (isinstance(node, ast.Constant) and isinstance(node.value, str)):
                if isinstance(parents.get(node), ast.JoinedStr):
                    continue  # a part of an f-string: judged with the whole
                text = _rendered(node)
                if "SOURCED_FROM" in text and (_REL.search(text) or _PATH.search(text)):
                    found.append((str(path.relative_to(ROOT)), node.lineno, text))
    return found


def test_item_2_exit_statements_read_only_the_seen_dates_of_sourced_from():
    statements = _sourced_from_statements()
    # today: the STIX source-date aggregate and the alert enrichment's seen dates
    assert {p for p, _line, _text in statements} >= {"src/stix_exporter.py", "src/alert_processor.py"}
    assert all(f.endswith(("_at", "_at_source")) for f in ALLOWED), ALLOWED
    assert not set(NAMES) & ALLOWED
    for path, line, text in statements:
        assert statement_defects(text) == [], f"{path}:{line}"


@pytest.mark.parametrize(
    "statement",
    [
        "MATCH (n)-[r:SOURCED_FROM]->(:Source) RETURN r",
        "MATCH (n)-[r:SOURCED_FROM]->(:Source) RETURN properties(r) AS p",
        "MATCH (n)-[r:SOURCED_FROM]->(:Source) RETURN r {.*} AS p",
        "MATCH (n)-[r:SOURCED_FROM]->(:Source) RETURN r.record_tlps AS x",
        "MATCH (n)-[sf:SOURCED_FROM]->(:Source) RETURN sf.link_facts AS x",
        "MATCH p = (n)-[:SOURCED_FROM]->(:Source) RETURN p",
    ],
)
def test_item_2_the_statement_rule_can_fail(statement):
    assert statement_defects(statement)


# --------------------------------------------------------------------------- item 3
def _exporter():
    from unittest.mock import MagicMock

    import stix_exporter as sx

    class _Session:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def run(self, cypher, **params):
            return iter([])

    client = MagicMock()
    client.driver.session.return_value = _Session()
    client.is_connected.return_value = True
    return sx, sx.StixExporter(client)


def _sentinels() -> Dict[str, List[str]]:
    entry = link_records.encode({"a": "1/2", "e": "9", "l": "amber", "r": [f"coreideas:{MARKER}"]})
    return {name: [entry] for name in NAMES}


def test_item_3_stix_sros_and_sdos_carry_neither_list():
    sx, exporter = _exporter()
    actor = sx._deterministic_id("intrusion-set", "apt29")
    technique = sx._deterministic_id("attack-pattern", "T1566")
    props = {
        "match_type": "mitre_explicit",
        "confidence_score": 0.95,
        "sources": ["mitre_attck"],
        "source_refs": ["mitre_attck:G0016"],
        "misp_event_ids": ["135"],
        **_sentinels(),
    }
    sro = exporter._edge_to_sro("EMPLOYS_TECHNIQUE", actor, technique, props)
    text = json.dumps(sro, default=str)
    assert sro["x_edgeguard_sources"] == ["mitre_attck"], "the SRO was built from the props"
    assert MARKER not in text and not any(name in text for name in NAMES)
    sdo = exporter._node_to_sdo("Malware", {"name": "itmalware", "uuid": "u-m", "tlp": "white", **_sentinels()})
    text = json.dumps(sdo, default=str)
    assert sdo["type"] == "malware" and MARKER not in text and not any(name in text for name in NAMES)


# --------------------------------------------------------------------------- items 4 and 5
def test_item_4_search_indicator_returns_no_edge_property():
    import query_api

    statement = query_api._SEARCH_RELATED_CYPHER
    final = statement.rsplit("RETURN", 1)[1].split("ORDER BY", 1)[0]
    assert re.findall(r"\bAS (\w+)", final) == ["related", "relationship_type", "direction", "labels"]
    assert "row.node AS related" in final and "{node: related," in statement
    # the relationship variable is read for its type, direction and level only
    uses = set(re.findall(r"(?<![\w.$])r\b(\.\w+|\)|\])?", statement))
    assert uses <= {"]", ")", ".tlp"}, uses  # the binding -[r]-, type(r) / startNode(r), r.tlp
    assert "properties(" not in statement


def test_item_5_admin_query_is_off_by_default():
    tree = ast.parse((ROOT / "src" / "query_api.py").read_text(encoding="utf-8"))
    assigns = [
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.Assign)
        and any(isinstance(t, ast.Name) and t.id == "ADMIN_QUERY_ENABLED" for t in n.targets)
    ]
    assert len(assigns) == 1
    expr = ast.unparse(assigns[0].value)
    assert expr == "os.getenv('EDGEGUARD_ENABLE_ADMIN_QUERY', 'false').lower() == 'true'", expr

    class _Os:
        @staticmethod
        def getenv(name, default=None):
            return default

    assert eval(compile(ast.Expression(assigns[0].value), "<default>", "eval"), {"os": _Os}) is False
    env_example = (ROOT / ".env.example").read_text(encoding="utf-8")
    assert re.search(r"^EDGEGUARD_ENABLE_ADMIN_QUERY=false$", env_example, re.M)


# --------------------------------------------------------------------------- item 6 (S1b)
@pytest.mark.xfail(strict=True, reason="slice S1b (S1-5) adds both lists to the merge strategies")
def test_item_6_the_merges_keep_both_edges_entries():
    import enrichment_jobs as ej

    for name in NAMES:
        assert ej._ACTOR_ALIAS_MERGE_PROPERTY_STRATEGY.get(name) == "combine"
        assert ej._MALWARE_TWIN_MERGE_PROPERTY_STRATEGY.get(name) == "combine"
        assert name in ej._ACTOR_ALIAS_MERGE_EDGE_LIST_PROPS
        assert name in ej._ALIAS_MERGE_EDGE_ONLY_PROPS


# --------------------------------------------------------------------------- item 7
def test_item_7_check_18f_judges_both_lists_and_prints_no_entry():
    import importlib.util

    assert link_records.LIST_NAMES == ("record_tlps", "link_facts")
    for name in NAMES:
        assert name in link_tlp.LINK_INPUTS_COUNT_QUERY and name in link_tlp.LINK_INPUTS_PAGE_QUERY
    spec = importlib.util.spec_from_file_location("vfb_never_exported", ROOT / "scripts" / "verify_fresh_baseline.py")
    vfb = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(vfb)
    bad = f'{{"a":"x","note":"{MARKER}"}}'
    rows = [{"node": "4:x:1", "ex": "u-1", "edges": [{"place": "item", **_sentinels(), "record_tlps": [bad]}]}]
    ok, detail = vfb.link_inputs_verdict({"edges": 1, "nodes": 1}, rows)
    assert ok is False and detail["examples"] == ["u-1"]
    assert MARKER not in json.dumps(detail, default=str)


# --------------------------------------------------------------------------- item 8
def test_item_8_neither_list_is_a_list_source_fact():
    facts = {f.prop for f in feed_facts.FEED_FACTS} | {f.key for f in feed_facts.FEED_FACTS}
    facts |= set(feed_facts.EXISTING_ITEM_KEYS)
    assert not set(NAMES) & facts
    text = (ROOT / "src" / "feed_facts.py").read_text(encoding="utf-8")
    assert not any(name in text for name in NAMES)


# --------------------------------------------------------------------------- item 12 (S1b)
def cloud_recipe_defects(doc: str) -> List[str]:
    """The cloud copy recipes (*doc*, ``docs/CLOUD_SYNC.md``): each Cypher block that copies ``properties(r)`` strips
    both lists (``apoc.map.removeKeys(properties(r), [...])``), and the doc says a copy is an internal graph."""
    out = []
    for block in re.findall(r"```cypher\n(.*?)```", doc, re.S):
        if "properties(r)" not in block:
            continue
        stripped = re.search(r"apoc\.map\.removeKeys\(\s*properties\(r\)\s*,\s*\[([^\]]*)\]", block)
        if stripped is None or not all(name in stripped.group(1) for name in NAMES):
            out.append(block.strip().splitlines()[0])
    if "internal graph" not in doc:
        out.append("no 'internal graph' statement")
    return out


def test_item_12_the_cloud_recipe_rule():
    whole = "```cypher\nMATCH (a)-[r]->(b) RETURN properties(r) AS props\n```\nA copy is an internal graph.\n"
    assert cloud_recipe_defects(whole) == ["MATCH (a)-[r]->(b) RETURN properties(r) AS props"]
    one = whole.replace("properties(r) AS", 'apoc.map.removeKeys(properties(r), ["link_facts"]) AS')
    assert len(cloud_recipe_defects(one)) == 1
    both = whole.replace("properties(r) AS", 'apoc.map.removeKeys(properties(r), ["link_facts", "record_tlps"]) AS')
    assert cloud_recipe_defects(both) == []
    assert cloud_recipe_defects(both.replace("internal graph", "copy")) == ["no 'internal graph' statement"]


@pytest.mark.xfail(strict=True, reason="slice S1b (S1-11) strips both lists from the cloud copy recipes")
def test_item_12_the_cloud_recipes_strip_both_lists():
    assert cloud_recipe_defects((ROOT / "docs" / "CLOUD_SYNC.md").read_text(encoding="utf-8")) == []
