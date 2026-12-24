"""``SOURCED_FROM.link_facts`` and ``SOURCED_FROM.record_tlps`` never leave the graph (2026-12-11, build spec S1-8,
S1-T10, 0.2.5, GC-P-EXPORT; readers.md 4.4).

The two lists hold every record of a node, restricted ones included, so no EdgeGuard exit may read or return them:
REST, GraphQL, STIX, the alert enrichment, the demo and the Cypher catalog (its statements and its runner, which writes
every row to a results folder; an exit by build spec 0.2.5) never name them (item 1); an exit statement that reads
``SOURCED_FROM`` projects only its seen dates, and a catalog statement never returns the edge whole (item 2); STIX SROs and SDOs carry neither (item 3); ``/search/indicator``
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
from typing import Dict, List, Optional, Set, Tuple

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
# The Cypher catalog (build spec 0.2.5 names its output as an exit): the statements and the runner that writes every
# returned row to a results folder (2026-12-11).
CATALOG_FILES = [ROOT / "tests" / "test_cypher_query_catalog.py", ROOT / "scripts" / "run_cypher_catalog_http.py"]
MARKER = "zz-entry-marker-5c1d"


def test_item_1_exit_modules_never_name_either_list():
    assert len(EXIT_MODULES) >= 9 and all(p.is_file() for p in EXIT_MODULES + CATALOG_FILES)
    for path in EXIT_MODULES + CATALOG_FILES:
        text = path.read_text(encoding="utf-8")
        for name in NAMES:
            assert name not in text, f"{path.relative_to(ROOT)} names {name}"


# --------------------------------------------------------------------------- item 2
_REL = re.compile(r"-\[\s*(\w*)\s*:\s*SOURCED_FROM\b[^\]]*\]")
# An untyped relationship to a ``Source`` node: only ``SOURCED_FROM`` reaches one, so its variable is judged too.
_UNTYPED_TO_SOURCE = re.compile(
    r"-\[\s*(\w+)\s*\]\s*->\s*\(\s*\w*\s*:\s*Source\b"
    # 2026-12-19 (S1b): read from the Source side too
    r"|\(\s*\w*\s*:\s*Source\b[^()]*\)\s*<-\[\s*(\w+)\s*\]"
)
# 2026-12-19 (S1b): any other untyped relationship variable (``-[r]-(m)``, ``-[r]->(m)``, ``<-[r]-(m)``) may be a
# ``SOURCED_FROM`` edge when its far end can be a ``Source``: it may be read by name (``r.confidence``; item 1 bans the
# two list names), counted or read through ``type``, ``startNode``, ``endNode``, ``elementId`` or ``id``, never returned
# whole.
_UNTYPED_ANY = re.compile(r"<?-\[\s*(\w+)\s*\]->?")
_WHOLE_SAFE_CALLS = ("type(", "startNode(", "endNode(", "elementId(", "id(", "count(", "count(DISTINCT ")
_PATH = re.compile(r"\b\w+\s*=\s*\([^()]*\)\s*<?-\[[^\]]*SOURCED_FROM")
# Any relationship pattern of the type, whatever stands for its variable (an f-string placeholder renders as ``<?>``).
_ANY_REL = re.compile(r"\[[^\]]*SOURCED_FROM")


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
            and expr.func.attr != "served_dates"  # reads the entries: judged by its own test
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


def statement_defects(text: str, allowed: Optional[Set[str]] = ALLOWED) -> List[str]:
    """What a statement that reads ``SOURCED_FROM`` does beyond its seen dates: a property other than *allowed* of a
    ``SOURCED_FROM`` variable (with *allowed* None: either list), the variable used bare (``RETURN r``,
    ``properties(r)``, ``r {.*}``), a path over such an edge, or a ``SOURCED_FROM`` pattern whose variable the rule
    cannot read (an f-string placeholder: judged as a defect, never skipped)."""
    out = []
    if _PATH.search(text):
        out.append("a path over SOURCED_FROM")
    if len(_ANY_REL.findall(text)) > len(_REL.findall(text)):
        out.append("a SOURCED_FROM pattern the rule cannot read")
    variables = {m.group(1) for m in _REL.finditer(text) if m.group(1)}
    variables |= {m.group(1) or m.group(2) for m in _UNTYPED_TO_SOURCE.finditer(text)}
    body = _UNTYPED_TO_SOURCE.sub("", _REL.sub("", text))
    generic = {m.group(1) for m in _UNTYPED_ANY.finditer(body)} - variables
    generic_body = _UNTYPED_ANY.sub("", body)
    for var in sorted(generic):
        for m in re.finditer(rf"(?<![\w.$]){re.escape(var)}\b", generic_body):
            if re.match(r"\.\w", generic_body[m.end() :]):
                continue
            if not generic_body[: m.start()].endswith(_WHOLE_SAFE_CALLS):
                out.append(f"{var} (an untyped relationship) used bare")
    for var in variables:
        for m in re.finditer(rf"(?<![\w.$]){re.escape(var)}\b", body):
            prop = re.match(r"\.(\w+)", body[m.end() :])
            if prop is None:
                out.append(f"{var} used bare")
            elif (prop.group(1) not in allowed) if allowed is not None else (prop.group(1) in NAMES):
                out.append(f"{var}.{prop.group(1)}")
    return out


def _reads_sourced_from(text: str) -> bool:
    return bool(
        _ANY_REL.search(text) or _PATH.search(text) or _UNTYPED_TO_SOURCE.search(text) or _UNTYPED_ANY.search(text)
    )


def _docstrings(tree: ast.AST) -> Set[ast.AST]:
    out: Set[ast.AST] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.body:
            first = node.body[0]
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant):
                out.add(first.value)
    return out


def _is_text(node: ast.AST) -> bool:
    if isinstance(node, ast.JoinedStr) or (isinstance(node, ast.Constant) and isinstance(node.value, str)):
        return True
    return isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add) and _is_text(node.left) and _is_text(node.right)


def _text_of(node: ast.AST) -> str:
    """The text of a string, an f-string or a ``+`` chain of them (one statement built in parts)."""
    if isinstance(node, ast.BinOp):
        return _text_of(node.left) + _text_of(node.right)
    return _rendered(node)


def _sourced_from_statements(paths=None) -> List[Tuple[str, int, str]]:
    """Every string of *paths* (the exit modules) that reads ``SOURCED_FROM`` or a ``Source`` edge, docstrings
    excepted; an f-string or a ``+`` chain of strings is one statement."""
    found = []
    for path in EXIT_MODULES if paths is None else paths:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        parents: Dict[ast.AST, ast.AST] = {c: p for p in ast.walk(tree) for c in ast.iter_child_nodes(p)}
        docs = _docstrings(tree)
        for node in ast.walk(tree):
            if not _is_text(node) or node in docs:
                continue
            parent = parents.get(node)
            if isinstance(parent, ast.JoinedStr) or (parent is not None and _is_text(parent)):
                continue  # a part of an f-string or of a ``+`` chain: judged with the whole
            text = _text_of(node)
            if _reads_sourced_from(text):
                found.append(
                    (path.relative_to(ROOT).as_posix() if path.is_relative_to(ROOT) else path.name, node.lineno, text)
                )
    return found


def test_item_2_exit_statements_read_only_the_seen_dates_of_sourced_from():
    statements = _sourced_from_statements()
    # today: the STIX source-date aggregate. The alert enrichment's seen dates come from
    # ``indicator_seen_dates.served_dates`` (2026-12-24, S5), which reads the entries of the open records and returns two
    # dates of each: next test.
    assert {p for p, _line, _text in statements} >= {"src/stix_exporter.py"}
    assert all(f.endswith(("_at", "_at_source")) for f in ALLOWED), ALLOWED
    assert not set(NAMES) & ALLOWED
    for path, line, text in statements:
        assert statement_defects(text) == [], f"{path}:{line}"


def test_item_2_the_alert_takes_two_dates_of_each_open_record_and_nothing_else_of_an_entry():
    """``indicator_seen_dates.served_dates`` reads the entries, so the rule above cannot judge its text: every list it
    builds holds maps of ``f`` and ``l`` only, and the enrichment's statement uses the list for their ``min`` and ``max``."""
    import inspect

    import alert_processor

    dates = indicator_seen_dates.served_dates("i")
    assert dates.count("{f: ") == dates.count(", l: ") == 2, "one map per record, one for an edge without records"
    assert "| {f: datetime(_sd_m.fs), l: datetime(_sd_m.ls)}]" in dates
    used = [
        line.strip()
        for line in inspect.getsource(alert_processor.AlertProcessor._enrich_indicator).splitlines()
        if re.search(r"\bdates\b", line) and not line.strip().startswith("#")
    ]
    assert used == [
        'WITH i, {indicator_seen_dates.served_dates("i")} AS dates',
        "CALL (dates) {{",
        "UNWIND dates AS d",
    ], used


@pytest.mark.parametrize(
    "statement",
    [
        "MATCH (n)-[r:SOURCED_FROM]->(:Source) RETURN r",
        "MATCH (n)-[r:SOURCED_FROM]->(:Source) RETURN properties(r) AS p",
        "MATCH (n)-[r:SOURCED_FROM]->(:Source) RETURN r {.*} AS p",
        "MATCH (n)-[r:SOURCED_FROM]->(:Source) RETURN r.record_tlps AS x",
        "MATCH (n)-[sf:SOURCED_FROM]->(:Source) RETURN sf.link_facts AS x",
        "MATCH p = (n)-[:SOURCED_FROM]->(:Source) RETURN p",
        # 2026-12-11: the rule fails closed on what it cannot read, and reads an untyped edge to a Source
        "MATCH (n)-[<?>:SOURCED_FROM]->(:Source) RETURN <?>",
        "MATCH (n)-[r]->(:Source) RETURN properties(r) AS p",
        "MATCH (n)-[r]->(s:Source) RETURN r.record_tlps AS x",
        # 2026-12-19 (S1b): read from the Source side, and generic neighbour patterns whose far end can be a Source
        "MATCH (s:Source)<-[r]-(n) RETURN properties(r)",
        "MATCH (n:Malware)-[r]-(m) RETURN properties(r) AS p",
        "MATCH (n:Malware)-[r]->(m) RETURN r {.*} AS p",
        "MATCH (n:Malware)<-[r]-(m) RETURN r",
    ],
)
def test_item_2_the_statement_rule_can_fail(statement):
    assert _reads_sourced_from(statement)
    assert statement_defects(statement)


@pytest.mark.parametrize(
    "statement",
    [
        "MATCH (n:Malware)-[r]-(m) RETURN type(r) AS t, startNode(r) = n AS out, r.confidence AS c",
        "MATCH (n:Malware)<-[r]-(m) WHERE elementId(r) = $id RETURN endNode(r).name AS name",
    ],
)
def test_item_2_a_generic_neighbour_read_by_name_or_type_passes(statement):
    assert _reads_sourced_from(statement) and statement_defects(statement) == []


def test_item_2_the_scan_judges_f_strings_and_chains_whole(tmp_path):
    bad = tmp_path / "exit.py"
    bad.write_text(
        '"""A docstring that names -[r:SOURCED_FROM]-> is not a statement."""\n'
        "def one(v):\n"
        '    return f"MATCH (n)-[{v}:SOURCED_FROM]->(:Source) RETURN {v}"\n'
        "def two():\n"
        '    return "MATCH (n)-[r:SOURCED_FROM]->(:Source) " + "RETURN properties(r)"\n',
        encoding="utf-8",
    )
    found = {line: statement_defects(text) for _p, line, text in _sourced_from_statements([bad])}
    assert sorted(found) == [3, 5]
    assert found[3] == ["a SOURCED_FROM pattern the rule cannot read"]
    assert found[5] == ["r used bare"]


def test_item_2_catalog_statements_never_return_a_sourced_from_edge_whole():
    """The Cypher catalog's statements (``QUERY_CATALOG``, imported) and its runner: no ``SOURCED_FROM`` variable used
    bare (``RETURN r``, ``properties(r)``, ``r {.*}``), no path over such an edge, neither list projected. Named
    properties are not limited to the seen dates here: the catalog projects others (``confidence``) by design."""
    from test_cypher_query_catalog import QUERY_CATALOG

    judged = 0
    for query in QUERY_CATALOG:
        if _reads_sourced_from(query.cypher):
            judged += 1
            assert statement_defects(query.cypher, allowed=None) == [], query.id
    assert judged >= 3, "the catalog reads SOURCED_FROM in several statements: the rule judged nothing"
    runner = ROOT / "scripts" / "run_cypher_catalog_http.py"
    for _path, line, text in _sourced_from_statements([runner]):
        assert statement_defects(text, allowed=None) == [], f"{runner.name}:{line}"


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
    """The cloud copy recipes (*doc*, ``docs/CLOUD_SYNC.md``): each Cypher block that copies ``properties(<v>)`` of a
    relationship variable ``<v>`` strips both lists (``apoc.map.removeKeys(properties(<v>), [...])``), no block runs
    an ``apoc.export.*`` procedure (it writes both lists into a file), and the doc says a copy is an internal graph
    and, when it names ``apoc.export``, that an export file is an internal copy (2026-12-19, S1b)."""
    out = []
    for block in re.findall(r"```cypher\n(.*?)```", doc, re.S):
        if "apoc.export." in block:
            out.append(block.strip().splitlines()[0])
            continue
        rel_vars = set(re.findall(r"-\[\s*(\w+)\s*[:\]]", block))
        for var in sorted(rel_vars & set(re.findall(r"properties\(\s*(\w+)\s*\)", block))):
            stripped = re.search(
                rf"apoc\.map\.removeKeys\(\s*properties\(\s*{re.escape(var)}\s*\)\s*,\s*\[([^\]]*)\]", block
            )
            if stripped is None or not all(name in stripped.group(1) for name in NAMES):
                out.append(block.strip().splitlines()[0])
                break
    if "internal graph" not in doc:
        out.append("no 'internal graph' statement")
    if "apoc.export" in doc and "internal copy" not in doc:
        out.append("no 'internal copy' statement for an export file")
    return out


def test_item_12_the_cloud_recipe_rule():
    whole = "```cypher\nMATCH (a)-[r]->(b) RETURN properties(r) AS props\n```\nA copy is an internal graph.\n"
    assert cloud_recipe_defects(whole) == ["MATCH (a)-[r]->(b) RETURN properties(r) AS props"]
    one = whole.replace("properties(r) AS", 'apoc.map.removeKeys(properties(r), ["link_facts"]) AS')
    assert len(cloud_recipe_defects(one)) == 1
    both = whole.replace("properties(r) AS", 'apoc.map.removeKeys(properties(r), ["link_facts", "record_tlps"]) AS')
    assert cloud_recipe_defects(both) == []
    assert cloud_recipe_defects(both.replace("internal graph", "copy")) == ["no 'internal graph' statement"]
    # 2026-12-19 (S1b): any relationship variable, an export procedure, and an export file named in the text
    other = whole.replace("[r]", "[rel]").replace("properties(r)", "properties(rel)")
    assert cloud_recipe_defects(other) == ["MATCH (a)-[rel]->(b) RETURN properties(rel) AS props"]
    nodes = "```cypher\nMATCH (n)-[r]->(m) RETURN properties(n) AS props\n```\nA copy is an internal graph.\n"
    assert cloud_recipe_defects(nodes) == [], "a node's properties hold neither list"
    export = "```cypher\nCALL apoc.export.cypher.all('x.cypher', {})\n```\nA copy is an internal graph.\n"
    assert cloud_recipe_defects(export) == [
        "CALL apoc.export.cypher.all('x.cypher', {})",
        "no 'internal copy' statement for an export file",
    ]
    named = both + "Use `apoc.export.cypher.all` to move a graph.\n"
    assert cloud_recipe_defects(named) == ["no 'internal copy' statement for an export file"]
    assert cloud_recipe_defects(named + "An export file is an internal copy.\n") == []


def test_item_12_the_cloud_recipes_strip_both_lists():
    assert cloud_recipe_defects((ROOT / "docs" / "CLOUD_SYNC.md").read_text(encoding="utf-8")) == []
