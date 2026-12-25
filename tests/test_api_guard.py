"""The request guards of the two APIs: the body limit, the raw Cypher filter and the key comparisons."""

import ast
import asyncio
import sys
from pathlib import Path

import pytest

_SRC = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(_SRC))

from fastapi.testclient import TestClient  # noqa: E402
from starlette.websockets import WebSocketDisconnect  # noqa: E402

import api_guard  # noqa: E402
import graphql_api  # noqa: E402
import query_api  # noqa: E402

LIMIT = 200
ROUTES = [(query_api, "/query"), (query_api, "/admin/query"), (query_api, "/no-such-route"), (graphql_api, "/graphql")]


def _client(module, monkeypatch, limit=LIMIT):
    monkeypatch.setattr(module, "_MAX_BODY_BYTES", limit)
    return TestClient(module.app, raise_server_exceptions=False)


def _chunks(size):
    """A body the client sends in chunks, without a Content-Length."""
    yield b"{" + b" " * (size // 2 - 1)
    yield b" " * (size - size // 2)


# -- the body limit ---------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("module, path", ROUTES)
def test_a_chunked_body_over_the_limit_is_refused_before_anything_else(module, path, monkeypatch):
    """No key is sent and one is required: 413, not 401 or 404, so neither the key check nor the route ran."""
    monkeypatch.setattr(module, "_API_KEY" if module is query_api else "EDGEGUARD_API_KEY", "configured")
    client = _client(module, monkeypatch)
    response = client.post(path, content=_chunks(LIMIT + 1), headers={"Content-Type": "application/json"})
    assert "content-length" not in response.request.headers
    assert response.status_code == 413 and response.headers["connection"] == "close"
    assert client.post(path, content=_chunks(LIMIT)).status_code != 413


@pytest.mark.parametrize("module, path", ROUTES)
def test_a_declared_length_over_the_limit_is_refused(module, path, monkeypatch):
    assert _client(module, monkeypatch).post(path, content=b"x" * (LIMIT + 1)).status_code == 413


def test_a_chunked_body_under_the_limit_reaches_the_handler_whole(monkeypatch):
    monkeypatch.setattr(graphql_api, "EDGEGUARD_API_KEY", None)
    parts = [b'{"query": ', b'"{ __type', b'name }"}']
    response = _client(graphql_api, monkeypatch).post(
        "/graphql", content=iter(parts), headers={"Content-Type": "application/json"}
    )
    assert response.json() == {"data": {"__typename": "Query"}}


def _run(messages, limit, headers=()):
    """The guard over a small app: the statuses sent, the body the app read, and how many messages were left unread."""
    queue, sent, read = list(messages), [], []

    async def app(scope, receive, send):
        more = True
        while more:
            message = await receive()
            read.append(message.get("body", b""))
            more = message.get("more_body", False)
        read.append((await receive())["type"])
        await send({"type": "http.response.start", "status": 200, "headers": []})

    async def receive():
        return queue.pop(0) if queue else {"type": "http.disconnect"}

    async def send(message):
        sent.append(message)

    scope = {"type": "http", "method": "POST", "path": "/", "headers": list(headers)}
    asyncio.run(api_guard.BodySizeLimit(app, lambda: limit)(scope, receive, send))
    return [m["status"] for m in sent if "status" in m], read, len(queue)


def _body(*parts):
    return [{"type": "http.request", "body": p, "more_body": i < len(parts) - 1} for i, p in enumerate(parts)]


def test_the_guard_hands_the_body_on_and_stops_reading_at_the_limit():
    assert _run(_body(b"ab", b"", b"cd"), 4) == ([200], [b"abcd", "http.disconnect"], 0)
    assert _run(_body(b"ab", b"cd", b"e", b"f", b"g"), 4) == ([413], [], 2)  # the last two were never read
    assert _run(_body(b"abcde"), 4, [(b"content-length", b"5")]) == ([413], [], 1)
    assert _run(_body(b""), 4) == ([200], [b"", "http.disconnect"], 0)


def test_a_client_that_leaves_reaches_no_handler():
    assert _run([*_body(b"ab", b"cd")[:1], {"type": "http.disconnect"}], 4) == ([400], [], 0)


@pytest.mark.parametrize("module, path", [(query_api, "/query"), (graphql_api, "/graphql")])
def test_a_client_that_leaves_raises_nothing_in_the_whole_app(module, path):
    """Without an answer, the middleware around the guard raised, and the server logged an error with its traceback."""
    messages, sent = [{"type": "http.request", "body": b"{", "more_body": True}], []

    async def receive():
        return messages.pop(0) if messages else {"type": "http.disconnect"}

    async def send(message):
        sent.append(message)

    scope = {"type": "http", "method": "POST", "path": path, "raw_path": path.encode(), "query_string": b""}
    scope.update(headers=[], scheme="http", http_version="1.1", root_path="", client=("192.0.2.1", 1), server=("t", 80))
    asyncio.run(module.app(scope, receive, send))
    assert [m["status"] for m in sent if "status" in m] == [400]


@pytest.mark.parametrize("module, path", [(query_api, "/query"), (graphql_api, "/graphql")])
def test_a_websocket_is_refused_with_a_valid_key_too(module, path, monkeypatch):
    monkeypatch.setattr(module, "_API_KEY" if module is query_api else "EDGEGUARD_API_KEY", "configured")
    client = TestClient(module.app)
    with pytest.raises(WebSocketDisconnect) as refused:
        with client.websocket_connect(path, headers={"X-API-Key": "configured"}, subprotocols=["graphql-ws"]):
            pytest.fail("the websocket was accepted")
    assert refused.value.code == 1008


@pytest.mark.parametrize("module", [query_api, graphql_api])
def test_the_servers_start_without_websockets(module):
    tree = ast.parse(Path(module.__file__).read_text(encoding="utf-8"))
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and ast.unparse(n.func) == "uvicorn.run"]
    assert [{k.arg: ast.unparse(k.value) for k in c.keywords}["ws"] for c in calls] == ["'none'"]


@pytest.mark.parametrize("raw, expected", [(None, None), ("", None), ("x", None), ("0", None), ("-5", None), ("9", 9)])
def test_the_limit_from_the_environment(monkeypatch, raw, expected):
    monkeypatch.delenv("EDGEGUARD_MAX_BODY_BYTES", raising=False)
    if raw is not None:
        monkeypatch.setenv("EDGEGUARD_MAX_BODY_BYTES", raw)
    assert api_guard.max_body_bytes() == (expected or 1024 * 1024)


# -- raw Cypher -------------------------------------------------------------------------------------------------------

REFUSED = [
    "CREATE (n) RETURN n",
    "MATCH (n) DETACH  DELETE n",
    "match (n) set n.x = 1",
    "CALL/**/apoc.load.json('x') YIELD value RETURN value",
    "CALL // a comment\n db.labels()",
    "LOAD/**/CSV FROM $url AS l RETURN l",
    "CALL/**/db.labels()",
    "CALL apoc.load.json('x') YIELD value RETURN value",
    "RETURN apoc.convert.toJson(1)",
    "RETURN `apoc`.convert.toJson(1)",
    "RETURN apoc . convert . toJson(1)",
    "RETURN \\u0061poc.convert.toJson(1)",
    "RETURN `\\U0061poc`.convert.toJson(1)",
    "LOAD CSV FROM 'file' AS l RETURN l",
    "load\n  csv FROM $url AS l RETURN l",
    "CALL dbms.listConfig()",
    "RETURN genai.vector.encode('x', 'y', {})",
    "RETURN ai.text.completion('x', 'y', {})",
    "RETURN dbms.some.function()",
    "RETURN `apoc` . convert.toJson(1)",
    "RETURN `ai` . text.embed('x', 'y', {})",
    "USE system CALL fleetManagement.registerToken($t, $u)",
    "CALL `fleetManagement` . `registerToken`($t, $u)",
    "CALL db.clearQueryCaches()",
    "call db.stats.collect('QUERIES')",
    "CALL db.labels() YIELD label CALL tx.setMetaData({a: 1}) RETURN label",
    "CALL db.labels.more()",
    "CALL`db`.clearQueryCaches()",
    "CALL some.new.procedure YIELD x RETURN x",
    "TERMINATE TRANSACTION 'neo4j-transaction-1'",
    "ALTER CURRENT USER",
    "RENAME USER a TO b",
    "MATCH (r) WHERE r.url = 'https://example.org' RETURN r",  # a value with // is passed as a parameter
]
ACCEPTED = [
    "MATCH (n:CVE) WHERE n.cve_id = $id RETURN n",
    "MATCH (n) RETURN n.dataset, n.offset, n.created_at, n.apocalypse LIMIT 5",
    "CALL db.labels() YIELD label RETURN label",
    "CALL `db`.labels YIELD label RETURN label",
    "call db.index.fulltext.queryNodes('names', $q) YIELD node, score RETURN node, score",
    "CALL db.schema.visualization()",
    "MATCH (n) CALL { WITH n MATCH (n)-->(m) RETURN count(m) AS c } RETURN n, c",
    "MATCH (call:Alert) RETURN call.name, call.call AS c",
    "MATCH (ai:ThreatActor) RETURN ai.name, ai.aliases",
    "MATCH (a)-[r:TARGETS*1..2]->(b) RETURN count(*) / 2",
    "CYPHER 25 MATCH (n) RETURN labels(n), count(*)",
    "MATCH (n) CALL (n) { MATCH (n)-->(m) RETURN count(m) AS c } RETURN n, c",
]


@pytest.fixture
def admin(monkeypatch):
    """The admin route switched on, with a Neo4j client that records the statements it is given."""
    ran = []

    class Session:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def run(self, cypher, **parameters):
            ran.append((cypher, parameters))
            return []

    def session(**options):
        assert options == {"default_access_mode": "READ"}
        return Session()

    driver = type("Driver", (), {"session": staticmethod(session)})()
    monkeypatch.setattr(query_api, "neo4j_client", type("Client", (), {"driver": driver})())
    monkeypatch.setattr(query_api, "_require_neo4j", lambda: None)
    monkeypatch.setattr(query_api, "_API_KEY", None)
    monkeypatch.setattr(query_api, "ADMIN_QUERY_ENABLED", True)
    monkeypatch.setattr(query_api, "ADMIN_QUERY_TOKEN", "admin-token")
    monkeypatch.setattr(query_api.limiter, "enabled", False)
    client = TestClient(query_api.app, raise_server_exceptions=False)

    def post(cypher, token=b"admin-token", **parameters):
        headers = {} if token is None else {b"X-Admin-Token": token}
        return client.post("/admin/query", json={"cypher": cypher, "parameters": parameters}, headers=headers)

    return post, ran


def test_the_admin_route_answers_with_dates_nodes_and_lists(admin, monkeypatch):
    """2026-12-25: a node with a date (nearly every node), a list of dates or a path came back with the driver's
    own objects in it."""
    from neo4j.graph import Graph, Node, Path
    from neo4j.time import DateTime

    when = DateTime(2026, 12, 25, 9, 30, 0)
    node = Node(Graph(), "4:x:1", 1, ["Malware"], {"name": "emotet", "seen": when, "dates": [when]})
    graph = Graph()
    ends = [Node(graph, f"4:x:{n}", n, ["Malware"], {"seen": when}) for n in (2, 3)]
    uses = graph.relationship_type("USES")(graph, "5:x:1", 1, {"k": "source", "d": when})
    uses._start_node, uses._end_node = ends
    path = Path(ends[0], uses)
    row = {"m": node, "at": when, "pair": (1, when), "map": {"a": {"b": when}}, "n": 3, "none": None, "p": path}

    class Session:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def run(self, _cypher, **_parameters):
            return [row]

    post, _ran = admin
    driver = type("Driver", (), {"session": staticmethod(lambda **_options: Session())})()
    monkeypatch.setattr(query_api, "neo4j_client", type("Client", (), {"driver": driver})())
    answer = post("MATCH (m) RETURN m")
    iso = when.iso_format()
    assert answer.status_code == 200
    assert answer.json() == {
        "results": [
            {
                "m": {"name": "emotet", "seen": iso, "dates": [iso]},
                "at": iso,
                "pair": [1, iso],
                "map": {"a": {"b": iso}},
                "n": 3,
                "none": None,
                "p": {"nodes": [{"seen": iso}] * 2, "relationships": [{"k": "source", "d": iso}]},
            }
        ],
        "count": 1,
    }


@pytest.mark.parametrize("cypher", REFUSED)
def test_the_admin_route_refuses(admin, cypher):
    post, ran = admin
    assert post(cypher).status_code == 400 and ran == []


@pytest.mark.parametrize("cypher", ACCEPTED)
def test_the_admin_route_runs_a_plain_read(admin, cypher):
    post, ran = admin
    assert post(cypher, url="https://example.org").status_code == 200
    assert [c for c, _ in ran] == [cypher] and ran[0][1]["url"] == "https://example.org"


# -- keys and tokens --------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("token", [None, b"", b"admin-tokem", b"admin-token2", "ключ".encode()])
def test_a_wrong_admin_token_is_refused(admin, token):
    post, ran = admin
    assert post("RETURN 1", token=token).status_code == 401 and ran == []


@pytest.mark.parametrize(
    "module, name, path", [(query_api, "_API_KEY", "/query"), (graphql_api, "EDGEGUARD_API_KEY", "/graphql")]
)
def test_a_key_outside_ascii_is_refused_and_not_an_error(module, name, path, monkeypatch):
    monkeypatch.setattr(module, name, "configured")
    response = TestClient(module.app, raise_server_exceptions=False).post(
        path, json={}, headers={b"X-API-Key": "ключ".encode()}
    )
    assert response.status_code == 401


@pytest.mark.parametrize("module", ["query_api", "graphql_api"])
def test_no_key_or_token_is_compared_with_an_operator(module):
    secrets = {"_API_KEY", "EDGEGUARD_API_KEY", "ADMIN_QUERY_TOKEN", "x_api_key", "x_admin_token"}
    tree = ast.parse((_SRC / f"{module}.py").read_text(encoding="utf-8"))
    compared = [
        ast.unparse(node)
        for node in ast.walk(tree)
        if isinstance(node, ast.Compare)
        and any(isinstance(op, (ast.Eq, ast.NotEq)) for op in node.ops)
        and secrets & {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}
    ]
    assert compared == []
