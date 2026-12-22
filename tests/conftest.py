"""
Pytest configuration — adds src/ to sys.path so tests can import project modules
without needing an installed package.
"""

import contextlib
import os
import sys
import types
import uuid
from pathlib import Path

import pytest
import requests

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

_REPO_ROOT = Path(__file__).resolve().parent.parent

# Set before any test module imports `collectors.*` (config.py requires these at import).
if not os.getenv("NEO4J_PASSWORD"):
    os.environ["NEO4J_PASSWORD"] = "pytest-dummy-neo4j-password"
if not os.getenv("MISP_API_KEY"):
    os.environ["MISP_API_KEY"] = "pytest-dummy-misp-key"

# ``graphql_api`` and ``query_api`` raise at import time when ``EDGEGUARD_ENV`` is unset
# (secure default: unset/unknown = prod) and no ``EDGEGUARD_API_KEY`` is configured. The
# suite only passed because ``tests/test_graphql_api.py`` and
# ``tests/test_ioc_normalize_and_actor_summary.py`` run the same ``setdefault`` at module
# level and pytest imports every module during collection before the first test runs —
# so five files (``test_auth_and_api_hardening``, ``test_pr33_bugbot_fixes``,
# ``test_pr_n3_api_key_timing_attack``, ``test_query_api``, ``test_round26_invariants``)
# failed whenever run on their own (found 2026-10-10). Make the suite's implicit default
# explicit here; tests that exercise prod semantics set and restore the variable themselves.
os.environ.setdefault("EDGEGUARD_ENV", "dev")

# Read when the DAG file is parsed (the ``run_neo4j_sync`` and ``full_neo4j_sync`` limits): a value exported in the
# developer's shell would change every module-scoped DAG load. Tests that need a value set it with monkeypatch.
os.environ.pop("EDGEGUARD_NEO4J_SYNC_TIMEOUT_HOURS", None)
os.environ.pop("EDGEGUARD_BASELINE_SYNC_TIMEOUT_HOURS", None)


@pytest.fixture(autouse=True)
def _edgeguard_required_env(monkeypatch):
    """Re-apply if a test clears env vars."""
    if not os.getenv("NEO4J_PASSWORD"):
        monkeypatch.setenv("NEO4J_PASSWORD", "pytest-dummy-neo4j-password")
    if not os.getenv("MISP_API_KEY"):
        monkeypatch.setenv("MISP_API_KEY", "pytest-dummy-misp-key")


@pytest.fixture(autouse=True)
def _no_abuseipdb_blacklist_cache(monkeypatch):
    """Keep the AbuseIPDB blacklist cache out of ``<repo>/state`` (2026-10).

    The collector keeps a fetched blacklist in ``<EDGEGUARD_STATE_DIR or <repo>/state>/
    abuseipdb_blacklist_cache.json`` and reuses it for the rest of the UTC day. A test that runs
    the collector with a fake request would leave its fake answer there: a later test run would be
    served from it instead of the fake, and a local collector run with the same parameters would
    push the test addresses to MISP as AbuseIPDB indicators. The cache is therefore off for every
    test; the cache tests point ``EDGEGUARD_STATE_DIR`` at a temporary directory and remove this
    setting themselves.
    """
    monkeypatch.setenv("EDGEGUARD_ABUSEIPDB_BLACKLIST_CACHE_HOURS", "0")


@pytest.fixture(autouse=True)
def _baseline_lock_outside_the_repo(monkeypatch, tmp_path_factory):
    """Keep the baseline lock sentinel out of ``<repo>/checkpoints`` (2026-10-16).

    ``baseline_start`` and ``baseline_clean`` take the baseline lock for their DAG run
    (``_retake_baseline_lock``), and a test that calls them with a context whose run id is set (a
    ``MagicMock`` DAG run included) would write ``checkpoints/baseline_in_progress.lock`` in the
    checkout. A sentinel left there would make every later test that runs a collector or a sync
    task skip for the baseline it names. Each test gets its own path under the session's temporary
    directory (nothing is created unless a test takes the lock); tests of the lock set their own
    path, which overrides this one.
    """
    path = tmp_path_factory.getbasetemp() / "baseline_lock" / f"{uuid.uuid4().hex}.lock"
    monkeypatch.setenv("EDGEGUARD_BASELINE_LOCK_PATH", str(path))


@pytest.fixture(autouse=True)
def _baseline_checkpoint_outside_the_repo(monkeypatch, tmp_path_factory):
    """Keep baseline checkpoints out of the checkout (2026-10-25).

    ``baseline_checkpoint`` writes ``baseline_checkpoint.json`` and its ``.lock`` in
    ``<repo>/checkpoints``, where a developer's real baseline checkpoint can live. The module reads
    ``EDGEGUARD_CHECKPOINT_DIR`` once, at import, and refuses a directory outside the project root,
    so the variable cannot point at a temporary directory; the module's paths are set instead. Each
    test gets its own empty directory under the session's temporary directory, so no test sees a
    checkpoint another test wrote. The value is that directory; an empty one is removed afterwards.
    A test that reloads the module or calls ``monkeypatch.undo()`` puts the paths back into the
    checkout for the rest of the test; the teardown fails such a test.
    """
    import baseline_checkpoint

    directory = tmp_path_factory.getbasetemp() / "baseline_checkpoint" / uuid.uuid4().hex
    directory.mkdir(parents=True)
    monkeypatch.setattr(baseline_checkpoint, "CHECKPOINT_DIR", directory)
    monkeypatch.setattr(baseline_checkpoint, "CHECKPOINT_FILE", directory / "baseline_checkpoint.json")
    yield directory
    basetemp = tmp_path_factory.getbasetemp().resolve()  # inside the checkout with ``--basetemp=<dir>``
    current = sys.modules.get("baseline_checkpoint")
    # Real modules only: a stub (a spec'd mock, a module without the paths) has no path to judge.
    for module in {id(m): m for m in (baseline_checkpoint, current) if type(m) is types.ModuleType}.values():
        value = getattr(module, "CHECKPOINT_FILE", None)
        if not isinstance(value, (str, os.PathLike)):
            continue
        path = Path(value).resolve()
        assert path.is_relative_to(basetemp) or not path.is_relative_to(_REPO_ROOT), (
            "the test reset the baseline_checkpoint paths into the checkout (a reload or monkeypatch.undo()) "
            "and may have read or written a checkpoint there"
        )
    with contextlib.suppress(OSError):
        directory.rmdir()


@pytest.fixture(autouse=True)
def _pipeline_lock_outside_the_repo(monkeypatch, tmp_path_factory):
    """Keep the CLI pipeline lock out of ``<repo>/checkpoints`` (2026-10-25).

    ``EdgeGuardPipeline.run`` takes ``checkpoints/pipeline.lock`` for the length of the run. A test
    that runs the pipeline took the lock in the checkout: with a developer's pipeline running there,
    the test failed; with a lock left by a pipeline that died, the test removed it; and a pipeline
    started while the test held it refused to run. The run reads ``lock_files.PIPELINE_LOCK_PATH``
    when it starts; each test gets its own path under the session's temporary directory (nothing is
    created unless a test runs the pipeline).
    """
    import lock_files

    path = tmp_path_factory.getbasetemp() / "pipeline_lock" / f"{uuid.uuid4().hex}.lock"
    monkeypatch.setattr(lock_files, "PIPELINE_LOCK_PATH", str(path))


@pytest.fixture(autouse=True)
def _state_dir_outside_the_repo(monkeypatch, tmp_path_factory):
    """Keep the shared state files out of ``<repo>/state`` (2026-10-25).

    ``EDGEGUARD_STATE_DIR`` (default ``<repo>/state``) holds the start time of the last Neo4j sync,
    which ``should_run_neo4j_sync`` reads to skip a sync when the last one started after that day's
    02:00 UTC collection was due (2026-11-28; a 24 h guard before), and other files shared across task
    runs. A test that runs the baseline sync task with a mocked sync wrote the time of the test run
    there, so an Airflow run from the checkout could skip its next scheduled sync. Each test gets its own directory under the session's temporary directory (the writer of a
    file creates it); tests of these files set their own directory, which overrides this one, and
    tests of the default unset the variable.
    """
    path = tmp_path_factory.getbasetemp() / "state" / uuid.uuid4().hex
    monkeypatch.setenv("EDGEGUARD_STATE_DIR", str(path))


@pytest.fixture(autouse=True)
def _destructive_ops_audit_outside_the_repo(monkeypatch, tmp_path_factory):
    """Keep the destructive-operations audit trail out of ``<repo>/logs`` (2026-10-25).

    ``destructive_ops_audit.record_destructive_op`` appends one line per wipe, CVSS de-duplication or
    ``Source`` removal to ``EDGEGUARD_DESTRUCTIVE_OPS_AUDIT_PATH``, default ``logs/destructive_ops.jsonl``
    under the working directory, which is the checkout in a test run. The tests that run a wipe
    against a mocked driver appended lines such as ``clear_edgeguard_managed`` with ``affected: 25000``
    and the developer's user and host to the trail of a local instance. Each test gets its own path
    under the session's temporary directory (nothing is created unless a test records a line); tests
    of the trail set their own path, which overrides this one.
    """
    path = tmp_path_factory.getbasetemp() / "destructive_ops_audit" / f"{uuid.uuid4().hex}.jsonl"
    monkeypatch.setenv("EDGEGUARD_DESTRUCTIVE_OPS_AUDIT_PATH", str(path))


@pytest.fixture(autouse=True)
def _pipeline_metrics_outside_the_repo(monkeypatch, tmp_path_factory):
    """Keep the pipeline metrics file out of ``<repo>/data`` (2026-10-25).

    ``metrics.PipelineMetrics`` keeps its runs in ``metrics.DEFAULT_METRICS_FILE``
    (``<repo>/data/metrics.json``), which ``edgeguard stats`` reads, and creates the directory when
    it is constructed. A test that constructs one left an empty ``data/`` in the checkout and read a
    developer's metrics file when there was one. Each test gets its own path under the session's
    temporary directory (the constructor creates its directory; only ``save`` writes the file).
    """
    import metrics

    path = tmp_path_factory.getbasetemp() / "pipeline_metrics" / uuid.uuid4().hex / "metrics.json"
    monkeypatch.setattr(metrics, "DEFAULT_METRICS_FILE", str(path))


@pytest.fixture(autouse=True)
def _reset_source_trust_env(monkeypatch):
    """PR #44 audit M4 (Bug Hunter / Maintainer Dev): reset
    ``source_trust`` module-level allowlists after every test so a
    test that monkeypatches the env vars + calls ``_reload_env``
    doesn't leak state into the next test.

    Tests that don't import ``source_trust`` pay nothing —
    ``sys.modules.get(...)`` returns None and the fixture short-circuits.
    """
    yield
    src_mod = sys.modules.get("source_trust")
    if src_mod is None:
        return
    monkeypatch.delenv("EDGEGUARD_TRUSTED_MISP_ORG_UUIDS", raising=False)
    monkeypatch.delenv("EDGEGUARD_TRUSTED_MISP_ORG_NAMES", raising=False)
    if hasattr(src_mod, "_reload_env"):
        src_mod._reload_env()


# --------------------------------------------------------------------------- #
# Report records in the sync (2026-11-28): one seam for every test that runs the sync
# --------------------------------------------------------------------------- #

# The writer's organisation of the test MISP whose answers the report fixtures hold (ADMIN).
REPORT_SEAM_WRITER_ORG = ("1", "fcdb77ee-81ac-4884-864d-c97a6f1a07b7")
# requests' own class, taken before any test can replace ``requests`` or ``requests.Session`` in ``sys.modules``.
_REAL_REQUESTS_SESSION = requests.sessions.Session


class NetworkAccessBlocked(requests.exceptions.ConnectionError):
    """A test reached ``requests.Session.request`` (every requests call: ``requests.get`` / ``post`` / ``request``,
    ``Session.get`` / ``post`` / ``head`` / ...) without opting in (``@pytest.mark.network``). A ConnectionError, so
    code under test sees what an unreachable host gives, without a request leaving the machine."""


def _sync_classes(request) -> list:
    """Every loaded ``MISPToNeo4jSync`` class the test can reach: the one in ``sys.modules`` and the ones the test
    module holds (a module copy imported before another test module re-imported the sync)."""
    found: dict = {}
    module = sys.modules.get("run_misp_to_neo4j")
    candidates = [getattr(module, "MISPToNeo4jSync", None)] if isinstance(module, types.ModuleType) else []
    test_module = getattr(request, "module", None)
    for value in list(vars(test_module).values()) if test_module is not None else []:
        if isinstance(value, types.ModuleType) and value.__name__ == "run_misp_to_neo4j":
            candidates.append(getattr(value, "MISPToNeo4jSync", None))
        elif isinstance(value, type) and value.__name__ == "MISPToNeo4jSync":
            candidates.append(value)
    for cls in candidates:
        if isinstance(cls, type) and cls.__module__ == "run_misp_to_neo4j":
            found[id(cls)] = cls
    return list(found.values())


@pytest.fixture(autouse=True)
def _report_sync_seam(request, monkeypatch):
    """Keep the sync's report reads off MISP and the report node states off Neo4j in every test (2026-11-28).

    The sync reads an event's reports right after its fetch, from the event answer's ``EventReport`` list or, for an
    answer without one (most test fixtures), from ``fetch_event_reports``; its report phase reads the writer's
    organisation (``_read_writer_org``) and the stored report node states (``_read_report_node_states``). Each
    would reach a stand-in MISP session that does not answer those paths (or retry a real one for minutes) or a
    MagicMock Neo4j client, and fail the run. Here they answer: no report rows, the test MISP's writer organisation,
    no report node. Tests of the real methods opt out with ``@pytest.mark.report_fetch``.

    And ``requests.Session.request`` raises ``NetworkAccessBlocked`` (a ConnectionError) unless the test opts in with
    ``@pytest.mark.network``. Every requests call goes through it (``requests.get`` / ``post`` / ``request`` build a
    Session and call ``Session.request``; ``Session.get`` / ``post`` / ``head`` / ``put`` / ``patch`` / ``delete`` /
    ``options`` call ``self.request``), so no test request leaves the machine, whatever a stand-in forgot to replace."""
    if request.node.get_closest_marker("network") is None:

        def _blocked(self, method, url, *args, **kwargs):
            raise NetworkAccessBlocked(f"network access in a test without @pytest.mark.network: {method} {url}")

        monkeypatch.setattr(_REAL_REQUESTS_SESSION, "request", _blocked)
    if request.node.get_closest_marker("report_fetch") is not None:
        return
    for cls in _sync_classes(request):
        monkeypatch.setattr(cls, "fetch_event_reports", lambda self, event_id, relink=False: [])
        monkeypatch.setattr(cls, "_read_writer_org", lambda self: REPORT_SEAM_WRITER_ORG)
        monkeypatch.setattr(cls, "_read_report_node_states", lambda self: [])
