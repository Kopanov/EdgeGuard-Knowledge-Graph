"""The event tag digests of the sync's state file, and when a run takes one out (2026-12-24)."""

import json
import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import run_misp_to_neo4j as rm  # noqa: E402
import sync_state  # noqa: E402

STATE = {"last_sync": "2026-12-24T03:00:00+00:00", "report_nodes": 3, "event_tags": {"82": "aa", "83": "bb"}}


@pytest.fixture
def path(tmp_path):
    out = tmp_path / sync_state.STATE_FILE_NAME
    out.write_text(json.dumps(STATE), encoding="utf-8")
    out.chmod(0o640)
    return out


def test_forgetting_an_event_keeps_everything_else(path):
    sync_state.forget_event_tags(str(path), "82")
    assert json.loads(path.read_text()) == {**STATE, "event_tags": {"83": "bb"}}
    assert path.stat().st_mode & 0o777 == 0o640 and [p.name for p in path.parent.iterdir()] == [path.name]


def test_an_event_without_a_digest_and_a_missing_file_change_nothing(path, tmp_path):
    before = path.stat().st_mtime_ns
    sync_state.forget_event_tags(str(path), "99")
    sync_state.forget_event_tags(str(tmp_path / "none.json"), "82")
    assert path.stat().st_mtime_ns == before and not (tmp_path / "none.json").exists()


@pytest.mark.parametrize("text", ["", "[]", "{", json.dumps({"event_tags": ["82"]})])
def test_a_file_without_digests_reads_as_none(path, text):
    path.write_text(text)
    assert sync_state.event_tags(str(path)) == {}
    sync_state.forget_event_tags(str(path), "82")
    assert path.read_text() == text


def test_a_replacement_that_fails_leaves_the_file_as_it_was(path, monkeypatch):
    monkeypatch.setattr(sync_state.os, "replace", MagicMock(side_effect=OSError("disk full")))
    with pytest.raises(OSError):
        sync_state.forget_event_tags(str(path), "82")
    assert json.loads(path.read_text()) == STATE and [p.name for p in path.parent.iterdir()] == [path.name]


def test_the_path_is_the_one_the_dag_writes(monkeypatch, tmp_path):
    monkeypatch.setenv("EDGEGUARD_STATE_DIR", str(tmp_path))
    assert sync_state.state_file_path() == str(tmp_path / sync_state.STATE_FILE_NAME)
    monkeypatch.delenv("EDGEGUARD_STATE_DIR")
    assert sync_state.state_file_path() == str(
        Path(rm.__file__).resolve().parents[1] / "state" / sync_state.STATE_FILE_NAME
    )


def _sync(path, tags, listed=1):
    """A sync about to read event 82 with the given tags, its writes noted in ``written``."""
    sync = rm.MISPToNeo4jSync(neo4j_client=MagicMock())
    sync.sync_state_file = str(path) if path else None
    sync._event_index_rows = {"82": {"id": "82", "attribute_count": listed}}
    attribute = {"id": "1", "uuid": "0" * 8 + "-0000-4000-8000-" + "0" * 12, "type": "domain", "value": "a.example"}
    event = {"id": "82", "info": "x", "Tag": [{"name": t} for t in tags], "Attribute": [attribute]}
    written = []
    sync._write_event_attributes = lambda *a: written.append(dict(sync_state.event_tags(str(path)))) or (1, 0)
    sync._process_fetched_event("82", event)
    return written


@pytest.mark.parametrize(
    "tags, listed, kept", [(["tlp:white"], 1, False), (["tlp:amber"], 1, True), (["tlp:amber"], 2, False)]
)
def test_a_digest_goes_before_the_event_is_written_when_the_graph_will_differ(path, tags, listed, kept):
    """Other tags or an incomplete read: whatever becomes of the run, the next one reads the event in full."""
    digest = rm.event_tag_digest({"Tag": [{"name": "tlp:amber"}]})
    path.write_text(json.dumps({**STATE, "event_tags": {"82": digest, "83": "bb"}}))
    (at_write,) = _sync(path, tags, listed)
    assert at_write == ({"82": digest, "83": "bb"} if kept else {"83": "bb"})


def test_an_event_whose_digest_cannot_be_taken_out_is_not_written(path, monkeypatch):
    monkeypatch.setattr(sync_state, "forget_event_tags", MagicMock(side_effect=OSError("read-only")))
    with pytest.raises(OSError):
        _sync(path, ["tlp:white"])


@pytest.mark.parametrize("errors", [0, 1])
def test_an_event_with_a_failed_write_loses_no_entry_and_leaves_no_digest(errors):
    """``record_retraction.plan`` takes nothing off for an event that is not written, and the next run reads it in full."""
    sync = rm.MISPToNeo4jSync(neo4j_client=MagicMock())
    sync._event_index_rows = {"82": {"id": "82", "attribute_count": 1}}
    attribute = {"id": "1", "uuid": "0" * 8 + "-0000-4000-8000-" + "0" * 12, "type": "domain", "value": "a.example"}
    sync._write_event_attributes = lambda *a: (1, errors)
    sync._process_fetched_event("82", {"id": "82", "info": "x", "Tag": [], "Attribute": [attribute]})
    assert sync._event_reads["82"].complete
    assert sync._event_reads["82"].written is (errors == 0)
    assert ("82" in sync.event_tags_after()) is (errors == 0)


@pytest.mark.parametrize(
    "argv, saved, known",
    [([], True, STATE["event_tags"]), (["--sector", "energy"], True, STATE["event_tags"]), ([], False, None)]
    + [(["--full"], True, None)],
)
@pytest.mark.parametrize("ok", [True, False])
def test_a_sync_started_by_hand_knows_the_saved_state(path, monkeypatch, argv, saved, known, ok):
    """An event whose own tags changed is read in full by a run started by hand too. Without saved digests it writes the
    changed attributes only (None: ``_process_fetched_event`` compares no digests)."""
    monkeypatch.setenv("EDGEGUARD_STATE_DIR", str(path.parent))
    if not saved:
        path.unlink()
    seen = {}

    def run(sync, **kw):
        seen.update(kw, known=getattr(sync, "known_event_tags", None), file=sync.sync_state_file)
        return ok

    monkeypatch.setattr(rm, "MISPToNeo4jSync", type("Sync", (), {"run": run}))
    assert rm.main(argv) == (0 if ok else 1)
    sector = "energy" if "--sector" in argv else None
    assert seen == {"incremental": "--full" not in argv, "sector": sector, "known": known, "file": str(path)}


@pytest.mark.parametrize(
    "item", [{"type": "actor", "name": "unknown"}, {"type": "malware", "name": "unknown"}, {"type": "x"}]
)
def test_an_item_the_graph_never_takes_counts_as_dealt_with(item):
    """What its attribute stated before then leaves the graph (``record_retraction.plan``: a write that states nothing)."""
    key = "0" * 8 + "-0000-4000-8000-" + "0" * 12
    sync = rm.MISPToNeo4jSync(neo4j_client=MagicMock())
    sync._record_writes = {}
    sync.sync_to_neo4j([{**item, "misp_attribute_id": key, "tag": "misp"}])
    assert sync._record_writes == {key: set()}
