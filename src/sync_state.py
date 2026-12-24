"""The event tag digests in the MISP → Neo4j sync's state file (2026-12-24, S4).

The state file (``edgeguard_last_neo4j_sync.json``) is written by a sync that succeeds, the graph by every sync. So a
digest of the file may describe an event otherwise than the graph holds it: a run that wrote the event under other tags,
or closed some of its entries after an incomplete read, and then failed. Were the tags put back before the next run, that
run would find nothing changed and leave the entries as the failed run wrote them. ``forget_event_tags`` therefore takes
an event's digest out of the file before such a run writes the event; the next run reads the event in full.
"""

import json
import os
import shutil
import tempfile
from typing import Any, Dict

__all__ = ["EVENT_TAGS_KEY", "STATE_FILE_NAME", "event_tags", "forget_event_tags", "state_file_path"]

# Per MISP event the digest of its tags at the last sync that read it whole (``run_misp_to_neo4j.event_tag_digest``).
EVENT_TAGS_KEY = "event_tags"
STATE_FILE_NAME = "edgeguard_last_neo4j_sync.json"


def state_file_path() -> str:
    """The state file of this installation: in ``EDGEGUARD_STATE_DIR``, else in ``state/`` of the checkout."""
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(os.getenv("EDGEGUARD_STATE_DIR") or os.path.join(root, "state"), STATE_FILE_NAME)


def _read(path: str) -> Dict[str, Any]:
    try:
        with open(path, "r") as f:
            state = json.load(f)
    except (OSError, ValueError):
        return {}
    return state if isinstance(state, dict) else {}


def event_tags(path: str) -> Dict[str, str]:
    """The event tag digests of the state file; ``{}`` when it holds none or cannot be read."""
    tags = _read(path).get(EVENT_TAGS_KEY)
    return {str(k): str(v) for k, v in tags.items()} if isinstance(tags, dict) else {}


def forget_event_tags(path: str, event_id: str) -> None:
    """Take the digest of one event out of the state file, everything else in it unchanged. The file is replaced as a
    whole. Raises ``OSError`` when it cannot be written: the caller must not write the event then."""
    state = _read(path)
    tags = state.get(EVENT_TAGS_KEY)
    if not isinstance(tags, dict) or str(event_id) not in tags:
        return
    state[EVENT_TAGS_KEY] = {k: v for k, v in tags.items() if k != str(event_id)}
    handle, temporary = tempfile.mkstemp(dir=os.path.dirname(path) or ".", prefix=".sync_state_")
    try:
        with os.fdopen(handle, "w") as f:
            json.dump(state, f)
        shutil.copymode(path, temporary)
        os.replace(temporary, path)
    except BaseException:
        os.unlink(temporary)
        raise
