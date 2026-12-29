"""
Baseline checkpoint management for EdgeGuard pipeline.

Stores progress during baseline runs so they can be resumed if interrupted.

Safety properties:
- Writes are atomic (write-tmp → fsync → rename) to prevent corruption on crash.
- Path-traversal guard: EDGEGUARD_CHECKPOINT_DIR must stay inside the project root.
- Parse errors on load are logged (not silently swallowed) before returning {}.
"""

import fcntl
import json
import logging
import os
from datetime import datetime, timezone
from pathlib import Path

logger = logging.getLogger(__name__)

# ── Path setup ────────────────────────────────────────────────────────────────

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
_default_checkpoint_dir = _PROJECT_ROOT / "checkpoints"

_raw_dir = os.getenv("EDGEGUARD_CHECKPOINT_DIR", str(_default_checkpoint_dir))
_candidate = Path(_raw_dir).resolve()

# Guard against path-traversal via env var.
#
# Production-test audit fix (Bug Hunter HIGH BH2-HIGH, post-PR-C-merge):
# the previous ``str(_candidate).startswith(str(_PROJECT_ROOT))`` check was a
# substring-prefix check, not a directory-prefix check. With
# ``_PROJECT_ROOT="/opt/edgeguard"``, an env var ``EDGEGUARD_CHECKPOINT_DIR=
# /opt/edgeguard-evil/state`` would PASS the guard because
# ``"/opt/edgeguard-evil/state".startswith("/opt/edgeguard")`` is True. The
# docstring above advertised "stays inside the project root" — it didn't.
# ``Path.is_relative_to`` (Python 3.9+; project requires 3.12+) is the correct
# directory-prefix check. Equality-with-root is also accepted.
if _candidate != _PROJECT_ROOT and not _candidate.is_relative_to(_PROJECT_ROOT):
    logger.warning(
        "EDGEGUARD_CHECKPOINT_DIR=%r is outside project root; reverting to default.",
        _raw_dir,
    )
    _candidate = _default_checkpoint_dir

CHECKPOINT_DIR = _candidate
# The directory is created by the first write (``_atomic_write``, ``_atomic_acquire_lock_fd``), not at
# import: every process that imports the module (the CLI, the DAG files, a test run) would create it.
CHECKPOINT_FILE = CHECKPOINT_DIR / "baseline_checkpoint.json"


# ── Atomic write helper ───────────────────────────────────────────────────────


def _atomic_write(path: Path, data: dict) -> None:
    """Write *data* as JSON to *path* atomically (tmp → fsync → rename)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    try:
        with open(tmp, "w") as f:
            json.dump(data, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        tmp.replace(path)  # Atomic on POSIX; near-atomic on Windows
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


# ── Public API ────────────────────────────────────────────────────────────────


def load_checkpoint() -> dict:
    """Load checkpoint from file. Returns {} on missing or corrupt file.

    Corrupt-file handling (PR-K1 §2-3):  if the on-disk JSON fails to
    parse (truncated by power loss, SIGKILL mid-write, disk bitrot),
    the corrupt file is **renamed to
    ``baseline_checkpoint.json.corrupt.{ISO-timestamp}``** before the
    empty ``{}`` is returned. This preserves forensic evidence so
    operators can inspect what went wrong and potentially recover the
    pre-corruption state by hand (e.g. ``mv
    baseline_checkpoint.json.corrupt.<ts> baseline_checkpoint.json``
    after fixing the JSON).

    The log level is ``ERROR`` (not WARN) because the consequence on
    a 730-day baseline is silent loss of progress — on the next
    ``update_source_checkpoint`` call, the empty dict gets overwritten
    with a fresh entry for that source, and every OTHER source's
    prior progress is irrecoverably gone. Operators MUST see this
    event in the log.
    """
    if not CHECKPOINT_FILE.exists():
        return {}
    try:
        with open(CHECKPOINT_FILE, "r") as f:
            return json.load(f)
    except Exception as e:
        # Preserve the corrupt bytes so the operator can inspect / recover.
        # Timestamp is UTC-ISO-compact with ``-`` separators — safe for
        # every filesystem (no colons, no spaces).
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        corrupt_backup = CHECKPOINT_FILE.with_suffix(f".json.corrupt.{ts}")
        try:
            CHECKPOINT_FILE.rename(corrupt_backup)
            preserved_msg = f"preserved as {corrupt_backup.name}"
        except OSError as rename_err:
            # Filesystem may be read-only or file may have been removed
            # between exists() and rename(). Log and continue with empty
            # state — the original bug (silent fresh start) is still
            # closed, we just couldn't stash the evidence.
            preserved_msg = f"could not preserve (rename failed: {rename_err})"
        logger.error(
            "CORRUPT CHECKPOINT: %s failed to parse (%s). All per-source "
            "baseline progress will be LOST on the next update_source_checkpoint "
            "call unless the corrupt file is recovered. Forensic backup: %s. "
            "To recover: stop all baseline/incremental runs, inspect the "
            "corrupt backup, restore it to %s if usable. To force fresh "
            "start after inspection, delete any remaining baseline_checkpoint.* "
            "files. (PR-K1 §2-3)",
            CHECKPOINT_FILE,
            e,
            preserved_msg,
            CHECKPOINT_FILE.name,
        )
        return {}


def save_checkpoint(data: dict) -> None:
    """Atomically save checkpoint to file.

    PR-K1 §2-1:  write failures now **propagate** instead of being
    swallowed with a WARN log. The prior silent-fail behavior let an
    ENOSPC / permission / disk-failure event during a 730-day
    baseline drift the in-memory counter away from the on-disk state
    — operators would see the collector "advancing" in logs while
    ``edgeguard checkpoint status`` showed hours-old numbers, and on
    restart the resume would redo enormous chunks.

    Callers (``update_source_checkpoint`` and, transitively, every
    collector's progress-recording call site) get a loud exception
    they can handle explicitly. ``update_source_checkpoint`` itself
    does NOT swallow — if the write fails, the collector should
    abort so the failure is visible before the sync continues with
    in-memory state that can't be persisted.
    """
    # Log at ERROR level on failure so operators see the event
    # immediately (checkpoint write is a critical step — silent
    # failure is exactly what PR-K1 §2-1 closes), then re-raise so
    # the caller can abort rather than continuing with a stale
    # on-disk state.
    try:
        _atomic_write(CHECKPOINT_FILE, data)
    except Exception as e:
        # PR-K1 Bugbot round-1 (Low): include ``str(e)`` alongside
        # ``type(e).__name__`` so operators triaging the alert can
        # distinguish disk-full (``OSError: [Errno 28] No space left
        # on device``) from permission-denied (``PermissionError:
        # [Errno 13] Permission denied``) without having to dig for
        # the traceback elsewhere. Matches ``load_checkpoint``'s
        # existing ``logger.warning("... %s: %s", file, e)`` pattern.
        logger.error(
            "CHECKPOINT WRITE FAILED: %s to %s: %s — in-memory progress will NOT "
            "be persisted and may be lost on restart. Caller should abort. "
            "(PR-K1 §2-1)",
            type(e).__name__,
            CHECKPOINT_FILE,
            e,
        )
        raise


def get_source_checkpoint(source: str) -> dict:
    """Get checkpoint for a specific source."""
    return load_checkpoint().get(source, {})


def _checkpoint_lock_path() -> Path:
    """Return the path for the checkpoint advisory lock file."""
    return CHECKPOINT_FILE.with_suffix(".lock")


def _atomic_acquire_lock_fd(lock_path: Path) -> int:
    """Atomically create-or-open the advisory lock file and return its fd.

    PR-N5 B5 (Bug Hunter F10, audit 09): the prior pattern was:

        lock_path.touch(exist_ok=True)   # step 1: ensure file exists
        with open(lock_path, "r") as lf: # step 2: open for flock
            fcntl.flock(lf.fileno(), fcntl.LOCK_EX)

    Between steps 1 and 2, an aggressive cleanup process (systemd-tmpfiles,
    tmpwatch, a ``find /tmp -mtime +N -delete`` cron, or a disk-pressure
    GC) can unlink the file. ``open("r")`` on the vanished file then
    raises ``FileNotFoundError``, aborting the checkpoint update — and
    on retry the same race recurs. Worse, if two concurrent writers
    both get past the ``touch`` but one gets the file unlinked and the
    other opens the newly-recreated file, they're flocking DIFFERENT
    inodes and the "exclusive" lock isn't exclusive at all.

    ``os.open(path, O_CREAT | O_RDWR, 0o644)`` is atomic: the kernel
    create-or-open step happens under the filesystem's inode lock.
    Since we're only using the fd for ``fcntl.flock`` (advisory), we
    don't need to write anything to it; 0-byte lock file is fine.

    The caller is responsible for ``os.close(fd)`` — that releases the
    flock atomically.  Normal pattern:

        fd = _atomic_acquire_lock_fd(lock_path)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            ...critical section...
        finally:
            os.close(fd)  # also releases the flock
    """
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    return os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o644)


def update_source_checkpoint(
    source: str,
    page: int = None,
    items_collected: int = None,
    last_timestamp: str = None,
    completed: bool | None = None,
    extra: dict = None,
    restart: bool = False,
) -> None:
    """Update checkpoint for a specific source (load → modify → atomic-save).

    Uses an advisory file lock to prevent concurrent read-modify-write
    corruption when multiple Airflow workers access the same checkpoint.

    *extra* merges arbitrary fields into the source entry (e.g. NVD multi-window resume:
    ``nvd_window_idx``, ``nvd_start_index``).

    *completed*: ``None`` leaves what the entry says; ``False`` opens it again and keeps ``started_at``.

    *restart*: a new baseline of the source begins, so everything an earlier one left in the entry goes
    except the incremental state. ``started_at`` is the time of the first update of a baseline.
    """
    lock_path = _checkpoint_lock_path()
    # PR-N5 B5: atomic create-or-open (see _atomic_acquire_lock_fd
    # docstring).  ``os.close(fd)`` in the finally releases the flock.
    fd = _atomic_acquire_lock_fd(lock_path)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        checkpoints = load_checkpoint()

        # ``started_at`` also for an entry that holds only incremental state: the retry of an NVD baseline
        # that stopped during its push starts the incremental cursor there.
        entry = checkpoints.setdefault(source, {})
        if restart:
            entry = checkpoints[source] = {k: v for k, v in entry.items() if k == "incremental"}
        entry.setdefault("started_at", datetime.now(timezone.utc).isoformat())
        entry.setdefault("pages", [])
        entry.setdefault("items_collected", 0)
        entry.setdefault("completed", False)

        if page is not None:
            entry["current_page"] = page
            if page not in entry.get("pages", []):
                entry.setdefault("pages", []).append(page)

        if items_collected is not None:
            entry["items_collected"] = items_collected

        if last_timestamp:
            entry["last_timestamp"] = last_timestamp

        if extra:
            entry.update(extra)

        if completed:
            entry["completed"] = True
            entry["completed_at"] = datetime.now(timezone.utc).isoformat()
            entry.pop("nvd_window_idx", None)
            entry.pop("nvd_start_index", None)
        elif completed is False:
            entry["completed"] = False
            entry.pop("completed_at", None)

        entry["updated_at"] = datetime.now(timezone.utc).isoformat()
        save_checkpoint(checkpoints)
    finally:
        os.close(fd)


def get_source_incremental(source: str) -> dict:
    """
    Per-source **incremental** state (separate from baseline pagination).

    Used for ``modified_since`` / ETag style dedup across scheduled runs.
    Stored under ``checkpoints[source]["incremental"]`` so baseline page counters stay independent.
    """
    return load_checkpoint().get(source, {}).get("incremental", {})


def update_source_incremental(source: str, **kwargs) -> None:
    """Merge *kwargs* into ``checkpoints[source]["incremental"]`` and save atomically.

    Uses the same advisory file lock as update_source_checkpoint.
    """
    lock_path = _checkpoint_lock_path()
    # PR-N5 B5: atomic create-or-open (see _atomic_acquire_lock_fd
    # docstring).  ``os.close(fd)`` in the finally releases the flock.
    fd = _atomic_acquire_lock_fd(lock_path)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        checkpoints = load_checkpoint()
        # No baseline fields: this is no baseline progress, and ``get_baseline_status`` would list the source as an
        # incomplete baseline for good (the sources without page checkpoints never complete one).
        checkpoints.setdefault(source, {})
        entry = checkpoints[source]
        inc = entry.setdefault("incremental", {})
        inc.update({k: v for k, v in kwargs.items() if v is not None})
        entry["updated_at"] = datetime.now(timezone.utc).isoformat()
        save_checkpoint(checkpoints)
    finally:
        os.close(fd)


def clear_checkpoint(source: str = None, *, include_incremental: bool = False) -> None:
    """Clear baseline checkpoint for *source*, or all baseline checkpoints if source is None.

    By default, preserves incremental state (``"incremental"`` sub-dict inside
    each source entry) so that scheduled runs don't lose their cursors after a
    fresh baseline.  Pass ``include_incremental=True`` to wipe everything
    (used by database wipe scripts that need a full reset).

    The load-edit-save runs under the same advisory lock as ``update_source_checkpoint`` and
    ``update_source_incremental``: without it, a clear that loaded the file before a collector's save
    wrote its older copy back after it, and the collector's update (``report_pending`` entries, a
    cursor) was lost.
    """
    fd = _atomic_acquire_lock_fd(_checkpoint_lock_path())
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        _clear_checkpoint_locked(source, include_incremental)
    finally:
        os.close(fd)


def _clear_checkpoint_locked(source: str | None, include_incremental: bool) -> None:
    """The body of ``clear_checkpoint``; the caller holds the checkpoint lock."""
    if source:
        checkpoints = load_checkpoint()
        if source in checkpoints:
            if include_incremental:
                del checkpoints[source]
            else:
                # Preserve incremental sub-dict for this source
                inc = checkpoints[source].get("incremental") if isinstance(checkpoints[source], dict) else None
                if inc:
                    checkpoints[source] = {"incremental": inc}
                else:
                    del checkpoints[source]
            save_checkpoint(checkpoints)
    else:
        if include_incremental:
            # Full wipe — used by clear_misp.py / clear_neo4j.py
            if CHECKPOINT_FILE.exists():
                CHECKPOINT_FILE.unlink()
        else:
            checkpoints = load_checkpoint()
            # Keep only incremental state from each source
            preserved = {}
            for src, data in checkpoints.items():
                inc = data.get("incremental") if isinstance(data, dict) else None
                if inc:
                    preserved[src] = {"incremental": inc}
            if preserved:
                save_checkpoint(preserved)
            elif CHECKPOINT_FILE.exists():
                CHECKPOINT_FILE.unlink()


def get_baseline_status() -> dict:
    """Return a summary of all baseline checkpoints.

    Excludes entries that only contain incremental state (no baseline
    progress) — these are leftover from ``clear_checkpoint()`` which
    preserves incremental cursors.
    """
    checkpoints = load_checkpoint()
    result = {}
    for src, data in checkpoints.items():
        if not isinstance(data, dict):
            continue
        # Skip entries that only have incremental state (no baseline fields)
        has_baseline = any(k in data for k in ("page", "pages", "items_collected", "completed", "started_at"))
        if not has_baseline:
            continue
        result[src] = {
            "pages_collected": len(data.get("pages", [])),
            "items_collected": data.get("items_collected", 0),
            "completed": data.get("completed", False),
            "last_updated": data.get("updated_at", "unknown"),
        }
    return result


if __name__ == "__main__":
    import sys

    if len(sys.argv) > 1:
        if sys.argv[1] == "status":
            for src, info in get_baseline_status().items():
                print(
                    f"  {src}: {info['pages_collected']} pages, "
                    f"{info['items_collected']} items, completed={info['completed']}"
                )
        elif sys.argv[1] == "clear":
            clear_checkpoint()
            print("Checkpoints cleared.")
    else:
        print("Usage: python baseline_checkpoint.py [status|clear]")
