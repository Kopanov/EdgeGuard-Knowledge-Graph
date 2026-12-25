"""PR #38 regression pins for the lock-atomicity TOCTOU fixes.

Bug Hunter (proactive audit) Tier S S2 surfaced two TOCTOU bugs that
let concurrent baselines both acquire the same "lock":

1. ``src/run_pipeline.py:905`` — pipeline.lock used
   ``os.path.exists(lock_path)`` then ``with open(lock_path, "w")``.
   Non-atomic: two CLI invocations both find no lock and both write
   their PID, last writer wins.

2. ``src/baseline_lock.py:193-218`` — sentinel acquisition used
   ``is_baseline_running()`` then ``os.replace(tmp, path)``.
   Non-atomic: two concurrent baselines both see ``existing is None``,
   both rename their tmp file in (last writer wins), both proceed.

Fix: both sites now use ``os.open(path, O_CREAT|O_EXCL|O_WRONLY)``,
which is POSIX-defined as atomic create-or-fail. Concurrent attempts
either succeed exactly once or fail with ``FileExistsError``.

Tests below run the baseline lock: concurrent acquisition, where only
one may win, and the recovery of a sentinel a crash left behind. The
pipeline lock is tested in
``tests/test_checkpoint_dir_and_pipeline_lock_paths.py``.
"""

from __future__ import annotations

import os
import sys
import threading
import time
from typing import List

_SRC = os.path.join(os.path.dirname(__file__), "..", "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)


# ---------------------------------------------------------------------------
# Behavioral pin — concurrent acquisition: only one winner
# ---------------------------------------------------------------------------


def test_acquire_baseline_lock_is_atomic_under_concurrent_attempts(tmp_path, monkeypatch):
    """Two threads both call acquire_baseline_lock simultaneously.
    Exactly ONE must succeed; the other must return False.

    Note on what this test does + does NOT prove
    --------------------------------------------
    PROVES: the FIXED code correctly serializes concurrent attempts
    via O_EXCL — exactly one winner, deterministically.

    Does NOT (reliably) prove that a check followed by a write is
    broken: that window is real but small enough that two threads
    typically don't hit it under benign scheduling. Without ``O_EXCL``
    ``test_acquire_baseline_lock_REFUSES_fresh_empty_sentinel`` fails
    on every run.
    """
    import baseline_lock

    sentinel_path = str(tmp_path / "baseline.lock")
    monkeypatch.setattr(baseline_lock, "baseline_lock_path", lambda: sentinel_path)

    results: List[bool] = []
    barrier = threading.Barrier(parties=2)

    def attempt() -> None:
        # Sync both threads to maximize the race window
        barrier.wait()
        results.append(baseline_lock.acquire_baseline_lock())

    threads = [threading.Thread(target=attempt) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5)

    # PR #38 commit X (bugbot LOW): assert BOTH threads completed before
    # counting successes. Thread exceptions don't propagate to the main
    # thread — they print to stderr and the thread silently dies. Without
    # this length check, a thread that crashed instead of returning False
    # would skip ``results.append(...)`` and leave ``results`` with one
    # entry; if THAT entry is True the success count still equals 1 and
    # the test falsely passes.
    assert len(results) == 2, (
        f"Both threads must have completed and recorded a result; got {len(results)} results. "
        f"A missing result means a thread crashed silently — investigate stderr."
    )
    successes = sum(1 for r in results if r is True)
    assert successes == 1, (
        f"Exactly ONE thread must acquire the baseline lock; got {successes} successes. "
        f"If this fails, the TOCTOU race lets concurrent baselines proceed."
    )


def test_acquire_baseline_lock_then_retry_returns_false(tmp_path, monkeypatch):
    """After one process acquires the lock, a second attempt MUST return
    False (the live-lock case). Independent of the concurrent-race
    test — this is the simpler ordering."""
    import baseline_lock

    sentinel_path = str(tmp_path / "baseline.lock")
    monkeypatch.setattr(baseline_lock, "baseline_lock_path", lambda: sentinel_path)

    assert baseline_lock.acquire_baseline_lock() is True
    # Second attempt: ours is the "competitor" — should fail.
    # is_baseline_running will see our own pid as alive.
    assert baseline_lock.acquire_baseline_lock() is False
    # Cleanup: release so other tests don't see a stale sentinel
    baseline_lock.release_baseline_lock()


def _backdate_mtime(path: str, seconds_ago: int = 600) -> None:
    """Set the file's mtime to N seconds ago. Used to simulate a stale
    crash-debris sentinel that's old enough for the auto-recovery path
    to engage (PR #38 commit X added a 5-minute mtime guard to prevent
    the TOCTOU race where Process B unlinks Process A's mid-write file)."""
    target_ts = time.time() - seconds_ago
    os.utime(path, (target_ts, target_ts))


def test_acquire_baseline_lock_recovers_from_aged_corrupt_sentinel(tmp_path, monkeypatch):
    """PR #38 commit X regression pin.

    Background: with O_EXCL atomic create-or-fail, a process killed
    AFTER ``os.open`` creates the sentinel but BEFORE ``os.write``
    completes leaves an empty/corrupt file behind.

    Fix: after FileExistsError, probe via ``_is_corrupt_sentinel``;
    if it's empty/junk AND OLDER THAN 5 MINUTES, unlink + retry. The
    age check is critical for correctness — see the
    ``_is_corrupt_sentinel`` docstring for the TOCTOU race scenario
    that hits without it (bugbot HIGH).
    """
    import baseline_lock

    sentinel_path = str(tmp_path / "baseline.lock")
    monkeypatch.setattr(baseline_lock, "baseline_lock_path", lambda: sentinel_path)

    # Simulate a STALE crash artifact: empty file, mtime 10 minutes ago
    with open(sentinel_path, "w") as fh:
        fh.write("")
    _backdate_mtime(sentinel_path, seconds_ago=600)

    assert baseline_lock.acquire_baseline_lock() is True, (
        "Aged empty sentinel (crash debris > 5min old) must be auto-recovered"
    )
    baseline_lock.release_baseline_lock()


def test_acquire_baseline_lock_recovers_from_aged_truncated_json_sentinel(tmp_path, monkeypatch):
    """Same recovery path for truncated/malformed JSON, BUT only when aged."""
    import baseline_lock

    sentinel_path = str(tmp_path / "baseline.lock")
    monkeypatch.setattr(baseline_lock, "baseline_lock_path", lambda: sentinel_path)

    with open(sentinel_path, "w") as fh:
        fh.write('{"pid": 12345, "host":')  # truncated mid-JSON
    _backdate_mtime(sentinel_path, seconds_ago=600)

    assert baseline_lock.acquire_baseline_lock() is True
    baseline_lock.release_baseline_lock()


def test_acquire_baseline_lock_REFUSES_fresh_empty_sentinel(tmp_path, monkeypatch):
    """PR #38 commit X (bugbot HIGH) regression pin — the critical
    NEGATIVE case for the TOCTOU race fix.

    Without the age guard, a competitor's mid-write empty file (just
    after their O_EXCL succeeded, just before their os.write completes)
    would be misclassified as crash debris by THIS process and unlinked.
    Both processes would end up "holding" the lock — re-introducing
    the very bug PR #38 fixed.

    The age guard requires the empty file to be 5+ minutes old before
    auto-recovery engages. A fresh empty file (likely active competitor)
    must REFUSE.
    """
    import baseline_lock

    sentinel_path = str(tmp_path / "baseline.lock")
    monkeypatch.setattr(baseline_lock, "baseline_lock_path", lambda: sentinel_path)

    # Fresh empty sentinel (mtime = now) — simulates a competitor who
    # just did O_EXCL and hasn't yet written their PID.
    with open(sentinel_path, "w") as fh:
        fh.write("")

    assert baseline_lock.acquire_baseline_lock() is False, (
        "A FRESH empty sentinel must NOT be auto-recovered — it might be a "
        "competitor's mid-write O_EXCL. If this regresses, the TOCTOU race returns."
    )
    # Sentinel still exists (we did not unlink it)
    assert os.path.exists(sentinel_path), "fresh sentinel must NOT be unlinked"


def test_acquire_baseline_lock_does_NOT_unlink_valid_sentinel(tmp_path, monkeypatch):
    """Negative pin: a VALID JSON sentinel from a real live lock must NOT
    be auto-unlinked. ``_is_corrupt_sentinel`` must return False on
    well-formed JSON dicts so the recovery path can't trash a legitimate
    lock from another process."""
    import baseline_lock

    sentinel_path = str(tmp_path / "baseline.lock")
    monkeypatch.setattr(baseline_lock, "baseline_lock_path", lambda: sentinel_path)

    # PR #38 commit X (bugbot LOW): use a DYNAMIC ``started_at`` instead
    # of a hardcoded date. The original hardcoded
    # ``"2026-04-18T12:00:00+00:00"`` would have made this test pass
    # today but FAIL after that timestamp aged past
    # ``BASELINE_MAX_CROSS_HOST_AGE_HOURS`` (default 24h) — at which
    # point ``is_baseline_running`` would prune the sentinel as stale,
    # ``acquire_baseline_lock`` would succeed, and the assertion would
    # flip. Using ``datetime.now(timezone.utc)`` keeps the started_at
    # anchored to "now" relative to test execution.
    import json as _json
    from datetime import datetime as _dt
    from datetime import timezone as _tz

    payload = {
        "pid": os.getpid(),
        "host": "competitor.example",
        "started_at": _dt.now(_tz.utc).isoformat(),
        "monotonic_started": 0.0,
    }
    with open(sentinel_path, "w") as fh:
        _json.dump(payload, fh)

    # is_baseline_running returns the payload (live lock detected); acquire
    # must REFUSE.
    assert baseline_lock.acquire_baseline_lock() is False, (
        "A valid JSON sentinel from a live process must NOT be auto-recovered as 'corrupt'"
    )
    # And the sentinel must still exist
    assert os.path.exists(sentinel_path), "valid sentinel must not be unlinked by recovery path"


def test_acquire_baseline_lock_handles_filewrite_failure_cleanly(tmp_path, monkeypatch):
    """If os.write fails between O_EXCL acquire and write completion,
    the partial sentinel must be cleaned up so the next attempt isn't
    permanently blocked. Pins the rollback path."""
    import baseline_lock

    sentinel_path = str(tmp_path / "baseline.lock")
    monkeypatch.setattr(baseline_lock, "baseline_lock_path", lambda: sentinel_path)

    # Patch os.write to raise OSError on the first call
    original_write = os.write
    call_count = {"n": 0}

    def bomb_first_write(fd: int, data: bytes) -> int:
        call_count["n"] += 1
        if call_count["n"] == 1:
            raise OSError("simulated disk full")
        return original_write(fd, data)

    monkeypatch.setattr(baseline_lock.os, "write", bomb_first_write)

    # First attempt: write fails, sentinel must be rolled back
    assert baseline_lock.acquire_baseline_lock() is False
    assert not os.path.exists(sentinel_path), "partial sentinel must be cleaned up after write failure"

    # Second attempt with normal write: must succeed (sentinel was cleaned)
    assert baseline_lock.acquire_baseline_lock() is True
    baseline_lock.release_baseline_lock()
