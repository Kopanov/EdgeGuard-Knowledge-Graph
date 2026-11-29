"""The functions through which the code reads a UTC day or time, run without a pin.

Tests that compare a UTC day pin these functions to one value (CONTRIBUTING.md, "Any start time"), so
the tests here are the ones that run the real bodies. Each reads the UTC clock just before and just after
the call: the result must be one of the two UTC days, or lie between the two times, so a run across
midnight UTC still passes. The process runs in a time zone whose date differs from the UTC date, so a
body that reads local time instead of UTC fails too.
"""

import os
import time
from datetime import datetime, timedelta, timezone

import pytest

from collectors import abuseipdb_collector, finance_feed_collector, misp_writer, virustotal_budget

# POSIX TZ strings (no time zone database needed); the sign is reversed: "<-12>12" is UTC-12.
_BEHIND_UTC = ("<-12>12", -12 * 3600)
_AHEAD_OF_UTC = ("<+14>-14", 14 * 3600)


@pytest.fixture(autouse=True)
def _local_date_differs_from_utc():
    """Before 12:00 UTC the process runs at UTC-12 (local date = the previous day), from 12:00 UTC at
    UTC+14 (local date = the next day); the zone is put back afterwards."""
    if not hasattr(time, "tzset"):
        pytest.skip("time.tzset is not available on this platform")
    zone, offset = _BEHIND_UTC if datetime.now(timezone.utc).hour < 12 else _AHEAD_OF_UTC
    saved = os.environ.get("TZ")
    os.environ["TZ"] = zone
    time.tzset()
    try:
        # The local-time check holds only if the platform applied the zone.
        assert time.localtime().tm_gmtoff == offset
        yield
    finally:
        if saved is None:
            os.environ.pop("TZ", None)
        else:
            os.environ["TZ"] = saved
        time.tzset()


def _utc_days(before: datetime, after: datetime) -> set:
    return {before.strftime("%Y-%m-%d"), after.strftime("%Y-%m-%d")}


def test_writer_event_day_is_the_current_utc_day():
    before = datetime.now(timezone.utc)
    day = misp_writer._event_date()
    after = datetime.now(timezone.utc)
    assert day in _utc_days(before, after)


def test_virustotal_ledger_day_is_the_current_utc_day(tmp_path):
    before = datetime.now(timezone.utc)
    day = virustotal_budget._today()
    ledger = virustotal_budget.VirusTotalBudget(path=str(tmp_path / "ledger.json"), budget=1)
    after = datetime.now(timezone.utc)
    assert day in _utc_days(before, after)
    assert ledger.date in _utc_days(before, after)


def test_feodo_collection_day_is_the_current_utc_day():
    before = datetime.now(timezone.utc)
    day = finance_feed_collector._utc_today()
    after = datetime.now(timezone.utc)
    assert day in {before.date(), after.date()}


def test_blacklist_cache_clock_is_the_current_utc_time():
    before = datetime.now(timezone.utc)
    now = abuseipdb_collector._cache_clock()
    after = datetime.now(timezone.utc)
    assert now.utcoffset() == timedelta(0), f"not a UTC time: {now!r}"
    assert before <= now <= after
