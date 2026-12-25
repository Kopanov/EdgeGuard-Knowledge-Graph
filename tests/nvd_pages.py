"""NVD answers for tests that replace ``NVDCollector._fetch_cves_page``."""

from __future__ import annotations

from typing import Any, Callable, Dict, List


def one_page(records: Callable[..., List[Dict[str, Any]]]) -> Callable[..., Dict[str, Any]]:
    """A ``_fetch_cves_page`` whose answer holds the records *records* returns for the request, with the
    ``totalResults`` NVD gives a list that ends with them."""

    def fetch(self, pub_start_iso=None, pub_end_iso=None, start_index=0, limit=2000, extra_params=None):
        found = records(self, pub_start_iso, pub_end_iso, start_index, limit, extra_params)
        return {"vulnerabilities": found, "totalResults": start_index + len(found)}

    return fetch
