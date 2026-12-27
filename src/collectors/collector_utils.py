#!/usr/bin/env python3
"""
EdgeGuard - Shared collector utilities.

Provides canonical implementations of patterns that were previously duplicated
across every collector:
  - retry_with_backoff   : decorator for exponential-backoff retries on network errors
  - RateLimiter          : interval-based or sliding-window rate limiter (non-recursive)
  - make_status          : standardised status-dict factory (replaces _return_status copies)
"""

import logging
import os
import re
import time
from collections import deque
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from functools import wraps
from typing import Any, Callable, Dict, FrozenSet, List, Optional

import requests

logger = logging.getLogger(__name__)

# Max wait from Retry-After or fallback (avoid blocking the worker for hours)
_MAX_RATE_LIMIT_SLEEP_SEC = 600.0


# ---------------------------------------------------------------------------
# Shared transient-error base class
# ---------------------------------------------------------------------------


class TransientServerError(requests.exceptions.HTTPError):
    """Base class for HTTP 5xx-style errors that callers opt in to retry.

    Callers (e.g. ``MISPWriter._push_batch``, ``fetch_event_details``) subclass
    this and ``raise`` it when an HTTP 5xx response comes back. The
    ``retry_with_backoff`` decorator below catches this base class by name,
    so opting into retry is just "define a subclass of
    ``TransientServerError`` and raise it". Ordinary ``HTTPError`` (including
    any 4xx that might sneak in via ``response.raise_for_status()``) is NOT
    a subclass of this and will not be retried — that way permanent
    validation errors don't spin on the backoff loop.

    Introduced 2026-04 after a regression where ``_push_batch`` raised
    ``requests.exceptions.HTTPError`` directly. The decorator only retried
    connection/timeout errors, so the raised ``HTTPError`` fell through to
    ``except Exception: raise`` and crashed the entire push — strictly worse
    than the pre-fix behaviour where 5xx returned ``(0, len(attributes))``
    and subsequent batches kept going.
    """


# ---------------------------------------------------------------------------
# Retry decorator
# ---------------------------------------------------------------------------


def retry_with_backoff(
    max_retries: int = 3,
    base_delay: float = 2.0,
    *,
    give_up: Optional[Callable[[tuple, float, float], Optional[str]]] = None,
):
    """Decorator for retry logic with exponential backoff.

    Retries on transient network errors
    (ConnectionError, Timeout, ReadTimeout, ChunkedEncodingError) and on
    ``TransientServerError`` subclasses raised by callers that opt in to
    server-error retry (see class docstring above). Any other exception
    propagates immediately without retrying.

    Args:
        max_retries:  Number of retry attempts after the first failure.
        base_delay:   Initial delay in seconds; doubles on each retry.
        give_up:      2026-11-03, optional: called before each retry's sleep with the call's positional
                      arguments, the ``time.monotonic()`` at which the failed attempt started and the delay
                      about to be slept. A non-empty string it returns ends the retries: the last exception
                      is re-raised at once, as after the final attempt, and the string is logged as the
                      reason. Without it nothing changes and no clock is read. ``MISPWriter`` passes one
                      that bounds the time a push spends on a failing MISP.

    Usage::

        @retry_with_backoff(max_retries=3, base_delay=2.0)
        def my_api_call():
            ...
    """

    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            last_exception = None
            for attempt in range(max_retries + 1):
                attempt_started = time.monotonic() if give_up is not None else 0.0
                try:
                    return func(*args, **kwargs)
                except (
                    requests.exceptions.ConnectionError,
                    requests.exceptions.Timeout,
                    requests.exceptions.ReadTimeout,
                    requests.exceptions.ChunkedEncodingError,
                    TransientServerError,
                ) as exc:
                    last_exception = exc
                    if attempt < max_retries:
                        delay = base_delay * (2**attempt)
                        reason = give_up(args, attempt_started, delay) if give_up is not None else None
                        if reason:
                            logger.error(
                                f"{func.__name__} failed (attempt {attempt + 1}/{max_retries + 1}): {exc}. "
                                f"No retry: {reason}"
                            )
                            break
                        logger.warning(
                            f"{func.__name__} failed "
                            f"(attempt {attempt + 1}/{max_retries + 1}): "
                            f"{exc}. Retrying in {delay}s..."
                        )
                        time.sleep(delay)
                    else:
                        logger.error(f"{func.__name__} failed after {max_retries + 1} attempts: {exc}")
                except Exception:
                    # Non-retryable — propagate immediately
                    raise

            raise last_exception  # type: ignore[misc]

        return wrapper

    return decorator


# ---------------------------------------------------------------------------
# HTTP 429 / 503 (and optional 403) — Retry-After aware retries
# ---------------------------------------------------------------------------


def retry_after_sleep_seconds(response: requests.Response, fallback: float) -> float:
    """
    Parse ``Retry-After`` (seconds or HTTP-date). Returns a bounded wait time in seconds.

    If the header is missing or invalid, returns ``fallback`` capped at 10 minutes.
    """
    raw = response.headers.get("Retry-After")
    if not raw:
        return min(max(fallback, 0.0), _MAX_RATE_LIMIT_SLEEP_SEC)
    raw = raw.strip()
    try:
        sec = float(raw)
        return min(max(sec, 0.0), _MAX_RATE_LIMIT_SLEEP_SEC)
    except ValueError:
        pass
    try:
        dt = parsedate_to_datetime(raw)
        if dt is None:
            return min(max(fallback, 0.0), _MAX_RATE_LIMIT_SLEEP_SEC)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        now = datetime.now(timezone.utc)
        wait = (dt - now).total_seconds()
        return min(max(wait, 0.0), _MAX_RATE_LIMIT_SLEEP_SEC)
    except Exception:
        return min(max(fallback, 0.0), _MAX_RATE_LIMIT_SLEEP_SEC)


def request_with_rate_limit_retries(
    method: str,
    url: str,
    *,
    session: Optional[requests.Session] = None,
    max_rate_limit_retries: int = 3,
    fallback_delay_sec: float = 60.0,
    retry_on_403: bool = False,
    retry_on_429: bool = True,
    context: str = "HTTP",
    log_url: Optional[str] = None,
    **kwargs: Any,
) -> requests.Response:
    """
    Perform an HTTP request and retry on **429**, **502**, **503**, and **504**
    (rate limit / bad gateway / unavailable / gateway timeout).

    After ``max_rate_limit_retries`` failed attempts for those status codes, returns
    the last response so the caller can log and fail or degrade gracefully.

    **403 Forbidden** is usually non-retryable (invalid key, IP block, plan). By
    default we **do not** sleep and retry. Set ``retry_on_403=True`` only if you
    suspect a transient edge/WAF glitch (still uses the same retry budget).

    Args:
        method: ``GET``, ``POST``, etc.
        url: Request URL
        session: Optional ``requests.Session`` (uses ``requests.request`` if None)
        max_rate_limit_retries: Number of **extra** attempts after the first 429/502/503/504
        fallback_delay_sec: Base delay when ``Retry-After`` is absent; also used as
            exponential backoff multiplier index
        retry_on_403: If True, treat 403 like 429 for retry purposes (use sparingly)
        retry_on_429: If False, a 429 is returned at once without waiting (2026-10). For an
            endpoint whose 429 means a daily quota is spent, waiting minutes cannot succeed;
            502/503/504 are still retried.
        context: Label for log messages (e.g. ``OTX``)
        log_url: URL shown in log messages instead of ``url`` (2026-10). A URL that carries a
            credential in its path (the abuse.ch exports) passes its redacted form here.
        **kwargs: Passed to ``session.request`` / ``requests.request``

    Returns:
        Final ``requests.Response`` (may still have status != 200).
    """
    # PR (security A8) — Red Team Tier A: default ``allow_redirects=False``
    # for all collector outbound HTTP. Without this, a compromised/hijacked
    # upstream feed (URLhaus, MITRE, NVD, etc.) can redirect a fetch to:
    #   * cloud metadata endpoints (169.254.169.254 → AWS/GCP/Azure creds)
    #   * internal services (127.0.0.1:7474 → Neo4j Browser, 7687 → Bolt)
    #   * .internal hostnames in private VPC ranges
    # The redirected response body lands in MISP and ultimately Neo4j, and
    # may leak via /graph/explore.
    #
    # Caller can override per-call by passing ``allow_redirects=True``
    # explicitly when redirect-following is genuinely needed and the
    # destination is trusted.
    kwargs.setdefault("allow_redirects", False)

    attempts_allowed = max(1, max_rate_limit_retries + 1)
    rate_limit_hits = 0
    attempt = 0
    last_response: Optional[requests.Response] = None

    while attempt < attempts_allowed:
        attempt += 1
        if session is not None:
            last_response = session.request(method.upper(), url, **kwargs)
        else:
            last_response = requests.request(method.upper(), url, **kwargs)

        if last_response.status_code == 200:
            return last_response

        code = last_response.status_code
        retryable = code in (502, 503, 504) or (retry_on_429 and code == 429) or (retry_on_403 and code == 403)

        if not retryable:
            return last_response

        rate_limit_hits += 1
        if rate_limit_hits > max_rate_limit_retries:
            shown = log_url if log_url is not None else url
            url_dbg = f"{shown[:80]}..." if len(shown) > 80 else shown
            logger.error(
                f"[{context}] HTTP {code} after {max_rate_limit_retries} backoff retries — giving up (url={url_dbg})"
            )
            return last_response

        delay = retry_after_sleep_seconds(
            last_response,
            fallback_delay_sec * (2 ** (rate_limit_hits - 1)),
        )
        logger.warning(
            f"[{context}] HTTP {code} — sleeping {delay:.1f}s then retry ({rate_limit_hits}/{max_rate_limit_retries})"
        )
        time.sleep(delay)

    return last_response  # type: ignore[return-value]


# ---------------------------------------------------------------------------
# abuse.ch v2 exports: the Auth-Key is part of the URL path (2026-10)
# ---------------------------------------------------------------------------
# ``https://<host>/v2/files/exports/<AUTH-KEY>/recent.csv``. ``requests`` puts the full URL into
# the text of its HTTPError / ConnectionError / Timeout messages and into ``response.url``, and the
# retry decorator and the DAG wrapper log or alert that text, so every download of such a URL
# passes through ``scrub_export_key_error`` / ``scrub_export_key_response`` before the result
# leaves the collector.

_EXPORT_KEY_PATH_RE = re.compile(r"(/v2/files/exports/)[^/\s'\"?#]+")


def redact_export_key(text: Any, key: Optional[str] = None) -> str:
    """``text`` with the Auth-Key of an abuse.ch export URL replaced by ``<redacted>``.

    Replaces the path segment after ``/v2/files/exports/`` and, when ``key`` is given, any other
    occurrence of the literal key.
    """
    out = _EXPORT_KEY_PATH_RE.sub(r"\1<redacted>", str(text))
    if key:
        out = out.replace(key, "<redacted>")
    return out


def _scrub_url_attr(obj: Any, key: Optional[str]) -> None:
    url = getattr(obj, "url", None)
    if isinstance(url, str):
        try:
            obj.url = redact_export_key(url, key)
        except Exception:  # read-only attribute on an exotic type
            pass


def scrub_export_key_response(response: Any, key: Optional[str] = None) -> None:
    """Redact the key in ``response.url`` and ``response.request.url`` in place."""
    _scrub_url_attr(response, key)
    _scrub_url_attr(getattr(response, "request", None), key)


def scrub_export_key_error(exc: BaseException, key: Optional[str] = None) -> BaseException:
    """Redact the key in ``exc`` (message, ``request`` / ``response`` URLs); hide its chained cause.

    Returns the same exception object, so its type and traceback stay: ``raise scrub_export_key_error(e)``.
    """
    exc.args = tuple(redact_export_key(a, key) if isinstance(a, (str, BaseException)) else a for a in exc.args)
    response = getattr(exc, "response", None)
    if response is not None:
        scrub_export_key_response(response, key)
    _scrub_url_attr(getattr(exc, "request", None), key)
    exc.__cause__ = None
    exc.__suppress_context__ = True
    return exc


class ExportKeyLogFilter(logging.Filter):
    """Redacts the Auth-Key of an abuse.ch export URL in the records of the HTTP library's loggers.

    ``urllib3.connectionpool`` logs the request line of every request, path included, at DEBUG
    (``https://host:443 "GET /v2/files/exports/<AUTH-KEY>/recent.csv HTTP/1.1" 200 None``), so a
    log level raised to DEBUG would otherwise write the key into the task log. The filter keeps
    every record and rewrites only one whose text holds an export key path.
    """

    edgeguard_export_key_filter = True  # marker: install_export_key_log_filter adds one filter per logger

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:  # a malformed record is left to the logging module's own error handling
            return True
        redacted = redact_export_key(message)
        if redacted != message:
            record.msg = redacted
            record.args = ()
        return True


# ``urllib3.connectionpool`` writes the request line; ``urllib3.util.retry`` writes the URL when a
# retry is counted; ``urllib3.connection`` writes it, at WARNING, for an answer with a malformed header line
# (2026-12-27). A logger filter applies only to records of that exact logger.
EXPORT_KEY_LOGGERS = ("urllib3.connectionpool", "urllib3.util.retry", "urllib3.connection")


def install_export_key_log_filter() -> None:
    """Add :class:`ExportKeyLogFilter` to each logger in ``EXPORT_KEY_LOGGERS``; a second call adds nothing."""
    for name in EXPORT_KEY_LOGGERS:
        target = logging.getLogger(name)
        if not any(getattr(existing, "edgeguard_export_key_filter", False) for existing in target.filters):
            target.addFilter(ExportKeyLogFilter())


install_export_key_log_filter()


# ---------------------------------------------------------------------------
# Shared state directory
# ---------------------------------------------------------------------------

STATE_DIR_ENV = "EDGEGUARD_STATE_DIR"


def state_dir() -> str:
    """Directory of the state files shared across task runs: ``EDGEGUARD_STATE_DIR``, else ``<repo>/state``.

    On the Compose deployment ``<repo>/state`` is the ``./state`` bind mount (``/opt/airflow/state``),
    the directory ``dags/edgeguard_pipeline.py::get_state_file`` also uses, so the files survive
    container restarts and every task process reads the same ones. An empty value counts as unset.
    The directory is not created here; the writer of a file creates it. Public since 2026-10 so the
    VirusTotal ledger and the AbuseIPDB blacklist cache resolve the directory in one place.
    """
    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    return os.getenv(STATE_DIR_ENV) or os.path.join(repo_root, "state")


# ---------------------------------------------------------------------------
# Rate limiter
# ---------------------------------------------------------------------------


class RateLimiter:
    """Thread-safe (single-process) rate limiter.

    Two operating modes — choose via constructor arguments:

    **Interval mode** (default):
        Enforces a minimum gap of *min_interval* seconds between calls.
        Simple and appropriate for most feeds::

            limiter = RateLimiter(min_interval=1.0)

    **Sliding-window mode**:
        Tracks a rolling 60-second window and blocks when
        *requests_per_minute* has been reached.  Suitable for APIs
        that enforce per-minute quotas (e.g. VirusTotal free tier)::

            limiter = RateLimiter(requests_per_minute=4)

    Note: uses ``time.monotonic()`` for interval mode to avoid wall-clock
    jumps; uses ``datetime.now(timezone.utc)`` for window mode to match timedelta maths.
    The ``wait_if_needed()`` implementation is iterative (not recursive) to
    avoid unbounded call stacks under heavy load.
    """

    def __init__(
        self,
        min_interval: float = 1.0,
        requests_per_minute: Optional[int] = None,
    ):
        self.min_interval = min_interval
        self.requests_per_minute = requests_per_minute
        self._last_call: float = 0.0
        self._window: deque = deque()

    def wait_if_needed(self) -> None:
        """Block until the next call is within the configured rate limit."""
        if self.requests_per_minute is not None:
            self._window_wait()
        else:
            self._interval_wait()

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _interval_wait(self) -> None:
        elapsed = time.monotonic() - self._last_call
        if elapsed < self.min_interval:
            time.sleep(self.min_interval - elapsed)
        self._last_call = time.monotonic()

    def _window_wait(self) -> None:
        """Iterative sliding-window enforcement (no recursion)."""
        while True:
            now = datetime.now(timezone.utc)
            # Evict requests that have aged out of the 60-second window
            while self._window and now - self._window[0] > timedelta(minutes=1):
                self._window.popleft()

            if len(self._window) < self.requests_per_minute:  # type: ignore[operator]
                # Capacity available — record and return
                self._window.append(now)
                return

            # At capacity — compute exact wait time and sleep once
            wait_seconds = 60.0 - (now - self._window[0]).total_seconds()
            if wait_seconds > 0:
                logger.info(f"Rate limit reached ({self.requests_per_minute} req/min), waiting {wait_seconds:.1f}s...")
                time.sleep(wait_seconds)
            # Loop back to re-evaluate (handles edge cases after sleep)


# ---------------------------------------------------------------------------
# Optional third-party API keys (graceful Airflow skip — see make_status skipped=)
# ---------------------------------------------------------------------------

# Known placeholders from credentials/config.example.yaml — treat as unset
VIRUSTOTAL_API_KEY_PLACEHOLDERS: FrozenSet[str] = frozenset({"YOUR_VT_API_KEY", "YOUR_VIRUSTOTAL_API_KEY_HERE"})
OTX_API_KEY_PLACEHOLDERS: FrozenSet[str] = frozenset({"YOUR_OTX_API_KEY_HERE"})
ABUSEIPDB_API_KEY_PLACEHOLDERS: FrozenSet[str] = frozenset({"YOUR_ABUSEIPDB_API_KEY_HERE"})
# ThreatFox: literal "demo" is not a real key; abuse.ch may require a registered key for all queries.
THREATFOX_API_KEY_PLACEHOLDERS: FrozenSet[str] = frozenset({"demo", "YOUR_THREATFOX_API_KEY_HERE"})


def optional_api_key_effective(
    value: Optional[str],
    placeholders: FrozenSet[str] = frozenset(),
) -> Optional[str]:
    """Return a stripped API key for HTTP use, or None if unset / whitespace / template placeholder."""
    k = (value or "").strip()
    if not k:
        return None
    if placeholders and k in placeholders:
        return None
    return k


# ---------------------------------------------------------------------------
# Per-run caps of list and window feeds (2026-10)
# ---------------------------------------------------------------------------
# Shared by the ThreatFox, URLhaus, Feodo Tracker, SSL Blacklist and AbuseIPDB collectors: each has
# its own cap (``config.<SOURCE>_MAX_PER_RUN``) instead of the generic incremental default, and a
# run whose window or list holds more entries than the cap keeps the newest.


def source_run_cap(attr_name: str, default: int) -> int:
    """``config.<attr_name>`` clamped at 0 (``0`` = no per-run cap); read per call so tests and
    Airflow tasks see the current value."""
    import config as _config

    try:
        return max(0, int(getattr(_config, attr_name, default)))
    except (TypeError, ValueError):
        return default


def lower_limit(limit: Optional[int], cap: int) -> Optional[int]:
    """The lower of the regular collection ``limit`` and the source's per-run ``cap``.

    ``cap`` ≤ 0 means no per-run cap; ``limit`` ``None`` means no regular limit; ``None`` = no cut.
    """
    effective: Optional[int] = cap if cap > 0 else None
    if limit is not None:
        effective = limit if effective is None else min(limit, effective)
    return effective


def feed_time(value: Any) -> Optional[datetime]:
    """A feed timestamp as an aware UTC datetime; None when absent or unparseable.

    ThreatFox writes ``first_seen`` as ``YYYY-MM-DD HH:MM:SS UTC``, URLhaus ``dateadded`` and the SSL
    Blacklist ``Listingdate`` as ``YYYY-MM-DD HH:MM:SS`` (UTC), Feodo Tracker ``last_online`` as
    ``YYYY-MM-DD``, AbuseIPDB ``lastReportedAt`` as ISO 8601 with an offset. Used only to order
    entries before a per-run cap (2026-10).
    """
    text = str(value or "").strip().strip('"')
    if text.upper().endswith(" UTC"):
        text = text[:-4].rstrip()
    if not text:
        return None
    try:
        parsed = datetime.strptime(text, "%Y-%m-%d %H:%M:%S")
    except ValueError:
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


_EPOCH_UTC = datetime(1970, 1, 1, tzinfo=timezone.utc)


def newest_first(entries: List[Any], stamp: Callable[[Any], Optional[datetime]]) -> List[Any]:
    """``entries`` ordered by ``stamp(entry)`` (an aware datetime or None), newest first.

    Entries without a usable timestamp come last; entries with equal keys keep the feed's
    order (the sort is stable, also in reverse).
    """
    keyed = [(stamp(entry), entry) for entry in entries]
    keyed.sort(key=lambda pair: (pair[0] is not None, pair[0] or _EPOCH_UTC), reverse=True)
    return [entry for _, entry in keyed]


# ---------------------------------------------------------------------------
# Status dict factory
# ---------------------------------------------------------------------------


def make_status(
    source: str,
    success: bool,
    count: int = 0,
    failed: int = 0,
    error: Optional[str] = None,
    *,
    skipped: bool = False,
    skip_reason: Optional[str] = None,
    skip_reason_class: Optional[str] = None,
    not_modified: bool = False,
) -> Dict[str, Any]:
    """Return a standardised collector status dictionary.

    Replaces the ``_return_status`` method that was copy-pasted across six
    collectors with subtle differences.

    Args:
        source:  Collector source name (e.g. ``'mitre'``, ``'cisa_kev'``).
        success: Whether the collection completed successfully.
        count:   Number of items successfully collected/pushed.
        failed:  Number of items that failed to push.
        error:   Optional error message (only included when provided).
        skipped: If True, task should **not** fail Airflow — optional source disabled
                 (e.g. missing API key). Use with ``success=True`` and ``count=0``.
        skip_reason: Human-readable reason for operators (logs / UI).
        skip_reason_class: Short label for metrics (e.g. ``missing_abuseipdb_key``).
        not_modified: If True, the source answered a conditional request with HTTP 304: the run
                 succeeded and there was nothing new (2026-10; the DAG records it as
                 ``not_modified``, not as a run that collected nothing).

    Returns:
        Dict suitable for use as a task return value in Airflow or as a
        pipeline stage status.
    """
    result: Dict[str, Any] = {
        "source": source,
        "success": success,
        "count": count,
        "failed": failed,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    if error is not None:
        result["error"] = error
    if skipped:
        result["skipped"] = True
    if skip_reason is not None:
        result["skip_reason"] = skip_reason
    if skip_reason_class is not None:
        result["skip_reason_class"] = skip_reason_class
    if not_modified:
        result["not_modified"] = True
    return result


def make_skipped_optional_source(
    source: str,
    *,
    skip_reason: str,
    skip_reason_class: str,
) -> Dict[str, Any]:
    """Return ``success=True`` + ``skipped=True`` so Airflow continues (see ``run_collector_with_metrics``)."""
    return make_status(
        source,
        True,
        count=0,
        failed=0,
        skipped=True,
        skip_reason=skip_reason,
        skip_reason_class=skip_reason_class,
    )


class UnexpectedFeedAnswer(requests.exceptions.RequestException):
    """The provider answered, but not with the data asked for (2026-12-25): a redirect, a maintenance
    page or a JSON body without the list. Such an answer holds no items, which is not the same as a
    feed without items: the collectors report it as a failure, never as a run that found nothing."""


def require_http_200(response: requests.Response, context: str) -> requests.Response:
    """*response* when its status is 200; every other status raises ``HTTPError``.

    ``Response.raise_for_status`` lets the 3xx codes pass, and the collectors follow no redirect
    (``request_with_rate_limit_retries``), so a feed that moved answered with an empty body and
    counted as a run without items (2026-12-25)."""
    code = response.status_code
    if code != 200:
        response.raise_for_status()
        raise requests.exceptions.HTTPError(f"{context}: HTTP {code} instead of the data", response=response)
    return response


def feed_has_header(raw_text: str, first_column: str) -> bool:
    """Whether a CSV download holds its header row, recognised by the name of its first column.

    The abuse.ch lists write the header as a ``#`` comment or as a plain row, quoted or not. A list
    may be empty; without its header it is not the list (an error or maintenance page)."""
    wanted = first_column.lower()
    for line in (raw_text or "").splitlines():
        first = line.lstrip("\ufeff \t#").split(",", 1)[0].strip().strip('"').strip().lower()
        if first == wanted:
            return True
    return False


# 401 / 403 as a number of its own in an error text, not as the start of a longer one ("char 4013").
_HTTP_AUTH_CODE_RE = re.compile(r"(?:^|(?<=\s))40[13](?!\w|\.\d)")


def is_auth_or_access_denied(exc: BaseException) -> bool:
    """True if *exc* is HTTP 401/403 or a typical invalid/missing API key rejection."""
    if isinstance(exc, ValueError) and hasattr(exc, "lineno") and hasattr(exc, "colno"):
        # A body JSON cannot read: the text holds only positions ("line 1 column 401 (char 400)").
        return False
    if isinstance(exc, requests.exceptions.ChunkedEncodingError):
        # A body that broke off (2026-12-27): the text holds byte counts ("46677 bytes read, 403 more expected").
        return False
    try:
        if isinstance(exc, requests.HTTPError):
            r = exc.response
            if r is not None and getattr(r, "status_code", None) in (401, 403):
                return True
        r = getattr(exc, "response", None)
        if r is not None and getattr(r, "status_code", None) in (401, 403):
            return True
    except Exception:
        pass
    raw = str(exc)
    low = raw.lower()
    if "api error: 401" in low or "api error: 403" in low:
        return True
    if "status code 401" in low or "status code 403" in low:
        return True
    if _HTTP_AUTH_CODE_RE.search(raw) or "forbidden" in low:
        return True
    if "unauthorized" in low:
        return True
    if "invalid" in low and "api key" in low:
        return True
    if "authentication failed" in low:
        return True
    return False


# Issue #62 (silent MISP push loss): minimum fraction of ATTEMPTED pushes
# (success / (success + failed); dedup-skipped items are not attempts) that
# must succeed for a collector run to count as success. Below the threshold
# the run is marked failed so the Airflow task goes RED instead of the
# 2026-04-19 failure mode (14.7% NVD loss under a green DAG — the old rule
# was "1 success out of 92k attempts = success"). Set to 0 to disable.
_DEFAULT_MISP_MIN_SUCCESS_RATE = 0.95


def _misp_min_success_rate() -> float:
    """Parse ``EDGEGUARD_MISP_MIN_SUCCESS_RATE`` (float in [0, 1]).

    Empty/unset → default. Junk or out-of-range → default with a WARNING
    (fail-safe: a typo must not silently disable the loss gate). ``0``
    explicitly disables the gate (legacy any-success-is-success behavior).
    Read per call, not at import — Airflow tasks inherit env at fork time
    and tests monkeypatch it.
    """
    raw = os.environ.get("EDGEGUARD_MISP_MIN_SUCCESS_RATE", "").strip()
    if not raw:
        return _DEFAULT_MISP_MIN_SUCCESS_RATE
    try:
        val = float(raw)
    except ValueError:
        logger.warning(
            f"EDGEGUARD_MISP_MIN_SUCCESS_RATE={raw!r} is not a float — using default {_DEFAULT_MISP_MIN_SUCCESS_RATE}"
        )
        return _DEFAULT_MISP_MIN_SUCCESS_RATE
    if not 0.0 <= val <= 1.0:
        logger.warning(
            f"EDGEGUARD_MISP_MIN_SUCCESS_RATE={val} outside [0, 1] — using default {_DEFAULT_MISP_MIN_SUCCESS_RATE}"
        )
        return _DEFAULT_MISP_MIN_SUCCESS_RATE
    return val


# 2026-10: what a failure counted by ``MISPWriter.push_items`` can be. The items no MISP attribute
# could be built from count as failed when they are all, or at least half
# (``misp_writer.CONVERT_FAILED_MIN_SHARE``), of a source's items in the push, although MISP never
# saw them, so an error that blamed MISP alone would point the operator away from the writer's
# ``[CONVERT]`` line. Fewer such items are reported by that line and are not failures.
MISP_PUSH_FAILURE_CAUSES = (
    "failures are attributes MISP did not store and, for a source all or at least half of whose items "
    "no MISP attribute could be built from, those items, logged by the writer as [CONVERT]"
)


def status_after_misp_push(
    source: str,
    num_items: int,
    push_success_count: int,
    push_failed_count: int,
) -> Dict[str, Any]:
    """Build a standard ``make_status`` dict after ``push_items`` / ``push_indicators``.

    Mirrors MITRE collector semantics: empty batch is success; all items
    deduplicated (0 pushed, 0 failed) is success. A run with failures must
    additionally clear the Issue-#62 success-rate gate (see
    ``_misp_min_success_rate``): partial loss below the threshold marks the
    run FAILED so the DAG task goes red (dags/edgeguard_pipeline.py gates on
    ``success=False``) instead of silently passing.

    Always emits one grep-able ``COLLECTOR_SUMMARY`` log line per run —
    the at-a-glance operator surface Issue #62 asked for.

    2026-10: ``push_items`` counts the items no MISP attribute could be built from as failed when
    they are all, or at least half, of a source's items in the push (a payload that stopped
    converting), so a failure is not necessarily one MISP reported; the error text names both
    causes, so an operator also looks for the writer's ``[CONVERT]`` line. Fewer such items are
    only reported by that line: a few bad records neither fail the run nor hold a cursor.
    """
    if num_items == 0:
        return make_status(source, True, count=0, failed=0)
    attempted = push_success_count + push_failed_count
    # All items deduplicated (0 pushed, 0 failed) = success, not failure.
    # This is the normal case on re-runs where MISP already has all items.
    # Rate over ATTEMPTED pushes only — a mostly-deduplicated re-run with a
    # handful of new items is judged on those items alone.
    rate = (push_success_count / attempted) if attempted else 1.0
    min_rate = _misp_min_success_rate()
    logger.info(
        f"COLLECTOR_SUMMARY source={source} items={num_items} pushed={push_success_count} "
        f"failed={push_failed_count} attempted={attempted} success_rate={rate:.3f} "
        f"min_success_rate={min_rate:.2f}"
    )
    ok = push_success_count > 0 or (push_success_count == 0 and push_failed_count == 0)
    err: Optional[str] = None
    if not ok and push_failed_count:
        err = (
            f"MISP push failed for all or part of batch ({push_failed_count} failures, 0 successes; "
            f"{MISP_PUSH_FAILURE_CAUSES})"
        )
    elif ok and attempted > 0 and min_rate > 0.0 and rate < min_rate:
        # Issue #62 gate: partial silent loss. rate == min_rate passes.
        ok = False
        err = (
            f"MISP push success rate {rate:.3f} below EDGEGUARD_MISP_MIN_SUCCESS_RATE="
            f"{min_rate:.2f} ({push_success_count} pushed, {push_failed_count} failed, "
            f"{attempted} attempted; {MISP_PUSH_FAILURE_CAUSES}) — partial silent loss; see the "
            f"COLLECTOR_SUMMARY line above and Issue #62"
        )
        logger.error(f"{source}: {err}")
    return make_status(source, ok, count=num_items, failed=push_failed_count, error=err)
