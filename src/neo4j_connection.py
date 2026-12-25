"""The Neo4j connection of an API process: the REST and the GraphQL API start without it and get it later.

``Neo4jClient.connect`` raises when the server cannot be reached and returns ``False`` for every other failure;
it retries with back-off and waits up to a minute for each attempt. Neither may stop an API from starting or
block its event loop, so every attempt, the first one included, runs in a worker thread, and a failed one is
followed by the next after ``RECONNECT_INTERVAL_SEC`` until one succeeds. Until then the API answers 503.
"""

from __future__ import annotations

import asyncio
import logging
import threading
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator, Callable

RECONNECT_INTERVAL_SEC = 30.0
# How long the start waits for the first attempt: a running Neo4j answers well within it, so the first request
# finds the connection. Without an answer the API starts anyway.
STARTUP_WAIT_SEC = 10.0


def run_in_daemon_thread(fn: Callable[[], Any]) -> "asyncio.Future[Any]":
    """Run ``fn`` in a daemon thread and return a future that resolves on the event loop.

    A daemon thread (not the default executor) so that a connect attempt still waiting on the driver's
    connection timeout cannot delay process exit; a cancelled future simply drops the result when the
    thread finishes.
    """
    loop = asyncio.get_running_loop()
    future: "asyncio.Future[Any]" = loop.create_future()

    def _deliver(setter: Callable[[Any], None], value: Any) -> None:
        if not future.done():
            setter(value)

    def _target() -> None:
        setter: Callable[[Any], None]
        payload: Any
        try:
            payload, setter = fn(), future.set_result
        except BaseException as exc:  # delivered to the awaiting task as an exception
            payload, setter = exc, future.set_exception
        try:
            loop.call_soon_threadsafe(_deliver, setter, payload)
        except RuntimeError:  # event loop already closed (process exiting)
            pass

    threading.Thread(target=_target, name="neo4j-connect", daemon=True).start()
    return future


class ApiNeo4jConnection:
    """Connects a client in the background and says whether requests may use it."""

    def __init__(self, logger: logging.Logger):
        self._logger = logger
        # True while a ``connect()`` attempt is in flight. ``connect()`` assigns the driver before its
        # verification query and closes it again on failure, so nothing may use the client in that window.
        self.attempt_in_flight = False

    def usable(self, client: Any) -> bool:
        """Whether requests may use *client*. Reads the state only: it never connects and never blocks."""
        return client is not None and not self.attempt_in_flight and bool(client.is_connected())

    async def until_connected(self, client: Any, interval: float = RECONNECT_INTERVAL_SEC) -> None:
        """Call ``client.connect()`` off the event loop until it succeeds (cancelled on shutdown)."""
        while True:
            self.attempt_in_flight = True
            try:
                ok = await run_in_daemon_thread(client.connect)
            except asyncio.CancelledError:
                raise  # the flag stays True: the worker may still touch the driver
            except Exception as exc:  # the driver already logged; keep retrying
                ok = False
                self._logger.warning("Neo4j connect attempt failed: %s", exc)
            self.attempt_in_flight = False
            if ok:
                self._logger.info("[OK] Connected to Neo4j")
                return
            self._logger.error("[ERR] No Neo4j connection — next attempt in %.0f s; the API answers 503", interval)
            await asyncio.sleep(interval)

    @asynccontextmanager
    async def held(self, client: Any, startup_wait: float = STARTUP_WAIT_SEC) -> AsyncIterator[None]:
        """Connect *client* for the time of the ``with`` block (an API's lifespan) and close it afterwards."""
        self._logger.info("Connecting to Neo4j...")
        task = asyncio.create_task(self.until_connected(client))
        await asyncio.wait({task}, timeout=startup_wait)
        if not task.done():
            self._logger.warning("Starting without a Neo4j connection; connecting in the background")
        try:
            yield
        finally:
            # The awaited future resolves at once; a worker thread still connecting ends with the process, and
            # nothing is closed then, since that thread may be assigning or closing the driver.
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            if not self.attempt_in_flight:
                self._logger.info("Closing Neo4j connection...")
                client.close()
