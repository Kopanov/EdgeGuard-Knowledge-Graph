"""Loggers of third-party libraries that must not follow a DEBUG root level (2026-11-28).

PyMISP logs at DEBUG every answer it parses, whole (an event's attributes, its Event Report contents, amber records
included), and the headers of every request it sends (the ``Authorization`` API key). A deployment that sets the
root logger to DEBUG to debug EdgeGuard would write both into its logs. ``pin_third_party_loggers`` sets the
``pymisp`` logger to WARNING, so a DEBUG root level does not open it up; ``EDGEGUARD_PYMISP_DEBUG=1`` (or ``true``,
``yes``) leaves it as it is, for a debug session that needs PyMISP's own lines and keeps their logs private.

The modules that use PyMISP call it at import (``run_misp_to_neo4j``, ``run_pipeline``, ``collectors.misp_writer``).
Standard library only.
"""

from __future__ import annotations

import logging
import os

PYMISP_LOGGER = "pymisp"
PYMISP_DEBUG_ENV = "EDGEGUARD_PYMISP_DEBUG"


def pymisp_debug_allowed() -> bool:
    """Whether ``EDGEGUARD_PYMISP_DEBUG`` asks to leave the ``pymisp`` logger at the root level."""
    return os.environ.get(PYMISP_DEBUG_ENV, "").strip().lower() in ("1", "true", "yes")


def pin_third_party_loggers() -> None:
    """Set the ``pymisp`` logger to WARNING unless ``EDGEGUARD_PYMISP_DEBUG`` allows its DEBUG lines."""
    if not pymisp_debug_allowed():
        logging.getLogger(PYMISP_LOGGER).setLevel(logging.WARNING)
