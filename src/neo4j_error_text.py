"""What an error says in a log line: never a value of the graph or of MISP (2026-12-27).

The server quotes data in the text of many errors (``Node(7) already exists with label `Malware` and property `name` =
'...'``, ``Cannot coerce String("...")``), and a node may hold what only a restricted record states. The driver prints
that text wherever the error becomes text: a log line, a traceback, the error Airflow shows for a failed task and the
Slack alert of it. So the rule is applied once, where the text is made: ``install`` (called when ``neo4j_client`` is
imported) replaces the ``__str__`` of the driver's server errors by ``server_error_text``.

* The class and the code are always given.
* The message is given for the codes whose message holds the statement, a setting, a schema name or a lock, but no value
  (``_CODES_WITHOUT_DATA``): a syntax error, a missing procedure, a deadlock, the memory limit, a refused login.
* For every other code the message is left out. ``exc.message`` still holds it, and ``EDGEGUARD_LOG_FULL_ERRORS=true``
  (or the logger of this module at DEBUG) prints it: docs/TLP_LEVELS.md, "What the logs name".

``apoc.periodic.iterate`` returns the texts of its failed batches as data; ``batch_error_text`` applies the same rule.
``error_for_log`` names any error in a line about one record, a fault of our own code by its place.
"""

from __future__ import annotations

import logging
import os
import re
import traceback
from typing import Any, Callable

logger = logging.getLogger(__name__)

FULL_ERRORS_ENV = "EDGEGUARD_LOG_FULL_ERRORS"
NOT_SHOWN = f"not shown, it may quote a value of the graph ({FULL_ERRORS_ENV}=true shows it)"
_SRC = os.path.dirname(os.path.abspath(__file__))
# The functions many statements go through, by file: where the driver raises, not what went wrong.
_SHARED_FUNCTIONS = {
    "neo4j_client.py": frozenset({"_send", "_call", "__iter__", "run", "wrapper", "_strict_rows"}),
    "node_view.py": frozenset({"_rows"}),
}

# Codes, by prefix, whose message holds no value of the graph (https://neo4j.com/docs/status-codes/current/errors/).
_CODES_WITHOUT_DATA = (
    "Neo.TransientError.",
    "Neo.ClientError.Cluster.",
    "Neo.ClientError.Database.",
    "Neo.ClientError.General.",
    "Neo.ClientError.Procedure.ProcedureNotFound",
    "Neo.ClientError.Schema.ConstraintAlreadyExists",
    "Neo.ClientError.Schema.ConstraintNotFound",
    "Neo.ClientError.Schema.ConstraintWithNameAlreadyExists",
    "Neo.ClientError.Schema.EquivalentSchemaRuleAlreadyExists",
    "Neo.ClientError.Schema.IndexAlreadyExists",
    "Neo.ClientError.Schema.IndexNotFound",
    "Neo.ClientError.Schema.IndexWithNameAlreadyExists",
    "Neo.ClientError.Security.",
    "Neo.ClientError.Statement.ParameterMissing",
    "Neo.ClientError.Statement.SyntaxError",
    "Neo.ClientError.Transaction.",
)

# The texts of a failed batch that hold no value: a division by zero, the memory limits with their setting, and a
# deadlock, which names locks, transactions and internal ids.
_BATCH_TEXTS_WITHOUT_DATA = re.compile(
    r"/ by zero"
    r"|(?:[\w.]+(?:Exception|Error): )*"
    r"(?:(?:Java heap space|The allocation of an extra|The memory pool limit|There is not enough memory)[^'\"`]*"
    r"|ForsetiClient\[[^'\"`]* can't acquire [^'\"`]*)",
    re.S,
)
_JAVA_CLASS = re.compile(r"\b(?:java|javax|org\.neo4j|apoc)(?:\.\w+)*\.[A-Z]\w*(?:Exception|Error)\b")


def show_everything() -> bool:
    """Whether log lines may quote what a restricted record states: only when the operator asks for it."""
    asked = os.getenv(FULL_ERRORS_ENV, "").strip().lower() in ("1", "true", "yes", "on")
    return asked or logger.isEnabledFor(logging.DEBUG)


def _holds_no_data(code: str) -> bool:
    return code.startswith(_CODES_WITHOUT_DATA)


def error_for_log(exc: Any) -> str:
    """The error *exc* in a log line about one record: its class, with the server's code or, for an error no server
    sent, the place in EdgeGuard's code it came from (``TypeError at neo4j_client.py:6931``). Its text by the rule
    above: it can quote what a restricted record states."""
    if exc is None:
        return "UNKNOWN"
    code = str(getattr(exc, "code", "") or "")
    where = f" [{code}]" if code else _place(exc)
    text = getattr(exc, "message", "") if code else exc
    return f"{type(exc).__name__}{where}{f': {text}' if text and (show_everything() or _holds_no_data(code)) else ''}"


def _place(exc: Any) -> str:
    """`` at <file>:<line>``, the last line of EdgeGuard's own code in the traceback of *exc* outside
    ``_SHARED_FUNCTIONS``, or nothing."""
    frames = traceback.extract_tb(getattr(exc, "__traceback__", None))
    ours = [f for f in frames if os.path.abspath(f.filename).startswith(_SRC + os.sep)]
    ours = [f for f in ours if f.name not in _SHARED_FUNCTIONS.get(os.path.basename(f.filename), ())] or ours
    return f" at {os.path.basename(ours[-1].filename)}:{ours[-1].lineno}" if ours else ""


def server_error_text(exc: Any) -> str:
    """The text of the server error *exc*: ``{code: ...} {message: ...}``, the message by the rule above."""
    code = str(getattr(exc, "code", "") or "")
    shown = show_everything() or _holds_no_data(code)
    return f"{{code: {code}}} {{message: {getattr(exc, 'message', '') if shown else NOT_SHOWN}}}"


def batch_error_text(message: Any) -> str:
    """The error text *message* of a failed ``apoc.periodic.iterate`` batch: in full when it holds no value, else the
    Java exceptions it names."""
    text = str(message)
    if show_everything() or _BATCH_TEXTS_WITHOUT_DATA.fullmatch(text):
        return text
    names = sorted(set(_JAVA_CLASS.findall(text)))
    return f"{', '.join(names)}: {NOT_SHOWN}" if names else f"text {NOT_SHOWN}"


def install(exceptions: Any) -> None:
    """Make every server error of the driver's *exceptions* module print ``server_error_text``. An error that no server
    sent (it has no code) keeps the driver's text. Does nothing for a stub of the driver, or the second time."""
    error: Any = getattr(exceptions, "Neo4jError", None)
    if not (isinstance(error, type) and issubclass(error, Exception)) or hasattr(error.__str__, "shows_no_data"):
        return
    _replace_text(error, lambda exc: bool(getattr(exc, "code", None)), server_error_text)
    # The server's own chain of causes (GQLSTATUS, driver 5.26 and later), which a traceback prints under the error.
    cause: Any = getattr(exceptions, "GqlError", None)
    if isinstance(cause, type):
        _replace_text(cause, lambda exc: not show_everything(), _cause_text)


def _cause_text(exc: Any) -> str:
    return f"{{gql_status: {getattr(exc, '_gql_status', '?')}}} {{message: {NOT_SHOWN}}}"


def _replace_text(kind: Any, applies: Callable[[Any], bool], text_of: Callable[[Any], str]) -> None:
    """Make the errors of class *kind* print ``text_of`` where *applies* holds, else the text the driver gives."""
    driver_text = kind.__str__

    def error_text(self: Any) -> str:
        return text_of(self) if applies(self) else str(driver_text(self))

    error_text.shows_no_data = True  # type: ignore[attr-defined]
    kind.__str__ = error_text
