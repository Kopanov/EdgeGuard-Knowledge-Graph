"""The operator documents name commands, options, settings, alerts, log markers and files. Each name is checked against
the code it comes from, so a renamed or removed one cannot stay in the text an operator follows. The containers a
document names are checked in ``test_architecture_flow_pins.py``."""

from __future__ import annotations

import argparse
import ast
import re
import sys
from pathlib import Path
from typing import Iterator, List, Set, Tuple

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

DOCS = (
    "README.md",
    "docs/RUNBOOK.md",
    "docs/CLI.md",
    "docs/BACKUP.md",
    "docs/MEMORY_TUNING.md",
    "docs/MISP_TUNING.md",
    "docs/AIRFLOW_DAGS.md",
)


def _text(doc: str) -> str:
    """The guide itself: its History section names what is gone."""
    return (ROOT / doc).read_text(encoding="utf-8").split("\n## History", 1)[0]


def _code_parts(text: str) -> Iterator[str]:
    """The lines of the code blocks of a document's text and its inline code."""
    blocks = text.split("```")
    for block in blocks[1::2]:
        yield from block.replace("\\\n", " ").splitlines()
    for prose in blocks[0::2]:
        yield from re.findall(r"`([^`\n]+)`", prose)


def _python_text(source: str) -> str:
    """The strings and the names of a Python file, without its comments and docstrings: a name only they hold is one the
    program does not use."""
    tree = ast.parse(source)
    docstrings = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            first = node.body[0] if node.body else None
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant):
                docstrings.add(first.value)
    found = [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and n not in docstrings]
    names = [n.id for n in ast.walk(tree) if isinstance(n, ast.Name)]
    return "\n".join([*(value for value in found if isinstance(value, str)), *names])


def _other_text(source: str) -> str:
    """The lines of a shell script or of the Compose file that do something: no comment, and no line that only hands a
    variable on under its own name (``X: ${X:-1}``), which reads nothing."""
    lines = [line for line in source.splitlines() if not line.lstrip().startswith("#")]
    return "\n".join(
        line for line in lines if not re.fullmatch(r"\s*(?:- )?(\w+)\s*[:=]\s*\"?\$\{\1\b[^}]*\}\"?\s*", line)
    )


def _program_text() -> str:
    files = [p for d in ("src", "dags", "scripts") for p in (ROOT / d).rglob("*") if p.suffix in (".py", ".sh", ".zsh")]
    return "\n".join(
        (_python_text if path.suffix == ".py" else _other_text)(path.read_text(encoding="utf-8"))
        for path in [*files, ROOT / "docker-compose.yml", ROOT / "install.sh"]
    )


@pytest.fixture(scope="module")
def program() -> str:
    return _program_text()


def _alerts() -> List[dict]:
    groups = yaml.safe_load((ROOT / "prometheus" / "alerts.yml").read_text(encoding="utf-8"))["groups"]
    return [rule for group in groups for rule in group["rules"] if "alert" in rule]


@pytest.mark.parametrize("doc", DOCS)
def test_a_setting_a_document_names_is_read(doc, program):
    """A setting nothing reads is set without any effect. One that only a test or ``.env.example`` still names is not
    read either."""
    lines = [line for line in _text(doc).splitlines() if not re.search(r"(are|is) (not|no longer) read", line)]
    named = set(re.findall(r"\b(?:EDGEGUARD|MISP|NEO4J)_[A-Z0-9_]*[A-Z0-9]\b(?![*_.])", "\n".join(lines)))
    assert named, "the document names settings"
    assert sorted(named - set(re.findall(r"\b[A-Z][A-Z0-9_]+\b", program))) == []


def test_every_setting_of_the_push_to_misp_is_in_the_tuning_guide():
    """Those the writer reads itself, and those ``config.py`` reads for it."""
    writer = _python_text((ROOT / "src" / "collectors" / "misp_writer.py").read_text(encoding="utf-8"))
    config = _python_text((ROOT / "src" / "config.py").read_text(encoding="utf-8"))
    read = set(re.findall(r"^EDGEGUARD_MISP_\w+$", writer, re.MULTILINE))
    read |= set(re.findall(r"^EDGEGUARD_MISP_(?:PUSH|REFRESH|BATCH|EVENT)_\w+$", config, re.MULTILINE))
    read.discard("EDGEGUARD_MISP_STRICT_PUSH_ACCOUNTING")  # how a push is counted, not how hard it presses MISP
    assert len(read) >= 8
    assert sorted(read - set(re.findall(r"EDGEGUARD_MISP_\w+", _text("docs/MISP_TUNING.md")))) == []


def test_the_runbook_and_the_alerts_name_each_other():
    """The alert's text sends the reader to the runbook, who searches it for the alert's name."""
    alerts = {rule["alert"]: str(rule["annotations"]) for rule in _alerts()}
    named = set(re.findall(r"\bEdgeGuard[A-Z]\w+", _text("docs/RUNBOOK.md")))
    named.discard("EdgeGuardPagingTest")  # sent by hand to test the pager
    assert sorted(named - set(alerts)) == [], "alerts that do not exist"
    sent = {name for name, text in alerts.items() if "RUNBOOK" in text}
    sent.discard("EdgeGuardDiskFree5Pct")  # names the section to read
    assert len(sent) > 10 and sorted(sent - named) == [], "alerts the runbook does not explain"


def test_a_log_marker_the_runbook_searches_for_is_logged(program):
    markers = set(re.findall(r"\[([A-Z][A-Z0-9]*(?:-[A-Z0-9]+)+)\]", _text("docs/RUNBOOK.md")))
    assert len(markers) > 20
    # the collectors put their own label before some, as in ``[%s-UPDATE]``
    assert sorted(m for m in markers if f"[{m}]" not in program and f"[%s-{m.split('-', 1)[1]}]" not in program) == []


def _edgeguard_commands() -> List[Tuple[str, str]]:
    """``(document, command)`` of every ``edgeguard ...`` command: its words and its options."""
    found: Set[Tuple[str, str]] = set()
    for doc in DOCS:
        for part in _code_parts(_text(doc)):
            for command in re.findall(r"(?:^|&& |\$ )(?:python3? src/edgeguard\.py|edgeguard) ([a-z-][^#|&;>]*)", part):
                found.add((doc, " ".join(command.split())))
    return sorted(found)


def _known_options(monkeypatch, capsys, words: List[str]) -> str:
    """The help of ``edgeguard <words>``; an unknown word ends the test."""
    import edgeguard

    monkeypatch.setattr(sys, "argv", ["edgeguard", *words, "--help"])
    with pytest.raises(SystemExit) as end:
        edgeguard.main()
    out = capsys.readouterr()
    assert end.value.code == 0, out.err
    return out.out


def test_an_edgeguard_command_in_the_docs_exists(monkeypatch, capsys):
    commands = _edgeguard_commands()
    assert len(commands) > 10
    for doc, command in commands:
        words = re.match(r"(?:[a-z][a-z0-9-]*(?: |$))*", command).group().split()
        usage = _known_options(monkeypatch, capsys, words)
        for option in re.findall(r"--[a-z][a-z-]*", command):
            assert option in usage, f"{doc}: edgeguard {command}"


@pytest.mark.parametrize("doc", DOCS)
def test_a_file_a_document_names_exists(doc):
    text = re.sub(r"`[^`]+`, which does not exist", "", _text(doc))
    named = set(re.findall(r"(?<![\w/.])(?:src|dags|scripts|docs|prometheus)/[\w/.-]+\.(?:py|sh|yml|md)\b", text))
    assert named and sorted(name for name in named if not (ROOT / name).is_file()) == []


def test_a_program_in_the_docs_has_the_options_it_is_called_with():
    """An option that never existed was documented as the way to send failed records again."""
    called = [
        (doc, *command)
        for doc in DOCS
        for part in _code_parts(_text(doc))
        for command in re.findall(r"python3? (?:-m )?((?:src|scripts)[./][\w./]+)([^#|&;>]*)", part)
    ]
    assert len(called) > 5
    for doc, program, arguments in called:
        path = ROOT / (program if program.endswith(".py") else program.replace(".", "/") + ".py")
        assert path.is_file(), f"{doc}: {program}"
        for option in re.findall(r"--[a-z][a-z-]*", arguments):
            assert f'"{option}"' in path.read_text(encoding="utf-8"), f"{doc}: {program} {option}"


def test_the_memory_check_s_help_names_its_guide(monkeypatch, capsys):
    (guide,) = re.findall(r"docs/\w+\.md", " ".join(_known_options(monkeypatch, capsys, ["doctor"]).split()))
    assert "Neo4j heap" in _text(guide)


def test_an_airflow_command_in_the_docs_exists():
    """The commands of an older Airflow are gone, for example the one that started its web server, or ``db init``."""
    parser = pytest.importorskip("airflow.cli.cli_parser").get_parser()

    def commands(of: argparse.ArgumentParser) -> dict:
        return next((a.choices for a in of._actions if isinstance(a, argparse._SubParsersAction)), {})

    named = set()
    for doc in DOCS:
        text = "\n".join(
            line for line in _text(doc).splitlines() if not re.search(r"has no `airflow |does not exist", line)
        )
        for part in _code_parts(text):
            part = re.sub(r"\bexec (?:-{1,2}\S+ )*(?:edgeguard_)?airflow ", "exec: ", part)
            found = re.findall(r"(?:^\s*|&& |: |\$ |['\"(])airflow ([a-z][\w-]*)(?: ([a-z][\w-]*))?", part)
            named |= {(doc, group, command) for group, command in found}
    assert len(named) > 5
    known = commands(parser)
    assert sorted(name for name in named if name[1] not in known) == []
    groups = {group: commands(known[group]) for _doc, group, _command in named}
    assert sorted(name for name in named if groups[name[1]] and name[2] not in groups[name[1]]) == []
