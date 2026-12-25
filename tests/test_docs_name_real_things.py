"""The operator documents name commands, settings, alerts, log markers and containers. Each name is checked against
the code it comes from, so a renamed or removed one cannot stay in the text an operator follows."""

from __future__ import annotations

import argparse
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


def _code_parts(doc: str) -> Iterator[str]:
    """The lines of the code blocks of a document and its inline code."""
    blocks = _text(doc).split("```")
    for block in blocks[1::2]:
        yield from block.replace("\\\n", " ").splitlines()
    for prose in blocks[0::2]:
        yield from re.findall(r"`([^`\n]+)`", prose)


def _program_text() -> str:
    files = [p for d in ("src", "dags", "scripts") for p in (ROOT / d).rglob("*") if p.suffix in (".py", ".sh", ".zsh")]
    return "\n".join(p.read_text(encoding="utf-8") for p in [*files, ROOT / "docker-compose.yml", ROOT / "install.sh"])


@pytest.fixture(scope="module")
def program() -> str:
    return _program_text()


def _alerts() -> List[dict]:
    groups = yaml.safe_load((ROOT / "prometheus" / "alerts.yml").read_text(encoding="utf-8"))["groups"]
    return [rule for group in groups for rule in group["rules"] if "alert" in rule]


@pytest.mark.parametrize("doc", DOCS)
def test_a_setting_a_document_names_is_read(doc, program):
    """A setting nothing reads is set without any effect, and nothing tells the operator."""
    lines = [line for line in _text(doc).splitlines() if not re.search(r"(are|is) (not|no longer) read", line)]
    named = set(re.findall(r"\b(?:EDGEGUARD|MISP|NEO4J)_[A-Z0-9_]*[A-Z0-9]\b(?![*_.])", "\n".join(lines)))
    assert named, "the document names settings"
    assert sorted(name for name in named if not re.search(rf"\b{name}\b", program)) == []


def test_every_setting_of_the_push_to_misp_is_in_the_tuning_guide():
    writer = (ROOT / "src" / "collectors" / "misp_writer.py").read_text(encoding="utf-8")
    read = set(re.findall(r'"(EDGEGUARD_MISP_\w+)"', writer))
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
    assert sorted(m for m in markers if m not in program and f"[%s-{m.split('-', 1)[1]}]" not in program) == []


@pytest.mark.parametrize("doc", DOCS)
def test_a_container_a_command_names_is_in_the_stack(doc):
    services = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))["services"].values()
    names = {service.get("container_name") for service in services}
    docker = r"\bdocker (?:logs|exec|restart|inspect|stop|start)(?: -{1,2}[\w=-]+)* (edgeguard[\w-]*)"
    assert {name for part in _code_parts(doc) for name in re.findall(docker, part)} <= names


def _edgeguard_commands() -> List[Tuple[str, str]]:
    """``(document, command)`` of every ``edgeguard ...`` command: its words and its options."""
    found: Set[Tuple[str, str]] = set()
    for doc in DOCS:
        for part in _code_parts(doc):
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
        for part in _code_parts(doc)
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
    """The commands of an older Airflow are gone, for example the one that started its web server."""
    parser = pytest.importorskip("airflow.cli.cli_parser").get_parser()
    known = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction)).choices
    named = set()
    for doc in DOCS:
        for part in _code_parts(doc):
            part = re.sub(r"\bexec (?:-{1,2}\S+ )*(?:edgeguard_)?airflow ", "exec: ", part)
            named |= {(doc, c) for c in re.findall(r"(?:^\s*|&& |: |\$ |['\"(])airflow ([a-z][\w-]*)", part)}
    assert len(named) > 5
    assert sorted((doc, command) for doc, command in named if command not in known) == []
