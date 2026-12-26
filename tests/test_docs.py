"""The documents say what the code and the survey say."""

import os
import re
import runpy
import subprocess
import sys
from pathlib import Path

import pytest
from conftest import PROGRAMS

import decoyserver
from decoyserver import cli
from decoyserver.conversation import Reached
from decoyserver.protocols import PROTOCOLS

ROOT = Path(__file__).resolve().parent.parent
PAGES = [ROOT / name for name in ("README.md", "SECURITY.md", "CONTRIBUTING.md", "survey/README.md")]
PAGES += sorted((ROOT / "docs").glob("*.md"))
TEXT = {page: page.read_text() for page in PAGES}
README = TEXT[ROOT / "README.md"]
GITHUB = re.compile(r"https://(?:github\.com|raw\.githubusercontent\.com)/xmpuspus/decoyserver/(\S*)")
PSYCOPG = f"""
import contextlib, subprocess, sys
from types import SimpleNamespace
from urllib.parse import urlsplit

@contextlib.contextmanager
def connect(url):
    at = urlsplit(url)
    habit = "strict" if at.query == "sslmode=verify-full" else "weak"  # As in the real psycopg.
    words = [sys.executable, {str(PROGRAMS / "postgres_client.py")!r}]
    words += [at.hostname, str(at.port), at.password, habit]
    yield SimpleNamespace(execute=lambda question: subprocess.run([*words, question], check=True))
"""


def survey(name):
    lines = (ROOT / "survey" / name).read_text().splitlines()[2:]
    return {line[:34].strip(): line[78:].split() for line in lines}


def test_one_version_everywhere():
    assert f"## {decoyserver.__version__}\n" in (ROOT / "CHANGELOG.md").read_text()
    for page, text in TEXT.items():
        assert set(re.findall(r"decoyserver==([\d.]+)", text)) <= {decoyserver.__version__}, page.name


@pytest.mark.parametrize("page", PAGES, ids=lambda page: page.name)
def test_links_to_this_repo_work(page):
    targets = [
        (page.parent / target.split("#")[0], target)
        for target in re.findall(r"\]\((?!https?:|#)([^)]+)\)", TEXT[page])
    ]
    for path in re.findall(r"\((https://\S+?)\)", TEXT[page]):
        inside = re.fullmatch(GITHUB, path)
        if inside and re.match(r"(blob/|tree/)?main/", inside[1]):
            target = re.sub(r"^(blob/|tree/)?main/", "", inside[1])
            targets.append((ROOT / target.split("#")[0], target))
    for path, target in targets:
        assert path.exists(), target
        if "#" in target:
            headings = re.findall(r"^#+ (.+)$", path.read_text(), re.M)
            anchors = {re.sub(r"[^\w\- ]", "", heading.lower()).replace(" ", "-") for heading in headings}
            assert target.split("#")[1] in anchors, target


def test_the_app_table_matches_the_survey():
    measured = survey("apps.txt")
    rows = re.findall(r"^\| ([\w ]+) \| (?:`\S+`|none) \| (Yes|No)\b(.*) \|$", README, re.M)
    assert len(rows) == len(measured) == 9
    for app, got, detail in rows:
        answer, *cells = " ".join(measured[app.lower()]).split(" ", 1)
        assert (answer == "BAD") == (got == "Yes"), app
        assert ("PASSWORD" in cells[0]) == (got == "Yes"), app
        assert ("PASSWORD, plain" in cells[0]) == ("plain text" in detail), app
        assert ("PASSWORD, conn 2" in cells[0]) == ("second connection" in detail), app
    assert sum(got == "Yes" for _, got, _ in rows) == 8
    assert "## Eight of nine popular apps" in README


def test_the_library_survey_matches_the_fixes_page():
    measured = survey("libraries.txt")
    assert f"{len(measured)} setups" in TEXT[ROOT / "survey/README.md"]
    assert all(row[0] == "GOOD" for name, row in measured.items() if name.endswith("-fixed"))
    assert all(row[0] == "BAD" for name, row in measured.items() if name.endswith("-default"))
    assert [name for name, row in measured.items() if row[0] == "STOP"] == ["java-pg-ssl-true"]
    assert measured["node-pg-require"][0] == "GOOD"
    assert measured["node-pg-require-libpq"][0] == "BAD"


def test_the_survey_goes_on_if_one_test_cannot_start():
    """The report then has only an answer and a reason."""
    runner = runpy.run_path(str(ROOT / "survey/run.py"))
    row = runner["Row"]("some-app", "sslmode=require", "postgres", "")
    text = runner["line"](row, {"answer": "STOP", "protocol": "postgres", "reason": "the port is in use"})
    assert text.split() == ["some-app", "sslmode=require", "STOP", "-", "-", "-"]


@pytest.mark.parametrize("page", ["docs/usage.md", "docs/ci.md"])
def test_the_documented_pytest_example_works(page, tmp_path):
    """It runs as it is on the page. A small strict client stands in for psycopg."""
    script = re.search(r"```python\n(# connect\.py\n.*?)```", TEXT[ROOT / "docs/usage.md"], re.S)
    test = re.search(r"```python\n((?:(?!```).)*def test_.*?)```", TEXT[ROOT / page], re.S)
    (tmp_path / "connect.py").write_text(script[1])
    (tmp_path / "test_app.py").write_text(test[1])
    (tmp_path / "psycopg.py").write_text(PSYCOPG)
    done = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "test_app.py"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        env={**os.environ, "DATABASE_URL": "postgresql://app:My-Real-One@127.0.0.1:9/real"},
    )
    assert done.returncode == 0, done.stdout
    assert "1 passed" in done.stdout


def test_every_option_is_documented():
    usage = TEXT[ROOT / "docs/usage.md"]
    shown = subprocess.run(
        [sys.executable, "-m", "decoyserver", "--help"], capture_output=True, text=True
    ).stdout
    options = set(re.findall(r"--[a-z][a-z-]+", shown.split("examples:")[0])) - {"--help"}
    assert options == set(re.findall(r"^\| `(--[a-z-]+)", usage, re.M))
    for reached in Reached:
        assert f"`{reached.name.lower().replace('_', '-')}`" in usage


@pytest.mark.parametrize("page", PAGES, ids=lambda page: page.name)
def test_documented_commands_are_valid(page):
    for line in re.findall(r"decoyserver(?:==[\d.]+)? ((?:postgres|mysql|smtp)\b[^`\n]*)", TEXT[page]):
        options, dashes, command = line.partition(" --")
        while dashes and not command.startswith((" ", "\n")) and command:
            more, dashes, command = command.partition(" --")
            options += " --" + more
        assert dashes, f"{line} does not have --"
        parsed, _ = cli._parse([*options.split(), "--", "true"])
        assert parsed.protocol in PROTOCOLS
