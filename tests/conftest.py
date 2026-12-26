"""Shared helpers. Each test runs the real command line, as a user does."""

import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

import pytest

PROGRAMS = Path(__file__).parent / "programs"
OPENS_PORT = shlex.join([sys.executable, str(PROGRAMS / "opens_port.py")])  # Not each system has `nc`.
ANSWERS = {0: "GOOD", 1: "BAD", 2: "STOP"}
# The made-up password, also as it looks inside base64.
PASSWORD = re.compile(r"Made-Up-[0-9a-f]{16}|TWFkZS1Vc|1hZGUtVX|NYWRlLVVw")


@dataclass
class Result:
    code: int
    out: str
    err: str

    @property
    def answer(self) -> str:
        return ANSWERS.get(self.code, f"exit {self.code}")

    @property
    def json(self) -> dict:
        return json.loads(self.out)


def program(name: str, *case: str) -> list[str]:
    return [sys.executable, str(PROGRAMS / f"{name}_client.py"), "{host}", "{port}", "{password}", *case]


@pytest.fixture
def decoyserver(tmp_path):
    """Run the tool, and check that it never prints the made-up password."""

    def run(protocol, command, *options, env=None, timeout=400):
        done = subprocess.run(
            [sys.executable, "-m", "decoyserver", protocol, *options, "--", *command],
            capture_output=True,
            text=True,
            timeout=timeout,
            env={**os.environ, "SEEN": str(tmp_path / "seen"), **(env or {})},
        )
        assert not PASSWORD.search(done.stdout + done.stderr), "the tool printed the password"
        return Result(done.returncode, done.stdout, done.stderr)

    return run


@pytest.fixture(scope="session")
def psql():
    path = shutil.which("psql")
    if path:
        version = subprocess.run([path, "--version"], capture_output=True, text=True).stdout
        if int(re.search(r"(\d+)", version)[1]) >= 17:  # The first one with sslnegotiation=direct.
            return path
    if os.environ.get("DECOYSERVER_NEED_ALL"):
        pytest.fail("this run must have psql 17 or newer")
    pytest.skip("needs psql 17 or newer")
