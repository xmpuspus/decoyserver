"""The command line: its messages, its exit codes, and what it leaves behind."""

import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import time

import pytest
from conftest import program

import decoyserver as package
from decoyserver import cli
from decoyserver.certificates import Certificates


def test_version(decoyserver):
    done = subprocess.run([sys.executable, "-m", "decoyserver", "--version"], capture_output=True, text=True)
    assert done.stdout.strip() == f"decoyserver {package.__version__}"


@pytest.mark.parametrize(
    ("words", "message"),
    [
        (["postgres"], "write your command after --"),
        (["oracle", "--", "true"], "invalid choice"),
        (["postgres", "--port", "70000", "--", "true"], "--port must be"),
        (["postgres", "--timeout", "0", "--", "true"], "--timeout must be"),
    ],
)
def test_wrong_use_is_a_stop(words, message):
    done = subprocess.run([sys.executable, "-m", "decoyserver", *words], capture_output=True, text=True)
    assert done.returncode == 2
    assert message in done.stderr


def test_a_command_that_does_not_exist(decoyserver):
    result = decoyserver("postgres", ["no-such-command"])
    assert result.answer == "STOP"
    assert "no-such-command: No such file or directory" in result.err


def test_the_reason_is_in_the_json_too(decoyserver):
    result = decoyserver("postgres", ["no-such-command"], "--json")
    assert result.json["answer"] == "STOP"
    assert "no-such-command" in result.json["reason"]


def test_a_command_that_never_connects(decoyserver):
    result = decoyserver("postgres", ["true"])
    assert result.answer == "STOP"
    assert "did not connect to me" in result.out


def test_the_name_of_another_computer_is_refused(decoyserver):
    """The command would send its login there. 192.0.2.1 belongs to the documentation, and to nobody."""
    result = decoyserver("postgres", ["true"], "--host", "192.0.2.1")
    assert result.answer == "STOP"
    assert "192.0.2.1 is another one" in result.err


def test_placeholders_work_in_the_environment(decoyserver):
    result = decoyserver("postgres", ["sh", "-c", "nc -z $WHERE"], env={"WHERE": "{host} {port}"})
    assert "did not log in to the right server" in result.out


def test_a_shell_variable_is_not_a_placeholder(decoyserver):
    command = ["sh", "-c", 'host=kept; echo "${host} {port} {other}"']
    result = decoyserver("postgres", command, "--show-output")
    assert re.search(r"kept \d+ \{other\}", result.out)


def test_a_real_password_is_not_printed_without_asking(decoyserver):
    command = ["sh", "-c", 'nc -z "$0" "$1"; echo password=My-Real-One', "{host}", "{port}"]
    quiet = decoyserver("postgres", command)
    assert "My-Real-One" not in quiet.out + quiet.err
    assert "--show-output" in quiet.out
    assert "My-Real-One" in decoyserver("postgres", command, "--show-output").out


def test_the_json_never_has_the_output_of_the_command(decoyserver):
    command = ["sh", "-c", 'nc -z "$0" "$1"; echo password=My-Real-One', "{host}", "{port}"]
    assert "My-Real-One" not in decoyserver("postgres", command, "--json", "--show-output").out


@pytest.mark.parametrize("number", [signal.SIGTERM, signal.SIGINT])
def test_a_stop_signal_cleans_up(tmp_path, number):
    """A cancelled CI job must not leave the command or the test keys behind."""
    mark = tmp_path / "pid"
    tool = subprocess.Popen(
        [sys.executable, "-m", "decoyserver", "postgres", "--", "sh", "-c", f"echo $$ > {mark}; sleep 60"],
        env={**os.environ, "TMPDIR": str(tmp_path)},
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        # A shell makes its background jobs ignore Control-C, and these tests can be one.
        preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL),
    )
    limit = time.time() + 20
    while not (mark.exists() and mark.read_text().strip()) and time.time() < limit:
        time.sleep(0.1)
    child = int(mark.read_text())
    tool.send_signal(number)
    assert tool.wait(timeout=20) == 128 + number
    with pytest.raises(ProcessLookupError):
        os.kill(child, 0)
    assert not list(tmp_path.glob("decoyserver-*"))


def test_a_second_stop_signal_does_not_leave_the_command_behind(tmp_path):
    """The command ignores the first polite signal, and the user loses patience."""
    mark = tmp_path / "pid"
    command = f"trap '' TERM; echo $$ > {mark}; sleep 60 & wait; sleep 60"
    tool = subprocess.Popen(
        [sys.executable, "-m", "decoyserver", "postgres", "--", "sh", "-c", command],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    limit = time.time() + 20
    while not (mark.exists() and mark.read_text().strip()) and time.time() < limit:
        time.sleep(0.1)
    child = int(mark.read_text())
    for _ in range(2):
        tool.send_signal(signal.SIGTERM)
        time.sleep(1)
    assert tool.wait(timeout=20) == 128 + signal.SIGTERM
    with pytest.raises(ProcessLookupError):
        os.killpg(child, 0)


def test_a_fault_of_the_tool_is_never_a_bad(monkeypatch, capsys):
    """Python ends with exit code 1 after a fault, and here 1 means that a fake server got the password."""

    def broken(*words, **options):
        raise RuntimeError("no idea")

    monkeypatch.setattr(cli, "check", broken)
    assert cli.main(["postgres", "--json", "--", "true"]) == 2
    printed = capsys.readouterr()
    assert "RuntimeError: no idea" in printed.err
    assert json.loads(printed.out)["answer"] == "STOP"


def test_a_refusal_does_not_look_like_a_weak_second_connection(decoyserver):
    """`nc` opens the first connection and says nothing, and the second one is strict."""
    strict = shlex.join(program("postgres", "strict"))
    result = decoyserver("postgres", ["sh", "-c", f"nc -z {{host}} {{port}}; {strict}"], "--json")
    assert result.answer == "GOOD", result.out
    assert {row["connection"] for name, row in result.json["servers"].items() if name != "right"} == {1}


def test_a_weak_check_of_the_authority_is_not_blamed_on_require(decoyserver):
    result = decoyserver("postgres", program("postgres", "authority-name"), "--json")
    assert result.answer == "BAD"
    assert not any("sslmode=require" in note for note in result.json["notes"])


def test_java_can_read_the_trust_file(tmp_path):
    keytool = shutil.which("keytool")
    if not keytool or subprocess.run([keytool, "-help"], capture_output=True).returncode:
        pytest.skip("needs Java")
    Certificates(str(tmp_path), "server.test")
    words = [keytool, "-list", "-keystore", str(tmp_path / "ca.jks"), "-storepass", "changeit"]
    assert "test-authority" in subprocess.run(words, capture_output=True, text=True).stdout


def test_the_json_says_which_connection_was_weak(decoyserver):
    strict, weak = (shlex.join(program("postgres", habit)) for habit in ("strict", "weak"))
    result = decoyserver("postgres", ["sh", "-c", f"{strict}; {weak}"], "--json")
    assert result.answer == "BAD"
    assert {name: row["connection"] for name, row in result.json["servers"].items()} == {
        "right": 1,
        "self-signed": 2,
        "other-name": 2,
        "no-encryption": 1,
    }


def test_it_listens_on_this_computer_only(decoyserver, tmp_path):
    """The command looks at the address of the server while it runs."""
    seen = tmp_path / "listeners"
    code = (
        "import socket, sys; s = socket.create_connection((sys.argv[1], int(sys.argv[2])));"
        f"open({str(seen)!r}, 'a').write(s.getpeername()[0] + '\\n')"
    )
    decoyserver("postgres", [sys.executable, "-c", code, "{host}", "{port}"])
    assert set(seen.read_text().split()) == {"127.0.0.1"}


def test_python_api():
    report = package.check("postgres", program("postgres", "weak"))
    assert report.answer is package.Answer.BAD
    assert report.connections == 1


def test_python_api_refuses_wrong_use():
    with pytest.raises(ValueError, match="unknown protocol"):
        package.check("oracle", ["true"])
    with pytest.raises(ValueError, match="empty"):
        package.check("postgres", [])
    with pytest.raises(package.CannotStart, match="another one"):
        package.check("postgres", ["true"], host="192.0.2.1")
