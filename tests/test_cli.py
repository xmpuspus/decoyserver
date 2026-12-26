"""The command line: its messages, its exit codes, and what it leaves behind."""

import contextlib
import errno
import json
import os
import re
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import time
import traceback
from pathlib import Path

import pytest
from conftest import OPENS_PORT, PROGRAMS, program

import decoyserver as package
from decoyserver import cli, runner, verdict
from decoyserver.certificates import Certificates
from decoyserver.conversation import Reached, Server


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
        (["postgres", "--timeout", "inf", "--", "true"], "--timeout must be"),
        (["postgres", "--timeout", "nan", "--", "true"], "--timeout must be"),
        (["postgres", "--timeout", "3601", "--", "true"], "--timeout must be"),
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


@pytest.mark.parametrize("options", [[], ["--json"]])
def test_a_program_that_does_not_start_is_shown_as_the_user_wrote_it(decoyserver, options):
    """Its real path has the made-up password in it. The fixture `decoyserver` looks for that password."""
    result = decoyserver("postgres", ["/dev/null/{password}"], *options)
    assert result.answer == "STOP"
    assert "/dev/null/{password}: Not a directory" in result.out + result.err


def test_a_command_that_never_connects(decoyserver):
    result = decoyserver("postgres", ["true"])
    assert result.answer == "STOP"
    assert "did not connect to me" in result.out


def test_the_name_of_another_computer_is_refused(decoyserver):
    """The command would send its login there. 192.0.2.1 belongs to the documentation, and to nobody."""
    result = decoyserver("postgres", ["true"], "--host", "192.0.2.1")
    assert result.answer == "STOP"
    assert "192.0.2.1 is another one" in result.err


@pytest.mark.parametrize("host", ["::1", "127.0.0.2"])
def test_an_address_where_the_servers_do_not_answer_is_refused(decoyserver, host):
    result = decoyserver("postgres", ["true"], "--host", host)
    assert result.answer == "STOP"
    assert f"--host must lead to 127.0.0.1, and {host} leads to {host}." in result.err


@pytest.mark.parametrize("host", ["", "two words", "app@db.example", "a..b", "x" * 64])
def test_a_host_that_is_not_a_name_is_refused(decoyserver, host):
    result = decoyserver("postgres", ["true"], f"--host={host}")
    assert result.answer == "STOP"
    assert "is not a name" in result.err


@pytest.fixture
def lookup(monkeypatch):
    """The name service of this computer gives this error or this address."""

    def answer(result):
        def getaddrinfo(host, *words, **options):
            if isinstance(result, Exception):
                raise result
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (result, 0))]

        monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)

    return answer


def test_a_name_service_that_fails_for_now_is_a_stop(lookup):
    """The next lookup, by the command, can lead to another computer."""
    lookup(socket.gaierror(socket.EAI_AGAIN, "temporary failure"))
    with pytest.raises(package.CannotStart, match=r"look up the name db\.example now"):
        package.check("postgres", ["true"], host="db.example")


def test_a_name_that_only_a_container_knows_is_fine(lookup):
    lookup(socket.gaierror(socket.EAI_NONAME, "no such name"))
    assert "did not connect to me" in package.check("postgres", ["true"], host="db.test").reason


def test_the_docker_name_of_this_computer_is_fine_with_each_address(lookup):
    """Docker Desktop writes the address of this computer in the local network into its list of names."""
    lookup("192.168.1.20")
    assert "did not connect to me" in package.check("postgres", ["true"], host="host.docker.internal").reason


def test_placeholders_work_in_the_environment(decoyserver):
    result = decoyserver("postgres", ["sh", "-c", f"{OPENS_PORT} $WHERE"], env={"WHERE": "{host} {port}"})
    assert "did not log in to the right server" in result.out


@pytest.mark.parametrize(
    ("command", "problem"),
    [
        (f"{OPENS_PORT} {{host}} {{port}}; sleep 60", "did not log in to the right server"),
        ("sleep 60", "did not connect to me"),
    ],
)
def test_a_slow_command_gets_advice_about_the_time_limit(decoyserver, command, problem):
    """The start of a program or the look-up of a name can take longer than the limit."""
    result = decoyserver("postgres", ["sh", "-c", command], "--timeout", "2", "--json")
    assert result.answer == "STOP"
    assert problem in result.json["reason"]
    assert "the limit of 2 seconds. If it is only slow, set a higher --timeout." in result.json["reason"]
    quick = decoyserver("postgres", ["sh", "-c", command.replace("sleep 60", "true")], "--json")
    assert problem in quick.json["reason"]
    assert "--timeout" not in quick.json["reason"]


def test_a_shell_variable_is_not_a_placeholder(decoyserver):
    command = ["sh", "-c", 'host=kept; echo "${host} {port} {other}"']
    result = decoyserver("postgres", command, "--show-output")
    assert re.search(r"kept \d+ \{other\}", result.out)


def test_a_real_password_is_not_printed_without_asking(decoyserver):
    command = ["sh", "-c", f'{OPENS_PORT} "$0" "$1"; echo password=My-Real-One', "{host}", "{port}"]
    quiet = decoyserver("postgres", command)
    assert "My-Real-One" not in quiet.out + quiet.err
    assert "--show-output" in quiet.out
    assert "My-Real-One" in decoyserver("postgres", command, "--show-output").out


def test_the_json_never_has_the_output_of_the_command(decoyserver):
    command = ["sh", "-c", f'{OPENS_PORT} "$0" "$1"; echo password=My-Real-One', "{host}", "{port}"]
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


@pytest.mark.parametrize("number", [signal.SIGTERM, signal.SIGINT])
def test_a_stop_signal_during_the_start_cleans_up(tmp_path, number):
    mark = tmp_path / "pid"
    words = [sys.executable, str(PROGRAMS / "early_signal.py"), str(int(number)), str(mark)]
    done = subprocess.run(words, env={**os.environ, "TMPDIR": str(tmp_path)}, capture_output=True, timeout=30)
    child = int(mark.read_text())
    try:
        assert done.returncode == 128 + number
        with pytest.raises(ProcessLookupError):
            os.kill(child, 0)
    finally:
        with contextlib.suppress(ProcessLookupError):
            os.kill(child, signal.SIGKILL)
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


@pytest.mark.parametrize(
    ("step", "comes_first"),
    [("_wait", True), ("_end_with", True), ("_end_with", False), ("_stop_command", False)],
)
def test_an_interrupted_check_leaves_nothing_behind(monkeypatch, step, comes_first):
    """A Python program can catch Control-C, and start a second check on the same port."""
    with socket.create_server(("127.0.0.1", 0)) as door:
        port = door.getsockname()[1]
    real = getattr(runner.Run, step)
    children = []

    def interrupted(run, *words):
        if children:
            return real(run, *words)
        children.append(run._child)
        if not comes_first:
            real(run, *words)
        raise KeyboardInterrupt

    monkeypatch.setattr(runner.Run, step, interrupted)
    with pytest.raises(KeyboardInterrupt):
        package.check("postgres", ["sleep", "60"], port=port, timeout=1)
    assert children[0].returncode is not None
    socket.create_server(("127.0.0.1", port)).close()


def test_a_fault_of_the_tool_is_never_a_bad(monkeypatch, capsys):
    """Python ends with exit code 1 after a fault, and here 1 means that a fake server got the password."""

    def broken(*words, **options):
        raise RuntimeError("no idea")

    monkeypatch.setattr(cli, "check", broken)
    assert cli.main(["postgres", "--json", "--", "true"]) == 2
    printed = capsys.readouterr()
    assert "RuntimeError: no idea" in printed.err
    assert json.loads(printed.out)["answer"] == "STOP"


def test_a_fault_in_the_printed_report_is_never_a_bad(monkeypatch, capsys):
    monkeypatch.setattr(cli, "_print", lambda *words: 1 / 0)
    assert cli.main(["postgres", "--", "true"]) == 2
    assert "decoyserver has a fault" in capsys.readouterr().err


def test_letters_that_the_terminal_cannot_show_do_not_change_the_answer(decoyserver):
    command = [sys.executable, "-c", r"import os; os.write(1, b'caf\xc3\xa9\n')"]
    result = decoyserver("postgres", command, "--show-output", env={"PYTHONIOENCODING": "ascii"})
    assert result.answer == "STOP"
    assert r"caf\xe9" in result.out


@pytest.mark.parametrize("unbuffered", ["", "1"])
@pytest.mark.parametrize("options", [[], ["--json"]])
def test_a_reader_that_goes_away_does_not_change_the_answer(options, unbuffered):
    """`decoyserver ... | head -1` closes the pipe before the report ends."""
    reader, writer = os.pipe()
    os.close(reader)
    tool = subprocess.run(
        [sys.executable, "-m", "decoyserver", "postgres", *options, "--", "true"],
        stdout=writer,
        stderr=subprocess.PIPE,
        text=True,
        env={**os.environ, "PYTHONUNBUFFERED": unbuffered},
    )
    os.close(writer)
    assert tool.returncode == 2
    assert not tool.stderr


@pytest.mark.parametrize("closed", [">&-", "2>&-", ">&- 2>&-"])
def test_closed_output_does_not_change_the_answer(closed):
    words = [sys.executable, "-m", "decoyserver", "postgres", "--", "true"]
    assert subprocess.run(["sh", "-c", f"{shlex.join(words)} {closed}"], capture_output=True).returncode == 2


@pytest.mark.parametrize("ps", ["#!/bin/sh\nexit 1\n", None])
def test_a_hidden_list_of_processes_is_a_stop(monkeypatch, tmp_path, ps):
    """The command can go on in the background, and the tool can't see it."""
    if ps:
        (tmp_path / "ps").write_text(ps)
        (tmp_path / "ps").chmod(0o755)
    monkeypatch.setattr(runner, "PROCESSES", tmp_path / "proc")
    with monkeypatch.context() as patch:
        patch.setenv("PATH", str(tmp_path))
        assert runner.is_in_a_process("Made-Up") is None

    monkeypatch.setattr(verdict, "is_in_a_process", lambda password: None)
    report = package.check("postgres", program("postgres", "strict"))
    assert report.answer is package.Answer.STOP
    assert "can't read the list of processes" in report.reason


@pytest.mark.parametrize(
    ("error", "is_mine", "started", "answer"),
    [
        (PermissionError, True, 200, None),
        (PermissionError, True, 50, False),  # It is older than this program, so the command didn't start it.
        (PermissionError, False, 200, False),
        (OSError(errno.ENOMEM, "no memory"), True, 200, None),
        (FileNotFoundError, True, 200, False),  # It ended a moment ago.
        (ProcessLookupError, True, 200, False),
    ],
)
def test_a_linux_process_that_hides_its_files(monkeypatch, tmp_path, error, is_mine, started, answer):
    for name, start in (("self", 100), ("77", started)):
        (tmp_path / name).mkdir()
        # Linux cuts a long name after 15 bytes, so it can end with half a letter.
        (tmp_path / name / "stat").write_bytes(b"77 (a) b\xc3) S %s%d 0 0" % (b"0 " * 18, start))
        for file in ("environ", "cmdline"):
            (tmp_path / name / file).write_bytes(b"")
    read = Path.read_bytes

    def hidden(path):
        if path.parent.name == "77":
            raise error
        return read(path)

    monkeypatch.setattr(runner, "PROCESSES", tmp_path)
    monkeypatch.setattr(Path, "read_bytes", hidden)
    user = os.geteuid()
    monkeypatch.setattr(os, "geteuid", lambda: user if is_mine else user + 1)
    assert runner.is_in_a_process("Made-Up") is answer


@pytest.mark.parametrize(
    ("environment", "later", "answer"),
    [
        (b"A=1", "77", False),
        (b"A=Made-Up", "77", True),
        (b"A=Made-Up", "78", True),  # It ends before the next look, and a child of it goes on.
        (b"A=1", "gone", None),  # The list is empty, and that is a fault.
    ],
)
def test_a_linux_process_that_starts_at_this_moment(monkeypatch, tmp_path, environment, later, answer):
    """Linux hides the files of a program for a moment while it starts."""
    for name in ("self", "77"):
        (tmp_path / name).mkdir()
        (tmp_path / name / "stat").write_text(f"77 (a) S {'0 ' * 18}100 0 0")
        (tmp_path / name / "environ").write_bytes(environment)
        (tmp_path / name / "cmdline").write_bytes(b"")
    read, looks = Path.read_bytes, []

    def hidden_at_first(path):
        looks.append(path)
        if len(looks) == 2:
            (tmp_path / "77").rename(tmp_path / later)
        if len(looks) <= 8:  # It hides its two files for four looks.
            raise PermissionError
        return read(path)

    monkeypatch.setattr(runner, "PROCESSES", tmp_path)
    monkeypatch.setattr(Path, "read_bytes", hidden_at_first)
    assert runner.is_in_a_process("Made-Up") is answer


def test_a_password_that_arrives_during_the_look_at_the_processes(monkeypatch):
    """The look can take a second, and the fake servers still listen then."""
    runs, play = [], runner.Run.play

    def played(run):
        runs.append(run)
        play(run)

    def look(password):
        fake = next(run for run in runs if run.server is Server.SELF_SIGNED)
        fake.own_conversations[0].reached = Reached.PASSWORD
        return False

    monkeypatch.setattr(runner.Run, "play", played)
    monkeypatch.setattr(verdict, "is_in_a_process", look)
    assert package.check("postgres", program("postgres", "strict")).answer is package.Answer.BAD


@pytest.mark.parametrize("protocol", ["postgres", "mysql"])
def test_a_refusal_does_not_look_like_a_weak_second_connection(decoyserver, protocol):
    """The first connection says nothing, and the second one is strict."""
    strict = shlex.join(program(protocol, "strict"))
    result = decoyserver(protocol, ["sh", "-c", f"{OPENS_PORT} {{host}} {{port}}; {strict}"], "--json")
    assert result.answer == "GOOD", result.out
    assert {row["connection"] for name, row in result.json["servers"].items() if name != "right"} == {1}


def test_a_second_connection_that_does_not_come_back_is_a_stop(decoyserver):
    """The two last runs offer no encryption to the second connection, and the command does not open it."""
    strict = shlex.join(program("mysql", "strict"))
    count = 'echo run >> "$SEEN"; test $(wc -l < "$SEEN") -gt 11'
    command = ["sh", "-c", f"{OPENS_PORT} {{host}} {{port}}; {count} || {strict}"]
    result = decoyserver("mysql", command, "--json")
    assert result.json["runs"] == 13
    assert result.answer == "STOP"
    assert "did not connect to the fake server without encryption" in result.json["reason"]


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


def test_it_listens_on_this_computer_only(monkeypatch):
    """A connection to 127.0.0.1 also works if the server listens everywhere, so look at the server."""
    listeners = []
    listen = socket.socket.listen

    def note(door, *words):
        listeners.append(door.getsockname()[0])
        listen(door, *words)

    monkeypatch.setattr(socket.socket, "listen", note)
    package.check("postgres", ["true"])
    assert set(listeners) == {"127.0.0.1"}


def test_python_api():
    report = package.check("postgres", program("postgres", "weak"))
    assert report.answer is package.Answer.BAD
    assert report.connections == 1


def test_a_failed_test_does_not_print_the_output_of_the_command():
    """pytest shows the whole report after `assert report.answer is Answer.GOOD`."""
    report = package.check("postgres", ["echo", "password=My-Real-One"])
    assert report.last_lines == ("password=My-Real-One",)
    assert "My-Real-One" not in repr(report)


def test_a_long_line_of_output_does_not_fill_the_memory():
    report = package.check("postgres", [sys.executable, "-c", "print('x' * 25_000)"])
    assert [len(line) for line in report.last_lines] == [10_000, 10_000, 5_000]


def test_the_log_of_a_test_does_not_get_the_password():
    with pytest.raises(package.CannotStart) as error:
        package.check("postgres", ["/dev/null/{password}"])
    assert "Made-Up" not in "".join(traceback.format_exception(error.value))


def test_python_api_refuses_wrong_use():
    with pytest.raises(ValueError, match="unknown protocol"):
        package.check("oracle", ["true"])
    with pytest.raises(ValueError, match="empty"):
        package.check("postgres", [])
    with pytest.raises(package.CannotStart, match="another one"):
        package.check("postgres", ["true"], host="192.0.2.1")
    for timeout in (0, float("inf"), float("nan"), 3601):
        with pytest.raises(ValueError, match="timeout must be"):
            package.check("postgres", ["true"], timeout=timeout)
    for port in (-1, 65536):
        with pytest.raises(ValueError, match="port must be"):
            package.check("postgres", ["true"], port=port)
