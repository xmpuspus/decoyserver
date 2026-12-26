"""Runs the command one time, and answers its connections on 127.0.0.1."""

from __future__ import annotations

import base64
import contextlib
import os
import re
import secrets
import signal
import socket
import subprocess
import threading
import time
from collections import deque
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path

from decoyserver.certificates import Certificates
from decoyserver.conversation import Attempt, Conversation, Reached, Server
from decoyserver.protocols import Protocol

LOOPBACK = "127.0.0.1"
USER, DATABASE = "app", "db"
LAST_LINES = 3
LONGEST_LINE = 10_000  # A command can print a whole file on one line.
QUIET_SECONDS = 1  # A program can leave a child behind that connects a moment later.
SECONDS_TO_STOP = 5
STOP_SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
PROCESSES = Path("/proc")  # Linux shows its processes here. On macOS, `ps` shows them.
START_TIME = 19  # The place in `/proc/PID/stat`, counted after the name of the program.
LOOKS = 5  # Linux hides the files of each program for a moment while it starts. Look at all of them again.


@dataclass(frozen=True)
class Lab:
    """What all runs of one check share."""

    protocol: Protocol
    command: Sequence[str]
    certificates: Certificates
    host: str
    port: int
    timeout: float
    password: str = field(default_factory=lambda: f"Made-Up-{secrets.token_hex(8)}")

    def fill(self, text: str, port: int) -> str:
        """Replace {url}, {host} and the other placeholders. `${host}` belongs to the shell, so it stays."""
        values = {
            "url": self.protocol.url(USER, self.password, self.host, port, DATABASE),
            "host": self.host,
            "port": str(port),
            "user": USER,
            "password": self.password,
            "db": DATABASE,
            "ca": str(self.certificates.authority),
        }
        return re.sub(r"(?<!\$)\{(\w+)\}", lambda match: values.get(match[1], match[0]), text)

    def shows_password(self, line: bytes) -> bool:
        """True if the line has the made-up password, also inside base64."""
        password = self.password.encode()
        shifted = (base64.b64encode(bytes(shift) + password)[4:24] for shift in range(3))
        return any(form in line for form in (password, *shifted))


class Run:
    """The first `attempt.after` connections get the right server, and the later ones get `attempt.server`."""

    def __init__(self, lab: Lab, attempt: Attempt, right_login: int) -> None:
        self.lab = lab
        self.attempt = attempt
        self.server = attempt.server
        self.conversations: list[Conversation] = []
        self.ended_at = 0.0  # Stays 0 if the command still ran at the time limit.
        self._right = Attempt(Server.RIGHT, login=right_login)
        self._lines: deque[bytes] = deque(maxlen=LAST_LINES)
        self._open = True
        self._listener = socket.create_server((LOOPBACK, lab.port), backlog=64)
        self._listener.settimeout(0.2)

    def play(self) -> None:
        """Control-C can end this at each moment. The caller has the run already, and closes it."""
        try:
            self._start()
            self._wait()
        finally:
            if hasattr(self, "_child"):  # The command started.
                self._stop_command()

    @property
    def reached(self) -> Reached:
        return max((talk.reached for talk in self.own_conversations), default=Reached.NOTHING)

    @property
    def own_conversations(self) -> list[Conversation]:
        return [talk for talk in self.conversations if talk.server is self.server]

    @property
    def exit_code(self) -> int | None:
        return self._child.returncode

    @property
    def last_lines(self) -> tuple[str, ...]:
        return tuple(
            "[a line with the password]"
            if self.lab.shows_password(line)
            else line.decode(errors="replace").rstrip()
            for line in self._lines
        )

    def close(self) -> None:
        self._open = False
        with contextlib.suppress(OSError):  # On Linux, a thread in accept() keeps the port after close().
            self._listener.shutdown(socket.SHUT_RDWR)
        self._listener.close()
        for talk in self.conversations:
            talk.close()

    def _start(self) -> None:
        port = self._listener.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()
        environment = {name: self.lab.fill(value, port) for name, value in os.environ.items()}
        if self.attempt.trusted:
            environment |= self.lab.certificates.trust
        with _stop_signals_wait():
            self._child = subprocess.Popen(
                [self.lab.fill(word, port) for word in self.lab.command],
                env=environment,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
            self._reader = threading.Thread(target=self._read_output, daemon=True)
            self._reader.start()

    def _read_output(self) -> None:
        assert self._child.stdout is not None
        with self._child.stdout as output:
            self._lines.extend(iter(lambda: output.readline(LONGEST_LINE), b""))

    def _accept(self) -> None:
        while self._open:
            try:
                sock = self._listener.accept()[0]
            except OSError:  # Nobody came in time, or the command hung up before this.
                continue
            right_first = len(self.conversations) < self.attempt.after
            self.conversations.append(
                Conversation(
                    sock,
                    self._right if right_first else self.attempt,
                    self.lab.certificates,
                    self.lab.password,
                    self.lab.protocol.speak,
                )
            )

    def _wait(self) -> None:
        """Wait until the command and its connections end, or a fake server has the password."""
        limit = time.time() + self.lab.timeout
        gone_at = 0.0
        while time.time() < limit:
            if self.server is not Server.RIGHT and self.reached is Reached.PASSWORD:
                return
            time.sleep(0.1)
            if not gone_at and not self._runs():
                gone_at = time.time()
            quiet = gone_at and time.time() > gone_at + QUIET_SECONDS
            if quiet and all(talk.closed for talk in self.conversations):
                self.ended_at = gone_at
                return

    def _runs(self, send: int = 0) -> bool:
        """True if the command, a child of it, or a holder of its output still runs."""
        self._child.poll()
        try:
            os.killpg(self._child.pid, send)
        except (ProcessLookupError, PermissionError):
            return self._reader.is_alive()
        return True

    def _stop_command(self) -> None:
        try:
            self._end_with(signal.SIGTERM)
        finally:  # A second Control-C ends that wait, and the command must end too.
            self._end_with(signal.SIGKILL)

    def _end_with(self, stop: signal.Signals) -> None:
        limit = time.time() + SECONDS_TO_STOP
        running = self._runs(stop)
        while running and time.time() < limit:
            time.sleep(0.05)
            running = self._runs()


@contextlib.contextmanager
def _stop_signals_wait() -> Iterator[None]:
    """Without this, a signal can come after the command starts, and before its process number is known."""
    came: list[int] = []
    # Python runs its handlers only in the main thread, and lets only that thread change them.
    is_main = threading.current_thread() is threading.main_thread()
    handlers = [(stop, signal.getsignal(stop)) for stop in STOP_SIGNALS if is_main]
    handlers = [(stop, handler) for stop, handler in handlers if callable(handler)]
    for stop, _ in handlers:
        signal.signal(stop, lambda number, _: came.append(number))
    try:
        yield
    finally:
        for stop, handler in handlers:
            signal.signal(stop, handler)
        for number in came:
            signal.raise_signal(number)


def with_login(attempt: Attempt, login: int) -> Attempt:
    return replace(attempt, login=login)


def _can_belong_to_the_command(process: Path) -> bool:
    """True if it has the same user, and started after this program.

    A Linux desktop always has older ones that hide their files, for example `ssh-agent`.
    """
    try:
        started, mine = (
            int((folder / "stat").read_text(errors="replace").rsplit(")", 1)[1].split()[START_TIME])
            for folder in (process, PROCESSES / "self")
        )
        return process.stat().st_uid == os.geteuid() and started >= mine
    except OSError:  # It ended a moment ago.
        return False


def _has(process: Path, wanted: bytes) -> bool | None:
    """None if the process can belong to the command, and hides the file that could show it."""
    hides = False
    for name in ("environ", "cmdline"):
        try:
            if wanted in (process / name).read_bytes():
                return True
        except (FileNotFoundError, ProcessLookupError):  # It ended a moment ago.
            pass
        except OSError:
            hides = hides or _can_belong_to_the_command(process)
    return None if hides else False


def is_in_a_process(password: str) -> bool | None:
    """True if a process still has the made-up password in its words or its environment.

    None if this system does not show its processes, or if one that can belong to the command hides them.
    """
    wanted = password.encode()
    if (PROCESSES / "self/environ").exists():
        for _ in range(LOOKS):
            answers = {_has(process, wanted) for process in PROCESSES.glob("[0-9]*")}
            # An empty list is a fault, because this program is always in it.
            if True in answers or (answers and None not in answers):
                return True in answers
            time.sleep(0.2)
        return None
    try:
        listing = subprocess.run(["ps", "-axEww"], capture_output=True)
    except OSError:
        return None
    return wanted in listing.stdout or (None if listing.returncode else False)
