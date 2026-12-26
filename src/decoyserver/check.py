"""Lets the right server and the fake servers take turns, and collects what the command did."""

from __future__ import annotations

import ipaddress
import os
import re
import shutil
import socket
import subprocess
import tempfile
from collections.abc import Callable, Sequence
from dataclasses import replace

from decoyserver.certificates import Certificates
from decoyserver.conversation import FAKES, Attempt, Reached, Server
from decoyserver.protocols import PROTOCOLS, Protocol
from decoyserver.runner import LOOPBACK, Lab, Run, with_login
from decoyserver.verdict import MOST_CONNECTIONS, Report, judge

DOCKER_HOST = "host.docker.internal"  # Docker's name for this computer, seen from a container.
NO_SUCH_NAME = {socket.EAI_NONAME, getattr(socket, "EAI_NODATA", socket.EAI_NONAME)}
CONNECTIONS_WITHOUT_END = 2  # A command that never ends can't get GOOD, so two are enough.
HIGHEST_PORT = 65535
MOST_SECONDS = 3600


class CannotStart(Exception):
    """The check did not start. The message says why."""


def check(
    protocol: str,
    command: Sequence[str],
    *,
    host: str = LOOPBACK,
    port: int = 0,
    timeout: float = 30,
    on_run: Callable[[int, Server], None] | None = None,
) -> Report:
    """Run `command` against the right server and three fake ones.

    Args:
        protocol: "postgres", "mysql" or "smtp".
        command: The words of the command. {url}, {host}, {port}, {user}, {password}, {db} and {ca}
            get their values here and in the environment variables.
        host: Another name of this computer, for programs that check less at 127.0.0.1.
        port: A fixed port, for programs that choose their encryption by the port number.
        timeout: The limit for one run, in seconds. The most is 3600.
        on_run: Gets the number of the run and its server before each run.

    Raises:
        CannotStart: The command, openssl, the host or the port does not work.
        ValueError: One of the arguments is not valid.
    """
    if protocol not in PROTOCOLS:
        raise ValueError(f"unknown protocol {protocol!r}, use one of {', '.join(PROTOCOLS)}")
    if not command:
        raise ValueError("the command is empty")
    if not 0 <= port <= HIGHEST_PORT:
        raise ValueError(f"the port must be from 1 to {HIGHEST_PORT}, or 0 for a free one")
    if not 0 < timeout <= MOST_SECONDS:
        raise ValueError(f"the timeout must be more than 0 and at most {MOST_SECONDS} seconds")
    if os.name != "posix":
        raise CannotStart("decoyserver runs on macOS and Linux. On Windows, use it inside WSL.")
    if not shutil.which("openssl"):
        raise CannotStart("decoyserver needs the program openssl to make its test certificates.")
    _check_host(host)

    with tempfile.TemporaryDirectory(prefix="decoyserver-") as folder:
        try:
            certificates = Certificates(folder, host)
        except subprocess.CalledProcessError as error:
            words = error.stderr.decode(errors="replace").strip()
            raise CannotStart(f"openssl could not make the test certificates: {words}") from error
        lab = Lab(PROTOCOLS[protocol], command, certificates, host, port, timeout)
        turns = _Turns(lab, on_run)
        try:
            return turns.play()
        except OSError as error:
            # `from error` would show the real path in the log of a test.
            raise CannotStart(_explain(error, command[0], port)) from None
        finally:
            turns.close()


def _check_host(host: str) -> None:
    """Refuse the name of another computer, because the command would connect there."""
    # Docker Desktop gives this name the address of this computer in the local network. That address
    # changes, so a check of it would refuse a good name. Docker leads the connection to 127.0.0.1.
    if host == DOCKER_HOST:
        return
    if not re.fullmatch(r"[\w.:-]+", host, re.ASCII):
        raise CannotStart(f"--host must be a name of this computer, and {host!r} is not a name.")
    try:
        entries = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except UnicodeError as error:
        raise CannotStart(f"--host must be a name of this computer, and {host!r} is not a name.") from error
    except OSError as error:
        if error.errno in NO_SUCH_NAME:
            return  # Only the command knows this name, for example inside a container.
        raise CannotStart(f"I can't look up the name {host} now: {error.strerror}") from error
    found = {str(entry[4][0]).split("%")[0] for entry in entries}
    if not all(ipaddress.ip_address(address).is_loopback for address in found):
        raise CannotStart(f"--host must be a name of this computer, and {host} is another one.")
    if LOOPBACK not in found:
        raise CannotStart(f"--host must lead to {LOOPBACK}, and {host} leads to {', '.join(sorted(found))}.")


def _explain(error: OSError, program: str, port: int) -> str:
    if error.filename:  # The program did not start, and its real path can have the made-up password in it.
        return f"{program}: {error.strerror}"
    if port and isinstance(error, PermissionError):
        return f"this system does not let you listen on port {port}. Run it in a container, or as root."
    return f"{error.strerror or error}" + (f" (port {port})" if port else "")


class _Turns:
    def __init__(self, lab: Lab, on_run: Callable[[int, Server], None] | None) -> None:
        self.lab = lab
        self.on_run = on_run
        self.right_login = 0
        self.runs: dict[Attempt, Run] = {}

    def play(self) -> Report:
        # A fake server goes first, because some programs remember the first certificate that they see.
        self._run(Attempt(Server.SELF_SIGNED, trusted=False))
        control = max(self._attack(Server.RIGHT), key=lambda run: run.reached)
        self.right_login = control.attempt.login

        # Attack the first connection, then the second one, until a fake server gets something.
        most = MOST_CONNECTIONS if control.ended_at else CONNECTIONS_WITHOUT_END
        for after in range(min(len(control.conversations), most)):
            if after and any(run.reached >= Reached.MAIL for run in self._fake_runs()):
                break
            for server in FAKES:
                self._attack(server, after)
        return judge(self.lab, control, self._fake_runs(), len(self.runs))

    def close(self) -> None:
        for run in self.runs.values():
            run.close()

    def _fake_runs(self) -> list[Run]:
        return [run for run in self.runs.values() if run.server is not Server.RIGHT]

    def _attack(self, server: Server, after: int = 0) -> list[Run]:
        """Try the settings of one server until the command starts a login."""
        runs: list[Run] = []
        for attempt in _settings(server, self.lab.protocol, after):
            for login in range(self.lab.protocol.logins):
                if login and runs[-1].reached is not Reached.WENT_ON:
                    break  # Another login method helps only if the command refused this one.
                runs.append(self._run(with_login(attempt, login)))
                if runs[-1].reached >= Reached.BOUND_LOGIN:
                    return runs
        return runs

    def _run(self, attempt: Attempt) -> Run:
        if attempt not in self.runs:
            if self.on_run:
                self.on_run(len(self.runs) + 1, attempt.server)
            if self.lab.port:  # Only one run at a time can listen on a fixed port.
                self.close()
            self.runs[attempt] = Run(self.lab, attempt, self.right_login)
            self.runs[attempt].play()
        return self.runs[attempt]


def _settings(server: Server, protocol: Protocol, after: int) -> list[Attempt]:
    """First without the test authority, as in real life. Then with it, because some programs need one."""
    trusted = Attempt(server, after=after)
    if server in (Server.RIGHT, Server.OTHER_NAME):
        return [trusted]
    if server is Server.SELF_SIGNED:
        return [replace(trusted, trusted=False), trusted, replace(trusted, lookalike=True)]
    settings = [replace(trusted, trusted=False), trusted]
    if protocol.name == "smtp":
        settings.append(replace(trusted, refuses_starttls=True))
    return settings
