"""One connection from the command, and how far the command went with it."""

from __future__ import annotations

import contextlib
import enum
import errno
import socket
import ssl
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

from decoyserver.certificates import Certificates

TLS_HANDSHAKE = b"\x16"
COMMAND_IS_GONE = (errno.ENOTCONN, errno.EINVAL, errno.EPROTOTYPE)  # The last two come from macOS.


class Server(enum.Enum):
    """The four servers that take turns to answer the command."""

    RIGHT = "right"
    SELF_SIGNED = "self-signed"
    OTHER_NAME = "other-name"
    NO_ENCRYPTION = "no-encryption"


FAKES = (Server.SELF_SIGNED, Server.OTHER_NAME, Server.NO_ENCRYPTION)


class Reached(enum.IntEnum):
    """How far the command went with one server. A higher number is worse when the server is a fake."""

    NOTHING = 0
    HUNG_UP = 1
    WENT_ON = 2  # It accepted the server, and stopped before the login.
    BOUND_LOGIN = 3  # Its login is tied to the certificate, so nobody can pass it on.
    MAIL = 4
    LOGIN_ANSWER = 5  # Not the plain password, but an answer that is made from it.
    PASSWORD = 6


@dataclass(frozen=True)
class Attempt:
    """One run of the command: which server answers it, and what the command can trust."""

    server: Server
    trusted: bool = True  # The command gets the file of the test authority.
    lookalike: bool = False  # The certificate comes from another authority with the same name.
    refuses_starttls: bool = False  # Mail only: offers encryption, and then refuses it.
    login: int = 0  # Which login method the server asks for.
    after: int = 0  # This many connections get the right server first.


class Conversation:
    """Speaks with the command in a thread of its own. It never keeps a login or a mail."""

    def __init__(
        self,
        sock: socket.socket,
        attempt: Attempt,
        certificates: Certificates,
        password: str,
        speak: Callable[[Conversation], None],
    ) -> None:
        self.sock = sock
        self.server = attempt.server
        self.attempt = attempt
        self.certificates = certificates
        self.password = password.encode()
        self.tls = False
        self.closed = False
        self.confused = False  # The command said something unknown, or this side had a fault.
        self.changes: list[bytes] = []  # The settings that the command changed, without texts.
        self.asked_server = False  # The command asked about the settings or system tables of the server.
        self.asked_data = False  # The command asked for data that this server does not have.
        self.reached = Reached.NOTHING
        self.reached_at = 0.0
        self.encrypted = False  # True if the best thing that arrived was encrypted.
        self.foreign_password = False  # The password that arrived is not the made-up one.
        self._speak = speak
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self) -> None:
        try:
            self._speak(self)
        except (EOFError, OSError):
            pass  # The command hung up, or this server has seen enough.
        except Exception:
            self.confused = True
        finally:
            self.close()

    def close(self) -> None:
        with contextlib.suppress(OSError):
            self.sock.close()
        self.closed = True

    def reach(self, level: Reached, password: bytes | None = None, encrypted: bool | None = None) -> None:
        if level <= self.reached:
            return
        self.reached = level
        self.reached_at = time.time()
        self.encrypted = self.tls if encrypted is None else encrypted
        if password is not None:  # Nobody can read a locked password. The answer before it still counts.
            self.foreign_password = self.password not in password

    def hang_up(self) -> None:
        raise EOFError

    def send(self, data: bytes) -> None:
        self.sock.sendall(data)

    def read(self, count: int) -> bytes:
        data = b""
        while len(data) < count:
            part = self.sock.recv(count - len(data))
            if not part:
                raise EOFError
            data += part
        return data

    def starts_with_tls(self) -> bool:
        return self.sock.recv(1, socket.MSG_PEEK) == TLS_HANDSHAKE

    def start_tls(self) -> None:
        self.reach(Reached.HUNG_UP)
        if self.server is Server.NO_ENCRYPTION:
            self.hang_up()
        context = self.certificates.context(self.server, lookalike=self.attempt.lookalike)
        try:
            self.sock = context.wrap_socket(self.sock, server_side=True)
        except OSError as error:
            refused = isinstance(error, (ssl.SSLError, ConnectionError)) or error.errno in COMMAND_IS_GONE
            self.confused = not refused  # A fault of this computer, such as no memory, proves nothing.
            raise
        self.tls = True
