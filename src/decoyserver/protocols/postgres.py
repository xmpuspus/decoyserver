"""A Postgres server that knows the login and a few questions.

Message formats: https://www.postgresql.org/docs/current/protocol-message-formats.html
"""

from __future__ import annotations

import base64
import enum
import hashlib
import hmac
import secrets
import struct

from decoyserver.conversation import Conversation, Reached, Server
from decoyserver.protocols.questions import answer, column_name

CANCEL_REQUEST, SSL_REQUEST, GSS_REQUEST = 80877102, 80877103, 80877104
PROTOCOL_3 = 3
ASK_PASSWORD, ASK_SASL, SASL_CONTINUE, SASL_FINAL = 3, 10, 11, 12
READY = (b"Z", b"I")
NUMBER, TEXT = 23, 25
ITERATIONS = 4096
VERSIONS = {b"server_version_num": b"170000", b"server_version": b"17.0", b"version": b"PostgreSQL 17.0"}

Message = tuple[bytes, bytes]


class Login(enum.IntEnum):
    """A fake server asks for the plain password first. If the command refuses, it asks for less."""

    PLAIN = 0
    SCRAM = 1
    SCRAM_BOUND = 2  # SCRAM with channel binding, which ties the login to the certificate.


def speak(talk: Conversation) -> None:
    if talk.starts_with_tls():
        talk.start_tls()
    _open(talk)
    talk.reach(Reached.WENT_ON)
    _log_in(talk, Login(talk.attempt.login))
    _answer_questions(talk)


def _send(talk: Conversation, *messages: Message) -> None:
    talk.send(b"".join(kind + struct.pack("!I", len(body) + 4) + body for kind, body in messages))


def _receive(talk: Conversation) -> Message:
    kind, size = struct.unpack("!cI", talk.read(5))
    return kind, talk.read(size - 4)


def _open(talk: Conversation) -> None:
    """Agree on encryption, and read the startup message."""
    while True:
        size, code = struct.unpack("!II", talk.read(8))
        if code >> 16 == PROTOCOL_3:
            talk.read(size - 8)
            return
        talk.reach(Reached.HUNG_UP)
        if code == CANCEL_REQUEST:
            talk.hang_up()
        if code not in (SSL_REQUEST, GSS_REQUEST):
            raise ValueError(f"unknown request {code}")
        if code == SSL_REQUEST and talk.server is not Server.NO_ENCRYPTION:
            talk.send(b"S")
            talk.start_tls()
        else:
            talk.send(b"N")


def _log_in(talk: Conversation, login: Login) -> None:
    if login is Login.PLAIN:
        _send(talk, (b"R", struct.pack("!I", ASK_PASSWORD)))
    else:
        bound = b"SCRAM-SHA-256-PLUS\0" if login is Login.SCRAM_BOUND and talk.tls else b""
        _send(talk, (b"R", struct.pack("!I", ASK_SASL) + bound + b"SCRAM-SHA-256\0\0"))

    kind, body = _receive(talk)
    if kind != b"p":
        talk.hang_up()
    if login is Login.PLAIN:
        talk.reach(Reached.PASSWORD, password=body)
    elif body.startswith(b"SCRAM-SHA-256-PLUS"):
        talk.reach(Reached.BOUND_LOGIN)
    else:
        talk.reach(Reached.LOGIN_ANSWER)

    if talk.server is not Server.RIGHT:
        talk.hang_up()
    if login is not Login.PLAIN:
        _finish_scram(talk, body)


def _finish_scram(talk: Conversation, body: bytes) -> None:
    """The right server knows the made-up password too, so it can prove that to the command."""
    # The body is the method, a zero byte, four bytes of size, and `n,,n=,r=...`.
    client_first = body.split(b"\0", 1)[1][4:].split(b",", 2)[2]
    salt = secrets.token_bytes(16)
    nonce = client_first[client_first.index(b"r=") :] + b"x"
    server_first = nonce + b",s=" + base64.b64encode(salt) + b",i=%d" % ITERATIONS
    _send(talk, (b"R", struct.pack("!I", SASL_CONTINUE) + server_first))

    client_last = _receive(talk)[1].rsplit(b",p=", 1)[0]
    salted = hashlib.pbkdf2_hmac("sha256", talk.password, salt, ITERATIONS)
    server_key = hmac.digest(salted, b"Server Key", "sha256")
    signature = hmac.digest(server_key, b",".join([client_first, server_first, client_last]), "sha256")
    _send(talk, (b"R", struct.pack("!I", SASL_FINAL) + b"v=" + base64.b64encode(signature)))


def _answer_questions(talk: Conversation) -> None:
    facts = (b"server_version\x0017.0\0", b"client_encoding\0UTF8\0", b"standard_conforming_strings\0on\0")
    _send(talk, (b"R", bytes(4)), *((b"S", fact) for fact in facts), (b"K", bytes(8)), READY)

    value: bytes | None = None
    columns: list[Message] = []
    while True:
        kind, body = _receive(talk)
        if kind == b"X":
            return
        if kind in (b"Q", b"P"):
            value = answer(talk, body, VERSIONS)
            columns = [] if value is None else [_column(column_name(body), NUMBER if value == b"1" else TEXT)]
        if kind == b"B" and value == b"1" and body.endswith(b"\0\1\0\1"):
            value = struct.pack("!i", 1)  # The command wants the number as four bytes.

        rows: list[Message] = [(b"C", b"SET\0" if value is None else b"SELECT 1\0")]
        if value:
            rows.insert(0, (b"D", struct.pack("!HI", 1, len(value)) + value))
        if kind == b"Q":
            _send(talk, *columns, *rows, READY)
        elif kind == b"P":
            _send(talk, (b"1", b""))
        elif kind == b"B":
            _send(talk, (b"2", b""))
        elif kind == b"C":
            _send(talk, (b"3", b""))
        elif kind == b"E":
            _send(talk, *rows)
        elif kind == b"S":
            _send(talk, READY)
        elif kind == b"D":
            parameters = [(b"t", bytes(2))] if body[:1] == b"S" else []
            _send(talk, *parameters, *(columns or [(b"n", b"")]))


def _column(name: bytes, kind: int) -> Message:
    return b"T", b"\0\1" + name + b"\0" + struct.pack("!IHIhih", 0, 0, kind, -1, -1, 0)
