"""A Postgres server that knows the login and a few questions.

Message formats: https://www.postgresql.org/docs/current/protocol-message-formats.html
"""

from __future__ import annotations

import base64
import enum
import hashlib
import hmac
import re
import secrets
import struct

from decoyserver.conversation import Conversation, Reached, Server
from decoyserver.protocols.questions import Dialect, answer, column_name

CANCEL_REQUEST, SSL_REQUEST, GSS_REQUEST = 80877102, 80877103, 80877104
PROTOCOL_3 = 3
ASK_PASSWORD, ASK_SASL, SASL_CONTINUE, SASL_FINAL = 3, 10, 11, 12
READY = (b"Z", b"I")
YES_OR_NO, NUMBER, TEXT = 16, 23, 25
ITERATIONS = 4096
SETTINGS = {
    b"server_version_num": b"170000",
    b"server_version": b"17.0",
    b"version": b"PostgreSQL 17.0",
    # An app looks for another server if this one does not accept changes.
    b"default_transaction_read_only": b"off",
    b"transaction_read_only": b"off",
    b"in_hot_standby": b"off",
    b"pg_is_in_recovery": b"f",
    b"standard_conforming_strings": b"on",
}
TELLS_AT_LOGIN = (
    *(b"server_version", b"default_transaction_read_only", b"in_hot_standby"),
    b"standard_conforming_strings",
)
# The names are exact, because each user can create a table with the name `pg_customers`.
# This list leaves out the names that can hold the address of another server, such as `pg_settings`.
SYSTEM_TABLES = (
    b"am attrdef attribute available_extensions cast class collation constraint conversion database "
    b"default_acl depend description enum extension index indexes inherits language locks matviews "
    b"namespace opclass operator opfamily partitioned_table policies policy proc publication range rewrite "
    b"roles rules sequence sequences shdepend shdescription stat_activity stat_all_tables stat_database "
    b"stat_ssl stat_user_indexes stat_user_tables statio_user_tables stats tables tablespace "
    b"timezone_abbrevs timezone_names trigger ts_config type user views"
).split()
DIALECT = Dialect(
    noise=re.compile(
        rb"\$(\w*)\$.*?\$\1\$|\be'(?:[^'\\]|\\.|'')*'|'(?:[^']|'')*'|/\*.*?\*/|--[^\n]*", re.S | re.I
    ),
    tables=re.compile(rb"(?:pg_catalog\.)?pg_(?:" + b"|".join(SYSTEM_TABLES) + rb")|information_schema\.\w+"),
    facts=SETTINGS,
    defaults={b"current_schema": b"public", b"current_database": b"db"},
)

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
    facts = [(b"S", name + b"\0" + SETTINGS[name] + b"\0") for name in TELLS_AT_LOGIN]
    _send(talk, (b"R", bytes(4)), *facts, (b"S", b"client_encoding\0UTF8\0"), (b"K", bytes(8)), READY)

    # A command can prepare several statements first, and ask for their answers after that.
    prepared: dict[bytes, tuple[bytes | None, list[Message]]] = {}
    value: bytes | None = None
    columns: list[Message] = []
    while True:
        kind, body = _receive(talk)
        if kind == b"X":
            return
        if kind in (b"Q", b"P"):
            value = answer(talk, body, DIALECT)
            columns = [] if value is None else [_column(column_name(body), _type_of(value))]
        if kind == b"P":
            prepared[body.split(b"\0")[0]] = value, columns
        elif kind == b"B":
            value, columns = prepared.get(body.split(b"\0")[1], (None, []))
            if value and body.endswith(b"\0\1\0\1"):  # The command wants one binary column, and not text.
                value, columns = _binary(value), [_as_binary(column) for column in columns]
        elif kind == b"D" and body[:1] == b"S":
            value, columns = prepared.get(body[1:].split(b"\0")[0], (None, []))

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


def _type_of(value: bytes) -> int:
    if value == SETTINGS[b"pg_is_in_recovery"]:
        return YES_OR_NO
    is_number = value.lstrip(b"-").isdigit() and value not in SETTINGS.values()
    return NUMBER if is_number else TEXT


def _binary(value: bytes) -> bytes:
    kind = _type_of(value)
    if kind == NUMBER:
        return struct.pack("!i", int(value))
    return b"\0" if kind == YES_OR_NO else value


def _column(name: bytes, kind: int) -> Message:
    return b"T", b"\0\1" + name + b"\0" + struct.pack("!IHIhih", 0, 0, kind, -1, -1, 0)


def _as_binary(column: Message) -> Message:
    return column[0], column[1][:-2] + b"\0\1"
