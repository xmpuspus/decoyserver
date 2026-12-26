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
from dataclasses import dataclass

from decoyserver.conversation import Conversation, Reached, Server
from decoyserver.protocols.questions import Dialect, answer, column_name, constant, keep_change

CANCEL_REQUEST, SSL_REQUEST, GSS_REQUEST = 80877102, 80877103, 80877104
PROTOCOL_3 = 3
ASK_PASSWORD, ASK_SASL, SASL_CONTINUE, SASL_FINAL = 3, 10, 11, 12
READY = (b"Z", b"I")
YES_OR_NO, NUMBER, TEXT = 16, 23, 25
CAST = re.compile(rb"(?:::\s*|\bas\s+(?=\w+\s*\)))(\w+)", re.I)  # `x::int` and `cast(x as int)`
NUMBER_CASTS = {b"int", b"int4", b"integer"}
OPTION = re.compile(rb"(?:^|\s)(?:-c\s*|--)([\w.-]+)=")  # `-c search_path=a` and `--search-path=a`
NOT_SETTINGS = {b"", b"user", b"database", b"replication"}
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
            _keep_changes(talk, talk.read(size - 8))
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


def _keep_changes(talk: Conversation, startup: bytes) -> None:
    """The startup message can change settings, for example with PGOPTIONS."""
    words = startup.split(b"\0")
    for name, value in zip(words[::2], words[1::2], strict=False):
        if name == b"options":
            for changed in OPTION.findall(value):
                keep_change(talk, changed.replace(b"-", b"_"))
        elif name not in NOT_SETTINGS and SETTINGS.get(name) != value:
            keep_change(talk, name)


def _log_in(talk: Conversation, login: Login) -> None:
    if login is Login.PLAIN:
        _send(talk, (b"R", struct.pack("!I", ASK_PASSWORD)))
    else:
        bound = b"SCRAM-SHA-256-PLUS\0" if login is Login.SCRAM_BOUND and talk.tls else b""
        _send(talk, (b"R", struct.pack("!I", ASK_SASL) + bound + b"SCRAM-SHA-256\0\0"))

    body = _receive_login(talk)
    if login is Login.PLAIN:
        talk.reach(Reached.PASSWORD, password=body)
        if talk.server is not Server.RIGHT:
            talk.hang_up()
    else:
        _finish_scram(talk, body)


def _receive_login(talk: Conversation) -> bytes:
    kind, body = _receive(talk)
    if kind != b"p":
        talk.hang_up()
    return body


def _finish_scram(talk: Conversation, body: bytes) -> None:
    """The first message only starts the login. The next one has the proof that is made from the password."""
    # The body is the method, a zero byte, four bytes of size, and `n,,n=,r=...`.
    method, rest = body.split(b"\0", 1)
    client_first = rest[4:].split(b",", 2)[2]
    salt = secrets.token_bytes(16)
    nonce = client_first[client_first.index(b"r=") :] + b"x"
    server_first = nonce + b",s=" + base64.b64encode(salt) + b",i=%d" % ITERATIONS
    _send(talk, (b"R", struct.pack("!I", SASL_CONTINUE) + server_first))

    client_last, _, proof = _receive_login(talk).partition(b",p=")
    if proof:
        talk.reach(Reached.BOUND_LOGIN if method.endswith(b"-PLUS") else Reached.LOGIN_ANSWER)
    if talk.server is not Server.RIGHT:
        talk.hang_up()

    # The right server knows the made-up password too, so it can prove that to the command.
    salted = hashlib.pbkdf2_hmac("sha256", talk.password, salt, ITERATIONS)
    server_key = hmac.digest(salted, b"Server Key", "sha256")
    signature = hmac.digest(server_key, b",".join([client_first, server_first, client_last]), "sha256")
    _send(talk, (b"R", struct.pack("!I", SASL_FINAL) + b"v=" + base64.b64encode(signature)))


def _answer_questions(talk: Conversation) -> None:
    facts = [(b"S", name + b"\0" + SETTINGS[name] + b"\0") for name in TELLS_AT_LOGIN]
    _send(talk, (b"R", bytes(4)), *facts, (b"S", b"client_encoding\0UTF8\0"), (b"K", bytes(8)), READY)

    # A command can prepare several statements first, open a portal for each one, and read them after that.
    prepared: dict[bytes, Result] = {}
    portals: dict[bytes, Result] = {}
    while True:
        kind, body = _receive(talk)
        if kind == b"X":
            return
        if kind == b"Q":
            result = _result(talk, body)
            _send(talk, *result.columns, *result.rows(), READY)
        elif kind == b"P":
            prepared[body.split(b"\0")[0]] = _result(talk, body)
            _send(talk, (b"1", b""))
        elif kind == b"B":
            portal, statement = body.split(b"\0")[:2]
            result = prepared.get(statement, NO_RESULT)
            if result.value and body.endswith(b"\0\1\0\1"):  # The command wants one binary column, not text.
                columns = [_as_binary(column) for column in result.columns]
                result = Result(_binary(result.value, result.kind), columns)
            portals[portal] = result
            _send(talk, (b"2", b""))
        elif kind == b"D":
            is_statement, name = body[:1] == b"S", body[1:].split(b"\0")[0]
            result = (prepared if is_statement else portals).get(name, NO_RESULT)
            parameters = [(b"t", bytes(2))] if is_statement else []
            _send(talk, *parameters, *(result.columns or [(b"n", b"")]))
        elif kind == b"E":
            _send(talk, *portals.get(body.split(b"\0")[0], NO_RESULT).rows())
        elif kind == b"C":
            _send(talk, (b"3", b""))
        elif kind == b"S":
            _send(talk, READY)


@dataclass(frozen=True)
class Result:
    """The answer to one question: one value, or empty bytes for zero rows, or None for no answer."""

    value: bytes | None
    columns: list[Message]
    kind: int = TEXT

    def rows(self) -> list[Message]:
        if self.value is None:
            return [(b"C", b"SET\0")]
        row = [(b"D", struct.pack("!HI", 1, len(self.value)) + self.value)] if self.value else []
        return [*row, (b"C", b"SELECT 1\0")]


NO_RESULT = Result(None, [])


def _result(talk: Conversation, question: bytes) -> Result:
    value = answer(talk, question, DIALECT)
    if value is None:
        return NO_RESULT
    kind = _type_of(question, value)
    talk.asked_data |= kind is None
    return Result(value, [_column(column_name(question), kind or TEXT)], kind or TEXT)


def _type_of(question: bytes, value: bytes) -> int | None:
    """The question decides the type, as in a real server. None if this server can't give that type."""
    casts = {cast.lower() for cast in CAST.findall(question)}
    is_number = value.lstrip(b"-").isdigit()
    if not value:
        return TEXT
    if constant(question, DIALECT) or (casts and casts <= NUMBER_CASTS and is_number):
        return NUMBER
    if value == SETTINGS[b"pg_is_in_recovery"]:
        return None if casts else YES_OR_NO
    if casts:
        return TEXT if casts == {b"text"} else None
    return NUMBER if is_number and value not in SETTINGS.values() else TEXT


def _binary(value: bytes, kind: int) -> bytes:
    if kind == NUMBER:
        return struct.pack("!i", int(value))
    return b"\0" if kind == YES_OR_NO else value


def _column(name: bytes, kind: int) -> Message:
    return b"T", b"\0\1" + name + b"\0" + struct.pack("!IHIhih", 0, 0, kind, -1, -1, 0)


def _as_binary(column: Message) -> Message:
    return column[0], column[1][:-2] + b"\0\1"
