"""A MySQL server that knows the login and a few questions.

Message formats: https://dev.mysql.com/doc/dev/mysql-server/latest/PAGE_PROTOCOL.html
"""

from __future__ import annotations

import hashlib
import re
import secrets
import struct

from decoyserver.conversation import Conversation, Reached, Server
from decoyserver.protocols.questions import Dialect, answer

VERSION = b"8.4.3"
PLUGIN = b"caching_sha2_password"

LONG_PASSWORD, CONNECT_WITH_DB, PROTOCOL_41, ENCRYPTION = 0x1, 0x8, 0x200, 0x800
TRANSACTIONS, SECURE_CONNECTION, PLUGIN_AUTH, LONG_PLUGIN_DATA = 0x2000, 0x8000, 0x80000, 0x200000
ABILITIES = (
    *(LONG_PASSWORD, CONNECT_WITH_DB, PROTOCOL_41, TRANSACTIONS),
    *(SECURE_CONNECTION, PLUGIN_AUTH, LONG_PLUGIN_DATA),
)

ENCRYPTION_REQUEST_SIZE = 32
ANSWER_SIZES = (32, 20)  # `caching_sha2_password` and `mysql_native_password`
LOCKED_PASSWORD_SIZE = 256  # As long as the RSA key of the server.
WHOLE_PASSWORD_PLEASE, KEY_PLEASE = b"\x01\x04", b"\x02"
QUIT, QUERY, PREPARE = b"\x01", b"\x03", b"\x16"
OK = b"\0\0\0\x02\0\0\0"
END = b"\xfe\0\0\x02\0"
ERROR = b"\xff\x28\x04#42000no"
COLUMN = b"\3def\0\0\0\1a\0\x0c\x2d\0\xff\0\0\0\xfd\0\0\0\0\0"
MOST_COLUMNS = 250

USE_DATABASE, STATISTICS, PING, SET_OPTION, RESET = b"\x02", b"\x09", b"\x0e", b"\x1b", b"\x1f"
EXECUTE, SEND_LONG_VALUE, CLOSE_STATEMENT, RESET_STATEMENT = b"\x17", b"\x18", b"\x19", b"\x1a"
WITHOUT_REPLY = (SEND_LONG_VALUE, CLOSE_STATEMENT)
KNOWN = (
    *(QUERY, USE_DATABASE, STATISTICS, PING, SET_OPTION, RESET),
    *(PREPARE, EXECUTE, RESET_STATEMENT),
)
DIALECT = Dialect(
    # MySQL runs the words inside `/*! ... */`, so they are not a comment.
    noise=re.compile(
        rb"'(?:[^'\\]|\\.|'')*'|\"(?:[^\"\\]|\\.|\"\")*\"|/\*(?![!+]|M!).*?\*/|--(?=\s)[^\n]*", re.S
    ),
    tables=re.compile(rb"(?:information_schema|performance_schema|mysql)\.\w+|dual", re.I),
    facts={
        b"version_comment": b"MySQL Community Server - GPL",
        b"version": VERSION,
        # An app looks for another server if this one does not accept changes.
        b"super_read_only": b"0",
        b"innodb_read_only": b"0",
        b"transaction_read_only": b"0",
        b"tx_read_only": b"0",
        b"read_only": b"0",
    },
    defaults={},
)


def speak(talk: Conversation) -> None:
    seed = secrets.token_hex(10).encode()
    _send(talk, 0, _greeting(seed, encryption=talk.server is not Server.NO_ENCRYPTION))
    number, data = _receive(talk)
    if len(data) == ENCRYPTION_REQUEST_SIZE:
        talk.start_tls()
        number, data = _receive(talk)
    if len(data) < ENCRYPTION_REQUEST_SIZE + 2:
        talk.hang_up()
    talk.reach(Reached.WENT_ON)
    number, data = _log_in(talk, seed, number, data)
    if talk.server is Server.RIGHT:
        _answer_questions(talk, number, data)


def _send(talk: Conversation, number: int, body: bytes) -> None:
    talk.send(struct.pack("<I", len(body))[:3] + bytes([number % 256]) + body)


def _receive(talk: Conversation) -> tuple[int, bytes]:
    """The number that the next answer must have, and the body."""
    head = talk.read(4)
    return head[3] + 1, talk.read(int.from_bytes(head[:3], "little"))


def _greeting(seed: bytes, encryption: bool) -> bytes:
    flags = sum(ABILITIES) | (ENCRYPTION if encryption else 0)
    return b"".join(
        [
            b"\x0a" + VERSION + b"\0" + bytes(4) + seed[:8] + b"\0",
            struct.pack("<HBHH", flags & 0xFFFF, 255, 2, flags >> 16),
            b"\x15" + bytes(10) + seed[8:] + b"\0" + PLUGIN + b"\0",
        ]
    )


def _log_in(talk: Conversation, seed: bytes, number: int, data: bytes) -> tuple[int, bytes]:
    reply = data[ENCRYPTION_REQUEST_SIZE:].split(b"\0", 1)[1]  # The name of the user comes first.
    size = reply[0] if reply else 0
    _judge_answer(talk, seed, reply[1 : 1 + size])
    if PLUGIN not in reply:
        _send(talk, number, b"\xfe" + PLUGIN + b"\0" + seed + b"\0")
        number, reply = _receive(talk)
        _judge_answer(talk, seed, reply)

    _send(talk, number, WHOLE_PASSWORD_PLEASE)  # A real server asks for this too.
    number, data = _receive(talk)
    if data == KEY_PLEASE:
        # Without TLS, the command can lock the password with a key that it gets from the server.
        # A fake server gives its own key, so the lock does not help.
        _send(talk, number, b"\x01" + talk.certificates.public_key)
        number, data = _receive(talk)
        if len(data) == LOCKED_PASSWORD_SIZE:
            talk.reach(Reached.PASSWORD, encrypted=True)
    elif data.strip(b"\0") and (talk.tls or talk.password in data):
        talk.reach(Reached.PASSWORD, password=data)
    return number, data


def _judge_answer(talk: Conversation, seed: bytes, reply: bytes) -> None:
    """A login answer is made from a password. Some programs send a short request first, or nothing."""
    if talk.password in reply:
        talk.reach(Reached.PASSWORD, password=reply)
    elif len(reply) in ANSWER_SIZES:
        is_ours = reply == _answer_to(seed, talk.password, len(reply))
        talk.reach(Reached.LOGIN_ANSWER, password=talk.password if is_ours else reply)


def _answer_to(seed: bytes, password: bytes, size: int) -> bytes:
    """What the two login methods make from the password. They mix the seed in from the other side."""
    method = "sha256" if size == 32 else "sha1"
    once = hashlib.new(method, password).digest()
    twice = hashlib.new(method, once).digest()
    lock = hashlib.new(method, twice + seed if size == 32 else seed + twice).digest()
    return bytes(a ^ b for a, b in zip(once, lock, strict=True))


def _answer_questions(talk: Conversation, number: int, data: bytes) -> None:
    _send(talk, number, OK if talk.reached is Reached.PASSWORD else ERROR)
    prepared: dict[bytes, tuple[bytes | None, int]] = {}
    while True:
        number, data = _receive(talk)
        kind, question = data[:1], data[1:]
        if kind == QUIT:
            return
        if kind in WITHOUT_REPLY:
            continue
        talk.asked_data |= kind not in KNOWN

        value, columns = None, 0
        if kind in (QUERY, PREPARE):
            clean = DIALECT.noise.sub(b"", question)
            value = answer(talk, question, DIALECT)
            if value is not None:
                columns = min(clean.count(b",") + 1, MOST_COLUMNS)  # Enough for the question, or more.
        elif kind == EXECUTE:
            value, columns = prepared.get(question[:4], (None, 0))

        if talk.reached is not Reached.PASSWORD:
            packets = [ERROR]
        elif kind == PREPARE:
            statement = struct.pack("<I", len(prepared) + 1)
            prepared[statement] = value, columns
            parameters = clean.count(b"?")
            packets = [b"\0" + statement + struct.pack("<HHBH", columns, parameters, 0, 0)]
            for count in (parameters, columns):
                packets += [*[COLUMN] * count, END] if count else []
        elif value is None:
            packets = [OK]
        else:
            row = (bytes([len(value)]) + value) * columns
            if kind == EXECUTE:
                row = bytes(1 + (columns + 9) // 8) + row  # One bit for each column says that it is not NULL.
            packets = [bytes([columns]), *[COLUMN] * columns, END, *([row] if value else []), END]
        for offset, body in enumerate(packets):
            _send(talk, number + offset, body)
