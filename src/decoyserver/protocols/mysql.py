"""A MySQL server that knows the login and a few questions.

Message formats: https://dev.mysql.com/doc/dev/mysql-server/latest/PAGE_PROTOCOL.html
"""

from __future__ import annotations

import secrets
import struct

from decoyserver.conversation import Conversation, Reached, Server
from decoyserver.protocols.questions import answer

VERSION = b"8.4.3"
PLUGIN = b"caching_sha2_password"

LONG_PASSWORD, CONNECT_WITH_DB, PROTOCOL_41, ENCRYPTION = 0x1, 0x8, 0x200, 0x800
TRANSACTIONS, SECURE_CONNECTION, PLUGIN_AUTH, LONG_PLUGIN_DATA = 0x2000, 0x8000, 0x80000, 0x200000
ABILITIES = (
    *(LONG_PASSWORD, CONNECT_WITH_DB, PROTOCOL_41, TRANSACTIONS),
    *(SECURE_CONNECTION, PLUGIN_AUTH, LONG_PLUGIN_DATA),
)

ENCRYPTION_REQUEST_SIZE = 32
WHOLE_PASSWORD_PLEASE, KEY_PLEASE = b"\x01\x04", b"\x02"
QUIT, QUERY, PREPARE = b"\x01", b"\x03", b"\x16"
OK = b"\0\0\0\x02\0\0\0"
END = b"\xfe\0\0\x02\0"
ERROR = b"\xff\x28\x04#42000no"
COLUMN = b"\3def\0\0\0\1a\0\x0c\x2d\0\xff\0\0\0\xfd\0\0\0\0\0"
MOST_COLUMNS = 250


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
    if reply[:1] != b"\0":
        talk.reach(Reached.LOGIN_ANSWER)
    if PLUGIN not in reply:
        _send(talk, number, b"\xfe" + PLUGIN + b"\0" + seed + b"\0")
        number, reply = _receive(talk)
        if reply.strip(b"\0"):
            talk.reach(Reached.LOGIN_ANSWER)

    _send(talk, number, WHOLE_PASSWORD_PLEASE)  # A real server asks for this too.
    number, data = _receive(talk)
    if data == KEY_PLEASE:
        # Without TLS, the command can lock the password with a key that it gets from the server.
        # A fake server gives its own key, so the lock does not help.
        _send(talk, number, b"\x01" + talk.certificates.public_key)
        number, data = _receive(talk)
        talk.reach(Reached.PASSWORD, encrypted=True)
    elif talk.tls or talk.password in data:
        talk.reach(Reached.PASSWORD, password=data)
    return number, data


def _answer_questions(talk: Conversation, number: int, data: bytes) -> None:
    _send(talk, number, OK if talk.reached is Reached.PASSWORD else ERROR)
    while True:
        number, data = _receive(talk)
        kind, question = data[:1], data[1:]
        if kind == QUIT:
            return
        value = answer(talk, question, {b"version": VERSION}) if kind in (QUERY, PREPARE) else None
        if kind == PREPARE or talk.reached is not Reached.PASSWORD:
            packets = [ERROR]
        elif value is None:
            packets = [OK]
        else:
            columns = min(question.count(b",") + 1, MOST_COLUMNS)  # Enough for the question, or more.
            rows = [(bytes([len(value)]) + value) * columns] if value else []
            packets = [bytes([columns]), *[COLUMN] * columns, END, *rows, END]
        for offset, body in enumerate(packets):
            _send(talk, number + offset, body)
