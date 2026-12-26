"""What a fake server counts as a login or a mail. A step before that does not count."""

import base64
import contextlib
import errno
import hashlib
import hmac
import socket
import ssl
import struct

import pytest

from decoyserver.conversation import Attempt, Conversation, Reached, Server
from decoyserver.protocols import mysql, postgres, smtp

PASSWORD = b"Made-Up-1234"
SEED = b"0123456789abcdefghij"


def reached(speak, *steps, server=Server.NO_ENCRYPTION, login=0):
    """How far a client gets that sends these steps, and hangs up. It reads an answer before each step."""
    ours, theirs = socket.socketpair()
    ours.settimeout(5)
    talk = Conversation(theirs, Attempt(server, login=login), None, PASSWORD.decode(), speak)
    with ours:
        for step in steps:
            answer = ours.recv(4096)
            data = step(answer) if callable(step) else step
            if data:
                ours.sendall(data)
        with contextlib.suppress(OSError):  # The server can hang up first.
            ours.shutdown(socket.SHUT_WR)
        while ours.recv(4096):
            pass
    return talk


def scram(method, last):
    """The first message only starts the login. The last one has the proof that is made from the password."""
    first = b"n,,n=,r=abc"

    def message(body):
        return b"p" + struct.pack("!I", len(body) + 4) + body

    def finish(answer):
        assert b"r=abcx,s=" in answer
        return message(b"c=biws,r=abcx" + last)

    start = message(method + b"\0" + struct.pack("!I", len(first)) + first)
    return [start, finish] if last is not None else [start]


@pytest.mark.parametrize("method", [b"SCRAM-SHA-256", b"SCRAM-SHA-256-PLUS"])
@pytest.mark.parametrize(
    ("last", "has_proof"), [(None, False), (b"", False), (b",p=", False), (b",p=" + b"A" * 43 + b"=", True)]
)
def test_a_postgres_login_counts_only_with_its_proof(method, last, has_proof):
    def speak(talk):
        talk.reach(Reached.WENT_ON)
        postgres._log_in(talk, postgres.Login(talk.attempt.login))

    talk = reached(speak, *scram(method, last), login=2)
    proof = Reached.BOUND_LOGIN if method.endswith(b"PLUS") else Reached.LOGIN_ANSWER
    assert talk.reached is (proof if has_proof else Reached.WENT_ON)
    assert not talk.confused


def mix(one, two):
    return bytes(a ^ b for a, b in zip(one, two, strict=True))


def sha2(password):
    once = hashlib.sha256(password).digest()
    return mix(once, hashlib.sha256(hashlib.sha256(once).digest() + SEED).digest())


def native(password):
    once = hashlib.sha1(password).digest()
    return mix(once, hashlib.sha1(SEED + hashlib.sha1(once).digest()).digest())


@pytest.mark.parametrize("first", [True, False], ids=["in the first packet", "after a change of the method"])
@pytest.mark.parametrize(
    ("answer", "level", "foreign"),
    [
        (b"", Reached.WENT_ON, False),
        (b"\1", Reached.WENT_ON, False),  # `sha256_password` asks for a key with this byte.
        (sha2(PASSWORD), Reached.LOGIN_ANSWER, False),
        (native(PASSWORD), Reached.LOGIN_ANSWER, False),
        (sha2(b"My-Real-One"), Reached.LOGIN_ANSWER, True),
        (PASSWORD + b"\0", Reached.PASSWORD, False),
    ],
)
def test_a_mysql_login_counts_only_if_it_is_made_from_a_password(first, answer, level, foreign):
    def speak(talk):
        talk.reach(Reached.WENT_ON)
        talk.send(b"hello")
        number, data = mysql._receive(talk)
        mysql._log_in(talk, SEED, number, data)

    def packet(body):
        return len(body).to_bytes(3, "little") + b"\1" + body

    start = bytes(32) + b"app\0"
    if first:
        steps = [packet(start + bytes([len(answer)]) + answer + b"db\0" + mysql.PLUGIN + b"\0")]
    else:
        steps = [packet(start + b"\0db\0sha256_password\0"), packet(answer)]
    talk = reached(speak, *steps)
    assert (talk.reached, talk.foreign_password) == (level, foreign)


@pytest.mark.parametrize(("sent", "level"), [(b"\0", Reached.WENT_ON), (b"x" * 256, Reached.PASSWORD)])
def test_a_mysql_client_without_a_password_does_not_send_one(sent, level):
    """After the key of the server, the locked password is as long as the key."""

    class Key:
        public_key = b"PUBLIC KEY"

    def speak(talk):
        talk.certificates = Key
        talk.reach(Reached.WENT_ON)
        talk.send(b"hello")
        number, data = mysql._receive(talk)
        mysql._log_in(talk, SEED, number, data)

    def packet(body):
        return len(body).to_bytes(3, "little") + b"\1" + body

    start = packet(bytes(32) + b"app\0\0db\0" + mysql.PLUGIN + b"\0")
    assert reached(speak, start, packet(mysql.KEY_PLEASE), packet(sent)).reached is level


@pytest.mark.parametrize(
    ("text", "level"),
    [
        (b".\r\n", Reached.WENT_ON),
        (b"\r\n.\r\n", Reached.WENT_ON),
        (b"Subject: x\r\n\r\nx\r\n.\r\n", Reached.MAIL),
        (b"\r\nx\r\n", Reached.MAIL),  # The client hangs up before the end.
    ],
)
def test_a_mail_counts_only_with_text(text, level):
    lines = [b"MAIL FROM:<a@fake.test>\r\n", b"RCPT TO:<b@fake.test>\r\n", b"DATA\r\n", text]
    assert reached(smtp.speak, *lines).reached is level


def cancelled(answer):
    assert answer.startswith(b"501 ")


@pytest.mark.parametrize(
    ("steps", "level"),
    [
        ([b"AUTH LOGIN\r\n", b"*\r\n", cancelled], Reached.WENT_ON),
        ([b"AUTH LOGIN\r\n", b"YXBw\r\n", b"*\r\n", cancelled], Reached.WENT_ON),
        ([b"AUTH PLAIN\r\n", b"*\r\n", cancelled], Reached.WENT_ON),
        ([b"AUTH LOGIN\r\n", b"*\r\n", b"QUIT\r\n"], Reached.WENT_ON),
        ([b"AUTH LOGIN\r\n", b"YXBw\r\n", b"\r\n"], Reached.WENT_ON),
        ([b"AUTH PLAIN AGFwcAA=\r\n"], Reached.WENT_ON),  # The user `app`, and an empty password.
        ([b"AUTH LOGIN\r\n", b"YXBw\r\n", b"eA==\r\n"], Reached.PASSWORD),
        ([b"AUTH LOGIN YXBw\r\n", b"eA==\r\n"], Reached.PASSWORD),
        ([b"AUTH PLAIN AGFwcAB4\r\n"], Reached.PASSWORD),
        ([b"AUTH PLAIN\r\n", b"AGFwcAB4\r\n"], Reached.PASSWORD),
    ],
)
def test_a_mail_login_counts_only_with_a_password(monkeypatch, steps, level):
    monkeypatch.setattr(smtp, "SECONDS_BEFORE_GREETING", 0)
    talk = reached(smtp.speak, b"EHLO x\r\n", *steps)
    assert talk.reached is level
    assert not talk.confused


@pytest.mark.parametrize(
    ("error", "is_ours"),
    [
        (OSError(errno.ENOMEM, "no memory"), True),
        (OSError(errno.EMFILE, "too many files"), True),
        (ssl.SSLError(1, "[SSL: TLSV1_ALERT_UNKNOWN_CA]"), False),
        (ssl.SSLEOFError(8, "EOF"), False),
        (ConnectionResetError(errno.ECONNRESET, "reset"), False),
        (OSError(errno.ENOTCONN, "the command is gone"), False),
        (OSError(errno.EINVAL, "the command is gone, on macOS"), False),
    ],
)
def test_a_fault_of_our_own_encryption_is_not_a_refusal(error, is_ours):
    class Broken:
        def context(self, server, lookalike):
            return self

        def wrap_socket(self, sock, server_side):
            raise error

    def speak(talk):
        talk.certificates = Broken()
        talk.start_tls()

    assert reached(speak, server=Server.OTHER_NAME).confused is is_ours


def test_the_right_postgres_server_still_proves_that_it_knows_the_password():
    """The signature of the server covers all three messages."""
    seen = []

    def speak(talk):
        postgres._log_in(talk, postgres.Login.SCRAM)

    def finish(answer):
        seen.append(answer[9:])
        body = b"c=biws,r=abcx,p=proof"
        return b"p" + struct.pack("!I", len(body) + 4) + body

    def check(answer):
        seen.append(answer[9:])
        return b""

    start, _ = scram(b"SCRAM-SHA-256", b"")
    talk = reached(speak, start, finish, check, server=Server.RIGHT, login=1)
    server_first, signature = seen
    salt = base64.b64decode(server_first.split(b",s=")[1].split(b",")[0])
    key = hmac.digest(hashlib.pbkdf2_hmac("sha256", PASSWORD, salt, 4096), b"Server Key", "sha256")
    signed = b"n=,r=abc," + server_first + b",c=biws,r=abcx"
    assert signature == b"v=" + base64.b64encode(hmac.digest(key, signed, "sha256"))
    assert talk.reached is Reached.LOGIN_ANSWER
