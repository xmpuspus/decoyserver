"""A mail server that takes a login and throws the mail away.

Commands: RFC 5321. Encryption: RFC 3207. Login: RFC 4954.
"""

from __future__ import annotations

import base64
import select

from decoyserver.conversation import Conversation, Reached, Server

SECONDS_BEFORE_GREETING = 2
GOES_ON = (b"AUTH", b"MAIL", b"RCPT", b"DATA")  # A strict program does not say these without encryption.


def speak(talk: Conversation) -> None:
    # A program that starts with encryption speaks first. The others wait for a greeting.
    if select.select([talk.sock], [], [], SECONDS_BEFORE_GREETING)[0] and talk.starts_with_tls():
        talk.start_tls()
    _say(talk, b"220 decoyserver ESMTP")
    while True:
        words = _line(talk).split() or [b""]
        word = words[0].upper()
        if word[:1] == b"\x16":
            raise ValueError("encryption started after the greeting")
        talk.reach(Reached.WENT_ON if talk.tls or word in GOES_ON else Reached.HUNG_UP)

        if word == b"QUIT":
            _say(talk, b"221 bye")
            return
        if word == b"EHLO":
            _say(talk, _abilities(talk))
        elif word == b"STARTTLS":
            if talk.server is Server.NO_ENCRYPTION:
                _say(talk, b"454 no")
            else:
                _say(talk, b"220 go")
                talk.start_tls()
        elif word == b"AUTH":
            _say(talk, _log_in(talk, words[1:]))
        elif word == b"DATA":
            _say(talk, b"354 go")
            while (line := _line(talk)) != b".":
                if line:
                    talk.reach(Reached.MAIL)
            _say(talk, b"250 ok")
        else:
            _say(talk, b"250 ok")


def _say(talk: Conversation, text: bytes) -> None:
    talk.send(text + b"\r\n")


def _line(talk: Conversation) -> bytes:
    line = b""
    while not line.endswith(b"\n"):
        line += talk.read(1)
    return line.rstrip(b"\r\n")


def _abilities(talk: Conversation) -> bytes:
    fake_without_encryption = talk.server is Server.NO_ENCRYPTION
    lines = [b"decoyserver"]
    if talk.tls or fake_without_encryption:
        lines.append(b"AUTH PLAIN LOGIN")
    if not talk.tls and (not fake_without_encryption or talk.attempt.refuses_starttls):
        lines.append(b"STARTTLS")
    lines.append(b"8BITMIME")
    return b"".join(b"250-" + line + b"\r\n" for line in lines[:-1]) + b"250 " + lines[-1]


def _log_in(talk: Conversation, words: list[bytes]) -> bytes:
    """The answer to the login."""
    method, first = words[0].upper(), words[1:]
    data = base64.b64decode(first[0]) if first else b""
    questions = [b"Username:", b"Password:"] if method == b"LOGIN" else [b""]
    for question in questions[len(first) :]:
        _say(talk, b"334 " + base64.b64encode(question))
        line = _line(talk)
        if line == b"*":
            return b"501 cancelled"
        data = base64.b64decode(line)
    # PLAIN sends another name, the user and the password, with a zero byte after each name.
    password = data if method == b"LOGIN" else data.split(b"\0", 2)[-1]
    if password:
        talk.reach(Reached.PASSWORD, password=password)
    return b"235 ok" if talk.server is Server.RIGHT else b"535 no"
