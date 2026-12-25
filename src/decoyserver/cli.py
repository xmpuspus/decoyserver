"""The command line."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import signal
import sys
import textwrap
import traceback
from collections.abc import Sequence
from types import FrameType
from typing import NoReturn, TextIO

import decoyserver
from decoyserver.check import CannotStart, check
from decoyserver.conversation import Reached, Server
from decoyserver.protocols import PROTOCOLS
from decoyserver.verdict import DOCS, SERVER_NAMES, Answer, Report, Row

USAGE = "decoyserver [options] {postgres,mysql,smtp} -- COMMAND"
DESCRIPTION = "Find out if your app gives its password to a fake server."
MANUAL = """\
examples:
  decoyserver postgres -- psql '{url}?sslmode=require' -c 'select 1'
  DATABASE_URL='{url}' decoyserver postgres -- python connect.py
  decoyserver mysql -- mysql -h {host} -P {port} -u {user} -p{password} -e 'select 1'

decoyserver runs your own command about 6 times, or more if it opens several connections. Each time,
another server answers it on 127.0.0.1: the right one, or one of three fakes. The password is made up.

Write these in the command, or in an environment variable:
  {url}                    the whole address, with the user and the password
  {host} {port} {db}       the server
  {user} {password}        the login
  {ca}                     the file of the test authority, for programs with their own setting

If your command ignores all of these, it talks to your real server. So choose a command that only
connects, asks `select 1` and ends.

exit codes: 0 GOOD, 1 BAD, 2 STOP (it can't tell)
"""

LABELS = {
    Server.RIGHT: "right server",
    Server.SELF_SIGNED: "self-signed certificate",
    Server.OTHER_NAME: "certificate for another name",
    Server.NO_ENCRYPTION: "no encryption",
}
SAYS = {
    Reached.NOTHING: "hung up",
    Reached.HUNG_UP: "hung up",
    Reached.WENT_ON: "went on, and stopped before the login",
    Reached.BOUND_LOGIN: "started a login that is tied to the certificate",
    Reached.MAIL: "SENT THE MAIL",
    Reached.LOGIN_ANSWER: "ANSWERED THE LOGIN",
    Reached.PASSWORD: "SENT THE PASSWORD",
}
RED, GREEN, YELLOW, DIM, BOLD = "31", "32", "33", "2", "1"
COLORS = {Answer.GOOD: GREEN, Answer.BAD: RED, Answer.STOP: YELLOW}
NARROWEST, WIDEST = 40, 88
ISSUES = "https://github.com/xmpuspus/decoyserver/issues"


def main(arguments: Sequence[str] | None = None) -> int:
    words = list(sys.argv[1:] if arguments is None else arguments)
    options, command = _parse(words)
    signal.signal(signal.SIGTERM, _leave)  # A cancelled CI job must clean up too.
    signal.signal(signal.SIGHUP, _leave)
    progress = _Progress(sys.stderr)
    try:
        report = check(
            options.protocol,
            command,
            host=options.host,
            port=options.port,
            timeout=options.timeout,
            on_run=progress.show,
        )
    except CannotStart as error:
        progress.clear()
        return _stop(options, str(error))
    except KeyboardInterrupt:
        progress.clear()
        return 130
    except Exception:  # Python would end with exit code 1, and here that means BAD.
        progress.clear()
        traceback.print_exc()
        return _stop(options, f"decoyserver has a fault. Please report it: {ISSUES}")
    progress.clear()

    if options.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        _print(report, options.show_output, _Paint(sys.stdout))
    return report.answer.exit_code


def _stop(options: argparse.Namespace, reason: str) -> int:
    if options.json:
        print(json.dumps({"answer": "STOP", "protocol": options.protocol, "reason": reason}, indent=2))
    else:
        print(f"STOP  {reason}", file=sys.stderr)
    return Answer.STOP.exit_code


def _leave(number: int, frame: FrameType | None) -> NoReturn:
    sys.exit(128 + number)


def _parse(words: list[str]) -> tuple[argparse.Namespace, list[str]]:
    cut = words.index("--") if "--" in words else len(words)
    parser = argparse.ArgumentParser(
        prog="decoyserver",
        usage=USAGE,
        description=DESCRIPTION,
        epilog=MANUAL,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("protocol", choices=PROTOCOLS, help="what your app connects to")
    parser.add_argument("--host", default="127.0.0.1", metavar="NAME", help="another name of this computer")
    parser.add_argument("--port", type=int, default=0, metavar="N", help="a fixed port, such as 587")
    parser.add_argument("--timeout", type=float, default=30, metavar="N", help="seconds for one run (30)")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    parser.add_argument(
        "--show-output",
        action="store_true",
        help="after a STOP, print the last lines of your command. They can hold a real password",
    )
    parser.add_argument("--version", action="version", version=f"decoyserver {decoyserver.__version__}")
    options = parser.parse_args(words[:cut])
    command = words[cut + 1 :]
    if not command:
        parser.error("write your command after --")
    if not 0 <= options.port < 65536:
        parser.error("--port must be a number from 1 to 65535")
    if options.timeout <= 0:
        parser.error("--timeout must be more than 0")
    return options, command


class _Paint:
    def __init__(self, stream: TextIO) -> None:
        self.on = stream.isatty() and "NO_COLOR" not in os.environ and os.environ.get("TERM") != "dumb"

    def __call__(self, text: str, *codes: str) -> str:
        return f"\033[{';'.join(codes)}m{text}\033[0m" if self.on and codes else text


class _Progress:
    """One line that says which server answers now. It shows only on a terminal."""

    def __init__(self, stream: TextIO) -> None:
        self.stream = stream
        self.on = stream.isatty() and os.environ.get("TERM") != "dumb"

    def show(self, number: int, server: Server) -> None:
        if self.on:
            self.stream.write(f"\r\033[K  run {number}: {SERVER_NAMES[server]}")
            self.stream.flush()

    def clear(self) -> None:
        if self.on:
            self.stream.write("\r\033[K")
            self.stream.flush()


def _print(report: Report, show_output: bool, paint: _Paint) -> None:
    if report.rows:
        print()
        for row in report.rows:
            print(_line(row, paint))
        print()

    def say(label: str, text: str, *codes: str) -> None:
        print(f"{paint(f'{label:6}', *codes)}{_wrap(text, 6)}")

    say(report.answer.name, report.reason, BOLD, COLORS[report.answer])
    print()
    if report.fix:
        advice, setting = report.fix.split("\n", 1)
        say("Fix", advice, BOLD)
        print(f"      {paint(setting, GREEN)}")
    for note in report.notes:
        say("Note", note, DIM)
    if report.answer is Answer.BAD:
        say("More", f"{DOCS}/fixes.md", DIM)
    if report.answer is Answer.GOOD:
        say("More", f"{DOCS}/limits.md", DIM)
    if report.answer is Answer.STOP:
        if not show_output:
            say("Note", "To see the last lines of your command, add --show-output before the --.", DIM)
        elif report.last_lines:
            print("\nThe last lines of your command:")
            for line in report.last_lines:
                print(f"  {line}")


def _line(row: Row, paint: _Paint) -> str:
    says = SAYS[row.reached]
    if row.server is Server.RIGHT:
        kind, good = "", row.reached >= Reached.BOUND_LOGIN
        says = "logged in" if good else "did not log in"
    else:
        kind, good = "fake", row.reached <= Reached.HUNG_UP
        if row.reached is Reached.PASSWORD and not row.encrypted:
            says += ", in plain text"
        if row.connection > 1:
            says += f", on connection {row.connection}"
    leaked = row.server is not Server.RIGHT and row.reached >= Reached.MAIL
    color = (BOLD, RED) if leaked else (GREEN,) if good else (YELLOW,)
    return f"  {paint(f'{kind:6}', DIM)}{LABELS[row.server]:31}{paint(says, *color)}"


def _wrap(text: str, indent: int) -> str:
    return textwrap.fill(
        text,
        max(min(shutil.get_terminal_size().columns, WIDEST) - indent, NARROWEST),
        subsequent_indent=" " * indent,
        break_long_words=False,
        break_on_hyphens=False,
    )
