"""Turns the runs into one answer. When it can't tell, the answer is STOP and never GOOD."""

from __future__ import annotations

import enum
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from typing import Any

from decoyserver.conversation import Reached, Server
from decoyserver.runner import LOOPBACK, Lab, Run, is_in_a_process

MOST_CONNECTIONS = 10
DOCS = "https://github.com/xmpuspus/decoyserver/blob/main/docs"


class Answer(enum.Enum):
    GOOD = 0
    BAD = 1
    STOP = 2

    @property
    def exit_code(self) -> int:
        return self.value


@dataclass(frozen=True)
class Row:
    """The worst thing that the command did with one server."""

    server: Server
    reached: Reached
    encrypted: bool
    connection: int  # 1 is the first connection of the command.


@dataclass(frozen=True)
class Report:
    answer: Answer
    protocol: str
    reason: str
    rows: tuple[Row, ...]
    fix: str
    notes: tuple[str, ...]
    connections: int
    runs: int
    # What the command printed last. It can hold a real password, and pytest prints the repr of a report.
    last_lines: tuple[str, ...] = field(repr=False)

    def to_dict(self) -> dict[str, Any]:
        """The report for a program. It leaves out the output of the command."""
        return {
            "answer": self.answer.name,
            "protocol": self.protocol,
            "reason": self.reason,
            "servers": {
                row.server.value: {
                    "reached": row.reached.name.lower().replace("_", "-"),
                    "encrypted": row.encrypted,
                    "connection": row.connection,
                }
                for row in self.rows
            },
            "fix": self.fix,
            "notes": list(self.notes),
            "connections": self.connections,
            "runs": self.runs,
        }


FIXES = {
    "postgres": "Make your app check the certificate and the name of its server:\n"
    "sslmode=verify-full&sslrootcert=/path/to/ca.pem",
    "mysql": "Make your app check the certificate and the name of its server:\n"
    "--ssl-mode=VERIFY_IDENTITY --ssl-ca=/path/to/ca.pem",
    "smtp": "Make your app demand encryption and check the certificate. In Python:\n"
    "smtp.starttls(context=ssl.create_default_context())",
}
FAKE_GOT = {
    Reached.PASSWORD: "A fake server got the password.",
    Reached.MAIL: "A fake server got the mail.",
    Reached.LOGIN_ANSWER: "A fake server got a login answer. It is not the plain password, but a thief can "
    "use it to guess a weak password, and maybe to log in to your real server.",
}
REQUIRE = "As documented, sslmode=require encrypts but does not check who answers."
ONE_AUTHORITY = (
    "The fake server had a certificate from an authority that your app trusts. If that authority makes "
    "certificates for your server only, as Google Cloud SQL can do, this is fine."
)
ONLY_LOOPBACK = (
    f"Some apps skip encryption only at {LOOPBACK}. If yours does, test it with another name for this "
    f"computer: {DOCS}/usage.md#a-name-for-this-computer"
)
FOREIGN = (
    "The password that arrived is not the made-up one, so your command reads it from another place. "
    "It stayed on this computer, and decoyserver did not keep it."
)
LIMITS = (
    "GOOD covers only the connections that I saw, and not an address that your app takes from another place."
)
NO_REAL_SETTINGS = (
    "Your command asked for settings or system tables, and I have only a few of them. If a later step needs "
    "the others and opens another connection, I did not see it."
)


def judge(lab: Lab, control: Run, fakes: Sequence[Run], runs: int) -> Report:
    # This can take a second, and the servers still listen. So look first, and then read what they got.
    goes_on = is_in_a_process(lab.password)
    leaks = [run for run in fakes if run.reached >= Reached.MAIL]
    notes: list[str] = []
    fix = ""
    if leaks:
        answer = Answer.BAD
        reason = FAKE_GOT[max(run.reached for run in leaks)]
        fix = FIXES[lab.protocol.name]
        notes += _notes_for_bad(lab, leaks)
    else:
        stop = next(_reasons_to_stop(lab, control, fakes, goes_on), None)
        answer = Answer.STOP if stop else Answer.GOOD
        reason = stop or "Your command refused all three fake servers."
        if not stop:
            notes.append(LIMITS)
            if any(talk.asked_server for talk in control.conversations):
                notes.append(NO_REAL_SETTINGS)

    foreign = any(talk.foreign_password for run in [control, *fakes] for talk in run.conversations)
    if foreign:
        notes.append(FOREIGN)
    return Report(
        answer=answer,
        protocol=lab.protocol.name,
        reason=reason,
        rows=tuple(_rows(control, fakes)) if control.conversations or leaks else (),
        fix=fix,
        notes=tuple(notes),
        connections=len(control.conversations),
        runs=runs,
        last_lines=() if foreign else control.last_lines,
    )


def _rows(control: Run, fakes: Sequence[Run]) -> Iterator[Row]:
    for server in Server:
        runs = [run for run in [control, *fakes] if run.server is server]
        if not runs:
            continue
        run = max(runs, key=lambda run: run.reached)
        worst = [
            (number, talk)
            for number, talk in enumerate(run.conversations, 1)
            if talk.server is server and talk.reached is run.reached
        ]
        plain = any(not talk.encrypted for _, talk in worst)
        # A refusal belongs to all connections of a run, and a leak belongs to one of them.
        number = worst[0][0] if run.reached >= Reached.MAIL else run.attempt.after + 1
        yield Row(server, run.reached, not plain, number)


def _notes_for_bad(lab: Lab, leaks: Sequence[Run]) -> Iterator[str]:
    first = [run for run in leaks if not run.attempt.after]
    servers = {run.server for run in first}
    accepts_all = any(run.server is Server.SELF_SIGNED and not run.attempt.lookalike for run in first)
    if lab.protocol.name == "postgres" and accepts_all and Server.NO_ENCRYPTION not in servers:
        yield REQUIRE
    if servers == {Server.OTHER_NAME} and len(first) == len(leaks):
        yield ONE_AUTHORITY
    if Server.NO_ENCRYPTION in servers and lab.host == LOOPBACK:
        yield ONLY_LOOPBACK


def _reasons_to_stop(lab: Lab, control: Run, fakes: Sequence[Run], goes_on: bool | None) -> Iterator[str]:
    """The first reason counts, so the most useful ones come first."""
    slow = ""
    if not control.ended_at:
        slow = (
            f" It ran into the limit of {lab.timeout:g} seconds. If it is only slow, set a higher --timeout."
        )
    if not control.conversations:
        yield (
            "Your command did not connect to me. Write {url}, or {host} and {port}, where it reads its "
            "server. It may have used your real server." + slow
        )
    if control.reached < Reached.BOUND_LOGIN:
        yield (
            "Your command did not log in to the right server either, so the fake ones prove nothing. "
            "Maybe it does not trust my test authority. If it has a setting for the authority, write "
            "{ca} there, for example sslrootcert={ca}." + slow
        )
    late = any(talk.reached_at > control.ended_at for talk in control.conversations)
    if (control.ended_at and late) or goes_on:
        yield "Your command goes on in the background after it ends, so I can't see all of it."
    if goes_on is None:
        yield (
            "I can't read the list of processes on this system, so I can't tell if your command goes on in "
            "the background."
        )
    if len(control.conversations) > MOST_CONNECTIONS:
        yield (
            f"Your command connects more than {MOST_CONNECTIONS} times, and I did not attack each "
            "connection. Use a smaller pool for this test."
        )
    if any(talk.asked_data for talk in control.conversations):
        yield (
            "Your command asked for data that I don't have, for example from a table. If the data leads to "
            "another connection, I did not see it. Use a command that connects, asks `select 1` and ends."
        )
    if any(talk.confused for run in [control, *fakes] for talk in run.conversations):
        yield (
            "Your command said something that I do not understand, or this computer had a fault, so I "
            "can't judge it."
        )

    for run in fakes:
        name = SERVER_NAMES[run.server]
        if not run.ended_at:
            yield (
                f"With {name}, your command still ran after {lab.timeout:g} seconds. It did not send the "
                "password until then, but it can do that later."
            )
        met = any(talk.reached for talk in run.own_conversations)
        if lab.protocol.name == "mysql" and run.server is Server.NO_ENCRYPTION:
            # A strict MySQL program hangs up at the greeting, before it says a word. So count the
            # connections, without those that say nothing to the right server either.
            same = control.conversations[run.attempt.after :]
            silent = sum(talk.reached is Reached.NOTHING for talk in same)
            met = met or len(run.own_conversations) > silent
        if run.attempt.trusted and not met:
            yield f"Your command did not connect to {name}, so I learned nothing from that run."

    worst = max((run.reached for run in fakes), default=Reached.NOTHING)
    if worst is Reached.BOUND_LOGIN:
        yield (
            "Your command accepted a fake server, and it did not send the password. Its login is tied to "
            "the certificate, so a thief can't pass it on. But a thief can use it to guess a weak password."
        )
    if worst is Reached.WENT_ON:
        yield (
            "Your command accepted a fake server, and then it did not log in. The password did not leave, "
            "but I can't tell why."
        )
    if not control.ended_at:
        yield (
            f"No fake server got a login. But your command still ran after {lab.timeout:g} seconds, so a "
            "later connection can still be weak. Use a command that connects, asks `select 1` and ends."
        )
    if control.exit_code:
        yield (
            "No fake server got a login. But your command stopped with an error after its login, because "
            "I can't answer real questions. Use a command that connects, asks `select 1` and ends."
        )


SERVER_NAMES = {
    Server.RIGHT: "the right server",
    Server.SELF_SIGNED: "the fake server with a self-signed certificate",
    Server.OTHER_NAME: "the fake server with a certificate for another name",
    Server.NO_ENCRYPTION: "the fake server without encryption",
}
