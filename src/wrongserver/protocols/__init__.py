"""The languages that the fake servers speak."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from wrongserver.conversation import Conversation
from wrongserver.protocols import mysql, postgres, smtp


@dataclass(frozen=True)
class Protocol:
    name: str
    title: str
    scheme: str
    speak: Callable[[Conversation], None]
    logins: int = 1  # How many login methods the server can ask for, one after the other.
    database: bool = True

    def url(self, user: str, password: str, host: str, port: int, database: str) -> str:
        end = f"/{database}" if self.database else ""
        return f"{self.scheme}://{user}:{password}@{host}:{port}{end}"


PROTOCOLS = {
    protocol.name: protocol
    for protocol in (
        Protocol("postgres", "Postgres", "postgresql", postgres.speak, logins=len(postgres.Login)),
        Protocol("mysql", "MySQL", "mysql", mysql.speak),
        Protocol("smtp", "mail", "smtp", smtp.speak, database=False),
    )
}
