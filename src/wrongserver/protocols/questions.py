"""The few SQL questions that the right server can answer.

A command often asks something after its login, and connects again after that. So the right server
answers simple questions, and it takes a note when a question needs data that it does not have.
"""

from __future__ import annotations

import re

from wrongserver.conversation import Conversation

START = rb"(^|\0)\s*"  # Postgres puts the name of a prepared statement and a zero byte first.

HARMLESS = re.compile(
    START + rb"((set|begin|start|commit|rollback)\b"
    rb"|select\s+(1\s*[;\0]*$|(pg_catalog\.)?version\(\)|@@version_comment|\$\$))",
    re.I,
)
SYSTEM_TABLES = rb"\"?pg_|\"?information_schema|\"?mysql\"?\.|\"?performance_schema|dual\b"
TABLE = re.compile(rb"\b(?:from|join)\s+(?!\(|" + SYSTEM_TABLES + rb")(\"?\w*)", re.I)
TEXT = re.compile(rb"'[^']*'")
HAS_ANSWER = re.compile(START + rb"(select|show|with)\b(?! \$\$)", re.I)  # `mysql` tests `select $$` first.
FROM = re.compile(rb"\bfrom\b", re.I)


def answer(talk: Conversation, question: bytes, version: bytes) -> bytes | None:
    """One value, empty bytes for zero rows, or None for a command that does not have an answer."""
    talk.asked_unknown |= not HARMLESS.search(question)
    talk.read_table |= reads_own_table(question)
    if not HAS_ANSWER.search(question):
        return None
    if FROM.search(question):
        return b""
    lower = question.lower()
    if b"version" in lower:
        return version
    return b"on" if b"show" in lower else b"1"


def reads_own_table(question: bytes) -> bool:
    """True if the question reads a table that does not belong to the system."""
    question = TEXT.sub(b"''", question)
    return any(not _is_defined_before(question, table) for table in TABLE.finditer(question))


def _is_defined_before(question: bytes, table: re.Match[bytes]) -> bool:
    """True for `ranges` in `with ranges as (...) select * from ranges`, after the bracket closes."""
    name = table[1].strip(b'"')
    before = question[: table.start()]
    definition = re.search(rb"\b" + re.escape(name) + rb"\"?\s+as\s+(\w+\s+){0,2}\(", before, re.I)
    if not name or not definition:
        return False
    depth = 1
    for byte in before[definition.end() :]:
        depth += {ord("("): 1, ord(")"): -1}.get(byte, 0)
        if depth == 0:
            return True
    return False
