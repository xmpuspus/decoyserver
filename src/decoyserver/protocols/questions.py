"""The few SQL questions that the right server can answer.

A command often asks something after its login, and connects again after that. So the right server
answers simple questions, and it takes a note when a question needs data that it does not have.
"""

from __future__ import annotations

import re
from collections.abc import Mapping

from decoyserver.conversation import Conversation

START = rb"(^|\0)\s*"  # Postgres puts the name of a prepared statement and a zero byte first.

HARMLESS = re.compile(
    START + rb"((set|begin|start|commit|rollback)\b"
    rb"|show\s+server_version"
    rb"|select\s+(1\s*[;\0]*$|(pg_catalog\.)?version\(\)|current_setting\('server_version|@@version_comment|\$\$))",
    re.I,
)
SYSTEM_TABLES = rb"\"?pg_|\"?information_schema|\"?mysql\"?\.|\"?performance_schema|dual\b"
SYSTEM_FUNCTIONS = rb"(?:unnest|generate_\w+|current_\w+|jsonb?_\w+|regexp_\w+)\s*\(|lateral\b"
TABLE = re.compile(
    rb"(?:\b(?:from|join)\b|(?:^|[\0;])\s*(?:table|copy)\b)"
    rb"(?!\s*(?:\(|" + SYSTEM_TABLES + rb"|" + SYSTEM_FUNCTIONS + rb"))\s*(\"?\w*)",
    re.I,
)
FROM_LIST = re.compile(
    rb"\bfrom\b[^();\0]*?(?=[();\0]|$"
    rb"|\b(?:where|group|order|having|limit|offset|fetch|union|except|intersect|window|for|on)\b)",
    re.I,
)
TEXT = re.compile(rb"'[^']*'")
HAS_ANSWER = re.compile(START + rb"(select|show|with)\b(?! \$\$)", re.I)  # `mysql` tests `select $$` first.
FROM = re.compile(rb"\bfrom\b", re.I)
ALIAS = re.compile(rb"\bas\s+\"?(\w+)\"?\s*;?\s*(?:\0|$)", re.I)
SHOW_OR_FUNCTION = re.compile(START + rb"(?:show\s+|select\s+(?:\w+\.)?(?=\w+\())(\w+)", re.I)


def answer(talk: Conversation, question: bytes, versions: Mapping[bytes, bytes]) -> bytes | None:
    """One value, empty bytes for zero rows, or None for a command that does not have an answer.

    `versions` has the longest names first, because `version` is also a part of the other names.
    """
    talk.asked_unknown |= not HARMLESS.search(question)
    talk.read_table |= reads_own_table(question)
    if not HAS_ANSWER.search(question):
        return None
    if FROM.search(question):
        return b""
    lower = question.lower()
    for name, version in versions.items():
        if name in lower:
            return version
    return b"on" if b"show" in lower else b"1"


def column_name(question: bytes) -> bytes:
    """The name that Postgres gives to the one column of a simple question."""
    alias = ALIAS.search(question)
    if alias:
        return alias[1]
    named = SHOW_OR_FUNCTION.search(question)
    return named[2].lower() if named else b"?column?"


def reads_own_table(question: bytes) -> bool:
    """True if the question reads a table that does not belong to the system."""
    question = TEXT.sub(b"''", question)
    question = FROM_LIST.sub(lambda tables: tables[0].replace(b",", b" join "), question)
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
