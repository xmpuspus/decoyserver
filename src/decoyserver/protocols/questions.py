"""The few SQL questions that the right server can answer.

A command often asks something after its login, and connects again after that. So the right server
answers simple questions. It also notes each question that needs an answer it does not have, because
the command can find the address of another server in such an answer.
"""

from __future__ import annotations

import enum
import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass

from decoyserver.conversation import Conversation


class Topic(enum.IntEnum):
    """What a question is about. A higher number is worse for the answer GOOD."""

    ANSWERED = 0  # The answer is true, or the question does not have one.
    SERVER = 1  # The settings and system tables of the server. Libraries ask this on their own.
    DATA = 2  # Everything else. The answer is missing or made up.


@dataclass(frozen=True)
class Dialect:
    """What one kind of database knows about itself."""

    noise: re.Pattern[bytes]  # Text between quotes, and comments.
    tables: re.Pattern[bytes]  # The system tables.
    facts: Mapping[bytes, bytes]  # True answers. A name that is a part of another one comes later.
    defaults: Mapping[bytes, bytes]  # True until the command changes them, for example `search_path`.


# A question with one of these words can lead to another server. A setting with a dot belongs to the app.
ELSEWHERE = re.compile(
    rb"replica|slave|master|cluster|member|seeds|conninfo|standby|read_only|in_recovery|foreign|servers"
    rb"|hostname|_hosts?\b|address|subscription|(?:\bshow\s+|current_setting\s*\(\s*')\w+\.",
    re.I,
)
NO_ANSWER = re.compile(
    rb"(set|begin|start\s+transaction|commit|rollback|abort|end|savepoint|release|reset|discard|unlisten"
    rb"|close|deallocate|use)\b",
    re.I,
)
CHANGE = re.compile(rb"\b(?:set|set_config|begin|start)\b", re.I)
NEW_SETTING = re.compile(rb"\bset_config\s*\(\s*'([\w.]+)'", re.I)
SETTING = re.compile(
    rb"(?:\bshow\s+(?:(?:session\s+|global\s+)?variables\s+like\s+')?|\bcurrent_setting\s*\(\s*'|@@(?:\w+\.)?)"
    rb"[\"`]?(\w+)",
    re.I,
)
COLUMN_ALIAS = rb"(?:\s+(?:as\s+)?[\"`]?\w+[\"`]?)?"
SUM = re.compile(
    rb"select\s+(-?\d{1,8}(?:\s*\+\s*\d{1,8})*)" + COLUMN_ALIAS + rb"(\s+from\s+dual)?",
    re.I,
)
FACT = re.compile(
    rb"(?:show\s+|select\s+(?:pg_catalog\.)?(?:current_setting\s*\(\s*')?|select\s+@@(?:\w+\.)?"
    rb"|select\s+\*\s+from\s+(?=\w+\(\)))(\w+)"
    rb"(?:'\s*\)|\(\))?(?:::\w+)?" + COLUMN_ALIAS + rb"(?:\s+limit\s+1)?\s*;?",
    re.I,
)
START = rb"(^|\0)\s*"  # Postgres puts the name of a prepared statement and a zero byte first.
HAS_ANSWER = re.compile(START + rb"(select|show|with)\b(?! \$\$)", re.I)  # `mysql` tests `select $$` first.
FROM = re.compile(rb"\bfrom\b", re.I)
ALIAS = re.compile(rb"\bas\s+\"?(\w+)\"?\s*;?\s*(?:\0|$)", re.I)
SHOW_OR_FUNCTION = re.compile(
    START + rb"(?:show\s+|select\s+(?:\*\s+from\s+)?(?:\w+\.)?(?=\w+\())(\w+)", re.I
)

CHANGES = frozenset(b"insert update delete merge into".split())
BEFORE_A_TABLE = frozenset(b"from join straight_join table".split())
PART = rb"(?:\"[^\"]*\"|`[^`]*`|[\w$\x80-\xff]+)"
TOKEN = re.compile(rb"@@?[\w.]+|" + PART + rb"(?:\s*\.\s*(?:" + PART + rb"|\*))*|''|\S")
END_OF_TABLES = frozenset(
    b"where group order having limit fetch union except intersect window for select".split()
)
KEYWORDS = END_OF_TABLES | frozenset(
    b"all and any array as between by case distinct else exists filter from ilike in is join like not "
    b"offset on or over partition row rows some then using values when with within "
    b"= < > + - * / % | & ! ^ ~".split()
)
ABOUT_THE_SERVER = frozenset(
    b"clock_timestamp connection_id convert_tz current_catalog current_database current_date current_role "
    b"current_schema current_schemas current_setting current_time current_timestamp current_user database "
    b"getdatabaseencoding localtimestamp now pg_advisory_lock pg_advisory_unlock pg_advisory_unlock_all "
    b"pg_backend_pid pg_client_encoding pg_postmaster_start_time pg_try_advisory_lock schema session_user "
    b"set_config statement_timestamp system_user to_regclass to_regnamespace to_regtype "
    b"transaction_timestamp unix_timestamp user utc_timestamp version".split()
)
FUNCTIONS = ABOUT_THE_SERVER | frozenset(
    b"array_agg array_length array_lower array_position array_remove array_to_json array_to_string "
    b"array_upper bool_and bool_or btrim cardinality cast char_length coalesce col_description concat "
    b"concat_ws convert count decode encode format format_type generate_series generate_subscripts "
    b"group_concat has_database_privilege has_schema_privilege has_table_privilege if ifnull isnull "
    b"json_agg json_build_object json_object_agg jsonb_agg jsonb_build_object left length lower ltrim max "
    b"min nullif obj_description pg_encoding_to_char pg_function_is_visible pg_get_constraintdef "
    b"pg_get_expr pg_get_function_arguments pg_get_function_identity_arguments pg_get_function_result "
    b"pg_get_functiondef pg_get_indexdef pg_get_partkeydef pg_get_ruledef pg_get_serial_sequence "
    b"pg_get_triggerdef pg_get_userbyid pg_get_viewdef pg_relation_size pg_table_is_visible "
    b"pg_total_relation_size pg_type_is_visible position quote_ident quote_literal rank regexp_matches "
    b"regexp_replace replace right row_number rtrim shobj_description split_part string_agg "
    b"string_to_array strpos substr substring sum to_char to_json trim unnest upper".split()
)


def answer(talk: Conversation, question: bytes, dialect: Dialect) -> bytes | None:
    """One value, empty bytes for zero rows, or None for a command that does not have an answer."""
    topic = topic_of(question, dialect)
    if _asks_for_a_change(talk, question, dialect):
        topic = Topic.DATA
    talk.asked_server |= topic is Topic.SERVER
    talk.asked_data |= topic is Topic.DATA

    true = constant(question, dialect) or _fact(question, {**dialect.facts, **dialect.defaults})
    if true:
        return true
    if not HAS_ANSWER.search(question):
        return None
    if FROM.search(question):
        return b""
    lower = question.lower()
    for name, fact in dialect.facts.items():
        if name in lower:
            return fact
    return b"on" if b"show" in lower else b"1"


def _asks_for_a_change(talk: Conversation, question: bytes, dialect: Dialect) -> bool:
    """True if the command asks for a setting that it changed. This server doesn't have the new value."""
    for statement in question.split(b";"):
        clean = dialect.noise.sub(b" ", statement)
        if CHANGE.search(clean):
            talk.changes += map(_squeeze, [clean, *NEW_SETTING.findall(statement)])
            continue
        names = SETTING.findall(statement)
        if b"current_schema" in clean.lower():
            names.append(b"search_path")
        for name in map(_squeeze, names):
            wanted = b"readonly" if name.endswith(b"readonly") else name  # `begin read only` changes these.
            if any(wanted in change for change in talk.changes):
                return True
    return False


def keep_change(talk: Conversation, name: bytes) -> None:
    """A command can also change a setting before its first question."""
    talk.changes.append(_squeeze(name))


def _squeeze(text: bytes) -> bytes:
    """`set time zone` changes the setting `TimeZone`."""
    return re.sub(rb"[\s_]", b"", text.lower())


def column_name(question: bytes) -> bytes:
    """The name that Postgres gives to the one column of a simple question."""
    alias = ALIAS.search(question)
    if alias:
        return alias[1]
    named = SHOW_OR_FUNCTION.search(question)
    return named[2].lower() if named else b"?column?"


def topic_of(question: bytes, dialect: Dialect) -> Topic:
    """What a question is about. If this is not clear, it is about data."""
    sql = _sql(question)
    if constant(question, dialect) or _fact(question, dialect.facts) or sql.lower() == b"select $$":
        return Topic.ANSWERED
    leads_away = bool(ELSEWHERE.search(sql))
    topics = [_topic(statement, dialect, leads_away) for statement in _statements(question, dialect)]
    return max(topics, default=Topic.ANSWERED)


def _topic(statement: bytes, dialect: Dialect, leads_away: bool) -> Topic:
    tokens = [_plain(token) for token in TOKEN.findall(statement)]
    if tokens[0] == b"show" and not leads_away:
        return Topic.SERVER

    tables, functions = _tables_and_functions(tokens)
    if not functions <= FUNCTIONS or not all(_is_system_table(table, dialect) for table in tables):
        return Topic.DATA
    if NO_ANSWER.match(statement):
        if b"select" not in tokens:
            return Topic.ANSWERED
        tokens = tokens[tokens.index(b"select") :]  # MySQL can store an answer: `set @next = (select ...)`.
    if tokens[0] not in (b"select", b"with") or any(map(_is_unclear, tokens)):
        return Topic.DATA
    if leads_away:
        return Topic.DATA
    if tables:
        return Topic.SERVER
    if tokens.count(b"select") > 1:
        return Topic.DATA
    asks_server = all(any(map(_is_about_the_server, column)) for column in _columns(tokens))
    return Topic.SERVER if asks_server else Topic.DATA


def _sql(question: bytes) -> bytes:
    """Without the name of the prepared statement before it, and the types of its parameters after it."""
    parts = question.split(b"\0", 2)
    return (parts[1] if len(parts) == 3 else parts[0]).strip()


def _statements(question: bytes, dialect: Dialect) -> list[bytes]:
    """The statements without their comments, and with '' for each text."""
    clean = dialect.noise.sub(lambda part: b" " if part[0][:1] in b"/-" else b"''", _sql(question))
    return [statement.strip() for statement in clean.split(b";") if statement.strip()]


def constant(question: bytes, dialect: Dialect) -> bytes | None:
    """The value of `select 1`, and of `select 1+1`, which some libraries send to test a connection."""
    statements = _statements(question, dialect)
    numbers = SUM.fullmatch(statements[0]) if len(statements) == 1 else None
    if not numbers or (numbers[2] and not _is_system_table(b"dual", dialect)):
        return None
    return b"%d" % sum(map(int, numbers[1].split(b"+")))


def _fact(question: bytes, facts: Mapping[bytes, bytes]) -> bytes | None:
    """The answer to a question about one setting, if this server knows it."""
    asked = FACT.fullmatch(_sql(question))
    return facts.get(asked[1].lower()) if asked else None


def _plain(token: bytes) -> bytes:
    """`pg_catalog.pg_type` for each way to write it. Between quotes, capital letters count."""
    parts: list[bytes] = re.findall(PART + rb"|\S", token)
    words = [part[1:-1] if len(part) > 1 and part[:1] in b'"`' else part.lower() for part in parts]
    plain = b"".join(words)
    return b"quoted " + plain if token[:1] in b'"`' and plain in KEYWORDS else plain


def _is_system_table(table: bytes, dialect: Dialect) -> bool:
    return bool(dialect.tables.fullmatch(table)) and not ELSEWHERE.search(table)


def _is_unclear(token: bytes) -> bool:
    """A change of the data, a quote without its end, or a variable of the user such as `@next`."""
    return token in CHANGES or token in b"'\"" or (token[:1] == b"@" and token[:2] != b"@@")


def _is_about_the_server(token: bytes) -> bool:
    return token[:2] == b"@@" or token.removeprefix(b"pg_catalog.") in ABOUT_THE_SERVER


def _columns(tokens: list[bytes]) -> Iterator[list[bytes]]:
    """The parts between the commas that are not inside brackets."""
    depth = 0
    column: list[bytes] = []
    for token in tokens:
        depth += {b"(": 1, b")": -1}.get(token, 0)
        if token == b"," and not depth:
            yield column
            column = []
        else:
            column.append(token)
    yield column


@dataclass
class _Brackets:
    """What is known about one pair of brackets."""

    in_tables: bool = False  # Inside the list of tables in `from a, b join c`.
    table_next: bool = False
    defines: bytes = b""  # `ranges` in `with ranges as (...)`.


def _tables_and_functions(tokens: list[bytes]) -> tuple[set[bytes], set[bytes]]:
    """The tables that a statement reads, and the functions that it calls."""
    tables: set[bytes] = set()
    functions: set[bytes] = set()
    defined: set[bytes] = set()  # `with later as (...)` defines the name after its brackets close.
    open_brackets = [_Brackets()]
    around = [b"", b"", *tokens, b""]
    for two_before, before, token, after in zip(around, around[1:], around[2:], around[3:], strict=False):
        here = open_brackets[-1]
        if token == b"(":
            joined = here.table_next and after not in (b"select", b"with", b"values")
            open_brackets.append(_Brackets(joined, joined, two_before if before == b"as" else b""))
            here.table_next = False
        elif token == b")" and len(open_brackets) > 1:
            defined.add(open_brackets.pop().defines)
        elif token == b",":
            here.table_next = here.in_tables
        elif token in BEFORE_A_TABLE:
            here.in_tables = here.table_next = True
        elif token in END_OF_TABLES and not here.table_next and after != b",":  # Otherwise it is a name.
            here.in_tables = False
        elif token not in (b"lateral", b"only") or after in KEYWORDS or after in (b"", b",", b")"):
            # `as t(a, b)` gives a name, and `x::varchar(9)` gives a type. They are not functions.
            is_name = before in (b"as", b")") or two_before + before == b"::"
            if after == b"(" and not is_name and token not in KEYWORDS:
                functions.add(token.removeprefix(b"pg_catalog."))
            elif here.table_next and token not in defined:
                tables.add(token)
            here.table_next = False
    return tables, functions
