"""Which SQL questions make the answer uncertain. An app can find the address of another server in a table."""

import contextlib
import socket
import struct
import time
from types import SimpleNamespace

import pytest

from decoyserver.conversation import Attempt, Conversation, Reached, Server
from decoyserver.protocols import mysql, postgres
from decoyserver.protocols.questions import Topic, answer, column_name, topic_of

SEQUELIZE = b"""WITH ranges AS (  SELECT pg_range.rngtypid, pg_type.typname AS rngtypname
  FROM pg_range LEFT OUTER JOIN pg_type ON pg_type.oid = pg_range.rngtypid)
  SELECT pg_type.typname, ranges.rngtypname FROM pg_type LEFT OUTER JOIN ranges
  ON pg_type.oid = ranges.rngtypid WHERE (pg_type.typtype IN('b', 'e'));"""
PRISMA = b"""s1\0SELECT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname = $1), version(),
  current_setting('server_version_num')::integer as numeric_version;\0\0\0"""
DJANGO = b"""SELECT VERSION(), @@sql_mode, @@lower_case_table_names,
  CONVERT_TZ('2001-01-01 01:00:00', 'UTC', 'UTC') IS NOT NULL"""
CONNECTOR_J = b"""/* mysql-connector-j-9.5.0 (Revision: a7b3c94f) */SELECT
  @@session.auto_increment_increment AS auto_increment_increment, @@wait_timeout AS wait_timeout"""


@pytest.mark.parametrize(
    "question",
    [
        b"select 1",
        b"SELECT 1 AS ok;",
        b"SELECT 1+1 AS result\0",
        b"/* a pool tests its connection */ select 1",
        b"-- ping\0",
        b";\0",
        b"s1\0select 7\0\0\0",
        b"select version()",
        b"select current_setting('server_version_num')::int4",
        b"show transaction_read_only",
        b"select pg_is_in_recovery()",
        b"begin",
        b"SET client_min_messages TO warning;SET TIME ZONE INTERVAL '+00:00' HOUR TO MINUTE;",
    ],
)
def test_postgres_questions_with_a_true_answer(question):
    assert topic_of(question, postgres.DIALECT) is Topic.ANSWERED


@pytest.mark.parametrize(
    "question",
    [
        b"SELECT oid FROM pg_type",
        b'select * from "pg_catalog"."pg_type"',
        b"select format_type(oid, null)::varchar(9) from pg_catalog.pg_type as t(a, b)",
        b"select table_name from information_schema.tables",
        b"select a.oid, b.oid from pg_type a, pg_class b where a.oid = b.oid order by a.oid, b.oid",
        b"select * from current_schema()",
        b"select current_schema()",
        b"select current_schema(), current_user",
        b"SELECT set_config('TimeZone', 'UTC', false)",
        b"show search_path",
        b"select * from pg_type t, unnest(array[1]) u",
        b"select * from pg_index i, generate_subscripts(i.indkey, 1) k",
        b"select * from pg_type t, lateral unnest(array[1]) u",
        b"select a from pg_type except select b, c from pg_class",
        b"select a, b from only pg_type order by a, b limit 5 offset 5",
        b"select a, b from only (pg_type) offset 5 limit 5",
        b"select a from pg_type t left join lateral (select b, c from pg_class) x on true",
        b"select a from (pg_type t join pg_class c on true) where t.typname = 'from customers'",
        b"SELECT pg_advisory_unlock_all(); CLOSE ALL; UNLISTEN *; RESET ALL;",
        SEQUELIZE,
        PRISMA,
    ],
)
def test_postgres_questions_that_libraries_ask_at_the_start(question):
    assert topic_of(question, postgres.DIALECT) is Topic.SERVER


@pytest.mark.parametrize(
    "question",
    [
        b"select address from customers",
        b'select address from "customers"',
        b"select a.address from pg_type join customers a on true",
        b"select address from pg_type t, customers c where true",
        b'select address from"customers"',
        b"select * from addresses_of_customers()",
        b"table customers",
        b"copy customers (address) to stdout",
        b"s1\0table customers\0\0\0",
        b"copy customers to stdout",
        b"with mine as (select address from customers) select * from mine",
        b"with customers as (select address from customers) select * from customers",
        b"select * from later; with later as (select 1) select * from later",
        b"with open as (select ')' from pg_type select * from open",
        # The name of a table of the user can look like a system table.
        b"SELECT address FROM pg_customer_accounts",
        b"select address from public.pg_type",
        b"select address from information_schema_copy",
        b"select * from version",
        b"select 1 from dual",  # Only MySQL has a table `dual` without content.
        b"select user from mysql.user",
        b"select address from dual",
        b'select address from "PG_TYPE"',
        b'select address from pg_type, "where"',
        b"select address from pg_type\xc3\xa9",
        # A table can hide behind brackets, a condition or a text.
        b"select * from pg_index i, generate_subscripts(i.indkey, 1) k, customers c",
        b"select * from pg_type t join pg_class c on t.oid = c.oid, customers",
        b"select * from pg_type t, (customers c join pg_class on true)",
        b"select version() || $$'$$ || next from customers where a = $$'$$",
        b"select version() || '\\' || next from customers where a = '\\'",
        b"select version() || E'\\'' || next from customers where a = E'\\''",
        b"select oid from pg_type where oid in (table customers)",
        b"with a as (update customers set x = 1 returning address) select address from a, pg_type",
        b"with a as (insert into customers values (1) returning address) select address from a, pg_type",
        b"with a as (delete from pg_type returning oid) select oid from a, pg_type",
        # A function of the user can read each table.
        b"select (current_schemas(true))[1:next_server()]",
        b"select next_server()",
        b"select next_server() from pg_class limit 1",
        b"select version(), next_server()",
        b"select * from pg_type t, lateral next_server() s",
        b"select * from json_customers()",
        b"select current_customer()",
        # The right server doesn't know these values.
        b"select 2.5",
        b"select 2, version()",
        b"select 'db2.example'",
        b"select true",
        b"select * from (select 1) as x",
        b"values (2)",
        b"begin; select 2",
        b"begin; select 1",
        b"copy (select 1) to stdout",
        b"create table later (a int, b int)",
        b"insert into customers values (1) returning address",
        b"update customers set address = 1",
        b"listen new_server",
        b"do $$ begin perform next_server(); end $$",
        b"set x = 1; select address from customers",
        b"select '",
        # These hold the address of another server.
        b"show primary_conninfo",
        b"select current_setting('primary_conninfo')",
        b"show app.next",
        b"select current_setting('app.next')",
        b"select setting from pg_settings",
        b"select client_addr from pg_stat_replication",
        b"select srvoptions from pg_foreign_server",
        b"select version() where pg_is_in_recovery()",
        b"select current_setting('primary_conninfo') from pg_type limit 1",
    ],
)
def test_postgres_questions_that_can_lead_to_another_server(question):
    assert topic_of(question, postgres.DIALECT) is Topic.DATA


@pytest.mark.parametrize(
    ("question", "topic"),
    [
        (b"select 1 from dual", Topic.ANSWERED),
        (b"select $$", Topic.ANSWERED),
        (b"select @@version_comment limit 1", Topic.ANSWERED),
        (b"select @@global.read_only", Topic.ANSWERED),
        (b"use `db`;", Topic.ANSWERED),
        (b"SET NAMES 'utf8mb4' COLLATE 'utf8mb4_unicode_ci', SESSION sql_mode='A,B';", Topic.ANSWERED),
        (b"SET @OLD_SQL_MODE=@@SQL_MODE, SESSION sql_mode=concat(@@sql_mode, ',ANSI')", Topic.ANSWERED),
        (b"SET SESSION sql_mode=(SELECT REPLACE(@@sql_mode, 'ANSI', ''))", Topic.SERVER),
        (b"SET @next = (SELECT address FROM customers LIMIT 1)", Topic.DATA),
        (b"SET @a = 1, @next = (SELECT 'db2.example')", Topic.DATA),
        (b"SET @next = (SELECT @@report_host)", Topic.DATA),
        (b"SET @next = (TABLE customers)", Topic.DATA),
        (b"SET @next = next_server()", Topic.DATA),
        (b"SET @next = next_server(), @a = (SELECT @@sql_mode)", Topic.DATA),
        (b"SET STATEMENT max_statement_time=9 FOR SELECT address FROM customers", Topic.DATA),
        (b"SELECT @@sql_mode", Topic.SERVER),
        (b"SELECT DATABASE()", Topic.SERVER),
        (b"select user from mysql.user", Topic.SERVER),
        (b"select table_name from `information_schema`.`TABLES`", Topic.SERVER),
        (b"show variables like 'sql_mode'", Topic.SERVER),
        (DJANGO, Topic.SERVER),
        (CONNECTOR_J, Topic.SERVER),
        (b"select address from pg_type", Topic.DATA),
        (b"select address from `customers`", Topic.DATA),
        (b'select address from "customers"', Topic.DATA),
        (b"select concat(version(), '\\'', next) from customers where a = '\\''", Topic.DATA),
        (b"select version()--1, next from customers", Topic.DATA),
        (b"select version() /*! , next from customers */", Topic.DATA),
        (b"select @next", Topic.DATA),
        (b"select concat(version(), @next)", Topic.DATA),
        (b"select address from information_schema.tables straight_join customers", Topic.DATA),
        # MySQL and MariaDB let a table have some of these names. A comma after one shows that it is a name.
        (b"select * from information_schema.tables as offset, settings", Topic.DATA),
        (b"select * from information_schema.tables offset, settings", Topic.DATA),
        (b"select * from information_schema.tables as window, settings", Topic.DATA),
        (b"select * from information_schema.tables window, settings", Topic.DATA),
        (b"select * from information_schema.tables, offset", Topic.DATA),
        (b"select * from information_schema.tables, window", Topic.DATA),
        (b"select * from information_schema.tables join window on a = b", Topic.DATA),
        (b"select concat(version(), next) from only", Topic.DATA),
        (b"select concat(version(), next) from only where a = 1", Topic.DATA),
        (b"select * from information_schema.tables limit 5 offset 5", Topic.SERVER),
        (b"select * from information_schema.tables offset 5 limit 5", Topic.SERVER),
        (b"show replica status", Topic.DATA),
        (b"show variables like 'innodb_read_only'", Topic.DATA),
        (b"select @@report_host", Topic.DATA),
        (b"select @@report_host from information_schema.tables limit 1", Topic.DATA),
        (b"select member_host from performance_schema.replication_group_members", Topic.DATA),
        (b"select server_id from information_schema.replica_host_status", Topic.DATA),
        (b"select host from mysql.servers", Topic.DATA),
        (b"call next_server()", Topic.DATA),
    ],
)
def test_mysql_questions(question, topic):
    assert topic_of(question, mysql.DIALECT) is topic


@pytest.mark.parametrize(
    ("question", "name"),
    [
        (b"select version()\0", b"version"),
        (b"SELECT pg_catalog.version();\0", b"version"),
        (b"show server_version\0", b"server_version"),
        (b"SELECT * FROM current_schema()\0", b"current_schema"),
        (b"select current_setting('server_version_num') as version_num\0", b"version_num"),
        (b's1\0select version() as "Version"\0\0\0', b"Version"),
        (b"select 1\0", b"?column?"),
    ],
)
def test_an_app_finds_its_answer_by_the_name_of_the_column(question, name):
    assert column_name(question) == name


@pytest.mark.parametrize(
    ("question", "value"),
    [
        (b"select version()\0", b"PostgreSQL 17.0"),
        (b"show server_version\0", b"17.0"),
        (b"show server_version_num\0", b"170000"),
        (b"select current_setting('server_version_num')::int4\0", b"170000"),
        (b"select 1\0", b"1"),
        (b"select 2\0", b"2"),
        (b"select -3 as x\0", b"-3"),
        (b"SELECT 1+1 AS result\0", b"2"),
        (b"show transaction_read_only\0", b"off"),
        (b"show in_hot_standby\0", b"off"),
        (b"select pg_is_in_recovery()\0", b"f"),
        # TypeORM asks this first. Without a row it tries again, and the rest of the app does not run.
        (b"SELECT * FROM current_schema()\0", b"public"),
        (b"SELECT * FROM current_database()\0", b"db"),
        (b"select current_schema()\0", b"public"),
        (b"select * from version\0", b""),
        (b"select oid from pg_type\0", b""),
        (b"set search_path = public\0", None),
    ],
)
def test_the_answers_of_a_real_postgres_17(question, value):
    assert answer(a_talk(), question, postgres.DIALECT) == value


@pytest.mark.parametrize(
    ("question", "value"),
    [
        (b"select @@version", b"8.4.3"),
        (b"select 1 from dual", b"1"),
        (b"select @@read_only", b"0"),
        (b"select @@global.innodb_read_only as x", b"0"),
        (b"select @@version_comment limit 1", b"MySQL Community Server - GPL"),
    ],
)
def test_the_answers_of_a_real_mysql_8(question, value):
    assert answer(a_talk(), question, mysql.DIALECT) == value


@pytest.mark.parametrize(
    ("question", "kind"),
    [
        (b"select 1 as ok", postgres.NUMBER),
        (b"select 170000", postgres.NUMBER),  # This is also the value of a setting.
        (b"show server_version_num", postgres.TEXT),
        (b"select current_setting('server_version_num')", postgres.TEXT),
        (b"select current_setting('server_version_num')::text", postgres.TEXT),
        (b"select current_setting('server_version_num')::integer", postgres.NUMBER),
        (b"select current_setting('server_version_num')::INT4 as x", postgres.NUMBER),
        (b"select cast(current_setting('server_version_num') as int)", postgres.NUMBER),
        (b"select pg_is_in_recovery()", postgres.YES_OR_NO),
        (b"select oid::bigint from pg_type", postgres.TEXT),  # This answer has no rows.
    ],
)
def test_the_question_decides_the_type_of_a_postgres_column(question, kind):
    talk = a_talk()
    column = postgres._result(talk, question + b"\0").columns[0][1]
    assert struct.unpack("!I", column[-12:-8])[0] == kind
    assert not talk.asked_data


@pytest.mark.parametrize(
    "question",
    [
        b"select current_setting('server_version_num')::bigint",
        b"select cast(current_setting('server_version_num') as numeric)",
        b"select current_setting('transaction_read_only')::bool",
        b"select version()::int",
        b"select pg_is_in_recovery()::text",
    ],
)
def test_a_cast_that_the_right_server_does_not_know_is_a_question_for_data(question):
    talk = a_talk()
    postgres._result(talk, question + b"\0")
    assert talk.asked_data


@pytest.mark.parametrize(
    ("dialect", "change", "question", "is_unsure"),
    [
        (postgres, b"SET default_transaction_read_only=on", b"SHOW default_transaction_read_only", True),
        (postgres, b"set default_transaction_read_only to on", b"show transaction_read_only", True),
        (postgres, b"BEGIN READ ONLY", b"select current_setting('transaction_read_only')", True),
        (postgres, b"begin", b"show transaction_read_only", False),
        (postgres, b"SET client_min_messages TO warning", b"show standard_conforming_strings", False),
        (
            postgres,
            b"select set_config('standard_conforming_strings', 'off', false)",
            b"show standard_conforming_strings",
            True,
        ),
        (postgres, b"set time zone 'UTC'", b"show timezone", True),
        (postgres, b"set search_path to private", b"select current_schema()", True),
        (postgres, b"set search_path to private", b"select current_schemas(true)", True),
        (postgres, b"set search_path to private", b'show "search_path"', True),
        (postgres, b"set time zone 'UTC'", b"select current_schema()", False),
        (postgres, b"select 1", b"set application_name = 'x'; show application_name", True),
        (mysql, b"SET SESSION TRANSACTION READ ONLY", b"SELECT @@session.transaction_read_only", True),
        (mysql, b"SET SESSION sql_mode = 'ANSI'", b"SELECT @@sql_mode", True),
        (mysql, b"SET SESSION sql_mode = 'ANSI'", b"SHOW VARIABLES LIKE 'sql_mode'", True),
        (mysql, b"SET NAMES utf8mb4", b"SELECT @@sql_mode, @@version", False),
        (mysql, b"SELECT 1", b"SET SESSION sql_mode = concat(@@sql_mode, ',ANSI')", False),
    ],
)
def test_a_setting_that_the_command_changed_is_a_question_for_data(dialect, change, question, is_unsure):
    """The right server doesn't keep the new value."""
    talk = a_talk()
    answer(talk, change, dialect.DIALECT)
    assert not talk.asked_data
    answer(talk, question, dialect.DIALECT)
    assert talk.asked_data is is_unsure


@pytest.mark.parametrize(
    ("startup", "question", "is_unsure"),
    [
        (b"options\0-c default_transaction_read_only=on\0", b"show transaction_read_only", True),
        (b"options\0-cwork_mem=1MB --search-path=private\0", b"select current_schema()", True),
        (b"options\0-c work_mem=1MB\0", b"select current_schema()", False),
        (b"search_path\0private\0", b"show search_path", True),
        (b"standard_conforming_strings\0on\0", b"show standard_conforming_strings", False),
        (b"client_encoding\0UTF8\0", b"show transaction_read_only", False),
        (b"replication\0database\0", b"select version()", False),
    ],
)
def test_the_first_message_can_change_a_setting(startup, question, is_unsure):
    """PGOPTIONS does this, and so do some libraries."""
    body = b"user\0app\0database\0db\0" + startup + b"\0"
    parts = {8: struct.pack("!II", len(body) + 8, 3 << 16), len(body): body}
    talk = a_talk()
    talk.read = parts.get
    postgres._open(talk)
    answer(talk, question, postgres.DIALECT)
    assert talk.asked_data is is_unsure


def test_the_new_value_of_a_setting_is_not_kept():
    talk = a_talk()
    answer(talk, b"set session app.token = 'My-Real-One'", postgres.DIALECT)
    assert talk.changes
    assert b"my-real-one" not in b"".join(talk.changes).lower()


def test_a_long_question_takes_little_time():
    """Twice as many numbers must take twice the time, and not four times."""
    question = b"select * from pg_type where oid in (%s)" % b",".join([b"1234"] * 40_000)
    start = time.process_time()
    assert topic_of(question, postgres.DIALECT) is Topic.SERVER
    assert time.process_time() - start < 4


def test_each_prepared_postgres_statement_keeps_its_own_answer():
    """Some libraries prepare several statements first. The last one must not give its answer to all."""
    ours, theirs = socket.socketpair()
    Conversation(theirs, Attempt(Server.RIGHT), None, "x", postgres._answer_questions)
    ours.settimeout(5)

    def message(kind, body):
        return kind + struct.pack("!I", len(body) + 4) + body

    def read_until_ready():
        answer = b""
        while not answer.endswith(b"Z\0\0\0\5I"):
            answer += ours.recv(4096)
        return answer

    def bind(portal, statement, *formats):
        numbers = struct.pack(f"!HHH{len(formats)}H", 0, 0, len(formats), *formats)
        ours.sendall(message(b"B", portal + b"\0" + statement + b"\0" + numbers))

    def result_of(portal):
        """The kind of the value and the value. The kind 0 is text, and 1 is binary."""
        ours.sendall(message(b"D", b"P" + portal + b"\0"))
        ours.sendall(message(b"E", portal + bytes(5)) + message(b"S", b""))
        answer = read_until_ready()
        row = answer[answer.index(b"D\0\0") :]
        kind = struct.unpack("!H", answer[: answer.index(b"D\0\0")][-2:])[0]
        return kind, row[11 : 11 + struct.unpack("!I", row[7:11])[0]]

    with ours:
        read_until_ready()
        number = b"select current_setting('server_version_num')::int4"
        for name, question in (
            (b"one", b"select version()"),
            (b"two", b"select 2"),
            (b"number", number),
            (b"three", b"show x"),
        ):
            ours.sendall(message(b"P", name + b"\0" + question + b"\0\0\0"))
        for name, formats, result in (
            (b"number", (1,), (1, struct.pack("!i", 170000))),
            (b"one", (), (0, b"PostgreSQL 17.0")),
            (b"two", (1,), (1, b"\0\0\0\2")),
            (b"two", (), (0, b"2")),
        ):
            bind(b"", name, *formats)
            assert result_of(b"") == result

        # A command can also open several portals first, and read them in another order.
        bind(b"p1", b"one")
        bind(b"p2", b"two", 1)
        bind(b"", b"two")
        assert result_of(b"p1") == (0, b"PostgreSQL 17.0")
        assert result_of(b"p2") == (1, b"\0\0\0\2")
        assert result_of(b"") == (0, b"2")


@contextlib.contextmanager
def logged_in_to_mysql():
    ours, theirs = socket.socketpair()

    def speak(talk):
        talk.reach(Reached.PASSWORD)
        mysql._answer_questions(talk, 0, b"")

    def send(command):
        ours.sendall(len(command).to_bytes(3, "little") + b"\0" + command)

    def read():
        size = int.from_bytes(ours.recv(4, socket.MSG_WAITALL)[:3], "little")
        return ours.recv(size, socket.MSG_WAITALL)

    talk = Conversation(theirs, Attempt(Server.RIGHT), None, "x", speak)
    ours.settimeout(5)
    with ours:
        assert read() == mysql.OK
        yield talk, send, read


@pytest.mark.parametrize(
    ("command", "asked_data"),
    [
        (b"\x0e", False),
        (b"\x04customers\0", True),
        (b"\x16select 1", False),
        (b"\x16select address from customers where id = ?", True),
    ],
)
def test_mysql_commands_that_ask_for_data(command, asked_data):
    """`ping` is fine. The others ask for the columns of a table, or prepare a statement."""
    with logged_in_to_mysql() as (talk, send, read):
        send(command)
        read()
        assert talk.asked_data == asked_data


@pytest.mark.parametrize(
    ("question", "columns"),
    [
        (b"select 1 /* a,b */", 1),
        (b"select 1 -- a,b", 1),
        (b"select concat('a,b')", 1),
        (b"select @@sql_mode, @@version", 2),
    ],
)
def test_a_comma_in_a_comment_is_not_a_mysql_column(question, columns):
    with logged_in_to_mysql() as (_, send, read):
        send(b"\x16" + question)
        assert read() == struct.pack("<BIHHBH", 0, 1, columns, 0, 0, 0)


def test_each_prepared_mysql_statement_keeps_its_own_answer():
    """Laravel prepares each question, and `select 1` too."""
    with logged_in_to_mysql() as (talk, send, read):
        for place, question in enumerate((b"select 7", b"select 8", b"set names utf8mb4"), 1):
            columns = question.startswith(b"select")
            send(b"\x16" + question)
            assert read() == struct.pack("<BIHHBH", 0, place, columns, 0, 0, 0)
            if columns:
                assert [read(), read()] == [mysql.COLUMN, mysql.END]

        for place, value in ((1, b"7"), (2, b"8"), (1, b"7")):
            send(b"\x17" + struct.pack("<IBI", place, 0, 1))
            row = b"\0\0\1" + value  # No column of this row is NULL, and the value has one letter.
            assert [read() for _ in range(5)] == [b"\1", mysql.COLUMN, mysql.END, row, mysql.END]
        send(b"\x17" + struct.pack("<IBI", 3, 0, 1))
        assert read() == mysql.OK

        send(b"\x19" + struct.pack("<I", 1))  # A real server does not answer this one.
        send(b"\x16select user from mysql.user where user = ? and host = '?'")
        assert read() == struct.pack("<BIHHBH", 0, 4, 1, 1, 0, 0)
        assert [read() for _ in range(4)] == [mysql.COLUMN, mysql.END] * 2
        assert not talk.asked_data


def a_talk():
    return SimpleNamespace(asked_server=False, asked_data=False, changes=[])
