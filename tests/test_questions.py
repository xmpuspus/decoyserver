"""Which SQL questions make the answer uncertain. An app can find the address of another server in a table."""

from types import SimpleNamespace

import pytest

from decoyserver.protocols.postgres import VERSIONS as POSTGRES_VERSIONS
from decoyserver.protocols.questions import answer, column_name, reads_own_table

SEQUELIZE = b"""WITH ranges AS (  SELECT pg_range.rngtypid, pg_type.typname AS rngtypname
  FROM pg_range LEFT OUTER JOIN pg_type ON pg_type.oid = pg_range.rngtypid)
  SELECT pg_type.typname, ranges.rngtypname FROM pg_type LEFT OUTER JOIN ranges
  ON pg_type.oid = ranges.rngtypid WHERE (pg_type.typtype IN('b', 'e'));"""


@pytest.mark.parametrize(
    "question",
    [
        b"select 1",
        b"select version()",
        b"SELECT oid FROM pg_type",
        b'select * from "pg_catalog"."pg_type"',
        b"select table_name from information_schema.tables",
        b"select user from mysql.user",
        b"select 1 from dual",
        b"select * from (select 1) as x",
        b"select a.oid, b.oid from pg_type a, pg_class b where a.oid = b.oid order by a.oid, b.oid",
        b"select * from current_schema()",
        b"select * from pg_type t, unnest(array[1]) u",
        b"select * from pg_index i, generate_subscripts(i.indkey, 1) k",
        b"select a from pg_type except select b, c from pg_class",
        b"select a from pg_type t left join lateral (select b, c from pg_class) x on true",
        b"copy (select 1) to stdout",
        b"create table later (a int, b int)",
        SEQUELIZE,
    ],
)
def test_questions_that_libraries_ask_at_the_start(question):
    assert not reads_own_table(question)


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
    ],
)
def test_questions_that_can_lead_to_another_server(question):
    assert reads_own_table(question)


@pytest.mark.parametrize(
    ("question", "name"),
    [
        (b"select version()\0", b"version"),
        (b"SELECT pg_catalog.version();\0", b"version"),
        (b"show server_version\0", b"server_version"),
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
        (b"select oid from pg_type\0", b""),
        (b"set search_path = public\0", None),
    ],
)
def test_the_answers_of_a_real_postgres_17(question, value):
    talk = SimpleNamespace(asked_unknown=False, read_table=False)
    assert answer(talk, question, POSTGRES_VERSIONS) == value
